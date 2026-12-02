import json
from pathlib import Path
from unittest.mock import patch

import pytest

from submission_agent import runner
from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.llm.client import LLMResponse
from submission_agent.pipeline.ta_calibrator import build_semantic_ta_pool, calibrate_llm_tactics
from submission_agent.schema import NormalizedEvent


def _audit_clear_scene(root: Path, *, damaged_row: bool = False) -> None:
    host_dir = root / "data" / "dc"
    host_dir.mkdir(parents=True)
    (host_dir / "security.xml").write_text(
        "<Event><System><EventID>1102</EventID><Channel>Security</Channel>"
        "<Computer>dc</Computer></System></Event>", encoding="utf-8"
    )
    entries = {"clear": {"filepath": "data/dc/security.xml", "linenumber": 1}}
    if damaged_row:
        entries["unreadable"] = {"filepath": "data/dc/security.xml", "linenumber": 3}
    (root / "Label_Index.json").write_text(json.dumps(entries), encoding="utf-8")


def test_compact_event_preserves_join_keys_and_destination_before_command():
    ev = NormalizedEvent(
        "physical-id", "data/desk/sysmon.xml", 5, "sysmon", host="desk",
        event_type="Sysmon:3", pid="405", object_id="{c2e0217d-baae-4263-80ea-e65ba59da123}",
        logon_id="0x204", uid="conn123", command_line="helper " + "verbose\n" * 500,
        src_ip="10.0.0.1", dst_ip="203.0.113.14", dst_port="443",
        target_path="/archive/evidence.zip", extra={"direction": "OUTBOUND"},
    )
    line = ev.to_compact_line(max_len=340, alias="E4")
    for value in ("E4", "405", ev.object_id, "0x204", "conn123", "OUTBOUND",
                  "10.0.0.1", "203.0.113.14:443", "evidence.zip"):
        assert value in line
    assert "physical-id" not in line
    assert len(line) <= 340
    assert len(line.splitlines()) == 1


@pytest.mark.parametrize("tactics", [
    {"TA0002": ["E1", "E2", "E3"]},
    [{"ta": "TA0002", "confidence": 0.93, "evidence_aliases": ["E1", "E2", "E3"]}],
])
def test_explicit_shown_ta_alternative_is_independent_of_physical_approval(tactics):
    events = {
        pid: NormalizedEvent(pid, "f", n, "sysmon", timestamp=30.0*n, event_type="Sysmon:1")
        for n, pid in enumerate(("core", "alternative"), 1)
    }
    assert calibrate_llm_tactics(
        tactics, alias_to_pid={"E1": "core", "E2": "alternative", "E3": "missing"},
        confirmed_ids=["core"], events_by_id=events, rule_hits_by_id={},
    ) == {"TA0002": ["core", "alternative"]}


def test_ta_uses_managed_inventory_for_lab_networks():
    flow = NormalizedEvent("flow", "f", 1, "ecar", event_type="eCAR:FLOW:CONNECT",
                           dst_ip="198.18.0.5", dst_port="445")
    pool = build_semantic_ta_pool(
        ["flow"], events_by_id={"flow": flow}, rule_hits_by_id={}, managed_assets={"198.18.0.5"}
    )
    assert pool["TA0008"] == ["flow"]
    assert "TA0011" not in pool


@pytest.mark.parametrize("workers", [1, 2])
def test_failed_first_scan_keeps_sibling_and_good_rows(tmp_path, workers):
    src, dst = tmp_path / "cases", tmp_path / "answers"
    (src / "broken" / "data").mkdir(parents=True)
    (src / "broken" / "Label_Index.json").write_text("invalid", encoding="utf-8")
    _audit_clear_scene(src / "mixed", damaged_row=True)
    cfg = PipelineConfig.load(profile="rule_only")
    cfg.detectors.update(use_a_board_prior=False, baseline_workers=workers)
    code, meta = runner.run_scenarios(data_root=src, answer_root=dst, config=cfg)
    assert code == 1
    assert json.loads((dst / "mixed" / "predict.json").read_text()) == {
        "ta_physical_ids": {"TA0112": ["clear"]}, "physical_id_set": ["clear"]
    }
    assert json.loads((dst / "broken" / "predict.json").read_text()) == {
        "ta_physical_ids": {}, "physical_id_set": []
    }
    for scan in (meta["mixed"], meta["mixed"]["baseline_scan"]):
        assert scan["indexed_records"] == 2
        assert scan["parsed_events"] == 1
        assert scan["skipped_records"] == 1
        assert scan["truncated_by_deadline"] is False
    assert meta["broken"]["baseline_scan"]["error"]
    assert (dst / "done.txt").is_file()


def test_atomic_deterministic_answer_exists_before_model_and_survives_final_write_error(tmp_path):
    src, dst = tmp_path / "cases", tmp_path / "answers"
    _audit_clear_scene(src / "test")
    output = dst / "test" / "predict.json"
    cfg = PipelineConfig.load()
    cfg.detectors["use_a_board_prior"] = False
    env = RuntimeEnv("", "", "http://unused.invalid", "unused", ["deepseek-v4.1-flash"])
    observed = []
    real_write = runner.write_prediction_atomic

    def adjudicate(**kwargs):
        observed.append(json.loads(output.read_text()) if output.exists() else None)
        response = {"verdict": "benign", "confirmed_clusters": [], "tactics": []}
        return LLMResponse(json.dumps(response), kwargs["model"], "low", 10, 10, 0.001, response)

    def fail_final_write(path, prediction):
        if not prediction["physical_id_set"]:
            raise OSError("simulated replacement failure")
        real_write(path, prediction)

    with patch.object(runner.OpenAICompatClient, "chat_completion", side_effect=adjudicate), \
         patch.object(runner, "write_prediction_atomic", side_effect=fail_final_write):
        code, meta = runner.run_scenarios(data_root=src, answer_root=dst, config=cfg, runtime_env=env)
    expected = {"ta_physical_ids": {"TA0112": ["clear"]}, "physical_id_set": ["clear"]}
    assert observed and all(p == expected for p in observed)
    assert code == 1 and meta["test"]["fallback_ids"] == 1
    assert json.loads(output.read_text()) == expected
    assert list(output.parent.iterdir()) == [output]
