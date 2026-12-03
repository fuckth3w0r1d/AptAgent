from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.graph import EntityCluster, ScenarioEntityGraph
from submission_agent.harness import EvidenceBasket, HarnessRunner
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.client import (
    CallOutcome,
    LLMResponse,
    OpenAICompatClient,
    _read_sse_stream,
    _SSEDeadlineError,
    extract_json_object,
)
from submission_agent.pipeline.base import ScenarioRunContext
from submission_agent.pipeline.id_selection import cap_physical_ids
from submission_agent.pipeline.ta_calibrator import calibrate_llm_tactics, select_diverse_evidence
from submission_agent.runner import run_scenarios
from submission_agent.schema import CandidateHit, NormalizedEvent


class TestTAAndAdjudicator(unittest.TestCase):
    def test_select_diverse_evidence_spreads_across_steps_and_sources(self) -> None:
        events = {
            "pr-1": NormalizedEvent("pr-1", "f", 1, "ecar", timestamp=100.0, host="h1", pid="10", event_type="eCAR:PROCESS:CREATE"),
            "pr-2": NormalizedEvent("pr-2", "f", 2, "ecar", timestamp=101.0, host="h1", pid="10", event_type="eCAR:FILE:CREATE"),
            "pr-3": NormalizedEvent("pr-3", "f", 3, "sysmon", timestamp=100.5, host="h1", pid="10", event_type="Sysmon:1"),
            "pr-4": NormalizedEvent("pr-4", "f", 4, "win_security", timestamp=160.0, host="h1", pid="20", event_type="WinSec:4688"),
        }
        picked = select_diverse_evidence(["pr-1", "pr-2", "pr-3", "pr-4"], events_by_id=events, limit=3)
        self.assertEqual(picked[0], "pr-1")
        self.assertIn("pr-4", picked)
        self.assertIn("pr-3", picked)

    def test_calibrate_llm_tactics_prunes_low_confidence_non_core_ta(self) -> None:
        events = {
            "pr-1": NormalizedEvent("pr-1", "f", 1, "ecar", timestamp=100.0, host="h1", pid="10", event_type="eCAR:PROCESS:CREATE"),
            "pr-2": NormalizedEvent(
                "pr-2",
                "f",
                2,
                "sysmon",
                timestamp=101.0,
                host="h1",
                pid="10",
                event_type="Sysmon:7",
                target_path=r"C:\Users\Public\sideload.dll",
            ),
        }
        raw_tactics = [
            {"ta": "TA0002", "confidence": 0.92, "evidence_aliases": ["E1"]},
            {"ta": "TA0005", "confidence": 0.75, "evidence_aliases": ["E2"]},
            {"ta": "TA0001", "confidence": 0.55, "evidence_aliases": ["E1"]},
            {"ta": "TA0003", "confidence": 0.68, "evidence_aliases": ["E2"]},
        ]
        res = calibrate_llm_tactics(
            raw_tactics,
            alias_to_pid={"E1": "pr-1", "E2": "pr-2"},
            confirmed_ids=["pr-1", "pr-2"],
            events_by_id=events,
            rule_hits_by_id={"pr-1": [CandidateHit("pr-1", "u", "R1", 0.9, ("TA0002",))]},
        )
        self.assertIn("TA0002", res)
        self.assertIn("TA0005", res)
        self.assertNotIn("TA0001", res)
        self.assertNotIn("TA0003", res)

    def test_end_to_end_harness_prediction_and_scoring_format(self) -> None:
        base_tmp = Path(".local-output")
        base_tmp.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=base_tmp) as tmp:
            root = Path(tmp)
            data_root = root / "data_root"
            ans_root = root / "ans_root"
            s1 = data_root / "scen_a"
            hdir = s1 / "data" / "WKS-01.example.local"
            hdir.mkdir(parents=True)
            (hdir / "ecar.json").write_text(
                json.dumps(
                    {
                        "timestamp_ms": 1704100000000,
                        "hostname": "WKS-01",
                        "object": "PROCESS",
                        "action": "CREATE",
                        "objectID": "oid-1",
                        "pid": 555,
                        "principal": "alice",
                        "properties": {
                            "image_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                            "command_line": "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=",
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            (s1 / "Label_Index.json").write_text(
                json.dumps({"pr-1": {"filepath": "data/WKS-01.example.local/ecar.json", "linenumber": 1}}),
                encoding="utf-8",
            )

            def _dispatch(*args: object, **kwargs: object) -> CallOutcome:
                del args
                msgs = kwargs.get("messages")
                sys_txt = str(msgs[0]["content"]) if isinstance(msgs, list) and msgs else ""
                if "first-pass incident triage" in sys_txt:
                    d = {"verdict": "attack", "confirmed_clusters": ["C001"], "confidence": 0.92}
                elif "tactic classification specialist" in sys_txt:
                    d = {
                        "tactics": [
                            {"ta": "TA0002", "confidence": 0.95, "evidence_aliases": ["E1"]},
                            {"ta": "TA0005", "confidence": 0.85, "evidence_aliases": ["E1"]},
                        ]
                    }
                else:
                    d = {
                        "action": "finalize",
                        "verdict": "attack",
                        "confirmed_clusters": ["C001"],
                        "confidence": 0.95,
                    }
                return CallOutcome(
                    response=LLMResponse(json.dumps(d), "deepseek-v4.1-flash", "low", 400, 120, 0.002, d)
                )

            env = RuntimeEnv(
                answer_path=str(ans_root),
                data_path=str(data_root),
                openai_base_url="http://localhost:9999/v1",
                openai_api_key="test-key",
                openai_models=["deepseek-v4.1-flash"],
            )
            cfg = PipelineConfig.load(profile="default")
            cfg.detectors["use_a_board_prior"] = False

            with mock.patch(
                "submission_agent.llm.client.OpenAICompatClient.chat_completion_outcome",
                side_effect=_dispatch,
            ):
                code, meta = run_scenarios(
                    data_root=data_root,
                    answer_root=ans_root,
                    config=cfg,
                    runtime_env=env,
                )

            self.assertEqual(code, 0)
            pred = json.loads((ans_root / "scen_a" / "predict.json").read_text(encoding="utf-8"))
            self.assertEqual(pred["physical_id_set"], ["pr-1"])
            self.assertEqual(sorted(pred["ta_physical_ids"].keys()), ["TA0002", "TA0005"])
            self.assertGreaterEqual(meta["scen_a"]["llm_calls"], 7)

    def test_timeout_charges_budget_conservatively(self) -> None:
        budget = BudgetTracker(max_budget_cny=3.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(
            base_url="http://localhost:9999/v1",
            api_key="dummy",
            budget=budget,
            max_retries=0,
        )
        with mock.patch("urllib.request.urlopen", side_effect=TimeoutError("read timed out")):
            out = client.chat_completion_outcome(
                model="deepseek-v4.1-flash",
                messages=[{"role": "user", "content": "x" * 3000}],
                reasoning_effort="low",
            )
        self.assertIsNone(out.response)
        self.assertTrue(out.timed_out)
        self.assertGreater(budget.spent_cny, 0.0)

    def test_extract_json_handles_trailing_commas_and_multiple_objects(self) -> None:
        raw = (
            'Preliminary note {"foo": 1}\n'
            "Final decision:\n"
            '{"verdict": "attack", "selected_clusters": ["C1",], "confidence": 0.9,}\n'
            "Done."
        )
        parsed = extract_json_object(raw)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["verdict"], "attack")
        self.assertEqual(parsed["selected_clusters"], ["C1"])

    def test_ta_fills_to_three_and_skips_ta0002_without_exec(self) -> None:
        events = {
            "pr-1": NormalizedEvent("pr-1", "f", 1, "ecar", timestamp=100.0, host="h1", pid="10", event_type="eCAR:PROCESS:CREATE"),
            "pr-2": NormalizedEvent("pr-2", "f", 2, "sysmon", timestamp=101.0, host="h1", pid="10", event_type="Sysmon:1"),
            "pr-3": NormalizedEvent("pr-3", "f", 3, "win_security", timestamp=150.0, host="h1", pid="20", event_type="WinSec:4688"),
        }
        res = calibrate_llm_tactics(
            [{"ta": "TA0002", "confidence": 0.95, "evidence_aliases": ["E1"]}],
            alias_to_pid={"E1": "pr-1", "E2": "pr-2", "E3": "pr-3"},
            confirmed_ids=["pr-1", "pr-2", "pr-3"],
            events_by_id=events,
            rule_hits_by_id={},
        )
        self.assertEqual(len(res["TA0002"]), 3)
        self.assertEqual(res["TA0002"][0], "pr-1")

        net_only = {
            "pr-n": NormalizedEvent("pr-n", "f", 1, "zeek_conn", timestamp=100.0, host="s1", dst_ip="198.51.100.1", event_type="zeek:conn"),
        }
        res_net = calibrate_llm_tactics(
            [],
            alias_to_pid={"E1": "pr-n"},
            confirmed_ids=["pr-n"],
            events_by_id=net_only,
            rule_hits_by_id={},
        )
        self.assertNotIn("TA0002", res_net)

    def test_cap_physical_ids_and_role_cooling_and_timeout_downgrade(self) -> None:
        graph = ScenarioEntityGraph("scen_test")
        for i in range(1, 6):
            pid = f"pr-{i}"
            graph.events[pid] = NormalizedEvent(
                pid,
                "f",
                i,
                "ecar" if i % 2 else "sysmon",
                timestamp=100.0 + i * 20.0,
                host="h1",
                pid=str(100 + i),
                event_type="eCAR:PROCESS:CREATE" if i % 2 else "Sysmon:1",
                command_line="wevtutil cl security",
            )
            c = EntityCluster(
                cluster_id=f"C{i:03d}",
                hosts=["h1"],
                start_ts=100.0 + i * 20.0,
                end_ts=100.0 + i * 20.0,
                score=6.0 - i * 0.2,
                event_ids=[pid],
                seed_ids=[pid],
                max_rule_score=0.93 if i == 1 else 0.5,
                has_novel_image=(i == 1),
                modalities=["ecar", "sysmon"] if i == 1 else ["ecar"],
                card_summary=f"[C{i:03d}] test",
            )
            graph.clusters.append(c)
            graph.cluster_by_id[c.cluster_id] = c

        basket = EvidenceBasket(graph)
        basket.register_visible_clusters(["C001", "C002"], is_initial=True)
        resolved, _ = basket.resolve_clusters(["C1", "[c02]"])
        self.assertEqual([c.cluster_id for c in resolved], ["C001", "C002"])

        capped = cap_physical_ids(
            graph=graph,
            clusters=graph.clusters[:3],
            excluded_pids=set(),
            extra_ids=[],
            must_keep_ids=["pr-3"],
            max_physical_ids=2,
        )
        self.assertEqual(len(capped), 2)
        self.assertIn("pr-3", capped)
        self.assertIn("pr-1", capped)

        now = time.monotonic()
        grace_chunks = [
            b'data: {"choices":[{"delta":{"content":"{\\"verdict\\":\\"attack\\"}"}}]}\n',
            b"data: [DONE]\n",
        ]
        txt, r_len, _ = _read_sse_stream(grace_chunks, deadline=now + 10.0, content_grace_seconds=25.0)
        self.assertEqual(txt, '{"verdict":"attack"}')
        self.assertEqual(r_len, 0)

        expired_reasoning = [
            b'data: {"choices":[{"delta":{"reasoning_content":"abcde"}}]}\n',
            b'data: {"choices":[{"delta":{"reasoning_content":"fghij"}}]}\n',
        ]
        with self.assertRaises(_SSEDeadlineError) as err_ctx:
            _read_sse_stream(expired_reasoning, deadline=now - 1.0, content_grace_seconds=25.0)
        self.assertEqual(err_ctx.exception.reasoning_chars, 0)

        budget = BudgetTracker(max_budget_cny=3.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(base_url="http://localhost:9999/v1", api_key="k", budget=budget)
        env = RuntimeEnv(
            answer_path="mock_ans",
            data_path="mock_data",
            openai_base_url="http://localhost:9999/v1",
            openai_api_key="k",
            openai_models=["deepseek-v4.1-flash", "glm-5.3-flash", "hy4-flash"],
        )
        cfg = PipelineConfig.load(profile="default")
        ctx = ScenarioRunContext(
            scenario_name="scen_t",
            index_path=Path("x"),
            data_dir=Path("y"),
            config=cfg,
            runtime_env=env,
            budget=budget,
            llm_client=client,
            scenario_budget_cny=0.3,
            scenario_time_limit_seconds=240.0,
        )
        runner = HarnessRunner(
            ctx=ctx,
            graph=graph,
            tier=1,
            ta_limit=3,
            max_physical_ids=180,
            max_clusters=50,
            max_events=120,
            min_time_for_llm=20.0,
            scenario_deadline=time.monotonic() + 100.0,
        )

        calls_seen: list[tuple[str, str]] = []

        def _fake_timeout_then_ok(**kwargs: object) -> CallOutcome:
            calls_seen.append((str(kwargs["model"]), str(kwargs["reasoning_effort"])))
            if len(calls_seen) == 1:
                return CallOutcome(response=None, timed_out=True, error="TimeoutError", charged_cny=0.01)
            return CallOutcome(
                response=LLMResponse(
                    '{"verdict":"benign"}',
                    str(kwargs["model"]),
                    str(kwargs["reasoning_effort"]),
                    100,
                    20,
                    0.001,
                    {"verdict": "benign"},
                )
            )

        with mock.patch.object(client, "chat_completion_outcome", side_effect=_fake_timeout_then_ok):
            out = runner._call_role(
                role_name="adjudicator",
                messages=[{"role": "user", "content": "hi"}],
                effort_override="high",
            )
        self.assertIsNotNone(out.response)
        self.assertEqual(calls_seen, [("deepseek-v4.1-flash", "high"), ("deepseek-v4.1-flash", "low")])

        client._mark_provider_cooling("deepseek-v4.1-flash", seconds=60.0)
        picked_models: list[str] = []

        def _fake_cool(**kwargs: object) -> CallOutcome:
            picked_models.append(str(kwargs["model"]))
            return CallOutcome(
                response=LLMResponse('{"verdict":"benign"}', str(kwargs["model"]), "low", 100, 20, 0.001, {"verdict": "benign"})
            )

        with mock.patch.object(client, "chat_completion_outcome", side_effect=_fake_cool):
            runner._call_role(role_name="triage", messages=[{"role": "user", "content": "hi"}])
        self.assertEqual(picked_models, ["hy4-flash"])


if __name__ == "__main__":
    unittest.main()
