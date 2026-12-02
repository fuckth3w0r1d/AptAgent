from __future__ import annotations

import json
import tempfile
import time
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.graph import EntityCluster, ScenarioEntityGraph
from submission_agent.harness import EvidenceBasket, ForensicToolbox, HarnessRunner
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.client import (
    CallOutcome,
    LLMResponse,
    OpenAICompatClient,
    extract_json_object,
)
from submission_agent.llm.cluster_prompts import (
    SYSTEM_INITIAL_VOTE_PROMPT,
    SYSTEM_INVESTIGATOR_PROMPT,
    SYSTEM_VERIFIER_PROMPT,
)
from submission_agent.novelty import CrossScenarioBaseline
from submission_agent.parsers import iter_normalized_events
from submission_agent.parsers.zeek import parse_zeek_record
from submission_agent.pipeline.base import ScenarioRunContext
from submission_agent.runner import run_scenarios
from submission_agent.schema import CandidateHit, IndexedRef, NormalizedEvent


class TestV8PhaseA(unittest.TestCase):
    def test_a1_corrupt_scenario_and_oob_lines_do_not_break_other_scenarios(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_root = root / "data"
            ans_root = root / "ans"

            good_dir = data_root / "scen_good"
            good_host = good_dir / "data" / "WKS-01.example.local"
            good_host.mkdir(parents=True)
            (good_host / "ecar.json").write_text(
                json.dumps(
                    {
                        "timestamp_ms": 1704100000000,
                        "hostname": "WKS-01",
                        "object": "PROCESS",
                        "action": "CREATE",
                        "objectID": "oid-1",
                        "pid": 101,
                        "principal": "alice",
                        "properties": {
                            "image_path": r"C:\Windows\System32\wevtutil.exe",
                            "command_line": "wevtutil.exe cl Security",
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            (good_dir / "Label_Index.json").write_text(
                json.dumps(
                    {
                        "pr-good-1": {"filepath": "data/WKS-01.example.local/ecar.json", "linenumber": 1},
                        "pr-good-oob": {"filepath": "data/WKS-01.example.local/ecar.json", "linenumber": 999},
                        "pr-good-traversal": {"filepath": "data/../../etc/passwd", "linenumber": 1},
                    }
                ),
                encoding="utf-8",
            )

            broken_dir = data_root / "scen_broken"
            (broken_dir / "data").mkdir(parents=True)
            (broken_dir / "Label_Index.json").write_text("{not valid json", encoding="utf-8")

            baseline = CrossScenarioBaseline.build(
                [
                    ("scen_good", good_dir / "Label_Index.json", good_dir / "data"),
                    ("scen_broken", broken_dir / "Label_Index.json", broken_dir / "data"),
                ],
                use_prior=False,
                max_workers=2,
            )
            self.assertEqual(baseline.num_online_scenarios, 1)
            self.assertIn("scen_good", baseline.per_scenario_counts)
            self.assertNotIn("scen_broken", baseline.per_scenario_counts)

            cfg = PipelineConfig.load(profile="rule_only")
            cfg.scenario_workers = 2
            cfg.detectors["use_a_board_prior"] = False
            env = RuntimeEnv(str(ans_root), str(data_root), "", "", [])
            code, meta = run_scenarios(data_root=data_root, answer_root=ans_root, config=cfg, runtime_env=env)
            self.assertEqual(code, 1)
            self.assertTrue((ans_root / "done.txt").is_file())
            good_pred = json.loads((ans_root / "scen_good" / "predict.json").read_text(encoding="utf-8"))
            broken_pred = json.loads((ans_root / "scen_broken" / "predict.json").read_text(encoding="utf-8"))
            self.assertEqual(good_pred["physical_id_set"], ["pr-good-1"])
            self.assertEqual(broken_pred, {"ta_physical_ids": {}, "physical_id_set": []})
            self.assertEqual(meta["scen_broken"].get("mode"), "graph_build_failed")

    def test_a2_truncated_tool_output_not_cached_and_independent_verifier_cache(self) -> None:
        graph = ScenarioEntityGraph("trunc_cache")
        pids: list[str] = []
        for i in range(1, 21):
            pid = f"pr-{i:02d}"
            pids.append(pid)
            graph.events[pid] = NormalizedEvent(
                pid,
                "f",
                i,
                "ecar",
                timestamp=1000.0 + i,
                host="wks-1",
                event_type="eCAR:PROCESS:CREATE",
                image_path=r"C:\Windows\System32\cmd.exe",
                command_line=f"cmd.exe /c echo payload_marker_value_{i:02d}_" + ("x" * 90),
            )
        c1 = EntityCluster(
            cluster_id="C001",
            hosts=["wks-1"],
            start_ts=1001.0,
            end_ts=1020.0,
            score=5.0,
            event_ids=pids,
            seed_ids=pids[:2],
            modalities=["ecar"],
            card_summary="[C001] host=wks-1",
        )
        graph.clusters = [c1]
        graph.cluster_by_id = {"C001": c1}

        basket = EvidenceBasket(graph)
        toolbox = ForensicToolbox(graph, basket)

        first = toolbox.execute_batch(
            [{"tool": "inspect_cluster", "args": {"cluster_id": "C001", "limit": 20}}],
            max_total_chars=500,
        )
        self.assertIn("[truncated at batch char limit]", first.rendered_text)
        self.assertEqual(len(toolbox.query_cache), 0)
        self.assertLess(len(basket.discovered_event_ids), 20)
        self.assertNotIn("C001", basket.inspected_cluster_ids)

        second = toolbox.execute_batch(
            [{"tool": "inspect_cluster", "args": {"cluster_id": "C001", "limit": 20}}],
            max_total_chars=9000,
        )
        self.assertNotIn("DUPLICATE QUERY SKIPPED", second.rendered_text)
        self.assertIn("payload_marker_value_20", second.rendered_text)
        self.assertEqual(len(toolbox.query_cache), 1)
        self.assertIn("C001", basket.inspected_cluster_ids)

        verifier_batch = toolbox.execute_batch(
            [{"tool": "inspect_cluster", "args": {"cluster_id": "C001", "limit": 20}}],
            max_total_chars=9000,
            query_cache={},
        )
        self.assertNotIn("DUPLICATE QUERY SKIPPED", verifier_batch.rendered_text)
        self.assertIn("payload_marker_value_20", verifier_batch.rendered_text)

    def test_a3_truncated_json_inner_dict_triggers_repair(self) -> None:
        truncated_finalize = (
            '{"action": "finalize", "verdict": "attack", "confirmed_clusters": ["C001"], '
            '"draft_tactics": [{"ta": "TA0002", "confidence": 0.9, "evidence_aliases": ["E1"]}, '
            '{"ta": "TA0005", "confid'
        )
        self.assertIsNone(extract_json_object(truncated_finalize))

        truncated_query = (
            '{"action": "query", "calls": [{"tool": "inspect_cluster", "args": {"cluster_id": "C001"}'
        )
        self.assertIsNone(extract_json_object(truncated_query))

        graph = ScenarioEntityGraph("repair_test")
        budget = BudgetTracker(max_budget_cny=3.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(base_url="http://localhost:9999/v1", api_key="k", budget=budget)
        env = RuntimeEnv("ans", "data", "http://localhost:9999/v1", "k", ["deepseek-v4.1-flash"])
        cfg = PipelineConfig.load(profile="default")
        ctx = ScenarioRunContext(
            scenario_name="repair_test",
            index_path=Path("x"),
            data_dir=Path("y"),
            config=cfg,
            runtime_env=env,
            budget=budget,
            llm_client=client,
            scenario_budget_cny=0.5,
            scenario_time_limit_seconds=120.0,
        )
        runner = HarnessRunner(
            ctx=ctx,
            graph=graph,
            tier=1,
            ta_limit=3,
            max_physical_ids=260,
            max_clusters=75,
            max_events=120,
            min_time_for_llm=20.0,
            scenario_deadline=time.monotonic() + 120.0,
        )
        bad_resp = LLMResponse(
            truncated_finalize,
            "deepseek-v4.1-flash",
            "low",
            100,
            50,
            0.001,
            extract_json_object(truncated_finalize),
        )
        repaired_data = {"action": "finalize", "verdict": "attack", "confirmed_clusters": ["C001"]}
        good_resp = LLMResponse(
            json.dumps(repaired_data),
            "deepseek-v4.1-flash",
            "low",
            120,
            40,
            0.001,
            repaired_data,
        )
        with mock.patch.object(
            client,
            "chat_completion_outcome",
            side_effect=[CallOutcome(response=bad_resp), CallOutcome(response=good_resp)],
        ):
            resp, parsed = runner._call_json_role(
                role_name="investigator",
                messages=[{"role": "user", "content": "check"}],
            )
        self.assertIsNotNone(resp)
        self.assertEqual(parsed, repaired_data)
        self.assertEqual(runner.llm_calls, 2)

    def test_a4_prompts_use_accurate_symmetric_scoring(self) -> None:
        for prompt in (SYSTEM_INITIAL_VOTE_PROMPT, SYSTEM_INVESTIGATOR_PROMPT, SYSTEM_VERIFIER_PROMPT):
            self.assertNotIn("70%", prompt)
            self.assertIn("30 * F1_TA + 20 * F1_ID + 50 * StepScore", prompt)
        self.assertIn("inspect at least the highest-ranked rule cluster", SYSTEM_INVESTIGATOR_PROMPT)

    def test_a5_host_cohesion_supports_4624_4648_sshd_and_rate_ratio(self) -> None:
        graph = ScenarioEntityGraph("cohesion_v8")
        graph.ip_to_host = {
            "10.0.0.10": "wks-01",
            "10.0.0.20": "srv-win",
            "10.0.0.30": "lnx-01",
            "10.0.0.40": "dc-01",
            "10.0.0.50": "srv-explicit",
            "10.0.0.60": "srv-routine",
        }
        graph.scenario_min_ts = 0.0
        graph.scenario_max_ts = 86400.0

        def add(pid: str, host: str, ts: float, **kw: object) -> None:
            src = str(kw.pop("source_type", "ecar"))
            graph.events[pid] = NormalizedEvent(pid, "f", 1, src, timestamp=ts, host=host, **kw)

        add("a1", "wks-01", 40000.0, event_type="eCAR:PROCESS:CREATE", command_line="powershell -enc SQBFAFgA")
        graph.rule_hits_by_id["a1"] = [CandidateHit("a1", "u", "EXEC_PS_ENCODED", 0.94, ("TA0002",))]

        add("l4624", "srv-win", 40010.0, source_type="win_security", event_type="WinSec:4624", action="4624", src_ip="10.0.0.10")
        add("win_ev", "srv-win", 40020.0, event_type="eCAR:PROCESS:CREATE", command_line="whoami")

        add(
            "l4648",
            "wks-01",
            40015.0,
            source_type="win_security",
            event_type="WinSec:4648",
            action="4648",
            extra={"TargetServerName": "srv-explicit.corp.local"},
        )
        add("exp_ev", "srv-explicit", 40025.0, event_type="eCAR:PROCESS:CREATE", command_line="ipconfig")

        add(
            "lssh",
            "lnx-01",
            40030.0,
            source_type="syslog",
            event_type="syslog:sshd",
            action="sshd",
            src_ip="10.0.0.10",
            extra={"auth_outcome": "accepted"},
            summary="syslog:sshd | Accepted publickey for ops from 10.0.0.10 port 51234",
        )
        add("lnx_ev", "lnx-01", 40040.0, event_type="bash_history", command_line="id")

        for i in range(6):
            add(f"dc_bg_{i}", "wks-01", 3600.0 * (i + 1), event_type="eCAR:FLOW:CONNECT", src_ip="10.0.0.10", dst_ip="10.0.0.40", dst_port="445")
        for i in range(5):
            add(f"dc_burst_{i}", "wks-01", 40005.0 + i * 2.0, event_type="eCAR:FLOW:CONNECT", src_ip="10.0.0.10", dst_ip="10.0.0.40", dst_port="445")
        add("dc_ev", "dc-01", 40050.0, event_type="eCAR:PROCESS:CREATE", command_line="ntdsutil")

        for i in range(24):
            add(f"rt_{i}", "wks-01", 3600.0 * i + 400.0, event_type="eCAR:FLOW:CONNECT", src_ip="10.0.0.10", dst_ip="10.0.0.60", dst_port="445")
        add("rt_ev", "srv-routine", 40060.0, event_type="eCAR:PROCESS:CREATE", command_line="dir")

        graph._build_lateral_pair_index()
        kept, pruned = graph.host_cohesion_filter(["a1", "win_ev", "exp_ev", "lnx_ev", "dc_ev", "rt_ev"])
        self.assertEqual(pruned, {"srv-routine"})
        self.assertEqual(kept, ["a1", "win_ev", "exp_ev", "lnx_ev", "dc_ev"])

    def test_a6_rfc3164_ignores_dirname_year_and_handles_year_rollover(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "2024-05-30-apt28"
            data_dir = root / "data"
            hdir = data_dir / "LNX-01"
            hdir.mkdir(parents=True)
            (hdir / "ecar.json").write_text(
                json.dumps(
                    {
                        "timestamp_ms": int(datetime(2023, 12, 30, 23, 50, 0, tzinfo=UTC).timestamp() * 1000),
                        "hostname": "LNX-01",
                        "object": "PROCESS",
                        "action": "CREATE",
                        "pid": 100,
                        "properties": {"image_path": "/bin/id", "command_line": "id"},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            (hdir / "syslog.log").write_text(
                "Dec 30 23:55:00 LNX-01 sshd[101]: Accepted password for alice from 10.0.0.5 port 40001\n"
                "Dec 31 23:59:50 LNX-01 sudo[102]: alice : USER=root ; COMMAND=/bin/id\n"
                "Jan  1 00:05:00 LNX-01 sudo[103]: alice : USER=root ; COMMAND=/bin/uname -a\n",
                encoding="utf-8",
            )
            idx_path = root / "Label_Index.json"
            idx_path.write_text(
                json.dumps(
                    {
                        "p-ecar": {"filepath": "data/LNX-01/ecar.json", "linenumber": 1},
                        "p-dec30": {"filepath": "data/LNX-01/syslog.log", "linenumber": 1},
                        "p-dec31": {"filepath": "data/LNX-01/syslog.log", "linenumber": 2},
                        "p-jan01": {"filepath": "data/LNX-01/syslog.log", "linenumber": 3},
                    }
                ),
                encoding="utf-8",
            )
            events = {e.physical_id: e for e in iter_normalized_events(idx_path, data_dir)}
            y_dec30 = datetime.fromtimestamp(events["p-dec30"].timestamp or 0.0, tz=UTC).year
            y_dec31 = datetime.fromtimestamp(events["p-dec31"].timestamp or 0.0, tz=UTC).year
            y_jan01 = datetime.fromtimestamp(events["p-jan01"].timestamp or 0.0, tz=UTC).year
            self.assertEqual((y_dec30, y_dec31, y_jan01), (2023, 2023, 2024))
            self.assertGreater(events["p-jan01"].timestamp or 0.0, events["p-dec31"].timestamp or 0.0)

    def test_a7_zeek_parses_iso_and_string_timestamps(self) -> None:
        ref = IndexedRef("p-z1", "data/SENSOR-01/conn.json", 1)
        ev_iso = parse_zeek_record(
            ref,
            {"ts": "2024-01-01T10:00:00.500000Z", "uid": "C1", "id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.2"},
            zeek_stream="conn",
        )
        expected = datetime(2024, 1, 1, 10, 0, 0, 500000, tzinfo=UTC).timestamp()
        self.assertIsNotNone(ev_iso.timestamp)
        self.assertAlmostEqual(ev_iso.timestamp or 0.0, expected, places=3)

        ev_str_num = parse_zeek_record(
            ref,
            {"ts": "1704103200.5", "uid": "C2", "id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.2"},
            zeek_stream="conn",
        )
        self.assertAlmostEqual(ev_str_num.timestamp or 0.0, 1704103200.5, places=3)


if __name__ == "__main__":
    unittest.main()
