from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.client import LLMResponse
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
            "pr-2": NormalizedEvent("pr-2", "f", 2, "sysmon", timestamp=101.0, host="h1", pid="10", event_type="Sysmon:7"),
        }
        raw_tactics = [
            {"ta": "TA0002", "confidence": 0.92, "evidence_aliases": ["E1"]},
            {"ta": "TA0005", "confidence": 0.65, "evidence_aliases": ["E2"]},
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

    def test_two_pass_llm_adjudication_and_error_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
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

            adj_json = {
                "verdict": "attack",
                "confirmed_clusters": ["C001"],
                "exclude_event_aliases": [],
                "include_borderline_aliases": [],
                "tactics": [
                    {"ta": "TA0002", "confidence": 0.95, "evidence_aliases": ["E1"]},
                    {"ta": "TA0005", "confidence": 0.85, "evidence_aliases": ["E1"]},
                ],
            }
            responses = [
                LLMResponse(json.dumps(adj_json), "deepseek-v4.1-flash", "low", 400, 120, 0.002, adj_json),
            ]
            env = RuntimeEnv(
                answer_path=str(ans_root),
                data_path=str(data_root),
                openai_base_url="http://localhost:9999/v1",
                openai_api_key="test-key",
                openai_models=["deepseek-v4.1-flash"],
            )
            cfg = PipelineConfig.load(profile="default")
            cfg.detectors["use_a_board_prior"] = False
            cfg.harness["enable_agent_harness"] = False

            with mock.patch("submission_agent.llm.client.OpenAICompatClient.chat_completion", side_effect=responses):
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
            self.assertEqual(meta["scen_a"]["llm_calls"], 1)

    def test_timeout_charges_budget_conservatively(self) -> None:
        from submission_agent.llm.client import OpenAICompatClient

        budget = BudgetTracker(max_budget_cny=3.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(
            base_url="http://localhost:9999/v1",
            api_key="dummy",
            budget=budget,
            max_retries=0,
        )
        with mock.patch("urllib.request.urlopen", side_effect=TimeoutError("read timed out")):
            resp = client.chat_completion(
                model="deepseek-v4.1-flash",
                messages=[{"role": "user", "content": "x" * 3000}],
                reasoning_effort="low",
            )
        self.assertIsNone(resp)
        self.assertGreater(budget.spent_cny, 0.0)

    def test_extract_json_handles_trailing_commas_and_multiple_objects(self) -> None:
        from submission_agent.llm.client import extract_json_object

        raw = (
            'Preliminary note {"foo": 1}\n'
            'Final decision:\n'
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

    def test_json_retry_attack_empty_cluster_and_benign_recheck(self) -> None:
        from submission_agent.graph import EntityCluster, ScenarioEntityGraph
        from submission_agent.llm.client import OpenAICompatClient
        from submission_agent.pipeline.base import ScenarioRunContext
        from submission_agent.pipeline.id_selection import cap_physical_ids
        from submission_agent.pipeline.novelty_cluster import (
            NoveltyClusterAnalyzer,
            _resolve_clusters,
        )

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

        self.assertEqual([c.cluster_id for c in _resolve_clusters(graph, ["C1", "[c02]"])], ["C001", "C002"])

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
            scenario_name="scen_test",
            index_path=Path("x"),
            data_dir=Path("y"),
            config=cfg,
            runtime_env=env,
            budget=budget,
            llm_client=client,
            scenario_budget_cny=0.3,
            scenario_time_limit_seconds=120.0,
        )
        triage_bad = LLMResponse("not json", "deepseek-v4.1-flash", "low", 200, 50, 0.001, None)
        triage_attack_empty = LLMResponse(
            '{"verdict":"attack","selected_clusters":[],"confidence":0.9}',
            "deepseek-v4.1-flash",
            "low",
            200,
            50,
            0.001,
            {"verdict": "attack", "selected_clusters": [], "confidence": 0.9},
        )
        adj_benign = LLMResponse(
            '{"verdict":"benign"}',
            "deepseek-v4.1-flash",
            "low",
            200,
            50,
            0.001,
            {"verdict": "benign"},
        )
        adj_recheck_attack = LLMResponse(
            '{"verdict":"attack","confirmed_clusters":["C1"],"tactics":[{"ta":"TA0112","confidence":0.95,"evidence_aliases":["E1"]}]}',
            "deepseek-v4.1-flash",
            "high",
            200,
            80,
            0.002,
            {
                "verdict": "attack",
                "confirmed_clusters": ["C1"],
                "tactics": [{"ta": "TA0112", "confidence": 0.95, "evidence_aliases": ["E1"]}],
            },
        )
        seen_efforts: list[str] = []

        def _fake_chat(**kwargs):
            seen_efforts.append(str(kwargs.get("reasoning_effort")))
            return side_effects.pop(0)

        side_effects = [triage_bad, triage_attack_empty, adj_benign, adj_recheck_attack]
        analyzer = NoveltyClusterAnalyzer()
        with mock.patch.object(client, "chat_completion", side_effect=_fake_chat):
            pred, calls, _ = analyzer._run_llm_adjudication(
                ctx=ctx,
                graph=graph,
                max_clusters=75,
                max_events=120,
                ta_limit=3,
                max_physical_ids=180,
                min_time_for_llm=25.0,
            )
        self.assertIsNotNone(pred)
        assert pred is not None
        self.assertEqual(pred.physical_id_set, ["pr-1"])
        self.assertEqual(pred.ta_physical_ids, {"TA0112": ["pr-1"]})
        self.assertEqual(calls, 4)
        self.assertEqual(seen_efforts[-1], "high")

        client._mark_provider_cooling("deepseek-v4.1-flash", seconds=60.0)
        picked_models: list[str] = []

        def _fake_cool(**kwargs):
            picked_models.append(str(kwargs.get("model")))
            return adj_recheck_attack

        with mock.patch.object(client, "chat_completion", side_effect=_fake_cool):
            analyzer._call_role(
                ctx=ctx,
                role_name="triage",
                messages=[{"role": "user", "content": "hi"}],
                scenario_budget_remaining=0.2,
            )
        self.assertEqual(picked_models, ["hy4-flash"])

    def test_timeout_downgrades_high_to_low_and_borderline_stays_low(self) -> None:
        import time

        from submission_agent.graph import EntityCluster, ScenarioEntityGraph
        from submission_agent.llm.client import (
            OpenAICompatClient,
            _read_sse_stream,
            _SSEDeadlineError,
        )
        from submission_agent.pipeline.base import ScenarioRunContext
        from submission_agent.pipeline.novelty_cluster import NoveltyClusterAnalyzer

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
            openai_models=["deepseek-v4.1-flash", "glm-5.3-flash"],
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
        analyzer = NoveltyClusterAnalyzer()
        calls_seen: list[tuple[str, str]] = []

        def _fake_timeout_then_ok(**kwargs):
            calls_seen.append((str(kwargs["model"]), str(kwargs["reasoning_effort"])))
            if len(calls_seen) == 1:
                client.last_call_timed_out = True
                return None
            client.last_call_timed_out = False
            return LLMResponse('{"verdict":"benign"}', str(kwargs["model"]), str(kwargs["reasoning_effort"]), 100, 20, 0.001, {"verdict": "benign"})

        with mock.patch.object(client, "chat_completion", side_effect=_fake_timeout_then_ok):
            resp = analyzer._call_role(
                ctx=ctx,
                role_name="adjudicator",
                messages=[{"role": "user", "content": "hi"}],
                scenario_budget_remaining=0.2,
                escalate=True,
                effort_override="high",
                scenario_deadline=time.monotonic() + 100.0,
            )
        self.assertIsNotNone(resp)
        self.assertEqual(calls_seen, [("deepseek-v4.1-flash", "high"), ("glm-5.3-flash", "low")])

        expired_resp = analyzer._call_role(
            ctx=ctx,
            role_name="adjudicator",
            messages=[{"role": "user", "content": "hi"}],
            scenario_budget_remaining=0.2,
            scenario_deadline=time.monotonic() + 2.0,
        )
        self.assertIsNone(expired_resp)

        graph = ScenarioEntityGraph("scen_b")
        for i in range(1, 6):
            pid = f"pr-{i}"
            graph.events[pid] = NormalizedEvent(pid, "f", i, "ecar", timestamp=100.0 + i, host="h1", pid=str(i), event_type="eCAR:PROCESS:CREATE")
            graph.clusters.append(
                EntityCluster(
                    cluster_id=f"C{i:03d}",
                    hosts=["h1"],
                    start_ts=100.0,
                    end_ts=105.0,
                    score=6.0 - i,
                    event_ids=[pid],
                    seed_ids=[pid],
                    max_rule_score=0.9 if i == 1 else 0.4,
                    card_summary=f"[C{i:03d}] test",
                )
            )
        triage_ok = LLMResponse(
            '{"verdict":"attack","selected_clusters":["C001"],"borderline_clusters":["C002"],"confidence":0.88}',
            "deepseek-v4.1-flash",
            "low",
            100,
            50,
            0.001,
            {"verdict": "attack", "selected_clusters": ["C001"], "borderline_clusters": ["C002"], "confidence": 0.88},
        )
        adj_ok = LLMResponse(
            '{"verdict":"attack","confirmed_clusters":["C001"],"tactics":[{"ta":"TA0002","confidence":0.95,"evidence_aliases":["E1"]}]}',
            "deepseek-v4.1-flash",
            "low",
            100,
            50,
            0.001,
            {"verdict": "attack", "confirmed_clusters": ["C001"], "tactics": [{"ta": "TA0002", "confidence": 0.95, "evidence_aliases": ["E1"]}]},
        )
        efforts_used: list[str] = []
        seq = [triage_ok, adj_ok]

        def _fake_border(**kwargs):
            efforts_used.append(str(kwargs["reasoning_effort"]))
            return seq.pop(0)

        with mock.patch.object(client, "chat_completion", side_effect=_fake_border):
            pred, _, _ = analyzer._run_llm_adjudication(
                ctx=ctx,
                graph=graph,
                max_clusters=50,
                max_events=120,
                ta_limit=3,
                max_physical_ids=180,
                min_time_for_llm=25.0,
                scenario_deadline=time.monotonic() + 240.0,
            )
        self.assertIsNotNone(pred)
        self.assertEqual(efforts_used, ["low", "low"])

        graph2 = ScenarioEntityGraph("scen_companion")
        for i, (h, nov, pks) in enumerate(
            [
                ("app-1", False, ["p1"]),
                ("app-1", True, ["p2", "p3"]),
                ("dc-1", True, ["p4", "p5"]),
                ("app-2", False, ["p6"]),
                ("app-3", False, ["p7"]),
            ],
            start=1,
        ):
            pid = f"pr-{i}"
            graph2.events[pid] = NormalizedEvent(pid, "f", i, "ecar", timestamp=100.0 + i, host=h, pid=str(i), event_type="eCAR:PROCESS:CREATE")
            if nov:
                graph2.novel_image_ids.add(pid)
            graph2.clusters.append(
                EntityCluster(
                    cluster_id=f"C{i:03d}",
                    hosts=[h],
                    start_ts=100.0,
                    end_ts=105.0,
                    score=6.0 - i,
                    process_keys=pks,
                    event_ids=[pid],
                    seed_ids=[pid],
                    max_rule_score=0.9 if i == 1 else 0.0,
                    has_novel_image=nov,
                    card_summary=f"[C{i:03d}] test",
                )
            )
        t_sel = LLMResponse(
            '{"verdict":"attack","selected_clusters":["C001"],"borderline_clusters":[],"confidence":0.9}',
            "deepseek-v4.1-flash",
            "low",
            100,
            50,
            0.001,
            {"verdict": "attack", "selected_clusters": ["C001"], "borderline_clusters": [], "confidence": 0.9},
        )
        a_sel = LLMResponse(
            '{"verdict":"attack","confirmed_clusters":["C001","C002"],"tactics":[{"ta":"TA0002","confidence":0.95,"evidence_aliases":["E1"]}]}',
            "deepseek-v4.1-flash",
            "low",
            100,
            50,
            0.001,
            {"verdict": "attack", "confirmed_clusters": ["C001", "C002"], "tactics": [{"ta": "TA0002", "confidence": 0.95, "evidence_aliases": ["E1"]}]},
        )
        captured_adj_user: list[str] = []
        seq2 = [t_sel, a_sel]

        def _fake_comp(**kwargs):
            if len(seq2) == 1:
                captured_adj_user.append(kwargs["messages"][-1]["content"])
            return seq2.pop(0)

        with mock.patch.object(client, "chat_completion", side_effect=_fake_comp):
            pred2, _, _ = analyzer._run_llm_adjudication(
                ctx=ctx,
                graph=graph2,
                max_clusters=50,
                max_events=120,
                ta_limit=3,
                max_physical_ids=180,
                min_time_for_llm=25.0,
                scenario_deadline=time.monotonic() + 240.0,
            )
        self.assertIsNotNone(pred2)
        assert pred2 is not None
        self.assertEqual(pred2.physical_id_set, ["pr-1", "pr-2"])
        self.assertIn("BORDERLINE C002", captured_adj_user[0])
        self.assertIn("[NEW_BIN]", captured_adj_user[0])
        self.assertNotIn("C003", captured_adj_user[0])


if __name__ == "__main__":
    unittest.main()
