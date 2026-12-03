from __future__ import annotations

import http.client
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.graph.entity_graph import EntityCluster, ScenarioEntityGraph
from submission_agent.harness import EvidenceBasket, ForensicToolbox
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.client import (
    OpenAICompatClient,
    extract_json_object,
)
from submission_agent.novelty.baseline import CrossScenarioBaseline
from submission_agent.novelty.templates import compile_host_pattern, normalize_text
from submission_agent.parsers.registry import ZEEK_STREAMS
from submission_agent.pipeline.base import ScenarioRunContext
from submission_agent.pipeline.novelty_cluster import NoveltyClusterAnalyzer
from submission_agent.schema import CandidateHit, NormalizedEvent, ScenarioPrediction


class _FakeSSEResp:
    def __init__(self, chunks: list[bytes]) -> None:
        self.headers = {"Content-Type": "text/event-stream"}
        self._chunks = chunks

    def __enter__(self) -> _FakeSSEResp:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def __iter__(self):
        return iter(self._chunks)


class TestV8PhaseE(unittest.TestCase):
    def test_client_retries_incomplete_read_and_preserves_content_grace(self) -> None:
        budget = BudgetTracker(max_budget_cny=3.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(
            base_url="http://localhost:9999/v1",
            api_key="dummy",
            budget=budget,
            timeout_seconds=120.0,
            max_retries=1,
        )
        self.assertFalse(hasattr(client, "chat_completion"))
        self.assertFalse(hasattr(client, "last_call_timed_out"))

        ok_stream = _FakeSSEResp(
            [
                b'data: {"choices":[{"delta":{"content":"{\\"verdict\\":\\"benign\\"}"}}],"usage":{"prompt_tokens":50,"completion_tokens":10}}\n',
                b"data: [DONE]\n",
            ]
        )
        with (
            mock.patch("urllib.request.urlopen", side_effect=[http.client.IncompleteRead(b"part"), ok_stream]),
            mock.patch("time.sleep"),
        ):
            out = client.chat_completion_outcome(
                model="deepseek-v4.1-flash",
                messages=[{"role": "user", "content": "hi"}],
                reasoning_effort="low",
                max_wait_seconds=45.0,
            )
        self.assertIsNotNone(out.response)
        assert out.response is not None
        self.assertEqual(out.response.raw_json, {"verdict": "benign"})

        captured_grace: list[float] = []

        def _spy_sse(resp: object, *, deadline: float, content_grace_seconds: float = 30.0, **_kwargs: object):
            del resp, deadline, _kwargs
            captured_grace.append(content_grace_seconds)
            return '{"verdict":"benign"}', 0, {"prompt_tokens": 50, "completion_tokens": 10}

        with (
            mock.patch("urllib.request.urlopen", return_value=ok_stream),
            mock.patch("submission_agent.llm.client._read_sse_stream", side_effect=_spy_sse),
        ):
            out2 = client.chat_completion_outcome(
                model="deepseek-v4.1-flash",
                messages=[{"role": "user", "content": "hi"}],
                reasoning_effort="low",
                max_wait_seconds=45.0,
            )
        self.assertIsNotNone(out2.response)
        self.assertEqual(len(captured_grace), 1)
        self.assertGreaterEqual(captured_grace[0], 10.0)

        with_newline = '{"verdict": "attack",\n"attack_summary": "line1\nline2",\n"confirmed_clusters": ["C001"]}'
        parsed = extract_json_object(with_newline)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["verdict"], "attack")

    def test_tool_cache_key_normalizes_cluster_alias_and_indicator(self) -> None:
        graph = ScenarioEntityGraph("cache_norm")
        graph.events["pr-1"] = NormalizedEvent("pr-1", "f", 1, "ecar", timestamp=100.0, host="wks-01", event_type="eCAR:PROCESS:CREATE", command_line="whoami")
        c1 = EntityCluster("C001", ["wks-01"], 100.0, 100.0, 5.0, event_ids=["pr-1"], seed_ids=["pr-1"], card_summary="[C001] test")
        graph.clusters = [c1]
        graph.cluster_by_id = {"C001": c1}
        basket = EvidenceBasket(graph)
        tools = ForensicToolbox(graph, basket)

        self.assertEqual(
            tools._canonical_cache_key("inspect_cluster", {"cluster_id": "C1"}),
            tools._canonical_cache_key("inspect_cluster", {"id": "c001"}),
        )
        self.assertEqual(
            tools._canonical_cache_key("expand_event_context", {"alias": "e01"}),
            tools._canonical_cache_key("expand_event_context", {"event_alias": "[E1]"}),
        )
        self.assertEqual(
            tools._canonical_cache_key("search_indicator", {"indicator": "WHOAMI"}),
            tools._canonical_cache_key("search_indicator", {"query": " whoami "}),
        )

    def test_baseline_deadline_guard_and_slice_for_scenario(self) -> None:
        bl = CrossScenarioBaseline(
            num_online_scenarios=2,
            num_prior_scenarios=3,
            per_scenario_counts={"s1": {"h1": 2}, "s2": {"h1": 5}},
            per_scenario_images={"s1": {"i1"}, "s2": {"i2"}},
        )
        bl.online_df["h1"] = 2
        bl.online_total["h1"] = 7
        sl = bl.slice_for_scenario("s1")
        self.assertEqual(list(sl.per_scenario_counts.keys()), ["s1"])
        self.assertEqual(sl.other_scenario_df("s1", "h1"), (0, 1))

        base_tmp = Path(".local-output")
        base_tmp.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=base_tmp) as tmp:
            root = Path(tmp)
            idx = root / "Label_Index.json"
            dd = root / "data"
            dd.mkdir()
            idx.write_text("{}", encoding="utf-8")
            bl_expired = CrossScenarioBaseline.build(
                [("s1", idx, dd)],
                use_prior=False,
                max_workers=1,
                deadline=time.monotonic() - 1.0,
            )
            self.assertEqual(bl_expired.num_online_scenarios, 0)

    def test_graph_compact_post_build_prunes_bulk_noise_and_keeps_signals(self) -> None:
        graph = ScenarioEntityGraph("compact_test")
        for i in range(26_000):
            pid = f"bg-{i}"
            graph.events[pid] = NormalizedEvent(
                pid,
                "f",
                i + 1,
                "ecar",
                timestamp=1000.0 + i,
                host="wks-01",
                event_type="eCAR:FLOW:CONNECT",
                dst_ip="10.0.0.5",
                dst_port="443",
            )
        graph.events["keep-cluster"] = NormalizedEvent("keep-cluster", "f", 1, "ecar", timestamp=1000.0, host="wks-01", event_type="eCAR:MODULE:LOAD")
        graph.events["keep-rare"] = NormalizedEvent("keep-rare", "f", 2, "ecar", timestamp=1001.0, host="wks-01", event_type="eCAR:FLOW:CONNECT", dst_ip="203.0.113.9", dst_port="443")
        graph.events["keep-lat"] = NormalizedEvent("keep-lat", "f", 3, "ecar", timestamp=1002.0, host="wks-01", event_type="eCAR:FLOW:CONNECT", dst_ip="10.0.0.9", dst_port="5985")
        graph.ext_ip_total_hits["203.0.113.9"] = 1
        c1 = EntityCluster("C001", ["wks-01"], 1000.0, 1000.0, 8.0, event_ids=["keep-cluster"], seed_ids=["keep-cluster"])
        graph.clusters = [c1]
        graph._compact_post_build()
        self.assertIn("keep-cluster", graph.events)
        self.assertIn("keep-rare", graph.events)
        self.assertIn("keep-lat", graph.events)
        self.assertLess(len(graph.events), 100)

    def test_official_zeek_streams_and_harness_retry_fallback(self) -> None:
        self.assertEqual(
            ZEEK_STREAMS,
            frozenset({"conn", "dhcp", "dns", "files", "http", "ocsp", "pe", "smtp", "ssl", "x509"}),
        )
        graph = ScenarioEntityGraph("retry_test")
        graph.events["pr-1"] = NormalizedEvent("pr-1", "f", 1, "ecar", timestamp=100.0, host="wks-1", event_type="eCAR:PROCESS:CREATE", command_line="powershell -enc AAAA")
        graph.rule_hits_by_id["pr-1"] = [CandidateHit("pr-1", "u", "EXEC_PS_ENCODED", 0.94, ("TA0002",))]
        c1 = EntityCluster("C001", ["wks-1"], 100.0, 100.0, 9.0, event_ids=["pr-1"], seed_ids=["pr-1"], rule_hits=graph.rule_hits_by_id["pr-1"], max_rule_score=0.94, has_novel_image=True, modalities=["ecar"], card_summary="[C001] ps")
        graph.clusters = [c1]
        graph.cluster_by_id = {"C001": c1}

        budget = BudgetTracker(max_budget_cny=3.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(base_url="http://localhost:9999/v1", api_key="k", budget=budget)
        env = RuntimeEnv("ans", "data", "http://localhost:9999/v1", "k", ["deepseek-v4.1-flash"])
        cfg = PipelineConfig.load(profile="default")
        ctx = ScenarioRunContext(
            scenario_name="retry_test",
            index_path=Path("x"),
            data_dir=Path("y"),
            config=cfg,
            runtime_env=env,
            budget=budget,
            llm_client=client,
            scenario_budget_cny=0.5,
            scenario_time_limit_seconds=180.0,
            cross_scenario_baseline=CrossScenarioBaseline(),
            prebuilt_graph=graph,
            prebuilt_graph_seconds=0.1,
        )
        analyzer = NoveltyClusterAnalyzer()
        ok_pred = ScenarioPrediction(ta_physical_ids={"TA0002": ["pr-1"]}, physical_id_set=["pr-1"], metadata={"mode": "harness_attack"})
        with mock.patch("submission_agent.pipeline.novelty_cluster.HarnessRunner.run", side_effect=[(None, 1, 0.01), (ok_pred, 2, 0.02)]) as mocked_run:
            pred = analyzer.analyze(ctx)
        self.assertEqual(mocked_run.call_count, 2)
        self.assertEqual(pred.physical_id_set, ["pr-1"])
        self.assertEqual(pred.metadata["llm_calls"], 3)

        with mock.patch("submission_agent.pipeline.novelty_cluster.HarnessRunner.run", side_effect=[(None, 1, 0.01), (None, 1, 0.01)]):
            pred_det = analyzer.analyze(ctx)
        self.assertEqual(pred_det.metadata["mode"], "deterministic_fallback")
        self.assertEqual(pred_det.physical_id_set, ["pr-1"])

    def test_scenario_host_pattern_normalizes_cross_host_and_unc_commands(self) -> None:
        pat_a = compile_host_pattern(["wks-eng-021.corp.local", "wks-hr-009.corp.local"])
        pat_b = compile_host_pattern(["wks-rnd-018.unknown.org", "wks-hr-009.unknown.org"])
        self.assertEqual(
            normalize_text("mstsc.exe /v:WKS-ENG-021", host="wks-hr-009", host_pattern=pat_a),
            normalize_text("mstsc.exe /v:WKS-RND-018", host="wks-hr-009", host_pattern=pat_b),
        )
        self.assertEqual(
            normalize_text(r"net use \\SRV-PAY-09\IPC$", host="wks-01"),
            "net use //<h>/ipc$",
        )


if __name__ == "__main__":
    unittest.main()
