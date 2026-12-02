from __future__ import annotations

import json
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.graph import EntityCluster, ScenarioEntityGraph
from submission_agent.harness import EvidenceBasket, HarnessRunner
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.client import CallOutcome, LLMResponse, OpenAICompatClient
from submission_agent.llm.cluster_prompts import (
    build_initial_vote_messages,
    build_ta_specialist_messages,
)
from submission_agent.pipeline.base import ScenarioRunContext
from submission_agent.pipeline.ta_calibrator import (
    aggregate_voted_tactics,
    calibrate_llm_tactics,
)
from submission_agent.schema import CandidateHit, NormalizedEvent


def _make_graph_with_clusters(n: int = 5, *, strong: bool = True) -> ScenarioEntityGraph:
    graph = ScenarioEntityGraph("vote_test")
    graph.endpoint_hosts = {"wks-1", "srv-2"}
    for i in range(1, n + 1):
        pid = f"pr-{i:03d}"
        host = "wks-1" if i <= 3 else "srv-2"
        ev = NormalizedEvent(
            pid,
            "f",
            i,
            "ecar" if i % 2 else "sysmon",
            timestamp=1000.0 + i * 25.0,
            host=host,
            pid=str(100 + i),
            event_type="eCAR:PROCESS:CREATE" if i % 2 else "Sysmon:1",
            command_line=f"cmd-{i}",
            dst_ip="203.0.113.50" if i == 1 else "",
        )
        graph.events[pid] = ev
        if i == 1 and strong:
            graph.rule_hits_by_id[pid] = [CandidateHit(pid, "u", "EXEC_PS_ENCODED", 0.94, ("TA0002",))]
        c = EntityCluster(
            cluster_id=f"C{i:03d}",
            hosts=[host],
            start_ts=ev.timestamp,
            end_ts=ev.timestamp,
            score=10.0 - i * 0.1,
            event_ids=[pid],
            seed_ids=[pid],
            rule_hits=list(graph.rule_hits_by_id.get(pid, [])),
            max_rule_score=0.94 if (i == 1 and strong) else 0.3,
            has_novel_image=(i == 1 and strong),
            modalities=[ev.source_type],
            card_summary=f"[C{i:03d}] host={host} | cmd-{i}",
        )
        graph.clusters.append(c)
        graph.cluster_by_id[c.cluster_id] = c
    return graph


def _make_ctx(budget: BudgetTracker, client: OpenAICompatClient, scenario_budget: float = 1.0) -> ScenarioRunContext:
    return ScenarioRunContext(
        scenario_name="vote_test",
        index_path=Path("x"),
        data_dir=Path("y"),
        config=PipelineConfig.load(profile="default"),
        runtime_env=RuntimeEnv("ans", "data", "http://localhost:9999/v1", "k", ["deepseek-v4.1-flash"]),
        budget=budget,
        llm_client=client,
        scenario_budget_cny=scenario_budget,
        scenario_time_limit_seconds=360.0,
    )


class TestV8PhaseB(unittest.TestCase):
    def test_b1_initial_vote_threshold_shuffle_and_benign_short_circuit(self) -> None:
        graph = _make_graph_with_clusters(45, strong=False)
        basket = EvidenceBasket(graph)
        msgs_a = build_initial_vote_messages(
            graph=graph,
            basket=basket,
            initial_clusters=graph.clusters,
            is_compact=False,
            pid_to_clusters={},
            shuffle_tail_seed=None,
            fixed_head=35,
        )
        msgs_b = build_initial_vote_messages(
            graph=graph,
            basket=basket,
            initial_clusters=graph.clusters,
            is_compact=False,
            pid_to_clusters={},
            shuffle_tail_seed=48,
            fixed_head=35,
        )
        lines_a = [ln for ln in msgs_a[1]["content"].splitlines() if ln.startswith("[C")]
        lines_b = [ln for ln in msgs_b[1]["content"].splitlines() if ln.startswith("[C")]
        self.assertEqual(lines_a[:35], lines_b[:35])
        self.assertNotEqual(lines_a[35:], lines_b[35:])
        self.assertEqual(sorted(lines_a[35:]), sorted(lines_b[35:]))

        budget = BudgetTracker(max_budget_cny=3.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(base_url="http://localhost:9999/v1", api_key="k", budget=budget)
        ctx = _make_ctx(budget, client, scenario_budget=1.0)
        runner = HarnessRunner(
            ctx=ctx,
            graph=graph,
            tier=1,
            ta_limit=3,
            max_physical_ids=260,
            max_clusters=45,
            max_events=120,
            min_time_for_llm=20.0,
            scenario_deadline=time.monotonic() + 300.0,
        )
        self.assertEqual(runner._select_initial_vote_k(), 5)
        runner.scenario_deadline = time.monotonic() + 150.0
        self.assertEqual(runner._select_initial_vote_k(), 3)
        runner.scenario_deadline = time.monotonic() + 80.0
        self.assertEqual(runner._select_initial_vote_k(), 1)

        runner.scenario_deadline = time.monotonic() + 300.0
        lock = threading.Lock()
        vote_idx = 0

        def _benign_4_of_5(**kwargs: object) -> CallOutcome:
            nonlocal vote_idx
            del kwargs
            with lock:
                cur = vote_idx
                vote_idx += 1
            if cur == 0:
                d = {"verdict": "attack", "confirmed_clusters": ["C001"], "confidence": 0.7}
            else:
                d = {"verdict": "benign", "confirmed_clusters": [], "confidence": 0.9}
            return CallOutcome(response=LLMResponse(json.dumps(d), "deepseek-v4.1-flash", "low", 200, 40, 0.001, d))

        with mock.patch.object(client, "chat_completion_outcome", side_effect=_benign_4_of_5):
            pred, calls, _ = runner.run()
        self.assertIsNotNone(pred)
        assert pred is not None
        self.assertEqual(pred.physical_id_set, [])
        self.assertEqual(pred.metadata.get("mode"), "harness_vote_benign")
        self.assertEqual(calls, 5)

    def test_b2_verifier_majority_vote_prunes_and_prevents_single_veto(self) -> None:
        graph = _make_graph_with_clusters(6, strong=True)
        budget = BudgetTracker(max_budget_cny=3.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(base_url="http://localhost:9999/v1", api_key="k", budget=budget)
        ctx = _make_ctx(budget, client, scenario_budget=1.0)
        runner = HarnessRunner(
            ctx=ctx,
            graph=graph,
            tier=1,
            ta_limit=3,
            max_physical_ids=260,
            max_clusters=6,
            max_events=120,
            min_time_for_llm=20.0,
            scenario_deadline=time.monotonic() + 300.0,
        )
        lock = threading.Lock()
        ver_calls = 0

        def _dispatch(**kwargs: object) -> CallOutcome:
            nonlocal ver_calls
            msgs = kwargs.get("messages")
            sys_txt = str(msgs[0]["content"]) if isinstance(msgs, list) and msgs else ""
            if "first-pass incident triage" in sys_txt:
                d = {"verdict": "attack", "confirmed_clusters": ["C001", "C002"], "confidence": 0.9}
                return CallOutcome(response=LLMResponse(json.dumps(d), "deepseek-v4.1-flash", "low", 200, 40, 0.001, d))
            if "adversarial DFIR precision reviewer" in sys_txt:
                with lock:
                    cur = ver_calls
                    ver_calls += 1
                if cur == 0:
                    d = {"action": "verdict", "verdict": "benign", "confirmed_clusters": [], "confidence": 0.85}
                elif cur == 1:
                    d = {"action": "verdict", "verdict": "attack", "confirmed_clusters": ["C001", "C002", "C005"], "confidence": 0.9}
                else:
                    d = {"action": "verdict", "verdict": "attack", "confirmed_clusters": ["C001"], "confidence": 0.9}
                return CallOutcome(response=LLMResponse(json.dumps(d), "deepseek-v4.1-flash", "low", 200, 40, 0.001, d))
            if "tactic classification specialist" in sys_txt:
                d = {"tactics": [{"ta": "TA0002", "confidence": 0.95, "evidence_aliases": ["E1"]}]}
                return CallOutcome(response=LLMResponse(json.dumps(d), "deepseek-v4.1-flash", "low", 200, 40, 0.001, d))
            d = {"action": "finalize", "verdict": "attack", "confirmed_clusters": ["C001", "C002"], "confidence": 0.9}
            return CallOutcome(response=LLMResponse(json.dumps(d), "deepseek-v4.1-flash", "low", 200, 40, 0.001, d))

        with mock.patch.object(client, "chat_completion_outcome", side_effect=_dispatch):
            pred, _, _ = runner.run()
        self.assertIsNotNone(pred)
        assert pred is not None
        self.assertEqual(pred.physical_id_set, ["pr-001"])
        self.assertEqual(pred.metadata.get("verifier"), "vote_attack")
        self.assertEqual(pred.metadata.get("verifier_votes"), "2/3")

    def test_b3_ta_voting_borda_duplicate_merge_and_no_unanchored_semantic_fill(self) -> None:
        events = {
            "pr-1": NormalizedEvent("pr-1", "f", 1, "ecar", timestamp=100.0, host="h1", pid="10", event_type="eCAR:PROCESS:CREATE", command_line="powershell -enc AAAA"),
            "pr-2": NormalizedEvent("pr-2", "f", 2, "sysmon", timestamp=101.0, host="h1", pid="10", event_type="Sysmon:1", command_line="powershell -enc AAAA"),
            "pr-3": NormalizedEvent("pr-3", "f", 3, "ecar", timestamp=160.0, host="h1", pid="20", event_type="eCAR:FLOW:CONNECT", dst_ip="203.0.113.88", dst_port="443"),
            "pr-4": NormalizedEvent("pr-4", "f", 4, "zeek_conn", timestamp=161.0, host="s1", uid="u1", event_type="zeek:conn", dst_ip="203.0.113.88", dst_port="443"),
        }
        rule_hits = {"pr-1": [CandidateHit("pr-1", "u", "EXEC_PS_ENCODED", 0.94, ("TA0002",))]}
        alias_to_pid = {"E1": "pr-1", "E2": "pr-2", "E3": "pr-3", "E4": "pr-4"}

        single_cal = calibrate_llm_tactics(
            [
                {"ta": "TA0011", "confidence": 0.95, "evidence_aliases": []},
                {"ta": "TA0002", "confidence": 0.80, "evidence_aliases": ["E001"]},
                {"ta": "TA0002", "confidence": 0.90, "evidence_aliases": ["[E2]"]},
            ],
            alias_to_pid=alias_to_pid,
            confirmed_ids=["pr-1", "pr-2", "pr-3", "pr-4"],
            events_by_id=events,
            rule_hits_by_id=rule_hits,
        )
        self.assertNotIn("TA0011", single_cal)
        self.assertIn("pr-1", single_cal["TA0002"])
        self.assertIn("pr-2", single_cal["TA0002"])

        samples = [
            [
                {"ta": "TA0002", "confidence": 0.95, "evidence_aliases": ["E2", "E1"]},
                {"ta": "TA0011", "confidence": 0.90, "evidence_aliases": ["E4", "E3"]},
                {"ta": "TA0007", "confidence": 0.88, "evidence_aliases": ["E1"]},
            ],
            [
                {"ta": "TA0002", "confidence": 0.92, "evidence_aliases": ["E2", "E1"]},
                {"ta": "TA0011", "confidence": 0.91, "evidence_aliases": ["E4"]},
                {"ta": "TA0007", "confidence": 0.85, "evidence_aliases": ["E1"]},
            ],
            [
                {"ta": "TA0011", "confidence": 0.89, "evidence_aliases": ["E4", "E3"]},
            ],
            [
                {"ta": "TA0011", "confidence": 0.92, "evidence_aliases": ["E3", "E4"]},
            ],
            [
                {"ta": "TA0011", "confidence": 0.90, "evidence_aliases": []},
            ],
        ]
        voted = aggregate_voted_tactics(
            samples,
            alias_to_pid=alias_to_pid,
            confirmed_ids=["pr-1", "pr-2", "pr-3", "pr-4"],
            events_by_id=events,
            rule_hits_by_id=rule_hits,
        )
        self.assertIn("TA0002", voted)
        self.assertEqual(voted["TA0002"][0], "pr-2")
        self.assertIn("TA0011", voted)
        self.assertEqual(voted["TA0011"][0], "pr-4")
        self.assertNotIn("TA0007", voted)

        graph = ScenarioEntityGraph("ta_table")
        graph.events = events
        graph.rule_hits_by_id.update(rule_hits)
        basket = EvidenceBasket(graph)
        msgs_draft = build_ta_specialist_messages(
            graph=graph,
            basket=basket,
            confirmed_ids=["pr-1", "pr-2", "pr-3", "pr-4"],
            attack_summary="test",
            draft_tactics=[{"ta": "TA0002", "confidence": 0.9, "evidence_aliases": ["E1"]}],
            pid_to_clusters={},
            include_draft=True,
        )
        msgs_nodraft = build_ta_specialist_messages(
            graph=graph,
            basket=basket,
            confirmed_ids=["pr-1", "pr-2", "pr-3", "pr-4"],
            attack_summary="test",
            draft_tactics=[{"ta": "TA0002", "confidence": 0.9, "evidence_aliases": ["E1"]}],
            pid_to_clusters={},
            include_draft=False,
        )
        self.assertIn("[STEP 01]", msgs_draft[1]["content"])
        self.assertIn("Draft tactics from investigation", msgs_draft[1]["content"])
        self.assertNotIn("Draft tactics from investigation", msgs_nodraft[1]["content"])
        self.assertIsNone(basket.resolve_alias("pr-07f1623e5bc"))
        self.assertEqual(basket.resolve_alias("[E001]"), basket.alias_to_pid["E1"])

    def test_b6_b7_semaphore_wait_uncharged_and_timeout_budget_accounting(self) -> None:
        budget = BudgetTracker(max_budget_cny=3.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(
            base_url="http://localhost:9999/v1",
            api_key="k",
            budget=budget,
            max_retries=0,
            max_inflight_requests=1,
        )
        client._inflight_sem.acquire()
        try:
            out = client.chat_completion_outcome(
                model="deepseek-v4.1-flash",
                messages=[{"role": "user", "content": "hello"}],
                reasoning_effort="low",
                max_wait_seconds=6.1,
            )
        finally:
            client._inflight_sem.release()
        self.assertIsNone(out.response)
        self.assertEqual(out.error, "semaphore_timeout")
        self.assertAlmostEqual(out.charged_cny, 0.0, places=6)
        self.assertAlmostEqual(budget.spent_cny, 0.0, places=6)
        self.assertAlmostEqual(budget.reserved_cny, 0.0, places=6)

        graph = _make_graph_with_clusters(2, strong=True)
        ctx = _make_ctx(budget, client, scenario_budget=0.50)
        runner = HarnessRunner(
            ctx=ctx,
            graph=graph,
            tier=1,
            ta_limit=3,
            max_physical_ids=260,
            max_clusters=10,
            max_events=120,
            min_time_for_llm=20.0,
            scenario_deadline=time.monotonic() + 120.0,
        )
        timeout_outcome = CallOutcome(response=None, timed_out=True, error="TimeoutError", charged_cny=0.12)
        with mock.patch.object(client, "chat_completion_outcome", return_value=timeout_outcome):
            res = runner._call_role(role_name="investigator", messages=[{"role": "user", "content": "hi"}])
        self.assertIsNone(res.response)
        self.assertAlmostEqual(runner.spent_cny, 0.12, places=6)
        self.assertAlmostEqual(runner.rem_budget, 0.38, places=6)

        b_concurrent = BudgetTracker(max_budget_cny=3.0, total_time_limit_seconds=600.0, safety_margin_ratio=0.92)
        allocs: list[float] = []
        active_sum = 0.0
        for unstarted in (3, 2, 1):
            pool = max(0.0, b_concurrent.effective_budget_cny - active_sum)
            a = b_concurrent.allocate_scenario_budget(
                unstarted,
                default_per_scenario_cny=1.0,
                available_pool_cny=pool,
                scenario_workers=3,
            )
            allocs.append(a)
            active_sum += a
        self.assertLessEqual(sum(allocs), b_concurrent.effective_budget_cny + 1e-6)
        for a in allocs:
            self.assertAlmostEqual(a, b_concurrent.effective_budget_cny / 3.0, places=4)

    def test_sensor_x509_rule_attributes_strength_to_endpoint_host(self) -> None:
        graph = ScenarioEntityGraph("sensor_attr")
        graph.sensor_hosts = {"sensor-01"}
        graph.ip_to_host = {"10.0.0.12": "app-01", "10.0.0.50": "dc-01"}
        graph.events["e-app"] = NormalizedEvent("e-app", "f", 1, "ecar", timestamp=1000.0, host="app-01", event_type="eCAR:FLOW:CONNECT", src_ip="10.0.0.12", dst_ip="192.36.57.181", dst_port="443")
        graph.events["e-conn"] = NormalizedEvent("e-conn", "f", 2, "zeek_conn", timestamp=1000.0, host="sensor-01", event_type="zeek:conn", src_ip="10.0.0.12", dst_ip="192.36.57.181", uid="U1")
        graph.events["e-x509"] = NormalizedEvent("e-x509", "f", 3, "zeek_x509", timestamp=1000.0, host="sensor-01", event_type="zeek:x509", object_id="F1")
        graph.events["e-dc"] = NormalizedEvent("e-dc", "f", 4, "ecar", timestamp=1050.0, host="dc-01", event_type="eCAR:PROCESS:CREATE", command_line="dcdiag")
        graph.zeek_by_uid["U1"] = ["e-conn"]
        graph.zeek_fuid_to_uids["F1"] = {"U1"}
        graph.rule_hits_by_id["e-x509"] = [CandidateHit("e-x509", "u", "C2_SELF_SIGNED_IP_CERT", 0.94, ("TA0011",))]

        kept, pruned = graph.host_cohesion_filter(["e-app", "e-conn", "e-x509", "e-dc"])
        self.assertEqual(pruned, {"dc-01"})
        self.assertEqual(kept, ["e-app", "e-conn", "e-x509"])

    def test_loop1_benign_dispute_resolved_by_verifier_vote(self) -> None:
        graph = _make_graph_with_clusters(5, strong=True)
        budget = BudgetTracker(max_budget_cny=3.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(base_url="http://localhost:9999/v1", api_key="k", budget=budget)
        ctx = _make_ctx(budget, client, scenario_budget=1.0)

        for ver_verdict, expected_ids in (("attack", ["pr-001"]), ("benign", [])):
            runner = HarnessRunner(
                ctx=ctx,
                graph=graph,
                tier=1,
                ta_limit=3,
                max_physical_ids=260,
                max_clusters=5,
                max_events=120,
                min_time_for_llm=20.0,
                scenario_deadline=time.monotonic() + 300.0,
            )

            seen_verifier_prompts: list[str] = []

            def _dispatch(
                *args: object,
                _vv: str = ver_verdict,
                _seen: list[str] = seen_verifier_prompts,
                **kwargs: object,
            ) -> LLMResponse:
                del args
                msgs = kwargs.get("messages")
                sys_txt = str(msgs[0]["content"]) if isinstance(msgs, list) and msgs else ""
                if "first-pass incident triage" in sys_txt:
                    d = {
                        "verdict": "attack",
                        "confirmed_clusters": ["C001"],
                        "confidence": 0.9,
                        "attack_summary": "Encoded PowerShell execution observed",
                    }
                elif "adversarial DFIR precision reviewer" in sys_txt:
                    _seen.append(str(msgs[1]["content"]))
                    d = {
                        "action": "verdict",
                        "verdict": _vv,
                        "confirmed_clusters": ["C001"] if _vv == "attack" else [],
                        "confidence": 0.9,
                    }
                elif "tactic classification specialist" in sys_txt:
                    d = {"tactics": [{"ta": "TA0002", "confidence": 0.95, "evidence_aliases": ["E1"]}]}
                elif isinstance(msgs, list) and len(msgs) == 2:
                    d = {"action": "query", "calls": [{"tool": "inspect_cluster", "args": {"cluster_id": "C001"}}]}
                else:
                    d = {
                        "action": "finalize",
                        "verdict": "benign",
                        "confirmed_clusters": [],
                        "attack_summary": "Routine admin noise dismissal",
                        "confidence": 0.85,
                    }
                return CallOutcome(response=LLMResponse(json.dumps(d), "deepseek-v4.1-flash", "low", 200, 40, 0.001, d))

            with mock.patch.object(client, "chat_completion_outcome", side_effect=_dispatch):
                pred, _, _ = runner.run()
            self.assertIsNotNone(pred)
            assert pred is not None
            self.assertEqual(pred.physical_id_set, expected_ids)
            self.assertTrue(pred.metadata.get("loop1_benign_disputed"))
            self.assertTrue(seen_verifier_prompts)
            self.assertIn("Encoded PowerShell execution observed", seen_verifier_prompts[0])
            self.assertNotIn("Routine admin noise dismissal", seen_verifier_prompts[0])

    def test_verifier_pruned_cluster_drops_exclusive_extra_pids(self) -> None:
        graph = _make_graph_with_clusters(3, strong=True)
        graph.events["ex-keep"] = NormalizedEvent(
            "ex-keep", "f", 99, "ecar", timestamp=1030.0, host="wks-1", event_type="eCAR:FILE:CREATE"
        )
        budget = BudgetTracker(max_budget_cny=3.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(base_url="http://localhost:9999/v1", api_key="k", budget=budget)
        ctx = _make_ctx(budget, client, scenario_budget=1.0)
        runner = HarnessRunner(
            ctx=ctx,
            graph=graph,
            tier=1,
            ta_limit=3,
            max_physical_ids=260,
            max_clusters=5,
            max_events=120,
            min_time_for_llm=20.0,
            scenario_deadline=time.monotonic() + 300.0,
        )
        runner.basket.register_visible_clusters(["C001", "C002", "C003"], is_initial=True)
        from submission_agent.harness.agent_loop import InvestigationProposal

        proposal = InvestigationProposal(
            verdict="attack",
            confirmed_clusters=[graph.clusters[0], graph.clusters[1]],
            extra_pids=["pr-002", "ex-keep"],
            excluded_pids=set(),
            attack_summary="test",
            confidence=0.9,
        )
        ver_resp = CallOutcome(
            response=LLMResponse(
                json.dumps({"action": "verdict", "verdict": "attack", "confirmed_clusters": ["C001"], "confidence": 0.9}),
                "deepseek-v4.1-flash",
                "low",
                200,
                40,
                0.001,
                {"action": "verdict", "verdict": "attack", "confirmed_clusters": ["C001"], "confidence": 0.9},
            )
        )
        with mock.patch.object(client, "chat_completion_outcome", return_value=ver_resp):
            kept, extra, excl, _ = runner._run_verifier_vote(proposal)
        self.assertEqual([c.cluster_id for c in kept], ["C001"])
        self.assertEqual(extra, ["ex-keep"])
        self.assertIn("pr-002", excl)

    def test_unconfirmed_same_host_companion_submitted_to_verifier_vote(self) -> None:
        graph = _make_graph_with_clusters(3, strong=True)
        graph.clusters[1].has_novel_image = True
        graph.clusters[1].process_keys = ["p-a", "p-b"]
        graph.clusters[1].max_rule_score = 0.0
        graph.novel_image_ids.add("pr-002")

        budget = BudgetTracker(max_budget_cny=3.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(base_url="http://localhost:9999/v1", api_key="k", budget=budget)
        ctx = _make_ctx(budget, client, scenario_budget=1.0)
        runner = HarnessRunner(
            ctx=ctx,
            graph=graph,
            tier=1,
            ta_limit=3,
            max_physical_ids=260,
            max_clusters=5,
            max_events=120,
            min_time_for_llm=20.0,
            scenario_deadline=time.monotonic() + 300.0,
        )
        seen_ver_prompts: list[str] = []

        def _dispatch(*args: object, **kwargs: object) -> CallOutcome:
            del args
            msgs = kwargs.get("messages")
            sys_txt = str(msgs[0]["content"]) if isinstance(msgs, list) and msgs else ""
            if "first-pass incident triage" in sys_txt:
                d = {"verdict": "attack", "confirmed_clusters": ["C001"], "confidence": 0.9}
            elif "adversarial DFIR precision reviewer" in sys_txt:
                seen_ver_prompts.append(str(msgs[1]["content"]))
                d = {"action": "verdict", "verdict": "attack", "confirmed_clusters": ["C001", "C002"], "confidence": 0.9}
            elif "tactic classification specialist" in sys_txt:
                d = {"tactics": [{"ta": "TA0002", "confidence": 0.95, "evidence_aliases": ["E1"]}]}
            else:
                d = {
                    "action": "finalize",
                    "verdict": "attack",
                    "confirmed_clusters": ["C001"],
                    "exclude_event_aliases": ["E2"],
                    "confidence": 0.7,
                }
            return CallOutcome(response=LLMResponse(json.dumps(d), "deepseek-v4.1-flash", "low", 200, 40, 0.001, d))

        with mock.patch.object(client, "chat_completion_outcome", side_effect=_dispatch):
            pred, _, _ = runner.run()
        self.assertIsNotNone(pred)
        assert pred is not None
        self.assertTrue(seen_ver_prompts)
        self.assertIn("C002", seen_ver_prompts[0])
        self.assertEqual(sorted(pred.physical_id_set), ["pr-001", "pr-002"])


if __name__ == "__main__":
    unittest.main()
