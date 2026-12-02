"""Wave 2B regression tests for tactic evidence, model orchestration and submission."""

import io
import json
import threading
import time
import unittest
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest

from submission_agent import runner
from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.graph import ScenarioEntityGraph
from submission_agent.graph.entity_graph import ProcessEdge
from submission_agent.llm import catalog
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.client import OpenAICompatClient
from submission_agent.pipeline.base import ScenarioRunContext
from submission_agent.pipeline.novelty_cluster import NoveltyClusterAnalyzer
from submission_agent.pipeline.ta_calibrator import (
    build_deterministic_tactics,
    build_semantic_ta_pool,
    calibrate_llm_tactics,
    select_diverse_evidence,
)
from submission_agent.schema import CandidateHit, NormalizedEvent
from tests.test_wave1_adjudication import add_cluster, attack, decide, record, triage


def _routing_graph(count=5):
    graph = ScenarioEntityGraph("incident")
    for n in range(1, count + 1):
        add_cluster(graph, [record(f"event-{n}", host=f"host-{n}")])
    return graph


def _routed_review(graph, replies, *, seconds=95, models=None, max_clusters=60, scenario_cap=.45):
    budget = BudgetTracker(max_budget_cny=3, total_time_limit_seconds=500)
    env = RuntimeEnv("", "", "http://unused.invalid", "test", models or [
        "hy4-flash", "deepseek-v4.1-flash", "glm-5.3-flash", "hy4", "glm-5.3",
    ])
    client = OpenAICompatClient(base_url=env.openai_base_url, api_key="test", budget=budget)
    ctx = ScenarioRunContext(graph.scenario_name, Path("unused"), Path("unused"),
                             PipelineConfig.load(), env, budget, client, scenario_cap, seconds)
    requests = []
    responses = iter(replies)

    def respond(request, timeout):
        requests.append(json.loads(request.data))
        reply = next(responses)
        if isinstance(reply, Exception):
            raise reply
        if isinstance(reply, bytes):
            return io.BytesIO(reply)
        body = {
            "choices": [{"message": {"content": reply if isinstance(reply, str) else json.dumps(reply)}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 30},
        }
        return io.BytesIO(json.dumps(body).encode())

    with patch("urllib.request.urlopen", side_effect=respond):
        prediction, calls, spend = NoveltyClusterAnalyzer()._run_llm_adjudication(
            ctx=ctx, graph=graph, max_clusters=max_clusters, max_events=200, ta_limit=3,
            max_physical_ids=180, min_time_for_llm=25, scenario_deadline=time.monotonic() + seconds,
        )
    assert calls == len(requests)
    assert spend == pytest.approx(budget.spent_cny)
    return prediction, requests


def _route(requests):
    return [(r["model"], r["reasoning_effort"], r["max_tokens"]) for r in requests]


def test_named_scenario_cannot_reserve_past_rolling_ceiling_even_with_global_headroom():
    budget = BudgetTracker()
    budget.record_usage("hy4", 70_000, 0, scenario_name="hard")  # 0.42 CNY
    assert budget.remaining_cny > 2
    for limit in (None, 1.0):
        assert budget.reserve("hy4", 6_000, 0, scenario_name="hard", scenario_budget_cny=limit) is None


@pytest.mark.parametrize(("model", "effort", "max_tokens", "held_output"), [
    ("deepseek-v4.1-flash", "none", 4096, 1200),
    ("glm-5.3", "none", 4096, 2800),  # The gateway coerces none to low.
    ("glm-5.3", "low", 6144, 2800),
    ("glm-5.3", "high", 8192, 4500),
    ("glm-5.3", "max", 8192, 4500),
    ("glm-5.3", "low", 500, 500),
])
def test_output_reservation_uses_effort_and_settles_server_usage(model, effort, max_tokens, held_output):
    budget = BudgetTracker()
    client = OpenAICompatClient(base_url="http://example.invalid", api_key="fixture", budget=budget)

    def respond(request, timeout):
        assert json.loads(request.data)["max_tokens"] == max_tokens
        assert budget.snapshot()["reserved_cny"] == pytest.approx(catalog.estimate_cost_cny(model, 100, held_output))
        return io.BytesIO(json.dumps({"choices": [], "usage": {
            "prompt_tokens": 8000, "completion_tokens": max_tokens,
        }}).encode())

    with patch("urllib.request.urlopen", side_effect=respond):
        result = client.chat_completion(model=model, messages=[{"role": "user", "content": "x"}],
                                        reasoning_effort=effort, max_tokens=max_tokens,
                                        scenario_name="review", scenario_budget_cny=.25)
    assert result is not None
    assert budget.scenario_spent_cny("review") == pytest.approx(catalog.estimate_cost_cny(model, 8000, max_tokens))
    assert budget.snapshot()["reserved_cny"] == 0
    if max_tokens == 8192:
        assert budget.scenario_remaining_cny("review", .25) == 0


def test_full_glm_review_with_compact_telemetry_fits_quarter_yuan():
    budget = BudgetTracker()
    client = OpenAICompatClient(base_url="http://example.invalid", api_key="fixture", budget=budget)
    row = "E1 2026-12-02T12:01:02Z host=workstation Sysmon:1 user=analyst img=diagnostics.exe "
    messages = [{"role": "user", "content": "\n".join([(row * 3)[:230]] * 140)}]
    response = {"choices": [], "usage": {"prompt_tokens": 8000, "completion_tokens": 3200}}
    with patch("urllib.request.urlopen", return_value=io.BytesIO(json.dumps(response).encode())):
        result = client.chat_completion(model="glm-5.3", messages=messages, reasoning_effort="low",
                                        max_tokens=8192, scenario_name="review", scenario_budget_cny=.25)
    assert result is not None
    assert budget.scenario_spent_cny("review") == pytest.approx(.1536)


def test_routine_triage_and_adjudication_use_independent_low_effort_routes():
    prediction, requests = _routed_review(_routing_graph(), [
        triage("C001"), attack(decide("C001", "accept_reviewed")),
    ])
    assert prediction.physical_id_set == ["event-1"]
    assert _route(requests) == [("deepseek-v4.1-flash", "low", 4096), ("deepseek-v4.1-flash", "low", 6144)]


def test_adjudication_reports_both_timeout_and_successful_fallback_cost():
    prediction, requests = _routed_review(_routing_graph(1), [
        TimeoutError("read timeout"), attack(decide("C001", "accept_reviewed")),
    ])
    assert prediction.physical_id_set == ["event-1"]
    assert _route(requests) == [("deepseek-v4.1-flash", "low", 6144), ("glm-5.3", "low", 6144)]


@pytest.mark.parametrize(("triage_conf", "selected_count", "decision_conf", "review"), [
    (.67, 1, .71, True),
    (.68, 1, .71, False),
    (.67, 1, .72, False),
    (.92, 4, .71, True),
    (.92, 4, .95, False),
    (.92, 3, .71, False),
])
def test_second_review_requires_disputed_adjudication(triage_conf, selected_count, decision_conf, review):
    selected = ["C001", "C002", "C003", "C004"][:selected_count]
    decision = attack(decide("C001", "accept_reviewed"), confidence=decision_conf)
    prediction, requests = _routed_review(_routing_graph(), [
        {**triage(*selected), "confidence": triage_conf}, decision, decision,
    ])
    assert prediction.physical_id_set == ["event-1"]
    assert _route(requests)[2:] == ([("glm-5.3", "low", 8192)] if review else [])


@pytest.mark.parametrize(("models", "seconds", "first_model", "review_model", "review_effort"), [
    (["hy4", "deepseek-v4.1-flash"], 90, "deepseek-v4.1-flash", "hy4", "low"),
    (["deepseek-v4.1-flash"], 95, "deepseek-v4.1-flash", "deepseek-v4.1-flash", "low"),
    (["deepseek-v4.1-flash"], 80, "deepseek-v4.1-flash", None, None),
    (["glm-5.3", "deepseek-v4.1-flash"], 80, "deepseek-v4.1-flash", None, None),
])
def test_rule_conflict_with_structured_benign_uses_model_specific_time_gate(
    models, seconds, first_model, review_model, review_effort,
):
    graph = ScenarioEntityGraph("incident")
    add_cluster(graph, [record("anchor")], seed="anchor")
    prediction, requests = _routed_review(graph, [
        {"verdict": "benign", "cluster_decisions": [], "tactics": []},
        attack(decide("C001", "accept_reviewed")),
    ], models=models, seconds=seconds)
    assert _route(requests)[0] == (first_model, "low", 6144)
    assert _route(requests)[1:] == ([(review_model, review_effort, 8192)] if review_model else [])
    assert prediction.physical_id_set == (["anchor"] if review_model else [])


def test_review_of_mixed_cluster_repairs_invalid_upgrade_json_on_flash():
    graph = ScenarioEntityGraph("incident")
    add_cluster(graph, [record("ordinary"), record("strong")], seed="strong")
    prediction, requests = _routed_review(graph, [
        attack(decide("C001", "keep_only_aliases", "E1")), attack(decide("C001", "keep_only_aliases", "E999")),
        attack(decide("C001", "keep_only_aliases", "E2")),
    ])
    assert prediction.physical_id_set == ["strong"]
    assert _route(requests) == [("deepseek-v4.1-flash", "low", 6144), ("glm-5.3", "low", 8192),
                                ("deepseek-v4.1-flash", "none", 6144)]


@pytest.mark.parametrize("incomplete", [
    b'data: {"choices":[{"delta":{"reasoning_content":"thinking"},"finish_reason":"length"}],'
    b'"usage":{"prompt_tokens":5000,"completion_tokens":4096}}\n\ndata: [DONE]\n',
    " \n", '{"verdict":"attack","selected_clusters":["C001"', "No JSON",
])
def test_incomplete_triage_repeats_the_original_messages(incomplete):
    prediction, requests = _routed_review(_routing_graph(), [
        incomplete, triage("C001"), attack(decide("C001", "accept_reviewed")),
    ])
    original, retry, _ = requests
    assert retry["messages"][:-1] == original["messages"]
    assert "C005" in original["messages"][-1]["content"]
    assert retry["messages"][-1]["role"] == "user"
    assert retry["reasoning_effort"] == "low"
    assert retry["max_tokens"] >= 4096
    assert prediction.physical_id_set == ["event-1"]


@pytest.mark.parametrize("failed_review", [
    ["", {"verdict": "benign"}],
    ["", attack()],
    ['{"cluster_decisions":[{"verdict":"benign"}', ""],
    [attack(decide("C001", "keep_only_aliases", "E999")), {"verdict": "benign"}],
    [{"verdict": "benign", "confirmed_clusters": ["C999"]}, {"verdict": "benign"}],
    [TimeoutError("read timed out")],
    [RuntimeError("gateway reader failed")],
])
def test_failed_hard_review_preserves_validated_events_and_tactics(failed_review):
    graph = ScenarioEntityGraph("incident")
    add_cluster(graph, [record("accepted"), record("disputed")], seed="disputed")
    first = attack(decide("C001", "keep_only_aliases", "E1"),
                   tactics=[{"ta": "TA0002", "confidence": .95, "evidence_aliases": ["E1"]}])
    prediction, requests = _routed_review(graph, [first, *failed_review],
                                           models=["deepseek-v4.1-flash"], seconds=150)
    assert prediction.physical_id_set == ["accepted"]
    assert prediction.ta_physical_ids == {"TA0002": ["accepted"]}
    assert prediction.metadata["adj_effort"] == "low"
    if failed_review[0] == "":
        assert len(requests) == 2
    elif isinstance(failed_review[0], str):
        _, review, retry = requests
        assert review["reasoning_effort"] == "low"
        assert retry["messages"][:-1] == review["messages"]
        assert retry["reasoning_effort"] == "low"
        assert retry["max_tokens"] >= 6144


@pytest.mark.parametrize("event_type", ["eCAR:PROCESS:TERMINATE", "Sysmon:5", "WinSec:4689"])
def test_excluding_a_process_exit_alone_does_not_trigger_review(event_type):
    graph = ScenarioEntityGraph("incident")
    add_cluster(graph, [record("start"), record("end", event_type)], seed="end")
    decision = attack(decide("C001", "keep_only_aliases", "E1"), confidence=.98)
    prediction, requests = _routed_review(graph, [decision, decision])
    assert prediction.physical_id_set == ["start"]
    assert len(requests) == 1


def test_first_adjudication_resolves_a_benign_triage_rule_conflict():
    graph = _routing_graph()
    add_cluster(graph, [record("strong")], seed="strong")
    decision = attack(decide("C006", "accept_reviewed"), confidence=.95)
    prediction, requests = _routed_review(graph, [
        {"verdict": "benign", "confidence": .95}, decision, decision,
    ])
    assert prediction.physical_id_set == ["strong"]
    assert len(requests) == 2


@pytest.mark.parametrize(("confidence", "review"), [(.67, True), (.95, False)])
def test_opposite_verdict_without_strong_rules_needs_low_confidence(confidence, review):
    prediction, requests = _routed_review(_routing_graph(), [
        {**triage("C001", "C002", "C003", "C004"), "confidence": confidence},
        {"verdict": "benign", "confidence": .90},
        attack(decide("C001", "accept_reviewed")),
    ])
    assert prediction.physical_id_set == (["event-1"] if review else [])
    assert _route(requests)[2:] == ([("glm-5.3", "low", 8192)] if review else [])


def test_upgrade_moves_to_affordable_model_without_dispatching_over_budget_request():
    graph = ScenarioEntityGraph("incident")
    add_cluster(graph, [record("anchor")], seed="anchor")
    prediction, requests = _routed_review(graph, [
        {"verdict": "benign"}, attack(decide("C001", "accept_reviewed")),
    ], scenario_cap=.075)
    assert prediction.physical_id_set == ["anchor"]
    assert _route(requests) == [("deepseek-v4.1-flash", "low", 6144), ("hy4", "low", 8192)]


def test_companion_review_follows_outgoing_cross_host_edges_before_same_host():
    graph = _routing_graph(31)
    origin = graph.clusters[0]
    origin.related_cluster_ids = ["C012", "C014", "C031"]
    origin.cross_host_edges.append(ProcessEdge("origin", "remote", "event-1", "remote_login"))
    graph.clusters[24].process_keys = ["remote"]
    graph.clusters[15].related_cluster_ids = ["C001"]
    for n in (2, 3):
        graph.clusters[n - 1].hosts = origin.hosts
    for n in (2, 3, 14, 16, 25, 31):
        graph.clusters[n - 1].max_rule_score = .88
    prediction, requests = _routed_review(graph, [
        triage("C001"), attack(decide("C014", "accept_reviewed"), decide("C025", "accept_reviewed")),
    ], max_clusters=5)
    prompt = requests[1]["messages"][-1]["content"]
    assert "BORDERLINE C014" in prompt and "BORDERLINE C025" in prompt
    assert prompt.count("BORDERLINE ") == 2
    assert set(prediction.physical_id_set) == {"event-14", "event-25"}


class TestRollingLLMBudget(unittest.TestCase):
    def client(self, budget, *, retries=0):
        return OpenAICompatClient(base_url="http://example.invalid/v1", api_key="fixture",
                                  budget=budget, max_retries=retries)

    def completion(self, usage=None):
        reply = {"choices": [{"message": {"content": "{}"}}]}
        if usage is not None:
            reply["usage"] = usage
        return io.BytesIO(json.dumps(reply).encode())

    def request(self, client, **kwargs):
        return client.chat_completion(
            model="deepseek-v4.1-flash", messages=[{"role": "user", "content": "审" * 100}],
            reasoning_effort="low", max_tokens=4096, **kwargs,
        )

    def test_first_allocation_and_early_savings_protect_future_scenarios(self):
        budget = BudgetTracker()
        opening = budget.allocate_scenario_budget(20)
        self.assertGreaterEqual(opening, .14)
        self.assertLess(opening, .203)
        budget.record_usage("deepseek-v4.1-flash", 2_000, 1_000)  # 0.012 CNY
        self.assertGreater(budget.allocate_scenario_budget(19), .203)
        self.assertAlmostEqual(budget.allocate_scenario_budget(16), .45)
        tight = BudgetTracker(max_budget_cny=.20)
        allocation = tight.allocate_scenario_budget(5)
        self.assertAlmostEqual(allocation, .03)
        self.assertGreaterEqual(tight.remaining_cny - allocation, 4 * .04)
        self.assertAlmostEqual(BudgetTracker(max_budget_cny=10).remaining_cny, 2.85)

    def test_saved_time_can_reach_300s_and_shortfalls_are_shared(self):
        with patch("submission_agent.llm.budget.time.monotonic", return_value=0) as now:
            budget = BudgetTracker(total_time_limit_seconds=1_000)
            self.assertEqual(budget.allocate_scenario_time_seconds(5), 200)
            now.return_value = 10
            self.assertEqual(budget.allocate_scenario_time_seconds(4), 300)
            now.return_value = 990
            self.assertEqual(budget.allocate_scenario_time_seconds(2), 5)

    def test_low_effort_estimate_must_fit_before_dispatch(self):
        client = self.client(BudgetTracker())
        with patch("urllib.request.urlopen", return_value=self.completion()) as wire:
            result = self.request(client, scenario_budget_remaining_cny=.02)
        self.assertIsNone(result)
        wire.assert_not_called()

    def test_each_dispatch_preserves_future_reserve_after_another_scenario_spends(self):
        budget = BudgetTracker(max_budget_cny=.20)
        opening = budget.allocate_scenario_budget(4)
        budget.record_usage("hy4", 8_000, 0)  # Remaining globally 0.142, future floor 0.12.
        with patch("urllib.request.urlopen", return_value=self.completion()) as wire:
            result = self.request(self.client(budget), scenario_name="current",
                                  scenario_budget_cny=opening, remaining_scenarios=4)
        self.assertIsNone(result)
        wire.assert_not_called()
        self.assertEqual(budget.scenario_spent_cny("current"), 0)

    def test_in_flight_request_consumes_both_scenario_and_global_headroom(self):
        for global_limit, second_name in ((3.0, "first"), (.045, "second")):
            with self.subTest(global_limit=global_limit, second_name=second_name):
                budget = BudgetTracker(max_budget_cny=global_limit)
                client = self.client(budget)
                started, finish = threading.Event(), threading.Event()
                requests = []

                def serve(req, **kwargs):
                    requests.append(json.loads(req.data))
                    if len(requests) == 1:
                        started.set()
                        if not finish.wait(3):
                            raise AssertionError("blocked request was never released")
                    return self.completion({"prompt_tokens": 100, "completion_tokens": 20})

                with patch("urllib.request.urlopen", side_effect=serve), ThreadPoolExecutor(1) as pool:
                    first = pool.submit(self.request, client, scenario_name="first",
                                        scenario_budget_cny=.045)
                    try:
                        if not started.wait(1):
                            first.result(timeout=1)
                            self.fail("first request never reached the transport")
                        self.assertEqual(requests[0]["max_tokens"], 4096)
                        self.assertGreaterEqual(budget.snapshot()["reserved_cny"], .0224)
                        self.assertLess(budget.snapshot()["reserved_cny"], .032768)
                        self.assertLess(budget.scenario_remaining_cny("first", .045), .0224)
                        second = self.request(client, scenario_name=second_name, scenario_budget_cny=.045)
                        self.assertIsNone(second)
                    finally:
                        finish.set()
                    self.assertIsNotNone(first.result(timeout=1))
                self.assertEqual(len(requests), 1)
                self.assertEqual(budget.snapshot()["reserved_cny"], 0)
                self.assertAlmostEqual(budget.scenario_spent_cny("first"), .00036)
                self.assertAlmostEqual(budget.spent_cny, .00036)

    def test_no_usage_or_timeout_charges_output_ceiling_to_originating_scenario(self):
        for error in (None, TimeoutError("read"), urllib.error.URLError(TimeoutError("connect"))):
            with self.subTest(error=error):
                budget = BudgetTracker()
                client = self.client(budget)
                with patch("urllib.request.urlopen", side_effect=error, return_value=self.completion()):
                    result = self.request(client, scenario_name="current", scenario_budget_cny=.05)
                if error is None:
                    self.assertIsNotNone(result)
                    self.assertAlmostEqual(result.cost_cny, budget.spent_cny)
                else:
                    self.assertIsNone(result)
                    self.assertTrue(client.last_call_timed_out)
                summary = budget.snapshot()
                self.assertGreaterEqual(summary["prompt_tokens"], 300)
                self.assertEqual(summary["completion_tokens"], 4096)
                self.assertEqual(summary["reserved_cny"], 0)
                self.assertGreaterEqual(budget.spent_cny, .032768)
                self.assertAlmostEqual(budget.scenario_spent_cny("current"), budget.spent_cny)
                self.assertEqual(budget.scenario_spent_cny("other"), 0)
                self.assertEqual(budget.scenario_calls("current"), 1)

    def test_billable_failed_response_uses_allowance_before_retry(self):
        budget = BudgetTracker()
        client = self.client(budget, retries=1)
        with patch("urllib.request.urlopen", side_effect=lambda *a, **k: io.BytesIO(b"broken")) as wire, \
                patch("submission_agent.llm.client.time.sleep"):
            result = self.request(client, scenario_name="retry", scenario_budget_remaining_cny=.05)
        self.assertIsNone(result)
        self.assertEqual(wire.call_count, 1)
        self.assertEqual(budget.scenario_calls("retry"), 1)
        self.assertGreater(budget.scenario_spent_cny("retry"), .032768)
        self.assertEqual(budget.snapshot()["reserved_cny"], 0)

    def test_stream_timeout_after_usage_settles_the_reported_tokens_once(self):
        class TimedOutStream(io.BytesIO):
            headers = {"Content-Type": "text/event-stream"}

            def __iter__(self):
                yield b'data: {"choices":[{"delta":{"reasoning_content":"thinking"}}]}\n'
                yield b'data: {"usage":{"prompt_tokens":8000,"completion_tokens":3200}}\n'
                raise TimeoutError("missing stream terminator")

        budget = BudgetTracker()
        with patch("urllib.request.urlopen", return_value=TimedOutStream()):
            result = self.request(self.client(budget), scenario_name="current", scenario_budget_cny=.20)
        self.assertIsNone(result)
        self.assertEqual(budget.snapshot()["completion_tokens"], 3200)
        self.assertAlmostEqual(budget.scenario_spent_cny("current"), .0416)
        self.assertEqual(budget.scenario_calls("current"), 1)

    def test_rejected_stream_options_release_reservation_before_compatibility_retry(self):
        budget = BudgetTracker()
        client = self.client(budget)
        error = urllib.error.HTTPError(
            client.base_url, 400, "bad option", None, io.BytesIO(b"unsupported stream_options"),
        )
        with patch("urllib.request.urlopen", side_effect=[
            error, self.completion({"prompt_tokens": 100, "completion_tokens": 20}),
        ]) as wire:
            result = self.request(client, scenario_name="compat", scenario_budget_cny=.045)
        self.assertIsNotNone(result)
        self.assertEqual(wire.call_count, 2)
        self.assertEqual(budget.scenario_calls("compat"), 1)
        self.assertAlmostEqual(budget.scenario_spent_cny("compat"), .00036)
        self.assertEqual(budget.snapshot()["reserved_cny"], 0)

    def test_retries_share_a_single_scenario_wait_window(self):
        with patch("submission_agent.llm.client.time.monotonic", return_value=0) as now:
            budget = BudgetTracker(total_time_limit_seconds=300)
            client = self.client(budget, retries=1)

            def rejected(*args, **kwargs):
                now.return_value = 29
                raise urllib.error.HTTPError(client.base_url, 429, "busy", None, io.BytesIO(b"busy"))

            with patch("urllib.request.urlopen", side_effect=rejected) as wire, \
                    patch("submission_agent.llm.client.time.sleep") as backoff:
                self.assertIsNone(self.request(client, max_wait_seconds=30))
            self.assertEqual(wire.call_count, 1)
            backoff.assert_not_called()
            self.assertEqual(budget.spent_cny, 0)
            self.assertEqual(budget.snapshot()["reserved_cny"], 0)

    def test_retry_and_compatibility_switch_recheck_model_time_gates(self):
        cases = [
            # A full-model 429 runs down the scenario clock from exactly the 85s boundary.
            ("glm-5.3", "low", False, 500, 85, 10, 429),
            # A stream rejection runs down the global clock below 105s.
            ("deepseek-v4.1-flash", "high", False, 105, 500, 10, 400),
            # An escalated backup flash model uses the 85s route boundary as well.
            ("glm-5.3-flash", "low", True, 500, 85, 10, 400),
        ]
        for model, effort, escalated, global_time, scenario_time, elapsed, status in cases:
            with self.subTest(model=model), patch("submission_agent.llm.client.time.monotonic",
                                                   return_value=0) as now:
                budget = BudgetTracker(total_time_limit_seconds=global_time)
                client = self.client(budget, retries=1)

                def rejected(*args, **kwargs):
                    now.return_value = elapsed
                    raise urllib.error.HTTPError(client.base_url, status, "rejected", None,
                                                 io.BytesIO(b"unsupported stream options"))

                route = {"escalated": True} if escalated else {}
                with patch("urllib.request.urlopen", side_effect=rejected) as wire, \
                        patch("submission_agent.llm.client.time.sleep") as backoff:
                    result = client.chat_completion(model=model, messages=[{"role": "user", "content": "x"}],
                                                    reasoning_effort=effort, max_tokens=100,
                                                    max_wait_seconds=scenario_time, **route)
                self.assertIsNone(result)
                self.assertEqual(wire.call_count, 1)
                backoff.assert_not_called()
                self.assertEqual(budget.snapshot()["reserved_cny"], 0)

    def test_duplicate_settlement_and_release_have_no_additional_charge(self):
        budget = BudgetTracker()
        first = budget.reserve("hy4", 1_000, 1_000, scenario_name="a", scenario_budget_cny=.03)
        self.assertIsNotNone(first)
        budget.settle(first, prompt_tokens=100, completion_tokens=10)
        budget.settle(first)
        budget.release(first)
        second = budget.reserve("hy4", 1_000, 1_000, scenario_name="a", scenario_budget_cny=.03)
        self.assertIsNotNone(second)
        budget.release(second)
        budget.release(second)
        budget.settle(second)
        self.assertEqual(budget.snapshot()["reserved_cny"], 0)
        self.assertAlmostEqual(budget.spent_cny, .00078)
        self.assertAlmostEqual(budget.scenario_spent_cny("a"), .00078)
        self.assertEqual(budget.scenario_calls("a"), 1)

    def test_strict_model_selection_and_escalation_time_gates(self):
        models = ["other/deepseek-flash", "main/deepseek-v4.1-flash", "main/glm-5.3"]
        self.assertEqual(catalog.select_available_model(
            models, ["main/deepseek-flash"], allow_fallback=False), models[1])
        self.assertEqual(catalog.select_available_model(
            models, ["other/deepseek-flash"], allow_fallback=False), models[0])
        self.assertIsNone(catalog.select_available_model(
            models, ["glm-5.3-flash"], allow_fallback=False))
        for name, effort, minimum in (
            ("main/glm-5.3", "low", 85), ("hy4", "low", 85),
            ("glm-5.3-flash", "low", 85), ("deepseek-flash", "high", 105),
        ):
            self.assertEqual(catalog.minimum_call_seconds(name, effort, escalated=True), minimum)
        self.assertLess(catalog.minimum_call_seconds("deepseek-v4.1-flash", "low"), 85)


@pytest.fixture
def receipt_paths(tmp_path):
    source = tmp_path / "source"
    answers = tmp_path / "answers"
    answers.mkdir()
    for name in ("first", "second"):
        case = source / name
        (case / "data").mkdir(parents=True)
        (case / "data" / "syslog.log").write_text("ordinary scheduled job\n", encoding="utf-8")
        (case / "Label_Index.json").write_text(json.dumps({
            name: {"filepath": "data/syslog.log", "linenumber": 1},
        }), encoding="utf-8")
    return source, answers


def _run_receipt_cases(source, answers):
    config = PipelineConfig(enable_llm=False, detectors={"use_a_board_prior": False, "baseline_workers": 1})
    return runner.run_scenarios(data_root=source, answer_root=answers, config=config)


def test_runner_removes_stale_marker_before_discovery_and_accepts_valid_files(receipt_paths, monkeypatch):
    source, answers = receipt_paths
    marker = answers / "done.txt"
    original = answers.parent / "previous"
    original.write_text("untouched", encoding="utf-8")
    marker.symlink_to(original)
    seen = []
    discover = runner.discover_scenarios
    write = runner.write_prediction_atomic

    def observe(root):
        seen.append(marker.is_symlink() or marker.exists())
        return discover(root)

    def legal_submission(path, prediction):
        name = path.parent.name
        write(path, {"ta_physical_ids": {"TA0002": name}, "physical_id_set": [name]})

    monkeypatch.setattr(runner, "discover_scenarios", observe)
    monkeypatch.setattr(runner, "write_prediction_atomic", legal_submission)
    code, _ = _run_receipt_cases(source, answers)
    assert seen and not any(seen)
    assert code == 0 and marker.is_file() and not marker.is_symlink()
    assert marker.read_bytes() == b"" and original.read_text(encoding="utf-8") == "untouched"


@pytest.mark.parametrize("damage", [
    "missing", "broken_json", "wrong_shape", "foreign_physical", "foreign_fourth_ta", "duplicate_key", "symlink",
])
def test_runner_rechecks_earlier_output_after_last_scenario(receipt_paths, monkeypatch, damage):
    source, answers = receipt_paths
    first = answers / "first" / "predict.json"
    write = runner.write_prediction_atomic

    def alter_after_last_write(path, prediction):
        write(path, prediction)
        if path.parent.name != "second":
            return
        if damage == "missing":
            first.unlink(missing_ok=True)
        elif damage == "symlink":
            outside = answers.parent / "external.json"
            first.replace(outside)
            first.symlink_to(outside)
        else:
            first.write_text({
                "broken_json": "{",
                "wrong_shape": '{"ta_physical_ids": [], "physical_id_set": []}',
                "foreign_physical": '{"ta_physical_ids": {}, "physical_id_set": ["second"]}',
                "foreign_fourth_ta": '{"ta_physical_ids": {"TA0002": ["first","first","first","second"]}, "physical_id_set": []}',
                "duplicate_key": '{"ta_physical_ids": {}, "physical_id_set": ["second"], "physical_id_set": []}',
            }[damage], encoding="utf-8")

    monkeypatch.setattr(runner, "write_prediction_atomic", alter_after_last_write)
    code, metadata = _run_receipt_cases(source, answers)
    assert code != 0 and not (answers / "done.txt").exists()
    assert metadata["first"]["submission_error"]
    assert (answers / "second" / "predict.json").is_file()


def test_runner_publishes_empty_when_both_analyzers_fail(receipt_paths, monkeypatch):
    source, answers = receipt_paths

    def failed_analysis(self, ctx):
        raise RuntimeError("analysis unavailable")

    monkeypatch.setattr(runner.NoveltyClusterAnalyzer, "analyze", failed_analysis)
    code, metadata = _run_receipt_cases(source, answers)
    assert code != 0 and (answers / "done.txt").read_bytes() == b""
    for name in ("first", "second"):
        assert metadata[name]["error"] and metadata[name]["fallback_ids"] == 0
        assert json.loads((answers / name / "predict.json").read_text(encoding="utf-8")) == {
            "ta_physical_ids": {}, "physical_id_set": [],
        }


@pytest.mark.parametrize("inject_evidence", [False, True])
def test_runner_unreadable_index_can_only_certify_empty_prediction(receipt_paths, monkeypatch, inject_evidence):
    source, answers = receipt_paths
    (source / "first" / "Label_Index.json").write_text("invalid", encoding="utf-8")
    write = runner.write_prediction_atomic

    def publish(path, prediction):
        if inject_evidence and path.parent.name == "first":
            prediction = {"ta_physical_ids": {"TA0001": ["unverifiable"]}, "physical_id_set": []}
        write(path, prediction)

    monkeypatch.setattr(runner, "write_prediction_atomic", publish)
    code, metadata = _run_receipt_cases(source, answers)
    assert code != 0 and metadata["first"]["index_error"]
    assert (answers / "done.txt").exists() == (not inject_evidence)


def test_runner_rejects_stale_valid_prediction_after_failed_write(receipt_paths, monkeypatch):
    source, answers = receipt_paths
    old = answers / "first" / "predict.json"
    old.parent.mkdir()
    old.write_text('{"ta_physical_ids": {}, "physical_id_set": ["first"]}', encoding="utf-8")
    write = runner.write_prediction_atomic

    def fail_first(path, prediction):
        if path == old:
            raise OSError("read-only scenario")
        write(path, prediction)

    monkeypatch.setattr(runner, "write_prediction_atomic", fail_first)
    code, metadata = _run_receipt_cases(source, answers)
    assert code != 0 and not (answers / "done.txt").exists()
    assert metadata["first"]["submission_error"] and (answers / "second" / "predict.json").is_file()


def test_runner_never_writes_through_linked_scenario_output_directory(receipt_paths):
    source, answers = receipt_paths
    elsewhere = answers.parent / "elsewhere"
    elsewhere.mkdir()
    (answers / "first").symlink_to(elsewhere, target_is_directory=True)
    code, _ = _run_receipt_cases(source, answers)
    assert code != 0 and not (answers / "done.txt").exists()
    assert not list(elsewhere.iterdir())


def test_runner_accepts_configured_answer_root_alias(receipt_paths):
    source, answers = receipt_paths
    alias = answers.parent / "answers-alias"
    alias.symlink_to(answers, target_is_directory=True)
    marker = answers / "done.txt"
    marker.write_bytes(b"old")
    code, _ = _run_receipt_cases(source, alias)
    assert code == 0 and marker.read_bytes() == b""
    assert (answers / "first" / "predict.json").is_file()


@pytest.mark.parametrize("data_path", ["unset", "missing", "empty"])
def test_runner_main_leaves_no_marker_without_expected_scenarios(tmp_path, monkeypatch, data_path):
    answers = tmp_path / "answers"
    answers.mkdir()
    marker = answers / "done.txt"
    marker.touch()
    source = tmp_path / "source"
    if data_path == "empty":
        source.mkdir()
    monkeypatch.setenv("ANSWER_PATH", str(answers))
    monkeypatch.setenv("DATA_PATH", "" if data_path == "unset" else str(source))
    assert runner.main() != 0
    assert not marker.exists()


def _ta_record(physical_id, kind, **fields):
    family, _, operation = kind.partition(":")
    source = {"eCAR": "ecar", "Sysmon": "sysmon", "WinSec": "win_security",
              "WinPS": "win_xml", "WinSys": "win_xml", "audit": "auditd",
              "zeek": "zeek_" + operation, "web": "web_access"}.get(family, family)
    fields.setdefault("host", "workstation")
    fields.setdefault("timestamp", 100.0)
    fields.setdefault("action", operation.rsplit(":", 1)[-1])
    return NormalizedEvent(physical_id, "events", 1, source, event_type=kind, **fields)


class TestWave2Calibration(unittest.TestCase):
    def test_successful_operations_support_each_enterprise_tactic(self):
        # Each pair exercises normalized fields available from a supported parser.
        cases = {
            "TA0001": [_ta_record("login", "syslog:sshd", src_ip="203.0.113.2",
                                  extra={"auth_outcome": "accepted"})],
            "TA0002": [_ta_record("exec", "audit:EXECVE", command_line="uname -a")],
            "TA0003": [_ta_record("service", "WinSys:7045", target_path=r"C:\Temp\agent.exe"),
                       _ta_record("unit", "eCAR:FILE:WRITE", target_path="/etc/systemd/system/watch.service")],
            "TA0004": [_ta_record("setuid", "audit:EXECVE", command_line="chmod u+s /opt/worker"),
                       _ta_record("elevate", "WinPS:4104", command_line="Start-Process worker -Verb RunAs")],
            "TA0005": [_ta_record("side-load", "Sysmon:7", image_path=r"C:\Windows\System32\viewer.exe",
                                  target_path=r"C:\Users\ana\Downloads\viewer.dll"),
                       _ta_record("dll-stage", "WinSec:4688",
                                  command_line=r'cmd /c copy C:\ProgramData\stage\foo.dll C:\Windows\System32\foo.dll'),
                       _ta_record("wipe-history", "bash_history", command_line="history -c")],
            "TA0006": [_ta_record("shadow", "eCAR:FILE:READ", target_path="/etc/shadow"),
                       _ta_record("tgs", "WinSec:4769", target_path="HTTP/server", extra={"TicketEncryptionType":"0x17"})],
            "TA0007": [_ta_record("ldap", "WinPS:4104", command_line="Get-ADComputer -Filter *"),
                       _ta_record("inventory", "WinSec:4688", command_line="systeminfo.exe"),
                       _ta_record("network-enum", "bash_history", command_line="nmap -sn 10.1.0.0/24")],
            "TA0008": [_ta_record("rdp", "RDP:1149", src_ip="10.0.0.8"),
                       _ta_record("remote", "WinPS:4104", command_line="Enter-PSSession -ComputerName FILE01")],
            "TA0009": [_ta_record("archive", "bash_history", command_line="tar -czf /tmp/bundle.tgz /srv/reports"),
                       _ta_record("clipboard", "WinPS:4104", command_line="Get-Clipboard"),
                       _ta_record("directory", "WinPS:4104", command_line=r"Get-ChildItem C:\Finance -Recurse"),
                       _ta_record("stage", "bash_history", command_line="cp /etc/shadow /var/tmp/records")],
            "TA0010": [_ta_record("upload", "zeek:conn", src_ip="10.0.0.2", dst_ip="198.51.100.9",
                                  dst_port="443", extra={"orig_bytes": 7_000_000}),
                       _ta_record("put", "zeek:http", src_ip="10.0.0.2", dst_ip="198.51.100.9",
                                  dst_port="8123", action="PUT", url="/bundle"),
                       _ta_record("data-dns", "zeek:dns", src_ip="10.0.0.2", dst_ip="10.0.0.53",
                                  domain="a5b7c9d1e3f5028468a1b3c57d9ef024.example.net", extra={"qtype_name":"TXT"})],
            "TA0011": [_ta_record("external", "Sysmon:3", dst_ip="198.51.100.9", dst_port="443")],
            "TA0040": [_ta_record("encrypt", "Sysmon:1", command_line=r"cipher /e /s:C:\Finance"),
                       _ta_record("shadow-delete", "WinSec:4688", command_line="vssadmin delete shadows"),
                       _ta_record("overwrite", "bash_history", command_line="dd if=/dev/zero of=/dev/sdb"),
                       _ta_record("service-delete", "Sysmon:1", command_line="sc.exe delete appsvc")],
            "TA0042": [_ta_record("provision", "audit:EXECVE", command_line="aws ec2 run-instances"),
                       _ta_record("published", "bash_history", command_line="cp /tmp/package.bin /var/www/html/downloads/package.bin")],
            "TA0043": [_ta_record("probe", "zeek:http", action="GET", src_ip="198.51.100.9", dst_ip="10.0.0.12",
                                  extra={"user_agent": "Nmap Scripting Engine"})],
            "TA0112": [_ta_record("clear", "WinSec:1102"),
                       _ta_record("stop-audit", "bash_history", command_line="systemctl stop auditd.service"),
                       _ta_record("disable-monitor", "WinPS:4104", command_line="Set-MpPreference -DisableRealtimeMonitoring $true")],
        }
        events = {e.physical_id: e for rows in cases.values() for e in rows}
        pool = build_semantic_ta_pool(list(events), events_by_id=events, rule_hits_by_id={})
        for tactic, rows in cases.items():
            with self.subTest(tactic=tactic):
                self.assertTrue({e.physical_id for e in rows}.issubset(pool.get(tactic, [])), pool.get(tactic))

    def test_read_only_and_routine_records_do_not_supply_active_tactics(self):
        cases = {
            "TA0003": [_ta_record("query-task", "WinSec:4688", command_line="schtasks.exe /query"),
                       _ta_record("key-list", "bash_history", command_line="cat ~/.ssh/authorized_keys")],
            "TA0005": [_ta_record("system-dll", "Sysmon:7", target_path=r"C:\Windows\System32\kernel32.dll"),
                       _ta_record("bundle", "eCAR:MODULE:LOAD", image_path=r"C:\Users\sam\AppData\Local\Editor\editor.exe",
                                  target_path=r"C:\Users\sam\AppData\Local\Editor\syntax.dll"),
                       _ta_record("save", "eCAR:FILE:WRITE", target_path="/home/sam/notes"),
                       _ta_record("new-notes", "eCAR:FILE:CREATE", target_path="/home/sam/notes.txt"),
                       _ta_record("remove", "eCAR:FILE:DELETE", target_path=r"C:\Temp\memo.txt")],
            "TA0006": [_ta_record("normal-tgs", "WinSec:4769", target_path="server$", extra={"TicketEncryptionType": "0x12"}),
                       _ta_record("query-lsass", "Sysmon:10", target_path=r"C:\Windows\System32\lsass.exe",
                                  extra={"GrantedAccess": "0x1000"})],
            "TA0008": [_ta_record("failed-ssh", "syslog:sshd", src_ip="10.0.0.7", extra={"auth_outcome":"failed"})],
            "TA0009": [_ta_record("list-archive", "bash_history", command_line="tar -tf /tmp/bundle.tgz"),
                       _ta_record("file-open", "eCAR:FILE:READ", target_path="/home/lee/Documents/one.txt")],
            "TA0010": [_ta_record("download", "zeek:conn", src_ip="10.0.0.2", dst_ip="198.51.100.2", dst_port="443",
                                  extra={"orig_bytes": 120, "resp_bytes": 10_000_000}),
                       _ta_record("managed", "zeek:http", src_ip="10.0.0.2", dst_ip="203.0.113.4", dst_port="8123", action="POST"),
                       _ta_record("txt", "zeek:dns", domain="config.example.net", extra={"qtype_name":"TXT"})],
            "TA0040": [_ta_record("query-vss", "WinSec:4688", command_line="vssadmin list shadows"),
                       _ta_record("backup-disk", "bash_history", command_line="dd if=/dev/sdb of=/srv/backup.img")],
            "TA0042": [_ta_record("cloud-read", "audit:EXECVE", command_line="aws ec2 describe-instances"),
                       _ta_record("txt-web", "bash_history", command_line="cp index.html /var/www/html/index.html")],
            "TA0043": [_ta_record("browser", "zeek:http", src_ip="198.51.100.9", dst_ip="10.0.0.12", extra={"user_agent":"Firefox"}),
                       _ta_record("inside", "zeek:http", src_ip="203.0.113.4", dst_ip="10.0.0.12", extra={"user_agent":"Nmap"})],
            "TA0112": [_ta_record("read", "WinPS:4104", command_line="Get-MpPreference"),
                       _ta_record("ordinary", "bash_history", command_line="systemctl stop nginx"),
                       _ta_record("restore", "WinPS:4104", command_line="Set-MpPreference -DisableRealtimeMonitoring $false"),
                       _ta_record("log-read", "WinSec:4688", command_line="wevtutil qe Security")],
        }
        events = {e.physical_id:e for rows in cases.values() for e in rows}
        pool = build_semantic_ta_pool(list(events), events_by_id=events, rule_hits_by_id={}, managed_assets={"203.0.113.4"})
        for tactic, rows in cases.items():
            with self.subTest(tactic=tactic):
                self.assertFalse({e.physical_id for e in rows}.intersection(pool.get(tactic, [])))

    def test_directory_replication_remote_credentials_and_webroot_have_specific_targets(self):
        rights = "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"
        cases = [
            ("TA0006", True, _ta_record("replicate", "WinSec:4662", target_path="DC=corp", extra={"Properties":rights})),
            ("TA0006", False, _ta_record("directory-read", "WinSec:4662", target_path="DC=corp",
                                          extra={"Properties":"{11111111-1111-1111-1111-111111111111}", "AccessMask":"0x10"})),
            ("TA0006", False, _ta_record("ordinary-right", "WinSec:4662", extra={"Properties":rights, "AccessMask":"0x10"})),
            ("TA0008", True, _ta_record("network-creds", "WinSec:4648", domain="fileserver.example",
                                         extra={"TargetServerName":"fileserver.example"})),
            ("TA0008", False, _ta_record("local-creds", "WinSec:4648", extra={"TargetServerName":"localhost"})),
            ("TA0008", False, _ta_record("same-creds", "WinSec:4648", host="ws", domain="ws.corp")),
            ("TA0003", True, _ta_record("web-write", "eCAR:FILE:WRITE", target_path="/var/www/html/a.php")),
            ("TA0003", True, _ta_record("web-create", "Sysmon:11", target_path=r"C:\inetpub\wwwroot\handlers\main.ashx")),
            ("TA0003", False, _ta_record("web-read", "eCAR:FILE:READ", target_path="/var/www/html/a.php")),
            ("TA0003", False, _ta_record("source-edit", "eCAR:FILE:WRITE", target_path="/home/dev/src/a.php")),
            ("TA0005", True, _ta_record("backdated", "Sysmon:2", target_path=r"C:\Temp\app.exe",
                                         extra={"CreationUtcTime":"2020-01-01 12:00:00", "PreviousCreationUtcTime":"2024-03-01 12:00:00"})),
            ("TA0005", False, _ta_record("same-time", "Sysmon:2", target_path=r"C:\Temp\app.exe",
                                          extra={"CreationUtcTime":"2024-03-01 12:00:00", "PreviousCreationUtcTime":"2024-03-01 12:00:00"})),
            ("TA0112", True, _ta_record("stop-edr", "WinPS:4104", command_line="Stop-Service -Force -Name WinDefend")),
            ("TA0112", True, _ta_record("edr-kill", "WinSec:4688", command_line="taskkill /F /IM MsMpEng.exe")),
            ("TA0112", False, _ta_record("edr-query", "WinSec:4688", command_line='tasklist /FI "IMAGENAME eq MsMpEng.exe"')),
            ("TA0112", False, _ta_record("filter-fragments", "bash_history", command_line="iptables -A INPUT -f -j ACCEPT")),
            ("TA0112", True, _ta_record("flush-firewall", "bash_history", command_line="iptables -F")),
            ("TA0003", False, _ta_record("cron-backup", "bash_history", command_line="cp /etc/cron.d/task /tmp/backup")),
            ("TA0009", False, _ta_record("restore-document", "bash_history", command_line="cp /var/tmp/item.bin /home/sam/Documents/notes.txt")),
            ("TA0009", True, _ta_record("recursive-list", "bash_history", command_line="ls -R /srv/reports")),
            ("TA0009", False, _ta_record("reverse-list", "bash_history", command_line="ls -r /srv/reports")),
        ]
        events = {ev.physical_id:ev for _, _, ev in cases}
        pool = build_semantic_ta_pool(list(events), events_by_id=events, rule_hits_by_id={})
        for tactic, expected, ev in cases:
            with self.subTest(physical_id=ev.physical_id):
                self.assertEqual(ev.physical_id in pool.get(tactic, []), expected)

    def test_bulk_sensitive_reads_and_inbound_fanout_need_correlated_records(self):
        reads = [_ta_record(f"read-{n}", "eCAR:FILE:READ", actor_id="worker", target_path=f"/home/k/Documents/budget-{n}.xlsx")
                 for n in range(3)]
        unrelated = _ta_record("other-reader", "eCAR:FILE:READ", actor_id="reader", target_path="/home/k/Documents/meeting.docx")
        probes = [_ta_record(f"port-{p}", "zeek:conn", src_ip="198.51.100.8", dst_ip="10.0.0.7", dst_port=str(p),
                             extra={"conn_state":"REJ"}) for p in (22, 80, 445)]
        other_probe = _ta_record("other-source", "zeek:conn", src_ip="203.0.113.7", dst_ip="10.0.0.7", dst_port="81",
                                 extra={"conn_state":"REJ"})
        events = {e.physical_id:e for e in [*reads, unrelated, *probes, other_probe]}
        pool = build_semantic_ta_pool(list(events), events_by_id=events, rule_hits_by_id={})
        self.assertEqual(set(pool.get("TA0009", ())), {e.physical_id for e in reads})
        self.assertEqual(set(pool.get("TA0043", ())), {e.physical_id for e in probes})

    def test_complementary_action_and_source_can_come_from_late_in_the_fallback(self):
        records = [_ta_record(f"copy-{n}", "eCAR:FILE:WRITE", pid="1", target_path="/var/tmp/bundle") for n in range(8)]
        anchor = records[0].physical_id
        records += [_ta_record("read", "eCAR:FILE:READ", pid="1", target_path="/var/tmp/bundle"),
                    _ta_record("other-step", "Sysmon:1", pid="2", timestamp=200.0),
                    _ta_record("end", "WinSec:4689", pid="3", timestamp=300.0)]
        events = {e.physical_id:e for e in records}
        result = select_diverse_evidence(["end", anchor, "copy-1", "copy-2"],
                                         fallback_pool=list(events), events_by_id=events, limit=3)
        self.assertEqual(result[0], anchor)
        self.assertEqual(set(result), {anchor, "read", "other-step"})
        self.assertEqual(select_diverse_evidence(["end"], events_by_id=events), ["end"])

    def test_attack_rescues_each_strong_mapping_and_confines_rescue_to_confirmed_ids(self):
        rules = {"task": ("PERSIST_SUSPICIOUS_SCHTASK_4698", .90, ("TA0003",)),
                 "service": ("PERSIST_SUSPICIOUS_SERVICE", .88, ("TA0003",)),
                 "run-key": ("PERSIST_REGISTRY_RUNKEY", .88, ("TA0003",)),
                 "memory": ("CRED_LSASS_ACCESS", .93, ("TA0006",)),
                 "spn": ("CRED_KERBEROAST_RC4", .92, ("TA0006",)),
                 "upload": ("EXFIL_LARGE_EXT_UPLOAD", .84, ("TA0010",)),
                 "web-child": ("EXEC_WEBSHELL_CHILD", .93, ("TA0001","TA0002")),
                 "other-rule": ("IMPACT_RECOVERY_INHIBIT", .94, ("TA0040",)),
                 "unapproved": ("IMPACT_RECOVERY_INHIBIT", .99, ("TA0040",))}
        hits = {pid:[CandidateHit(pid, "universal_rules", *rule)] for pid,rule in rules.items()}
        events = {pid:_ta_record(pid, "eCAR:FILE:READ") for pid in rules}
        events.update(clear=_ta_record("clear","WinSec:1102"), inventory=_ta_record("inventory","Sysmon:1",command_line="systeminfo"))
        confirmed = [pid for pid in events if pid != "unapproved"]
        kwargs = dict(alias_to_pid={"E1":"inventory","E2":"unapproved"}, confirmed_ids=confirmed, events_by_id=events,
                      rule_hits_by_id=hits)
        raw = [{"ta":"TA0007","confidence":.97,"evidence_aliases":["E1"]}]
        actual = calibrate_llm_tactics(raw, **kwargs)
        self.assertEqual(set(actual), {"TA0001","TA0002","TA0003","TA0006","TA0007","TA0010","TA0040","TA0112"})
        self.assertEqual(set(actual["TA0003"]), {"task","service","run-key"})
        self.assertEqual(set(actual["TA0006"]), {"memory","spn"})
        self.assertEqual(actual["TA0112"], ["clear"])
        for ta in ("TA0001","TA0002"):
            self.assertEqual(actual[ta][0], "web-child")
        for pids in actual.values():
            self.assertLessEqual(len(pids), 3)
            self.assertTrue(set(pids).issubset(confirmed))
        partial = calibrate_llm_tactics({"TA0002":["E1"]}, **kwargs)
        self.assertTrue({"TA0112", "TA0003", "TA0006"}.issubset(partial))
        self.assertEqual(calibrate_llm_tactics(raw, **kwargs, verdict="benign"), {})
        self.assertEqual(calibrate_llm_tactics(raw, **(kwargs | {"confirmed_ids": []}), verdict="attack"), {})

    def test_weak_ticket_or_generic_semantics_cannot_create_an_omitted_tactic(self):
        events = {"ticket": _ta_record("ticket", "WinSec:4769", target_path="HTTP/server", extra={"TicketEncryptionType":"0x17"}),
                  "shell": _ta_record("shell", "eCAR:PROCESS:CREATE", command_line="whoami")}
        hits = {"ticket": [CandidateHit("ticket", "universal_rules", "CRED_KERBEROAST_RC4", .62, ("TA0006",))]}
        kwargs = dict(alias_to_pid={"E1":"shell"}, confirmed_ids=list(events), events_by_id=events, rule_hits_by_id=hits)
        for raw in ([], {"TA0002":["E1"]}):
            self.assertEqual(calibrate_llm_tactics(raw, **kwargs), {"TA0002":["shell"]})
        self.assertNotIn("TA0007", build_deterministic_tactics(["shell"], events_by_id=events, rule_hits_by_id={}))

    def test_direct_rule_precedes_llm_and_generic_file_cannot_backfill_stealth(self):
        events = {pid: _ta_record(pid, kind, **fields) for pid, kind, fields in (
            ("end", "Sysmon:5", {}), ("ordinary", "Sysmon:11", {"target_path":r"C:\Temp\memo.txt"}),
            ("read", "eCAR:FILE:READ", {"target_path":"/etc/passwd"}),
            ("strong", "WinSec:1102", {}),
        )}
        raw = {"TA0112":["E1","E2"], "TA0005":[]}
        actual = calibrate_llm_tactics(raw, alias_to_pid={"E1":"end", "E2":"read"},
                                       confirmed_ids=list(events), events_by_id=events, rule_hits_by_id={})
        self.assertEqual(actual, {"TA0112":["strong"]})
