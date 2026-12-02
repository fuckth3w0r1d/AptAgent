"""Board budgets, wall-clock routing, and disjoint continuation evidence."""

import io
import json
import re
import urllib.error
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import pytest

from submission_agent import runner
from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.graph import ScenarioEntityGraph
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.catalog import estimate_cost_cny
from submission_agent.llm.client import OpenAICompatClient
from submission_agent.llm.cluster_prompts import build_event_review
from submission_agent.pipeline.base import ScenarioRunContext
from submission_agent.pipeline.novelty_cluster import NoveltyClusterAnalyzer
from submission_agent.schema import CandidateHit, ScenarioPrediction
from tests.test_wave1_adjudication import add_cluster, attack, decide, record, triage

DEEPSEEK = "deepseek-v4.1-flash"
GLM = "glm-5.3"
HY = "hy4"
MODELS = [HY, "hy4-flash", "glm-5.3-flash", DEEPSEEK, GLM]


@pytest.mark.parametrize(("count", "override", "total", "opening", "rollover"), [
    (3, None, 3.0, .90, 1.35),
    (4, None, 3.80, .90, 1.80),
    (21, None, 19.95, .90, 1.80),
    (22, None, 20.0, 19 / 22, 1.80),
    (21, "8.40", 8.40, .38, 1.80),
    (21, "0", 0.0, 0.0, 0.0),
])
def test_runner_installs_discovered_budget(tmp_path, monkeypatch, count, override, total, opening, rollover):
    monkeypatch.delenv("AGENT_BUDGET_CNY", raising=False)
    config = PipelineConfig.load(environ={})
    config.detectors.update(use_a_board_prior=False, baseline_workers=1)
    if override is not None:
        monkeypatch.setenv("AGENT_BUDGET_CNY", override)
    source = tmp_path / "source"
    for i in range(count):
        case = source / f"case-{i:02d}"
        (case / "data").mkdir(parents=True)
        (case / "Label_Index.json").write_text("{}", encoding="utf-8")

    contexts = []

    def analyze(self, ctx):
        contexts.append(ctx)
        return ScenarioPrediction()

    monkeypatch.setattr(NoveltyClusterAnalyzer, "analyze", analyze)
    status, _ = runner.run_scenarios(
        data_root=source, answer_root=tmp_path / "answers", config=config, runtime_env=RuntimeEnv("", "", "", "", []),
    )
    assert status == 0 and len(contexts) == count
    first = contexts[0]
    assert first.config.max_budget_cny == first.budget.max_budget_cny == total
    assert first.budget.effective_budget_cny == pytest.approx(total * .95)
    assert first.scenario_budget_cny == pytest.approx(opening)
    assert contexts[-1].scenario_budget_cny == pytest.approx(rollover)
    assert config.max_budget_cny == 3.0  # The same config can be reused for another run.


def test_config_override_provenance_and_opt_out(monkeypatch):
    monkeypatch.delenv("AGENT_BUDGET_CNY", raising=False)
    assert PipelineConfig.load(environ={"AGENT_BUDGET_CNY": "6.25"}).for_scenario_count(3).max_budget_cny == 6.25
    base = replace(PipelineConfig.load(environ={}), max_budget_cny=1.75, per_scenario_budget_cny=.12)
    for cfg in (replace(base, enable_llm=False), replace(base, auto_scale_budget_by_scenarios=False)):
        assert cfg.for_scenario_count(21) == cfg


def test_runner_reservations_protect_each_of_twenty_future_cases():
    budget = BudgetTracker(max_budget_cny=19.95, scenario_count=21)
    budget.record_usage(GLM, 1_850_000, 0)  # 14.80 spent leaves 4.1525, of which 4.00 is protected.
    assert budget.scenario_remaining_cny("current", 1.8, remaining_scenarios=21) == pytest.approx(.1525)
    client = OpenAICompatClient(base_url="http://unused.invalid", api_key="test", budget=budget)
    with patch("urllib.request.urlopen") as wire:
        result = client.chat_completion(model=GLM, messages=[{"role": "user", "content": "x"}],
                                        max_tokens=6144, scenario_name="current", scenario_budget_cny=1.8,
                                        remaining_scenarios=21)
    assert result is None  # Expected low-effort usage fits, the possible timeout charge does not.
    wire.assert_not_called()
    assert budget.snapshot()["reserved_cny"] == 0


def run_incident(graph, replies, *, models=MODELS, global_seconds=3450, remaining=21,
                 scene_seconds=240, allowance=.90, config=None):
    requests = []
    with patch("time.monotonic", return_value=0) as clock:
        budget = BudgetTracker(max_budget_cny=19.95, scenario_count=21, total_time_limit_seconds=global_seconds)
        env = RuntimeEnv("", "", "http://unused.invalid/v1", "fixture", models)
        client = OpenAICompatClient(base_url=env.openai_base_url, api_key="fixture", budget=budget)
        ctx = ScenarioRunContext(
            graph.scenario_name, Path("unused"), Path("unused"), config or PipelineConfig.load(environ={}),
            env, budget, client, allowance, scene_seconds, remaining_scenarios=remaining,
        )

        def respond(request, timeout):
            payload = json.loads(request.data)
            requests.append(payload)
            reply = replies[len(requests) - 1]
            if callable(reply):
                reply = reply(payload, clock)
            if isinstance(reply, Exception):
                raise reply
            content = reply if isinstance(reply, str) else json.dumps(reply)
            return io.BytesIO(json.dumps({
                "choices": [{"message": {"content": content}}],
                "usage": {"prompt_tokens": 1000, "completion_tokens": 300},
            }).encode())

        with patch("urllib.request.urlopen", side_effect=respond):
            result, calls, spent = NoveltyClusterAnalyzer()._run_llm_adjudication(
                ctx=ctx, graph=graph, max_clusters=50, max_events=140, ta_limit=3,
                max_physical_ids=180, min_time_for_llm=25,
            )
        assert len(requests) == len(replies)
        assert calls == budget.scenario_calls(graph.scenario_name)
        assert spent == pytest.approx(budget.spent_cny)
        assert budget.snapshot()["reserved_cny"] == 0
    return result, [(r["model"], r["reasoning_effort"], r["max_tokens"]) for r in requests]


def conflict_graph():
    graph = ScenarioEntityGraph("incident")
    add_cluster(graph, [record("confirmed"), record("anchor")], seed="anchor")
    return graph


def test_routine_triage_then_heterogeneous_review_at_105_seconds():
    graph = conflict_graph()
    for n in range(4):
        add_cluster(graph, [record(f"other-{n}")])
    prediction, route = run_incident(graph, [
        triage("C001"), {"verdict": "benign"}, attack(decide("C001", "accept_reviewed")),
    ], global_seconds=21 * 105)
    assert route == [(DEEPSEEK, "low", 4096), (DEEPSEEK, "low", 6144), (GLM, "low", 8192)]
    assert prediction.physical_id_set == ["confirmed", "anchor"]


@pytest.mark.parametrize(("models", "expected"), [
    ([GLM], [(GLM, "low", 6144), (GLM, "medium", 8192)]),
    (["provider/deepseek-flash"], [("provider/deepseek-flash", "low", 6144),
                                   ("provider/deepseek-flash", "low", 8192)]),
    (["deepseek-v4.1-flash-1017"], [("deepseek-v4.1-flash-1017", "low", 6144),
                                    ("deepseek-v4.1-flash-1017", "low", 8192)]),
])
def test_same_model_review_uses_safe_medium_fallback(models, expected):
    prediction, route = run_incident(conflict_graph(), [
        {"verdict": "benign"}, attack(decide("C001", "accept_reviewed")),
    ], models=models)
    assert route == expected
    assert prediction.physical_id_set == ["confirmed", "anchor"]


def test_rejected_alternate_flagship_falls_back_to_original_at_medium():
    rejected = urllib.error.HTTPError("http://unused.invalid", 404, "model not found", None, io.BytesIO(b"unknown model"))
    prediction, route = run_incident(conflict_graph(), [
        {"verdict": "benign"}, rejected, attack(decide("C001", "accept_reviewed")),
    ], models=[GLM, HY])
    assert route == [(GLM, "low", 6144), (HY, "low", 8192), (GLM, "medium", 8192)]
    assert prediction.physical_id_set == ["confirmed", "anchor"]


def test_first_hy4_routes_to_other_flagship_across_provider_prefixes():
    config = PipelineConfig.load(environ={})
    config.llm["roles"]["adjudicator"]["routine_models"] = [HY, GLM]
    _, route = run_incident(conflict_graph(), [
        {"verdict": "benign"}, attack(decide("C001", "accept_reviewed")),
    ], models=["one/hy4", "two/glm-5.3"], config=config)
    assert route == [("one/hy4", "low", 6144), ("two/glm-5.3", "low", 8192)]


def test_format_repair_preserves_identity_of_flagship_that_judged_the_evidence():
    config = PipelineConfig.load(environ={})
    config.llm["roles"]["adjudicator"]["routine_models"] = [HY, GLM]
    prediction, route = run_incident(conflict_graph(), [
        attack(decide("C001", "keep_only_aliases", "E999")),
        attack(decide("C001", "keep_only_aliases", "E1")), "",
    ], config=config)
    assert route == [(HY, "low", 6144), (DEEPSEEK, "none", 6144), (GLM, "low", 8192)]
    assert prediction.metadata["adj_model"] == HY
    assert prediction.physical_id_set == ["confirmed"]


def test_review_with_tactics_but_no_confirmed_events_preserves_valid_attack():
    tactic = {"ta": "TA0002", "confidence": .95, "evidence_aliases": ["E1"]}
    prediction, route = run_incident(conflict_graph(), [
        attack(decide("C001", "keep_only_aliases", "E1"), tactics=[tactic]),
        attack(tactics=[tactic]),
    ])
    assert route[-1] == (GLM, "low", 8192)
    assert prediction.physical_id_set == ["confirmed"]
    assert prediction.ta_physical_ids == {"TA0002": ["confirmed"]}
    assert prediction.metadata["adj_model"] == DEEPSEEK


def test_incomplete_triage_uses_upgrade_route_for_full_evidence_retry():
    graph = conflict_graph()
    for n in range(4):
        add_cluster(graph, [record(f"other-{n}")])
    _, route = run_incident(graph, ["", triage("C001"), attack(decide("C001", "accept_reviewed"))])
    assert route == [(DEEPSEEK, "low", 4096), (GLM, "low", 6144), (DEEPSEEK, "low", 6144)]


def test_crossing_average_boundary_during_gateway_compatibility_retry():
    def reject_stream(payload, clock):
        clock.return_value = 3
        return urllib.error.HTTPError("http://unused.invalid", 400, "stream rejected", None, io.BytesIO(b"unsupported stream"))

    config = PipelineConfig.load(environ={})
    config.llm["roles"]["adjudicator"]["routine_models"] = [GLM, HY, DEEPSEEK]
    prediction, route = run_incident(conflict_graph(), [reject_stream, {"verdict": "benign"}],
                                     remaining=2, global_seconds=211, config=config)
    assert route == [(GLM, "low", 6144), (DEEPSEEK, "low", 6144)]
    assert prediction.metadata["adjudicator_verdict"] == "benign"


def overflow_graph():
    graph = ScenarioEntityGraph("incident")
    entry = record("entry", pid="1000")
    add_cluster(graph, [entry, record("routine", pid="1001")], seed="entry")
    # Direct rule anchors and recent records fill page one. A later step of the
    # incident sits in the middle of this long companion timeline.
    events = [record(f"companion-{n}", "Sysmon:1", "sysmon", timestamp=1100 + n, host="peer",
                     pid=str(2000 + n), command_line="wevtutil cl Security" if n == 150 else "")
              for n in range(300)]
    companion = add_cluster(graph, [entry, *events])
    for n in (0, 1):
        hit = CandidateHit(f"companion-{n}", "rule", "OBSERVED", .82, ())
        companion.rule_hits.append(hit)
        graph.rule_hits_by_id[hit.physical_id].append(hit)
    companion.max_rule_score = .82
    graph.novel_image_ids.add("companion-150")
    return graph


def event_rows(payload):
    return dict(re.findall(r"^  (E\d+) [^\n]*?\bpid=(\d+)\b", payload["messages"][-1]["content"], re.MULTILINE))


def first_decision(payload, clock):
    rows = event_rows(payload)
    assert len(rows) == 140 and "2150" not in rows.values()
    entry = next(a for a, pid in rows.items() if pid == "1000")
    return attack(decide("C001", "keep_only_aliases", entry), tactics=[
        {"ta": "TA0002", "evidence_aliases": [entry], "confidence": .96},
    ])


def test_continuation_only_reviews_unseen_evidence_and_merges_late_tactic():
    first_rows = {}

    def first(payload, clock):
        first_rows.update(event_rows(payload))
        return first_decision(payload, clock)

    def second(payload, clock):
        rows = event_rows(payload)
        assert len(rows) == 120
        assert not first_rows.keys() & rows.keys()
        assert not set(first_rows.values()).intersection(rows.values())
        context = payload["messages"][-1]["content"].split("<TELEMETRY_DATA>")[0]
        assert "First-page verdict=attack" in context and "C001" in context and "TA0002" in context
        late = next(a for a, pid in rows.items() if pid == "2150")
        return attack(decide("C002", "keep_only_aliases", late), tactics=[
            {"ta": "TA0112", "evidence_aliases": [late], "confidence": .96},
            {"ta": "TA0043", "evidence_aliases": [late], "confidence": .42},
        ])

    prediction, route = run_incident(overflow_graph(), [triage("C001", borderline=["C002"]), first, second],
                                     scene_seconds=90)
    assert route == [(DEEPSEEK, "low", 4096), (DEEPSEEK, "low", 6144), (DEEPSEEK, "low", 6144)]
    assert prediction.physical_id_set == ["entry", "companion-150"]
    assert "entry" in prediction.ta_physical_ids["TA0002"]
    assert prediction.ta_physical_ids["TA0112"] == ["companion-150"]
    assert "TA0043" not in prediction.ta_physical_ids
    assert prediction.metadata["continuation_page_used"] is True
    assert prediction.metadata["submitted_shown_count"] == 2
    assert prediction.metadata["submitted_other_count"] == 0


def test_linked_high_signal_companion_qualifies_when_triage_selected_both_clusters():
    graph = overflow_graph()
    graph.clusters[0].related_cluster_ids = ["C002"]
    prediction, _ = run_incident(graph, [triage("C001", "C002"), first_decision,
                                         attack(decide("C002", "keep_only_aliases", "E141"))])
    assert prediction.metadata["continuation_page_used"] is True
    assert prediction.metadata["submitted_shown_count"] == 2
    assert prediction.metadata["submitted_other_count"] == 0


@pytest.mark.parametrize("failure", ["", {"verdict": "benign"}, attack(), TimeoutError("slow page"),
                                     RuntimeError("reader failed"), attack(decide("C002", "keep_only_aliases", "E1"))])
def test_continuation_failure_or_stale_alias_preserves_entire_first_page(failure):
    prediction, _ = run_incident(overflow_graph(), [triage("C001", borderline=["C002"]), first_decision, failure])
    assert prediction.physical_id_set == ["entry"]
    assert prediction.ta_physical_ids == {"TA0002": ["entry"]}
    assert prediction.metadata["confirmed_clusters"] == ["C001"]
    assert prediction.metadata["adj_model"] == DEEPSEEK
    assert prediction.metadata["continuation_page_used"] is False
    assert prediction.metadata["submitted_other_count"] == 0


@pytest.mark.parametrize(("average", "models", "fast"), [
    (104.99, MODELS, DEEPSEEK), (60, [GLM, HY, "glm-5.3-flash", "hy4-flash"], "glm-5.3-flash"),
    (59, [HY, "hy4-flash"], "hy4-flash"),
])
def test_tight_global_share_suppresses_both_dispute_and_overflow(average, models, fast):
    prediction, route = run_incident(overflow_graph(), [
        triage("C001", borderline=["C002"]), {"verdict": "benign"},
    ], global_seconds=21 * average, models=models)
    assert route == [(fast, "low", 4096), (fast, "low", 6144)]
    assert prediction.metadata["continuation_page_used"] is False


def test_exhausted_time_slice_publishes_deterministic_result_without_a_request():
    prediction, route = run_incident(conflict_graph(), [], global_seconds=21 * 14)
    assert route == [] and prediction.metadata["mode"] == "deterministic_fallback"
    assert prediction.metadata["continuation_page_used"] is False


@pytest.mark.parametrize(("seconds", "allowance"), [(89.9, .90), (240, .19)])
def test_continuation_requires_local_time_and_money(seconds, allowance):
    prediction, _ = run_incident(overflow_graph(), [triage("C001", borderline=["C002"]), first_decision],
                                 scene_seconds=seconds, allowance=allowance)
    assert prediction.physical_id_set == ["entry"]
    assert prediction.metadata["continuation_page_used"] is False


@pytest.mark.parametrize(("count", "signal", "expected"), [
    (147, "rule", 0), (148, "rule", 8), (148, "novel", 8), (180, "weak", 0),
])
def test_continuation_threshold_counts_unique_unseen_high_signal_events(count, signal, expected):
    graph = ScenarioEntityGraph("incident")
    events = [record(str(n)) for n in range(count)]
    group = add_cluster(graph, events)
    for event in events:
        if signal == "novel":
            graph.novel_image_ids.add(event.physical_id)
        else:
            hit = CandidateHit(event.physical_id, "rule", "OBSERVED", .78 if signal == "rule" else .77, ())
            graph.rule_hits_by_id[event.physical_id].append(hit)
    kwargs = dict(scenario_name="incident", graph=graph, selected_clusters=[group],
                  borderline_clusters=[add_cluster(graph, events)], triage_summary="", max_events=140)
    first = build_event_review(**kwargs)
    second = build_event_review(**kwargs, previous_page=first)
    assert len(second.shown_alias_to_id) == expected
    assert not set(first.shown_alias_to_id.values()).intersection(second.shown_alias_to_id.values())


def test_cost_projection_for_21_regular_cases():
    assert 21 * (estimate_cost_cny(DEEPSEEK, 10_000, 3500) + estimate_cost_cny(GLM, 10_000, 3500)) == pytest.approx(4.746)
