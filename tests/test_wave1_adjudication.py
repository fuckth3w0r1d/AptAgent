from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest.mock import patch

from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.graph import EntityCluster, ScenarioEntityGraph
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.client import LLMResponse, OpenAICompatClient
from submission_agent.llm.cluster_prompts import (
    build_cluster_triage_messages,
    build_event_adjudicator_messages,
)
from submission_agent.pipeline.base import ScenarioRunContext
from submission_agent.pipeline.novelty_cluster import NoveltyClusterAnalyzer
from submission_agent.schema import CandidateHit, NormalizedEvent


def record(physical_id, event_type="eCAR:PROCESS:CREATE", source="ecar", **fields):
    fields.setdefault("host", "endpoint")
    fields.setdefault("timestamp", 1000.0)
    return NormalizedEvent(physical_id, "data/log", 1, source, event_type=event_type, **fields)


def add_cluster(graph, events, *, seed=None):
    cid = f"C{len(graph.clusters) + 1:03d}"
    graph.events.update((event.physical_id, event) for event in events)
    cluster = EntityCluster(
        cid, sorted({e.host for e in events}), events[0].timestamp, events[-1].timestamp, 5,
        event_ids=[e.physical_id for e in events], card_summary=f"[{cid}] sample",
    )
    if seed:
        hit = CandidateHit(seed, "rule", "LOG_SIGNAL", .95, ("TA0002",))
        cluster.seed_ids.append(seed)
        cluster.rule_hits.append(hit)
        cluster.max_rule_score = hit.score
        graph.rule_hits_by_id[seed].append(hit)
    graph.clusters.append(cluster)
    return cluster


def triage(*selected, borderline=()):
    return {"verdict": "attack", "selected_clusters": list(selected),
            "borderline_clusters": list(borderline), "confidence": .91}


def attack(*decisions, **extra):
    return {"verdict": "attack", "cluster_decisions": list(decisions), "tactics": [], **extra}


def decide(cid, mode, *aliases):
    decision = {"cluster_id": cid, "decision": mode}
    if mode == "keep_only_aliases":
        decision["aliases"] = list(aliases)
    return decision


def run_review(graph, replies, *, max_events=200, max_clusters=60, cap=180):
    budget = BudgetTracker(max_budget_cny=3, total_time_limit_seconds=500)
    client = OpenAICompatClient(base_url="http://localhost:9999/v1", api_key="k", budget=budget)
    env = RuntimeEnv("answer", "data", "http://localhost:9999/v1", "k", ["deepseek-v4.1-flash"])
    ctx = ScenarioRunContext(graph.scenario_name, Path("unused"), Path("unused"),
                             PipelineConfig.load(profile="default"), env, budget, client, .25)
    calls = []
    queued = iter(replies)

    def chat(**kwargs):
        calls.append(kwargs["messages"])
        reply = next(queued)
        if reply is None:
            return None
        body = json.dumps(reply) if isinstance(reply, dict) else reply
        return LLMResponse(body, kwargs["model"], kwargs["reasoning_effort"], 100, 20,
                           .001, reply if isinstance(reply, dict) else None)

    with patch.object(client, "chat_completion", side_effect=chat):
        prediction, _, _ = NoveltyClusterAnalyzer()._run_llm_adjudication(
            ctx=ctx, graph=graph, max_clusters=max_clusters, max_events=max_events, ta_limit=3,
            max_physical_ids=cap, min_time_for_llm=25,
        )
    return prediction, calls


class TestReviewSampling(unittest.TestCase):
    def test_default_prompts_bound_evidence_without_losing_aliases_and_rule_tags(self):
        graph = ScenarioEntityGraph("private-name")
        first = add_cluster(graph, [record(f"long-{i}", command_line="argument " * 60,
                                           target_path="segment/" * 24) for i in range(145)], seed="long-0")
        first.related_cluster_ids = ["C002"]
        first.card_summary = "[C001] " + "observed detail\n" * 40 + " related->C002"
        for i in range(50):
            add_cluster(graph, [record(f"other-{i}")])
        triage_messages = build_cluster_triage_messages(scenario_name=graph.scenario_name, graph=graph)
        config = PipelineConfig.load(environ={})
        self.assertEqual(config.harness["max_clusters_in_prompt"], 50)
        self.assertEqual(config.harness["max_events_in_adjudicator"], 140)
        self.assertEqual(config.llm["max_tokens"], 4096)
        cards = triage_messages[-1]["content"].split("<TELEMETRY_DATA>\n")[1].split("\n</TELEMETRY_DATA>")[0].splitlines()
        self.assertEqual(len(cards), 50)
        self.assertLessEqual(max(map(len, cards)), 360)
        self.assertIn("related->C002", cards[0])
        adj_messages, aliases, _ = build_event_adjudicator_messages(
            scenario_name=graph.scenario_name, graph=graph, selected_clusters=[first],
            borderline_clusters=graph.clusters[1:2], triage_summary="",
        )
        rows = [line for line in adj_messages[-1]["content"].splitlines() if line.startswith("  E")]
        self.assertEqual(len(rows), 140)
        self.assertEqual({r.split()[0] for r in rows}, set(aliases))
        self.assertIn("other-0", aliases.values())
        self.assertLessEqual(max(map(len, rows)), 240)
        self.assertIn("[RULE:LOG_SIGNAL]", next(r for r in rows if aliases[r.split()[0]] == "long-0"))
        for messages in (triage_messages, adj_messages):
            self.assertIn("Keep internal reasoning concise and focused; immediately output the "
                          "single compact JSON object without verbose repetition.", messages[0]["content"])

    def test_compact_unequal_clusters_show_every_event_and_anonymize_the_incident(self):
        graph = ScenarioEntityGraph("private-campaign-name")
        for n, size in enumerate((110, 3, 3, 3)):
            add_cluster(graph, [record(f"pr-{n}-{i}") for i in range(size)])
        messages, aliases, _ = build_event_adjudicator_messages(
            scenario_name=graph.scenario_name, graph=graph, selected_clusters=graph.clusters,
            borderline_clusters=[], triage_summary=f"Inspect {graph.scenario_name}.",
        )
        self.assertEqual(len(aliases), 119)
        triage_messages = build_cluster_triage_messages(scenario_name=graph.scenario_name, graph=graph)
        self.assertNotIn(graph.scenario_name, str(messages + triage_messages))

    def test_four_selected_two_borderline_each_show_rule_login_and_late_event(self):
        graph = ScenarioEntityGraph("anonymous")
        for n in range(6):
            events = [record(f"{n}-{i}", timestamp=float(i), user="alice") for i in range(12)]
            events[3].event_type = "WinSec:4624"
            events[3].source_type = "win_security"
            events[3].logon_id = "0xfed"
            events[-1].host = "remote"
            cluster = add_cluster(graph, events, seed=f"{n}-6")
            cluster.login_ids = [f"{n}-3"]
        messages, aliases, membership = build_event_adjudicator_messages(
            scenario_name=graph.scenario_name, graph=graph, selected_clusters=graph.clusters[:4],
            borderline_clusters=graph.clusters[4:], triage_summary="", max_events=18,
        )
        self.assertEqual(set(membership.values()), {c.cluster_id for c in graph.clusters})
        self.assertEqual(set(aliases.values()), {f"{n}-{i}" for n in range(6) for i in (3, 6, 11)})
        self.assertIn("BORDERLINE C006", messages[-1]["content"])


class TestPhysicalDecisions(unittest.TestCase):
    def test_new_and_legacy_empty_approval_never_restores_selected_clusters(self):
        graph = ScenarioEntityGraph("case")
        add_cluster(graph, [record("pr-main")], seed="pr-main")
        for payload in (attack(), {"verdict": "attack", "confirmed_clusters": [], "tactics": []}):
            with self.subTest(payload=payload):
                pred, calls = run_review(graph, [payload])
                self.assertEqual(pred.physical_id_set, [])
                self.assertEqual(pred.metadata["submitted_other_count"], 0)
                self.assertEqual(len(calls), 1)

    def test_accept_reviewed_backfills_only_direct_scoped_lifecycle_matches(self):
        graph = ScenarioEntityGraph("case")
        add_cluster(graph, [
            record("pr-anchor", object_id="oid-11", session_id="session-1", pid="7"),
            record("pr-term", "eCAR:PROCESS:TERMINATE", object_id="oid-11", session_id="session-2"),
            record("pr-login", "eCAR:USER_SESSION:LOGIN", session_id="session-1"),
            record("pr-unseen-hop", "eCAR:USER_SESSION:LOGIN", session_id="session-2"),
            record("pr-pid-reuse", "eCAR:PROCESS:TERMINATE", object_id="oid-22", pid="7"),
            record("pr-other-host", "eCAR:PROCESS:TERMINATE", host="elsewhere", object_id="oid-11"),
            record("pr-same-session-command", object_id="oid-33", session_id="session-1"),
        ], seed="pr-anchor")
        add_cluster(graph, [record("pr-other-cluster", "eCAR:PROCESS:TERMINATE", object_id="oid-11")])
        pred, _ = run_review(graph, [triage("C001"), attack(decide("C001", "accept_reviewed"))],
                             max_events=1)
        self.assertEqual(set(pred.physical_id_set), {"pr-anchor", "pr-term", "pr-login"})
        self.assertEqual(pred.metadata["submitted_shown_count"], 1)
        self.assertEqual(pred.metadata["submitted_exact_backfill_count"], 2)
        self.assertEqual(pred.metadata["submitted_other_count"], 0)

    def test_zeek_connection_uid_is_scoped_and_case_sensitive(self):
        graph = ScenarioEntityGraph("case")
        add_cluster(graph, [
            record("pr-net", "zeek:conn", "zeek_conn", uid="Conn42"),
            record("pr-file", "zeek:files", "zeek_files", uid="Different",
                   extra={"conn_uids": ["Different", "Conn42"]}),
            record("pr-case", "zeek:ssl", "zeek_ssl", uid="conn42"),
            record("pr-sensor", "zeek:ssl", "zeek_ssl", uid="Conn42", host="other-sensor"),
        ], seed="pr-net")
        pred, _ = run_review(graph, [triage("C001"), {"verdict": "attack",
                             "confirmed_clusters": ["C001"], "tactics": []}], max_events=1)
        self.assertEqual(pred.physical_id_set, ["pr-net", "pr-file"])

    def test_excluded_alias_is_binding_even_with_multiple_cluster_memberships(self):
        graph = ScenarioEntityGraph("case")
        shared = record("pr-both", object_id="guid")
        add_cluster(graph, [record("pr-one"), shared])
        add_cluster(graph, [shared, record("pr-two"), record("pr-rejected")])
        _, aliases, _ = build_event_adjudicator_messages(
            scenario_name="case", graph=graph, selected_clusters=graph.clusters,
            borderline_clusters=[], triage_summary="",
        )
        alias = {pid: a for a, pid in aliases.items()}
        pred, _ = run_review(graph, [attack(decide("C001", "accept_reviewed"),
            decide("C002", "keep_only_aliases", alias["pr-both"], alias["pr-two"]),
            exclude_event_aliases=[alias["pr-both"]])])
        self.assertEqual(pred.physical_id_set, ["pr-one", "pr-two"])
        self.assertEqual(pred.metadata["submitted_shown_count"], 2)

    def test_physical_allowlist_and_cap_preserve_independent_tactic_evidence(self):
        graph = ScenarioEntityGraph("case")
        add_cluster(graph, [record(f"pr-{n}", timestamp=50.0*n, pid=str(n)) for n in (1, 2, 3, 4)])
        payload = attack(decide("C001", "keep_only_aliases", "E1", "E2", "E3"),
                         tactics=[{"ta": "TA0002", "confidence": .98,
                                   "evidence_aliases": ["E4", "E2", "E3"]}])
        pred, _ = run_review(graph, [payload], cap=1)
        self.assertNotIn("pr-4", pred.physical_id_set)
        self.assertEqual(len(pred.physical_id_set), 1)
        self.assertEqual(set(pred.ta_physical_ids["TA0002"]), {"pr-4", "pr-2", "pr-3"})
        self.assertEqual(pred.metadata["submitted_shown_count"], 1)
        self.assertEqual(pred.metadata["submitted_other_count"], 0)

    def test_legacy_keep_only_and_borderline_aliases_do_not_confirm_whole_groups(self):
        graph = ScenarioEntityGraph("case")
        for group, count in enumerate((2, 2, 1, 1, 1)):
            add_cluster(graph, [record(f"pr-{group}-{i}") for i in range(count)])
        payload = {"verdict": "attack", "confirmed_clusters": ["C001"],
                   "keep_only_aliases": ["E1"], "include_borderline_aliases": ["E4"],
                   "exclude_event_aliases": [], "tactics": []}
        pred, _ = run_review(graph, [triage("C001", borderline=("C002",)), payload])
        self.assertEqual(set(pred.physical_id_set), {"pr-0-0", "pr-1-1"})

    def test_out_of_scope_or_malformed_reply_gets_one_specific_lean_repair(self):
        graph = ScenarioEntityGraph("case")
        for i in range(5):
            add_cluster(graph, [record(f"pr-{i}")])
        for invalid, reason in (
            ({"verdict": "attack"}, "cluster"),
            (attack(decide("C003", "accept_reviewed")), "C003"),
            (attack(decide("C001", "keep_only_aliases", "E500")), "E500"),
            (attack(decide("C001", "accept_reviewed"), tactics=[
                {"ta": "TA0002", "evidence_aliases": ["pr-0"]}]), "pr-0"),
            (attack(decide("C001", "keep_only_aliases", "E2")), "E2"),
        ):
            with self.subTest(reason=reason):
                pred, calls = run_review(graph, [triage("C001", borderline=("C002",)),
                                                 invalid, attack()])
                self.assertEqual(len(calls), 3)
                self.assertIn(reason.lower(), str(calls[-1]).lower())
                if invalid == {"verdict": "attack"}:
                    self.assertEqual(calls[-1][:-1], calls[1])
                else:
                    self.assertNotIn("<TELEMETRY_DATA>", str(calls[-1]))
                self.assertEqual(pred.physical_id_set, [])

    def test_compact_failed_adjudication_uses_precise_deterministic_events(self):
        graph = ScenarioEntityGraph("case")
        add_cluster(graph, [record("strong"), record("unrelated")], seed="strong")
        add_cluster(graph, [record("weak-cluster")])
        pred, calls = run_review(graph, ["not JSON", {}])
        self.assertEqual(len(calls), 2)
        self.assertEqual(pred.physical_id_set, ["strong"])
        self.assertEqual(pred.metadata["submitted_shown_count"], 1)

    def test_noncompact_triage_failure_reviews_deterministic_top_if_resources_allow(self):
        graph = ScenarioEntityGraph("case")
        for i in range(5):
            add_cluster(graph, [record(f"pr-{i}")], seed="pr-3" if i == 3 else None)
        for failure in ([None], ["bad-json", {}]):
            with self.subTest(failure=failure):
                pred, calls = run_review(graph, [*failure, attack(decide("C004", "accept_reviewed"))])
                self.assertIn("CANDIDATE C004", calls[-1][-1]["content"])
                self.assertEqual(pred.physical_id_set, ["pr-3"])


if __name__ == "__main__":
    unittest.main()
