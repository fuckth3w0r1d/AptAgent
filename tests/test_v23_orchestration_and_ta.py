from __future__ import annotations

import json
import random
import re
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

from submission_agent.context.assembler import build_ta_specialist_messages, render_evidence_bundle
from submission_agent.env.causal_bridges import apply_smb_ad_and_slow_session_bridges
from submission_agent.env.cluster_builder import _find_injection_ts
from submission_agent.env.graph_builder import ScenarioEntityGraph
from submission_agent.env.models import DisjointSet, EntityCluster, ProcessNode
from submission_agent.env.witness_extractor import cap_physical_ids, classify_process_events
from submission_agent.llm.client import CallOutcome, LLMResponse
from submission_agent.llm.router import StructuredCallResult
from submission_agent.orchestration.nodes.adjudicate import adjudicate_node, retain_attack_episode
from submission_agent.orchestration.nodes.blindspot_audit import blindspot_audit_node
from submission_agent.orchestration.nodes.challenge import challenge_node
from submission_agent.orchestration.nodes.finalize import finalize_node
from submission_agent.orchestration.nodes.investigate import _record_ledger_claims, investigate_node
from submission_agent.orchestration.nodes.ta_attribute import build_ta_candidate_pool, ta_attribute_node
from submission_agent.orchestration.nodes.triage import triage_node
from submission_agent.orchestration.state import InvestigationProposal, InvestigationState, TriageOutcome
from submission_agent.orchestration.workflow import _route_after_triage
from submission_agent.schema import CandidateHit, NormalizedEvent, ScenarioPrediction
from tests.test_v16_features import _make_state


DS = "deepseek-v4.1-flash"
MODELS = [DS, "glm-5.3", "hy4", "glm-5.3-flash", "hy4-flash"]


def reply(data: dict, model: str = DS, *, cost: float = 0.001) -> StructuredCallResult:
    response = LLMResponse(
        content=json.dumps(data), model=model, reasoning_effort="low",
        prompt_tokens=90, completion_tokens=40, cost_cny=cost,
    )
    return StructuredCallResult(ok=True, data=data, model=model, response=response, cost_cny=cost)


class TestLifecycleExclusions(unittest.TestCase):
    def test_confirmed_episode_retains_bounded_lifecycle_after_exclusions(self) -> None:
        graph = ScenarioEntityGraph("lifecycle")

        def record(pid: str, kind: str, source: str) -> str:
            graph.events[pid] = NormalizedEvent(pid, "host.log", len(graph.events) + 1, source,
                                                host="server", event_type=kind, timestamp=1.0)
            return pid

        anchor = record("anchor", "Sysmon:1", "sysmon")
        child = [record(kind, kind, source) for kind, source in (
            ("eCAR:PROCESS:CREATE", "ecar"), ("eCAR:PROCESS:TERMINATE", "ecar"),
            ("WinSec:4689", "win_security"), ("Sysmon:5", "sysmon"),
        )]
        logins = [record("login", "eCAR:USER_SESSION:LOGIN", "ecar")]
        logins.extend(record(f"logon-{i}", "WinSec:4624", "win_security") for i in range(4))
        graph.ecar_logins_by_session[("server", "10")].append(logins[0])
        graph.winsec_4624_by_logon[("server", "0x42")].extend(logins[1:])
        modules = [record("kernelbase.dll", "eCAR:MODULE:LOAD", "ecar"),
                   record("mscoreei.dll", "Sysmon:7", "sysmon")]
        modules.extend(record(f"library-{i}", "Sysmon:7", "sysmon") for i in range(5))
        daemon_stop = record("daemon-stop", "Sysmon:5", "sysmon")
        child_load = record("child-load", "Sysmon:7", "sysmon")
        parent = ProcessNode("parent", "server", image="ServiceHost.exe", create_ids=[anchor],
                             create_ts=1.0, session_id="10", logon_id="0x42",
                             module_events=[graph.events[pid] for pid in modules])
        graph.procs = {
            "parent": parent,
            "child": ProcessNode("child", "server", image="cmd.exe", parent_key="parent",
                                 create_ids=child[:1], term_ids=child[1:], module_events=[graph.events[child_load]]),
            "daemon": ProcessNode("daemon", "server", image=r"C:\Windows\System32\SVCHOST.EXE", term_ids=[daemon_stop]),
        }
        family = {anchor, *child}
        for novel, score, n_logins, n_modules, expected in (
            (False, 0.85, 4, 6, family.union(logins[:4], modules[:6])),
            (True, 0.0, 5, 6, family.union(modules[:6])),
            (True, 0.0, 4, 7, family.union(logins[:4])),
            (False, 0.84, 4, 6, {anchor}),
        ):
            with self.subTest(novel=novel, score=score, logins=n_logins, modules=n_modules):
                parent.has_novel_image = novel
                parent.rule_hits = [CandidateHit(anchor, "test", "ANCHOR", score)] if score else []
                graph.rule_hits_by_id[anchor] = parent.rule_hits
                core = [anchor, *child, daemon_stop, child_load, *logins[:n_logins], *modules[:n_modules]]
                cluster = EntityCluster("C001", ["server"], 0, 1, 3.0, process_keys=list(graph.procs),
                                        login_ids=logins[:n_logins], core_witness_ids=core, event_ids=list(graph.events),
                                        max_rule_score=score, has_novel_image=novel)
                state = _make_state(graph=graph, clusters=[cluster], models=[DS])
                self.assertTrue(retain_attack_episode(state, [cluster], [], set(core) - {anchor}))
                self.assertEqual(set(state.final_confirmed_ids), expected)


class TestV23OrchestrationAndTA(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.graph = ScenarioEntityGraph("synthetic-episode")

    def event(self, physical_id: str, event_type: str = "eCAR:FILE:READ", source: str = "ecar",
              *, host: str = "ws-02", hit: tuple[str, float, str] | None = None, **fields) -> str:
        line = len(self.graph.events) + 1
        ev = NormalizedEvent(
            physical_id=physical_id, filepath="host.log", linenumber=line, source_type=source,
            host=host, timestamp=fields.pop("timestamp", 1000.0 + line), event_type=event_type,
            summary=fields.pop("summary", f"marker-for-{physical_id}"), **fields,
        )
        self.graph.events[physical_id] = ev
        self.graph.store.add_event(ev)
        if hit:
            rule, score, tactic = hit
            self.graph.rule_hits_by_id[physical_id] = [CandidateHit(physical_id, "synthetic", rule, score, (tactic,))]
        return physical_id

    def cluster(self, number: int, core: list[str], *, ambient: tuple[str, ...] = (),
                **fields) -> EntityCluster:
        cid = f"C{number:03d}"
        hits = [hit for pid in core for hit in self.graph.rule_hits_by_id.get(pid, ())]
        return EntityCluster(
            cluster_id=cid, hosts=sorted({self.graph.events[pid].host for pid in core}),
            start_ts=1000, end_ts=1500, score=4,
            event_ids=core + list(ambient), core_witness_ids=list(core), ambient_ids=list(ambient),
            rule_hits=hits, max_rule_score=max((hit.score for hit in hits), default=0.0),
            card_summary=f"[{cid}] card-{cid}", **fields,
        )

    def state(self, *clusters: EntityCluster, budget: float = 1.5) -> InvestigationState:
        self.graph.store.finalize()
        self.graph.total_events = len(self.graph.events)
        state = _make_state(graph=self.graph, clusters=list(clusters), models=MODELS, rem_budget=budget)
        state.ctx.index_path = self.root / "Label_Index.json"
        state.ctx.data_dir = self.root
        return state

    def test_panel_planning_uses_one_snapshot_and_preserves_the_decision_floor(self) -> None:
        state = self.state(budget=0.92)
        self.assertAlmostEqual(state.reserve_scenario_budget(0.12), 0.12)
        with mock.patch.object(InvestigationState, "remaining_budget", side_effect=[0.80]) as snapshot:
            equal = state.compute_panel_slot_budgets(3, reserve_for_later=0.35)
        snapshot.assert_called_once()
        for ceiling in equal:
            self.assertAlmostEqual(ceiling, 0.15)
        estimates = [0.22, 0.16, 0.50, 0.04]
        with mock.patch.object(InvestigationState, "remaining_budget", side_effect=[0.80]) as snapshot:
            ceilings = state.plan_panel_budgets(estimates, reserve_for_later=0.35)
        snapshot.assert_called_once()
        self.assertAlmostEqual(sum(ceilings), 0.45)
        self.assertEqual(ceilings[2], 0)
        for i in (0, 1, 3):
            self.assertGreaterEqual(ceilings[i], estimates[i])
        self.assertAlmostEqual(state.remaining_budget(), 0.80)
        self.assertEqual(state.compute_panel_slot_budgets(2, reserve_for_later=1.0), [0.0, 0.0])

    def test_triage_accepts_one_grounded_vote_and_varies_the_four_card_views(self) -> None:
        clusters = [self.cluster(i, [self.event(f"row-{i}")]) for i in range(1, 45)]
        state = self.state(*clusters)
        views = {}

        def vote(**call):
            model, effort = call["model"], call["effort_override"]
            user = call["messages"][-1]["content"]
            views[model, effort] = (re.findall(r"card-(C\d+)", user), "Additional focus" in user,
                                    call["scenario_budget_remaining_cny"])
            if (model, effort) == (DS, "low"):
                return reply({"verdict": "attack", "confirmed_clusters": ["C041"], "confidence": 0.91}, model)
            return StructuredCallResult(ok=False, error="provider unavailable", model=model)

        with mock.patch.object(state.router, "call_structured", side_effect=vote):
            triage_node(state)
        slots = [(DS, "low"), (DS, "none"), ("hy4-flash", "low"), ("glm-5.3-flash", "low")]
        self.assertEqual(set(views), set(slots))
        original = [c.cluster_id for c in clusters]
        for i, slot in enumerate(slots):
            order, supplemental, _ = views[slot]
            tail = original[35:]
            random.Random(17 + i * 31).shuffle(tail)
            self.assertEqual(order, original[:35] + tail)
            self.assertEqual(supplemental, i in (1, 2))
        self.assertLessEqual(sum(cap for _, _, cap in views.values()), 1.5 - 0.35 + 1e-9)
        self.assertEqual((state.triage.attack_votes, state.triage.total_valid), (1, 1))
        self.assertEqual(state.node_outcomes["triage"], "attack")
        self.assertEqual(state.triage.consensus_clusters, [clusters[40]])

    def test_investigator_expands_proposed_and_companion_clusters_after_first_verdict(self) -> None:
        primary = self.cluster(1, [self.event("primary", command_line="observe_primary_file")])
        companion = self.cluster(2, [self.event("peer", hit=("RELATED", 0.86, "TA0007"))])
        state = self.state(primary, companion)
        state.triage = TriageOutcome(status="attack", attack_votes=3, total_valid=4, consensus_clusters=[primary])
        draft = [{"ta": "TA0007", "confidence": 0.89}]
        turns = []

        def respond(**call):
            turns.append(([m["content"] for m in call["messages"]], set(call["valid_aliases"]),
                          set(state.basket.inspected_cluster_ids), call["scenario_budget_remaining_cny"]))
            data = {"action": "finalize", "verdict": "attack", "confirmed_clusters": ["C001"],
                    "attack_chain_summary": "File access on ws-02"}
            if len(turns) == 1:
                data["draft_tactics"] = draft
            return reply(data, call["model"])

        with mock.patch.object(state.router, "call_structured", side_effect=respond):
            investigate_node(state)
        self.assertEqual(len(turns), 2)
        first, aliases, inspected, first_budget = turns[0]
        self.assertIn("card-C001", first[-1])
        self.assertNotIn("observe_primary_file", first[-1])
        self.assertFalse(aliases or inspected)
        followup, shown, inspected, second_budget = turns[1]
        self.assertIn("observe_primary_file", followup[-1])
        self.assertEqual(inspected, {"C001", "C002"})
        self.assertEqual(shown, {state.basket.pid_to_alias[p] for p in ("primary", "peer")})
        self.assertLessEqual(first_budget, 1.5 - 0.35)
        self.assertLess(second_budget, first_budget)
        self.assertEqual(state.proposal.draft_tactics, draft)
        self.assertEqual(state.proposal.tool_turns, 1)
        self.assertEqual(state.node_outcomes["investigate"], "attack")

    def test_unrelated_causal_citation_cannot_keep_a_host_after_adjudication(self) -> None:
        anchor = self.cluster(1, [self.event("anchor", hit=("ANCHOR", 0.93, "TA0002"))])
        peer = self.cluster(2, [self.event("local-read", host="files-02", target_path="/etc/passwd")])
        state = self.state(anchor, peer)
        alias = state.basket.register_event("local-read")

        def vote(**call):
            data = {"verdict": "attack", "confirmed_clusters": ["C001", "C002"]}
            if call["role"] == "investigator":
                data.update(action="finalize", causal_links=[{
                    "src_host": "ws-02", "dst_host": "files-02", "type": "ssh",
                    "indicator": "ws-02 -> files-02", "evidence_alias": alias,
                }])
            return reply(data, call["model"])

        with mock.patch.object(state.router, "call_structured", side_effect=vote):
            investigate_node(state)
            with self.assertLogs("aptagent.orchestration.adjudicate", level="INFO") as logs:
                adjudicate_node(state)
        self.assertEqual(state.final_confirmed_ids, ["anchor"])
        self.assertEqual(state.ledger.causal_links, [])
        self.assertEqual(state.cohesion_pruned_hosts, ["files-02"])
        self.assertIn("final_clusters=['C001']", logs.output[-1])
        self.assertIn("cohesion_pruned_hosts=['files-02']", logs.output[-1])

    def test_grounded_causal_citations_preserve_a_weak_peer(self) -> None:
        candidates = [self.event("anchor", hit=("ANCHOR", 0.93, "TA0002")),
                      self.event("peer", host="files-02")]
        graph = self.graph
        graph.sensor_hosts.add("observer")
        graph.host_aliases["legacy-name"] = "ws-02"
        graph.ip_to_host.update({"10.0.0.2": "ws-02", "10.0.0.8": "previous-owner"})
        graph._multi_host_ips.add("10.0.0.8")
        graph.ip_host_observations["10.0.0.8"] = [(1.0, "previous-owner", 2), (20000.0, "files-02", 2)]
        graph._ip_obs_ts["10.0.0.8"] = [1.0, 20000.0]
        # A lateral flow outside the candidate window cannot independently keep the peer.
        def witness(pid: str, event_type: str, source: str, **fields) -> str:
            return self.event(pid, event_type, source, timestamp=20000.0, **fields)

        conn = witness("conn", "zeek:conn", "zeek_conn", host="observer", uid="Cflow",
                       src_ip="10.0.0.2", dst_ip="10.0.0.8", dst_port="445")
        graph._index_zeek_event(graph.events[conn])
        citations = [
            conn,
            witness("rpc", "zeek:dce_rpc", "zeek_dce_rpc", host="observer", uid="Cflow",
                    extra={"operation": "DRSGetNCChanges"}),
            witness("rdp", "Sysmon:3", "sysmon", dst_ip="10.0.0.8", dst_port="3389"),
            witness("nonstandard-port", "Sysmon:3", "sysmon", dst_ip="10.0.0.8", dst_port="8443"),
            witness("logon", "WinSec:4624", "win_security", host="files-02", src_ip="10.0.0.2"),
            witness("credentials", "WinSec:4648", "win_security", extra={"TargetServerName": "FILES-02.corp"}),
            witness("remote-address", "sshd", "syslog", extra={"remote_ip": "::ffff:10.0.0.8"}),
            witness("remote-name", "WinWMI:5858", "win_xml", extra={"RemoteHost": "FILES-02.corp"}),
            witness("command", "WinPS:4104", "win_xml", command_line="Enter-PSSession -ComputerName FILES-02.corp"),
            witness("unc-path", "Sysmon:11", "sysmon", target_path=r"\\FILES-02\share\report.txt"),
            witness("url", "web", "structured_json", url="https://files-02:5986/wsman"),
            witness("domain", "Sysmon:22", "sysmon", domain="files-02.corp"),
            witness("summary-ip", "sshd", "syslog", summary="connected to 10.0.0.8:22"),
        ]
        self.assertEqual(graph.host_cohesion_filter(candidates), (["anchor"], {"files-02"}))
        for pid in citations:
            with self.subTest(citation=pid):
                state = self.state()
                alias = state.basket.register_event(pid)
                _record_ledger_claims(state, {"causal_links": [{
                    "src_host": "10.0.0.8", "dst_host": "LEGACY-NAME.corp", "evidence_alias": alias,
                }]})
                self.assertEqual([(lk.src_host, lk.dst_host, lk.evidence_alias) for lk in state.ledger.causal_links],
                                 [("files-02", "ws-02", alias)])
                self.assertEqual(
                    graph.host_cohesion_filter(candidates, extra_causal_host_pairs=state.ledger.linked_host_pairs()),
                    (candidates, set()),
                )

    def test_hydrated_logon_preserves_an_ip_named_endpoint(self) -> None:
        filepath = "ws-02/windows_event_security.xml"
        log = self.root / filepath
        log.parent.mkdir()
        log.write_text(
            '<Event><System><EventID>4624</EventID><Computer>ws-02</Computer></System>'
            '<EventData><Data Name="IpAddress">::ffff:10.0.0.8</Data></EventData></Event>',
            encoding="utf-8",
        )
        self.graph.ip_to_host["10.0.0.8"] = "10.0.0.8"
        self.graph.store.add_event(NormalizedEvent("logon", filepath, 1, "win_security"))
        state = self.state()
        self.graph.store.index_path = state.ctx.index_path
        self.graph.store.data_dir = self.root
        state.ctx.index_path.write_text(json.dumps({"logon": {"filepath": filepath, "linenumber": 1}}))
        alias = state.basket.register_event("logon")
        _record_ledger_claims(state, {"causal_links": [{
            "src_host": "ws-02", "dst_host": "10.0.0.8", "evidence_alias": alias,
        }]})
        self.assertEqual(self.graph.events["logon"].src_ip, "10.0.0.8")
        self.assertEqual(state.ledger.linked_host_pairs(), {("ws-02", "10.0.0.8"), ("10.0.0.8", "ws-02")})

    def test_causal_citations_reject_ambiguous_endpoints_and_partial_mentions(self) -> None:
        self.graph.sensor_hosts.add("observer")
        self.graph.ip_to_host.update({"10.0.0.8": "files-02", "10.0.0.9": "observer"})
        partial = self.event("partial", command_line="files-020 files-02-backup 10.0.0.80",
                             extra={"note": "files-02"})
        third = self.event("third", host="inventory", summary="ws-02 and files-02")
        valid = self.event("valid", command_line="contact files-02, db, observer and 10.0.0.10")
        for src, dst, pid in (
            ("ws-02", "files-02", partial), ("ws-02", "files-02", third),
            ("ws-02", "files-02", "missing-event"), ("ws-02", "10.0.0.9", valid),
            ("ws-02", "10.0.0.10", valid), ("ws-02", "WS-02.corp", valid),
            ("", "files-02", valid), ("ws-02", "db", valid),
        ):
            with self.subTest(src=src, dst=dst, pid=pid):
                state = self.state()
                alias = state.basket.register_event(pid)
                _record_ledger_claims(state, {"causal_links": [{
                    "src_host": src, "dst_host": dst, "evidence_alias": alias,
                }]})
                self.assertFalse(state.ledger.causal_links)

    def test_blindspot_failure_or_ungrounded_verdict_preserves_checkpoint(self) -> None:
        cluster = self.cluster(1, [self.event("anchor")])
        checkpoint = ScenarioPrediction({"TA0007": ["anchor"]}, ["anchor"])
        for result, status in (
            (TimeoutError("deadline"), "timed_out"),
            (OSError("upstream unavailable"), "provider_failed"),
            (reply({"action": "finalize", "verdict": "attack", "confirmed_clusters": ["C999"]}), "unsupported"),
            (reply({"action": "finalize", "verdict": "benign"}), "unsupported"),
        ):
            with self.subTest(status=status, result=type(result).__name__):
                state = self.state(cluster)
                state.checkpoint_prediction = checkpoint
                with mock.patch.object(state.router, "call_structured", side_effect=[result]):
                    blindspot_audit_node(state)
                finalize_node(state)
                self.assertEqual(state.node_outcomes["blindspot_audit"], status)
                self.assertEqual(state.final_prediction.to_submission_dict(), checkpoint.to_submission_dict())
                self.assertEqual(state.final_prediction.metadata["node_outcomes"]["blindspot_audit"], status)

    def test_reviewed_benign_audit_can_clear_an_attack_checkpoint(self) -> None:
        cluster = self.cluster(1, [self.event("anchor")])
        state = self.state(cluster)
        state.checkpoint_prediction = ScenarioPrediction({"TA0007": ["anchor"]}, ["anchor"])

        def audit(**call):
            if "C001" not in state.basket.inspected_cluster_ids:
                return reply({"action": "query", "calls": [{"tool": "inspect_cluster", "args": {"cluster_id": "C001"}}]})
            alias = state.basket.pid_to_alias["anchor"]
            return reply({"action": "finalize", "verdict": "benign", "exclude_event_aliases": [alias],
                          "attack_summary": "Review identified the checkpoint record as scheduled activity."})

        with mock.patch.object(state.router, "call_structured", side_effect=audit) as provider:
            blindspot_audit_node(state)
        self.assertEqual(provider.call_count, 2)
        self.assertEqual(state.node_outcomes["blindspot_audit"], "verified_benign")
        finalize_node(state)
        self.assertEqual(state.final_prediction.to_submission_dict(), {"physical_id_set": [], "ta_physical_ids": {}})

    def test_total_adjudicator_failure_competes_with_verified_investigation(self) -> None:
        cluster = self.cluster(1, [self.event("proposal")])
        self.event("checkpoint")
        for from_triage, expected in ((False, "proposal"), (True, "checkpoint")):
            with self.subTest(from_triage=from_triage):
                state = self.state(cluster)
                state.checkpoint_prediction = ScenarioPrediction({}, ["checkpoint"])
                state.proposal = InvestigationProposal(verdict="attack", confirmed_clusters=[cluster],
                                                       from_triage_fallback=from_triage)
                with mock.patch.object(state.router, "call_structured",
                                       return_value=StructuredCallResult(ok=False, error="upstream unavailable")) as provider:
                    adjudicate_node(state)
                self.assertEqual(provider.call_count, 3)
                self.assertEqual(state.node_outcomes["adjudicate"], "provider_failed")
                finalize_node(state)
                self.assertEqual(state.final_prediction.physical_id_set, [expected])

    def test_challenge_skips_repeat_only_and_preserves_decision_budget_when_disputed(self) -> None:
        cluster = self.cluster(1, [self.event("anchor", hit=("ANCHOR", 0.93, "TA0002"))], repeat_count=12)
        for budget, dissent, expected in ((1.0, 0, False), (0.54, 1, False), (0.55, 1, True)):
            with self.subTest(budget=budget, dissent=dissent):
                state = self.state(cluster, budget=budget)
                state.proposal = InvestigationProposal(verdict="attack", confirmed_clusters=[cluster])
                state.triage.benign_votes = dissent

                def use_allowance(**call):
                    return reply({"verdict": "uphold", "risk_level": "low"}, call["model"],
                                 cost=call["scenario_budget_remaining_cny"])

                with mock.patch.object(state.router, "call_structured", side_effect=use_allowance) as provider:
                    challenge_node(state)
                self.assertEqual(provider.call_count, int(expected))
                self.assertEqual(state.challenge.ran, expected)
                self.assertGreaterEqual(state.remaining_budget() + 1e-9, 0.35)

    def test_challenge_exclusions_need_grounding_and_adjudicator_agreement(self) -> None:
        root = self.cluster(1, [
            self.event("anchor", hit=("ANCHOR", 0.91, "TA0002")),
            self.event("noise"), self.event("challenge-only"), self.event("judge-only"),
            self.event("start", "Sysmon:1", "sysmon"), self.event("stop", "Sysmon:5", "sysmon"),
        ], has_novel_image=True, process_keys=["p1"])
        weak = self.cluster(2, [self.event("weak")])
        strong = self.cluster(3, [self.event("strong", hit=("OTHER_RULE", 0.87, "TA0007"))])
        self.event("outside")
        self.graph.procs["p1"] = ProcessNode(key="p1", host="ws-02", has_novel_image=True,
                                             create_ids=["start"], term_ids=["stop"])
        state = self.state(root, weak, strong)
        state.basket.register_event("outside")
        state.proposal = InvestigationProposal(verdict="attack", confirmed_clusters=[root, weak, strong])
        state.triage.benign_votes = 1
        judge_prompts = []

        def vote(**call):
            aliases = state.basket.pid_to_alias
            if call["role"] == "challenge":
                return reply({
                    "verdict": "prune", "risk_level": "high", "suspect_benign_clusters": ["C002", "C003", "C999"],
                    "exclude_event_aliases": [aliases[p] for p in ("noise", "challenge-only", "anchor", "stop", "outside")],
                }, call["model"])
            judge_prompts.append(call["messages"][-1]["content"])
            all_three = call["model"] != "hy4"
            excluded = ["noise", "judge-only", "anchor", "stop", "outside"] if call["model"] == DS else []
            return reply({
                "verdict": "attack", "confirmed_clusters": ["C001", "C002", "C003"] if all_three else ["C001"],
                "exclude_event_aliases": [aliases[p] for p in excluded],
            }, call["model"])

        with mock.patch.object(state.router, "call_structured", side_effect=vote):
            challenge_node(state)
            adjudicate_node(state)
        self.assertEqual(state.challenge.exclude_pids, {"noise", "challenge-only", "anchor", "stop"})
        self.assertEqual(set(state.challenge.suspect_benign_clusters), {"C002", "C003"})
        self.assertTrue(state.challenge.conflict)
        self.assertEqual(len(judge_prompts), 3)
        self.assertTrue(all("prune" in text and "C002" in text for text in judge_prompts))
        self.assertEqual({c.cluster_id for c in state.final_clusters}, {"C001", "C003"})
        self.assertEqual(set(state.final_confirmed_ids), {"anchor", "start", "stop", "strong", "challenge-only", "judge-only"})
        self.assertTrue({"weak", "noise"} <= state.excluded_pids)
        self.assertNotIn("outside", state.excluded_pids)

    def test_adjudicator_tiebreak_requires_split_verdict_or_disjoint_attack_selections(self) -> None:
        clusters = [self.cluster(i, [self.event(f"p{i}")]) for i in (1, 2, 3)]
        for name, choices, expected in (
            ("shared-primary", [["C001", "C002"], ["C001", "C003"], ["C001"]], False),
            ("split-verdict", [["C001"], ["C001"], []], True),
            ("disjoint", [["C001"], ["C002"], ["C003"]], True),
        ):
            with self.subTest(case=name):
                state = self.state(*clusters)
                state.proposal = InvestigationProposal(verdict="attack", confirmed_clusters=clusters)
                model_choices = dict(zip([DS, "glm-5.3", "hy4"], choices, strict=True))
                roles = []

                def vote(**call):
                    roles.append(call["log_role"])
                    ids = ["C001"] if call["log_role"] == "adjudicator_tiebreak" else model_choices[call["model"]]
                    return reply({"verdict": "attack" if ids else "benign", "confirmed_clusters": ids}, call["model"])

                with mock.patch.object(state.router, "call_structured", side_effect=vote):
                    adjudicate_node(state)
                self.assertEqual(roles.count("adjudicator"), 3)
                self.assertEqual(roles.count("adjudicator_tiebreak"), int(expected))
                self.assertEqual(state.adjudicate_meta["adjudicator_tiebreak"], expected)

    def test_benign_panel_must_address_each_checkpoint_cluster(self) -> None:
        first = self.cluster(1, [self.event("one", hit=("FIRST_RULE", 0.94, "TA0002"))])
        second = self.cluster(2, [self.event("two", hit=("SECOND_RULE", 0.90, "TA0007"))])
        for reviewed, expected_ids in (([], ["one", "two"]), (["one"], ["one", "two"]), (["one", "two"], [])):
            with self.subTest(reviewed=reviewed):
                state = self.state(first, second)
                state.deterministic_clusters = [first, second]
                state.checkpoint_prediction = ScenarioPrediction({}, ["one", "two"])
                state.proposal = InvestigationProposal(verdict="benign", attack_summary="Routine scheduled activity")

                def benign_vote(**call):
                    aliases = [state.basket.pid_to_alias[pid] for pid in reviewed]
                    return reply({"verdict": "benign", "exclude_event_aliases": aliases}, call["model"])

                with mock.patch.object(state.router, "call_structured", side_effect=benign_vote):
                    adjudicate_node(state)
                self.assertEqual(state.final_prediction.physical_id_set, expected_ids)
                status = "unsupported" if expected_ids else "verified_benign"
                self.assertEqual(state.node_outcomes["adjudicate"], status)

    def test_ta_uses_uncapped_indexed_episode_witnesses_and_balanced_dual_views(self) -> None:
        execution = [
            self.event(f"exec-{i}", "Sysmon:1", "sysmon", command_line=f"run_task_{i}",
                       hit=("EXECUTION", 0.93, "TA0002"))
            for i in range(4)
        ]
        sole = self.event("sole", "WinSec:1102", "win_security", hit=("CLEAR_LOG", 0.91, "TA0112"))
        cluster = self.cluster(1, execution + [sole, self.event("excluded"), self.event("not-indexed")],
                               ambient=(self.event("ambient"),))
        self.event("standalone")
        self.event("unrelated")
        state = self.state(cluster)
        state.ctx.index_path.write_text(json.dumps({
            pid: {"filepath": ev.filepath, "linenumber": ev.linenumber}
            for pid, ev in self.graph.events.items() if pid != "not-indexed"
        }), encoding="utf-8")
        aliases = {pid: state.basket.register_event(pid) for pid in self.graph.events}
        state.max_physical_ids = 1
        state.proposal = InvestigationProposal(
            verdict="attack", confirmed_clusters=[cluster], extra_pids=[execution[0], "standalone"],
            excluded_pids={"excluded"}, draft_tactics=[{"ta": "TA0112", "evidence_aliases": [aliases[sole]]}],
        )
        votes = []
        invalid = ["excluded", "ambient", "unrelated", "not-indexed"]

        def vote(**call):
            model = call["model"]
            if call["role"] == "adjudicator":
                return reply({"verdict": "attack", "confirmed_clusters": ["C001"]}, model)
            user = call["messages"][-1]["content"]
            votes.append((model, "Draft tactics from investigation" in user, call["effort_override"],
                          set(call["valid_aliases"]), call["scenario_budget_remaining_cny"]))
            return reply({"tactics": [
                {"ta": "TA0112", "confidence": 0.98, "evidence_aliases": [aliases[p] for p in [sole, *invalid]]},
                {"ta": "TA0002", "confidence": 0.96, "evidence_aliases": [aliases[p] for p in execution + execution]},
            ]}, model)

        with mock.patch.object(state.router, "call_structured", side_effect=vote):
            adjudicate_node(state)
            self.assertEqual(state.final_confirmed_ids, [execution[0]])
            self.assertIn("standalone", state.expanded_extra)
            self.assertIn("excluded", state.excluded_pids)
            pool = set(build_ta_candidate_pool(state))
            self.assertEqual(pool, {*execution, sole, "standalone"})
            panel_budget = state.remaining_budget()
            ta_attribute_node(state)
            finalize_node(state)
        self.assertEqual(Counter((model, draft) for model, draft, _, _, _ in votes),
                         Counter([(DS, True), ("glm-5.3", False), ("hy4", True), (DS, False), (DS, True)]))
        self.assertLessEqual(sum(cap for _, _, _, _, cap in votes), panel_budget + 1e-9)
        for _, _, effort, allowed, _ in votes:
            self.assertEqual(effort, "low")
            self.assertEqual(allowed, {aliases[p] for p in pool})
        pred = state.final_prediction
        self.assertEqual(pred.physical_id_set, [execution[0]])
        self.assertEqual(pred.ta_physical_ids["TA0112"], [sole])
        self.assertEqual(len(pred.ta_physical_ids["TA0002"]), 3)
        for evidence in pred.ta_physical_ids.values():
            self.assertTrue(set(evidence) <= pool)
            self.assertEqual(len(evidence), len(set(evidence)))
            self.assertLessEqual(len(evidence), 3)

    def test_verified_benign_clears_stale_tactic_evidence(self) -> None:
        cluster = self.cluster(1, [self.event("known")])
        state = self.state(cluster)
        state.final_clusters = [cluster]
        state.final_confirmed_ids = ["known"]
        state.final_prediction = ScenarioPrediction({"TA0002": ["known"]}, [])
        state.ta_map = {"TA0002": ["known"]}
        state.node_outcomes["adjudicate"] = "verified_benign"
        with mock.patch.object(state.router, "call_structured") as provider:
            ta_attribute_node(state)
            finalize_node(state)
        provider.assert_not_called()
        self.assertEqual(state.ta_map, {})
        self.assertEqual(state.node_outcomes["ta_attribute"], "verified_benign")
        self.assertEqual(state.final_prediction.to_submission_dict(), {"physical_id_set": [], "ta_physical_ids": {}})

    def test_adjudicator_bundle_shares_one_row_limit_between_clusters_and_extras(self) -> None:
        main = self.cluster(1, [self.event(f"long-{i}", command_line="x" * 1200) for i in range(145)])
        small = self.cluster(2, [self.event("single")])
        extras = [self.event(f"extra-{i}") for i in range(12)]
        state = self.state(main, small)
        shown = set()
        rendered = render_evidence_bundle(
            graph=self.graph, basket=state.basket, confirmed_clusters=[main, small], extra_pids=extras,
            excluded_pids={"long-0"}, pid_to_clusters=state.toolbox.pid_to_clusters, max_events=140,
            shown_aliases=shown,
        )
        rows = [line for line in rendered.splitlines() if re.match(r"^E\d+\b", line)]
        self.assertEqual(len(rows), 140)
        self.assertTrue(all(len(row) <= 360 for row in rows))
        self.assertEqual({row.split(" ", 1)[0] for row in rows}, shown)
        shown_ids = {state.basket.resolve_alias(alias) for alias in shown}
        self.assertIn("single", shown_ids)
        self.assertTrue(shown_ids.intersection(extras))
        self.assertNotIn("long-0", shown_ids)
        self.assertNotRegex(rendered, r"(?m)^\s*P\d+\b")

    def test_phase5_failed_adjudication_keeps_stronger_checkpoint(self) -> None:
        weak = self.cluster(1, [self.event("proposal", hit=("WEAK", 0.50, "TA0007"))])
        strong = self.cluster(2, [self.event("anchor", hit=("STRONG", 0.85, "TA0002"))])
        seeded = self.cluster(3, [self.event("seed")], seed_ids=["seed"], has_novel_image=True)
        lower_score = self.cluster(4, [self.event("lower-score", hit=("RULE", 0.79, "TA0002"))])
        other = self.cluster(5, [self.event("other", hit=("OTHER", 0.96, "TA0002"))])
        for checkpoint_cluster, proposal, deterministic in (
            (strong, weak, [strong]), (strong, other, []), (seeded, other, [seeded]), (lower_score, weak, []),
        ):
            with self.subTest(checkpoint=checkpoint_cluster.cluster_id, proposal=proposal.cluster_id):
                state = self.state(checkpoint_cluster, proposal)
                pid = checkpoint_cluster.event_ids[0]
                checkpoint = ScenarioPrediction({"TA0002": [pid]}, [pid])
                state.checkpoint_prediction = checkpoint
                state.deterministic_clusters = deterministic
                state.proposal = InvestigationProposal(verdict="attack", confirmed_clusters=[proposal])
                with mock.patch.object(state.router, "call_structured", side_effect=OSError("provider down")):
                    adjudicate_node(state)
                finalize_node(state)
                self.assertEqual(state.final_prediction.to_submission_dict(), checkpoint.to_submission_dict())
                self.assertEqual(state.adjudicate_meta["adjudicator"], "keep_checkpoint")
                self.assertEqual(state.node_outcomes["adjudicate"], "provider_failed")

    def test_phase5_finalize_recovers_deterministic_tactics_after_failed_ta(self) -> None:
        cluster = self.cluster(1, [self.event("execution", "Sysmon:1", "sysmon",
                                             hit=("EXECUTION", 0.93, "TA0002"))])
        state = self.state(cluster)
        state.final_clusters = [cluster]
        state.final_confirmed_ids = ["execution"]
        state.ta_meta = {"ta_source": "panel_0of3", "ta_panel_admitted": 3}
        state.node_outcomes["ta_attribute"] = "provider_failed"
        finalize_node(state)
        self.assertEqual(state.final_prediction.ta_physical_ids.get("TA0002"), ["execution"])
        self.assertEqual(state.final_prediction.physical_id_set, ["execution"])
        self.assertEqual(state.final_prediction.metadata["ta_source"], "deterministic_fallback")
        self.assertEqual(state.final_prediction.metadata["node_outcomes"]["ta_attribute"], "provider_failed")

    def test_phase5_checkpoint_tactic_recovery_uses_its_own_submitted_evidence(self) -> None:
        checkpoint = self.cluster(1, [self.event("checkpoint", hit=("EXECUTION", 0.94, "TA0002"))])
        proposal = self.cluster(2, [self.event("proposal", hit=("DISCOVERY", 0.74, "TA0007"))])
        state = self.state(checkpoint, proposal)
        state.checkpoint_prediction = ScenarioPrediction({}, ["checkpoint"])
        state.proposal = InvestigationProposal(verdict="attack", confirmed_clusters=[proposal])
        finalize_node(state)
        self.assertEqual(state.final_prediction.to_submission_dict(), {
            "physical_id_set": ["checkpoint"], "ta_physical_ids": {"TA0002": ["checkpoint"]},
        })

    def test_phase5_blindspot_requires_coverage_of_submitted_ids(self) -> None:
        cluster = self.cluster(1, [self.event("anchor", hit=("ANCHOR", 0.93, "TA0002")),
                                   self.event("routine")], seed_ids=["anchor"])
        self.event("standalone")
        for submitted, reviewed in ((["anchor"], ["routine"]), (["anchor", "standalone"], ["anchor"])):
            with self.subTest(submitted=submitted, reviewed=reviewed):
                state = self.state(cluster)
                state.deterministic_clusters = [cluster]
                state.checkpoint_prediction = ScenarioPrediction({"TA0002": ["anchor"]}, submitted)

                def audit(**call):
                    if cluster.cluster_id not in state.basket.inspected_cluster_ids:
                        return reply({"action": "query", "calls": [
                            {"tool": "inspect_cluster", "args": {"cluster_id": cluster.cluster_id}},
                        ]})
                    aliases = [state.basket.pid_to_alias[pid] for pid in reviewed]
                    self.assertTrue(set(aliases) <= call["valid_aliases"])
                    return reply({"action": "finalize", "verdict": "benign", "exclude_event_aliases": aliases})

                with mock.patch.object(state.router, "call_structured", side_effect=audit):
                    blindspot_audit_node(state)
                finalize_node(state)
                self.assertEqual(state.final_prediction.physical_id_set, submitted)
                self.assertEqual(state.node_outcomes["blindspot_audit"], "unsupported")

    def test_phase5_small_budget_funds_affordable_triage_and_investigation(self) -> None:
        cluster = self.cluster(1, [self.event("lead")])
        for estimate in (0.04, 0.30):
            with self.subTest(cheapest_slot=estimate):
                state = self.state(cluster, budget=0.30)
                triage_caps = []

                def vote(**call):
                    if call["role"] == "triage":
                        triage_caps.append(call["scenario_budget_remaining_cny"])
                    return reply({"verdict": "attack", "confirmed_clusters": ["C001"]}, call["model"])

                with mock.patch.object(state.router, "call_structured", side_effect=vote):
                    with mock.patch.object(state.router, "estimate_call_cost", return_value=estimate):
                        triage_node(state)
                    self.assertGreaterEqual(len(triage_caps), 1)
                    self.assertTrue(all(cap + 1e-12 >= estimate for cap in triage_caps))
                    self.assertLessEqual(sum(triage_caps), 0.30 + 1e-12)
                    self.assertEqual(_route_after_triage(state), "investigate")
                    investigate_node(state)
                self.assertEqual(state.node_outcomes["investigate"], "attack")
                self.assertFalse(state.proposal.from_triage_fallback)

    def test_phase5_funded_investigation_survives_an_unavailable_triage_panel(self) -> None:
        cluster = self.cluster(1, [self.event("lead")])
        state = self.state(cluster, budget=0.30)
        state.router.available_models = ["glm-5.3"]
        triage_node(state)
        self.assertEqual(state.triage.total_valid, 0)
        self.assertEqual(_route_after_triage(state), "investigate")
        with mock.patch.object(state.router, "call_structured", return_value=reply({"verdict": "benign"})):
            investigate_node(state)
        self.assertEqual(state.node_outcomes["investigate"], "verified_benign")
        state.rem_budget = 0
        self.assertEqual(_route_after_triage(state), "finalize")

    def test_phase5_investigator_can_start_on_or_retry_with_a_strong_model(self) -> None:
        cluster = self.cluster(1, [self.event("lead")])
        for available, expected in (
            (["glm-5.3-flash", "glm-5.3"], ["glm-5.3"]),
            (["hy4-flash", "hy4"], ["hy4"]),
            ([DS, "hy4-flash", "glm-5.3"], [DS, "glm-5.3"]),
        ):
            with self.subTest(models=available):
                state = self.state(cluster)
                state.router.available_models = available
                calls = []

                def provider(*, model, **kwargs):
                    calls.append(model)
                    if model == DS:
                        return CallOutcome(response=None, error="provider unavailable")
                    data = {"action": "finalize", "verdict": "benign"}
                    response = reply(data, model).response
                    response.raw_json = data
                    return CallOutcome(response=response, charged_cny=response.cost_cny)

                with mock.patch.object(state.router.client, "chat_completion_outcome", side_effect=provider):
                    investigate_node(state)
                self.assertEqual(calls, expected)
                self.assertEqual(state.proposal.verdict, "benign")

    def test_phase5_strong_ta_slot_uses_only_available_strong_alternatives(self) -> None:
        cluster = self.cluster(1, [self.event("execution", hit=("EXECUTION", 0.93, "TA0002"))])
        for available, failing_model, expected in (
            ([DS, "glm-5.3-flash", "hy4"], "", ["hy4"]),
            ([DS, "glm-5.3-flash"], "", [DS]),
            (["glm-5.3-flash"], "", []),
            ([DS, "glm-5.3-flash"], DS, [DS]),
            (["glm-5.3", "hy4", "glm-5.3-flash", "hy4-flash"], "glm-5.3", ["glm-5.3", "hy4"]),
        ):
            with self.subTest(models=available, failing_model=failing_model):
                state = self.state(cluster)
                state.router.available_models = available
                state.final_clusters, state.final_confirmed_ids = [cluster], ["execution"]
                alias = state.basket.register_event("execution")
                state.proposal = InvestigationProposal(draft_tactics=[{"ta": "TA0002", "evidence_aliases": [alias]}])
                hidden_view_models = []

                def record(**call):
                    if call["role"] == "ta_specialist" and "Draft tactics from investigation" not in call["messages"][-1]["content"]:
                        hidden_view_models.append(call["model"])
                        if call["model"] == failing_model:
                            return CallOutcome(response=None, error="provider unavailable")
                    data = {"tactics": [{"ta": "TA0002", "confidence": 0.95, "evidence_aliases": [alias]}]}
                    response = reply(data, call["model"]).response
                    response.raw_json = data
                    return CallOutcome(response=response, charged_cny=response.cost_cny)

                with mock.patch.object(state.ctx.budget, "execution_tier", return_value=2), \
                     mock.patch.object(state.router.client, "chat_completion_outcome", side_effect=record):
                    ta_attribute_node(state)
                self.assertEqual(hidden_view_models, expected)

    def test_phase5_local_paths_do_not_ground_a_remote_hostname(self) -> None:
        local = ["/var/log/files-02.csv", r"C:\logs\files-02.log", "/var/log/files-02",
                 r"copy \\other\share\files-02.txt .", "cat https://other/reports/files-02.json"]
        local.extend(f"cat files-02.{ext}" for ext in ("xml", "exe", "dll", "ps1", "sh", "py", "zip", "tar"))
        remote = ["mstsc /v:files-02", "Enter-PSSession -ComputerName files-02.corp",
                  "ssh user@files-02", "scp file user@files-02:/tmp", r"\\files-02\c$",
                  "http://files-02/reports/files-02.csv", r"psexec \\files-02",
                  r"type C:\logs\files-02.csv && mstsc /v:files-02"]
        for text in local + remote:
            with self.subTest(text=text):
                field = "target_path" if text.startswith(("/", "C:", "\\\\")) else "command_line"
                pid = self.event("citation", **{field: text})
                pair = self.graph.grounded_causal_host_pair(self.graph.events[pid], "ws-02", "files-02")
                self.assertEqual(pair, ("ws-02", "files-02") if text in remote else None)

    def test_phase5_no_ip_ad_bridge_checks_explicit_actor_domains(self) -> None:
        for process_user, subject, use_subject, joined in (
            (r"DOMAIN_A\alice", r"DOMAIN_B\alice", True, False),
            ("alice@corp.east", "alice@corp.west", False, False),
            (r"CORP\Alice", "ALICE@corp.local", True, True),
            ("alice@corp.local", r"CORP\alice", False, True),
            ("alice", r"DOMAIN_B\alice", True, True),
            (r"DOMAIN_A\alice", "alice", False, True),
        ):
            with self.subTest(process=process_user, actor=subject, subject_field=use_subject):
                self.graph.procs["client"] = ProcessNode("client", "ws-02", user=process_user,
                                                         create_ts=1000, has_novel_image=True)
                self.event("ad", "WinSec:4662", "win_security", host="dc", timestamp=1001,
                           user="target" if use_subject else subject, extra={"subject_user": subject} if use_subject else {},
                           hit=("AD", 0.92, "TA0006"))
                dsu, claimed = DisjointSet(), set()
                links = apply_smb_ad_and_slow_session_bridges(
                    self.graph, dsu=dsu, seed_proc_keys={"client"}, seed_procs_ts_by_host={}, claimed_event_ids=claimed,
                )
                self.assertEqual(dsu.find("E:ad") == dsu.find("P:client"), joined)
                self.assertEqual("ad" in claimed, joined)
                self.assertEqual(bool(links), joined)

    def test_phase5_lifecycle_protection_follows_attack_lineage_among_64_routine_processes(self) -> None:
        def process(key, image, *, parent="", seed=False, novel=False, logon=""):
            node = ProcessNode(key, "ws-02", image=image, parent_key=parent, has_novel_image=novel,
                               logon_id=logon, create_ts=1010)
            for source, start, stop in (("ecar", "eCAR:PROCESS:CREATE", "eCAR:PROCESS:TERMINATE"),
                                        ("sysmon", "Sysmon:1", "Sysmon:5"),
                                        ("win_security", "WinSec:4688", "WinSec:4689")):
                node.create_ids.append(self.event(f"{key}-{start}", start, source, image_path=image))
                node.term_ids.append(self.event(f"{key}-{stop}", stop, source, image_path=image))
            if seed:
                node.seed_ids.append(node.create_ids[0])
            self.graph.procs[key] = node
            return node

        process("news", "news_week_6.exe", novel=True, logon="0x42")
        process("cmd", "cmd.exe", parent="news", seed=True)
        process("cmd-child", "cmd.exe", parent="cmd")
        process("drop-version", "cmd.exe", seed=True)
        process("drop-pri", "cmd.exe", seed=True)
        adfs = process("adfs", "Microsoft.IdentityServer.ServiceHost.exe", novel=True)
        for name in ("kernelbase.dll", "mscoreei.dll", "version.dll"):
            self.event(name, "Sysmon:7", "sysmon", target_path=name)
            adfs.module_events.append(self.graph.events[name])
        self.event("login", "WinSec:4624", "win_security", logon_id="0x42", timestamp=1000)
        self.graph.winsec_4624_by_logon[("ws-02", "0x42")].append("login")
        attack = set(self.graph.events)
        for i in range(64):
            process(f"routine-{i}", f"routine-{i}.exe", logon="0x43")
        self.event("routine-login", "WinSec:4624", "win_security", logon_id="0x43", timestamp=1000)
        self.graph.winsec_4624_by_logon[("ws-02", "0x43")].append("routine-login")
        cluster = self.cluster(1, list(self.graph.events), process_keys=list(self.graph.procs),
                               login_ids=["login", "routine-login"], has_novel_image=True)
        state = self.state(cluster)
        self.assertTrue(retain_attack_episode(state, [cluster], [], set(self.graph.events)))
        self.assertSetEqual(set(state.final_confirmed_ids), attack)
        self.assertSetEqual(state.excluded_pids, self.graph.events.keys() - attack)

    def test_phase5_duplicate_rule_hits_leave_a_witness_for_each_accepted_cluster(self) -> None:
        duplicates = [self.event(f"repeat-{i:03}", hit=("SAME", 0.96, "TA0002")) for i in range(260)]
        crowded = self.cluster(1, duplicates)
        sole = self.cluster(2, [self.event("sole")])
        for extras in ([], duplicates):
            with self.subTest(expanded_duplicates=len(extras)):
                ids = cap_physical_ids(graph=self.graph, clusters=[crowded, sole], excluded_pids=set(),
                                       extra_ids=extras, must_keep_ids=[], max_physical_ids=260)
                self.assertIn("sole", ids)
                self.assertEqual(len(set(ids)), 260)

    def test_witness_precision_at_busy_and_sparse_action_boundaries(self) -> None:
        node = ProcessNode("worker", "ws-02", has_novel_image=True, create_ts=1000)
        common_domain = "shared.example.test"
        self.graph.ext_dom_total_hits[common_domain] = 150
        actions = [
            ("dns-low", "Sysmon:22", 0.64), ("dns-edge", "Sysmon:22", 0.65),
            ("rare", "Sysmon:22", 0.0), ("read", "eCAR:FILE:READ", 0.77),
            ("open", "eCAR:FILE:OPEN", 0.78), ("low", "eCAR:FILE:RENAME", 0.49),
            ("mid", "eCAR:FILE:RENAME", 0.50), ("high", "eCAR:FILE:RENAME", 0.65),
        ]
        for pid, kind, novelty in actions:
            self.event(pid, kind, domain="rare.example.test" if pid == "rare" else common_domain)
            node.action_ids.append(pid)
            self.graph.novelty_scores[pid] = novelty
        expected = {"dns-edge", "rare", "read", "open", "mid", "high"}
        core, _ = classify_process_events(self.graph, node, is_container=False)
        self.assertEqual(set(core), expected)
        node.action_ids.append(self.event("unscored-read", "eCAR:FILE:READ"))
        core, ambient = classify_process_events(self.graph, node, is_container=False)
        self.assertEqual(set(core), expected - {"read", "mid"})
        self.assertEqual(set(ambient), set(node.action_ids) - set(core))

    def test_ordinary_witnesses_use_creation_and_seeds_with_a_bounded_window(self) -> None:
        seed = self.event("seed", timestamp=2000)
        node = ProcessNode("worker", "ws-02", create_ts=1000, is_create_seed=True, seed_ids=[seed])
        times = [1000, 2000, 1002, 1997, 1120, 1879, 1121, 1500]
        node.action_ids = [self.event(f"action-{t}", "eCAR:FILE:RENAME", timestamp=t) for t in times]
        core, _ = classify_process_events(self.graph, node, is_container=False)
        self.assertEqual(set(core), {f"action-{t}" for t in [1000, 2000, 1002, 1997, 1120]})
        node.action_ids.append(self.event("far", "eCAR:FILE:RENAME", timestamp=3000))
        core, _ = classify_process_events(self.graph, node, is_container=False)
        self.assertEqual(set(core), {f"action-{t}" for t in [1000, 2000, 1002, 1997]})

    def test_ta_steps_align_sensor_pids_within_one_host_and_time_bucket(self) -> None:
        rows = [
            ("ecar", "eCAR:PROCESS:CREATE", "ecar", "WS-02", 1000, "42", "ecar-id"),
            ("other", "Sysmon:1", "sysmon", "ws-02", 1001, "81", "sysmon-id"),
            ("sysmon", "Sysmon:1", "sysmon", "ws-02", 1002, "42", "sysmon-id"),
            ("winsec", "WinSec:4688", "win_security", "ws-02", 1003, "0x2a", ""),
            ("peer", "Sysmon:1", "sysmon", "ws-03", 1004, "42", ""),
            ("later", "Sysmon:5", "sysmon", "ws-02", 1005, "42", "sysmon-id"),
        ]
        for physical_id, kind, source, host, ts, process_id, actor in rows:
            self.event(physical_id, kind, source, host=host, timestamp=ts, pid=process_id, actor_id=actor)
        self.graph.novel_image_ids.add("ecar")
        state = self.state(self.cluster(1, list(self.graph.events)))
        shown = set()

        content = build_ta_specialist_messages(
            graph=self.graph, basket=state.basket, confirmed_ids=list(reversed(self.graph.events)),
            attack_summary="", pid_to_clusters=state.toolbox.pid_to_clusters, shown_aliases=shown,
        )[1]["content"]
        execution_rows = re.findall(r"(?m)^(E\d+)\b.*\[CAND:[^\]]*\bTA0002\b", content)
        self.assertEqual(execution_rows, [state.basket.pid_to_alias["ecar"]])
        groups = re.split(r"(?m)^\[STEP \d+\].*$", content)[1:]
        self.assertEqual(
            [[state.basket.resolve_alias(a) for a in re.findall(r"(?m)^E\d+\b", group)] for group in groups],
            [["ecar", "sysmon", "winsec"], ["other"], ["peer"], ["later"]],
        )
        self.assertEqual({state.basket.resolve_alias(a) for a in shown}, set(self.graph.events))

    def test_injection_timestamp_matches_the_target_guid_across_brace_formats(self) -> None:
        for pid, ts, guid in (("earlier", 1000, "{CCCC-DDDD}"), ("target", 1010, "{AAAA-BBBB}")):
            self.event(pid, "Sysmon:8", "sysmon", timestamp=ts, extra={"TargetProcessGuid": guid})
        source = ProcessNode("source", "ws-02", action_ids=["earlier", "target"])
        target = ProcessNode("target", "ws-02", sysmon_guid="aaaa-bbbb")
        self.assertEqual(_find_injection_ts(self.graph, source, target, "Sysmon:8"), 1010)


if __name__ == "__main__":
    unittest.main()
