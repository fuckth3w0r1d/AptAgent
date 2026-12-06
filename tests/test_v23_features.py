from __future__ import annotations

import json
import math
import shutil
import unittest
from collections import Counter
from pathlib import Path
from typing import Any
from unittest import mock

import submission_agent.schema as schema_mod
from scripts.simulate_platform_budget import (
    _extract_scenario_traces,
    simulate_log_to_five_model_platform,
)
from submission_agent.config import DEFAULT_ANALYZER, PipelineConfig, RuntimeEnv
from submission_agent.context.assembler import (
    build_adjudicator_bundle,
    build_ta_specialist_messages,
)
from submission_agent.context.compactor import compact_messages
from submission_agent.context.prompts import (
    SYSTEM_INVESTIGATOR_PROMPT,
    SYSTEM_TA_SPECIALIST_PROMPT,
)
from submission_agent.detectors.sequence_detectors import (
    C2BeaconDetector,
    RansomwareFileBurstDetector,
)
from submission_agent.detectors.universal_rules import (
    BG_SUPPRESSIBLE_RULES,
    evaluate_universal_rules,
)
from submission_agent.env.baseline import CrossScenarioBaseline
from submission_agent.env.cluster_builder import (
    _bridge_file_producers_and_drops,
    _bridge_shared_rare_ext_ips,
)
from submission_agent.env.cluster_ranking import (
    _rare_ext_activity_tier,
    select_stratified_clusters,
)
from submission_agent.env.graph_builder import ScenarioEntityGraph
from submission_agent.env.models import DisjointSet, EntityCluster, ProcessNode
from submission_agent.env.templates import (
    build_entity_key,
    build_template_key,
    hash_template,
)
from submission_agent.env.witness_extractor import classify_process_events
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.catalog import estimate_request_cost_cny
from submission_agent.llm.client import CallOutcome, LLMResponse, OpenAICompatClient
from submission_agent.llm.router import (
    ModelRouter,
    StructuredCallResult,
    is_flash_model,
)
from submission_agent.orchestration.cluster_selection import find_companion_clusters
from submission_agent.orchestration.ledger import InvestigationLedger, StepHypothesis
from submission_agent.orchestration.nodes.adjudicate import adjudicate_node
from submission_agent.orchestration.nodes.challenge import challenge_node
from submission_agent.orchestration.nodes.ta_attribute import ta_attribute_node
from submission_agent.orchestration.state import (
    InvestigationProposal,
    InvestigationState,
    ScenarioRunContext,
)
from submission_agent.orchestration.ta_calibrator import select_diverse_evidence
from submission_agent.schema import (
    BENIGN_INFRA_DOMAIN_SUFFIXES,
    CandidateHit,
    NormalizedEvent,
    is_benign_infra_domain,
)
from submission_agent.tools.basket import EvidenceBasket
from submission_agent.tools.forensic_tools import ForensicToolbox


def _ev(
    pid: str,
    *,
    source_type: str = "sysmon",
    event_type: str = "Sysmon:1",
    action: str = "1",
    host: str = "wks-01",
    ts: float = 1704100000.0,
    user: str = "",
    proc_pid: str = "",
    image_path: str = "",
    parent_image: str = "",
    command_line: str = "",
    target_path: str = "",
    src_ip: str = "",
    dst_ip: str = "",
    dst_port: str = "",
    domain: str = "",
    url: str = "",
    uid: str = "",
    actor_id: str = "",
    object_id: str = "",
    extra: dict[str, Any] | None = None,
) -> NormalizedEvent:
    return NormalizedEvent(
        physical_id=pid,
        filepath=f"data/{host}/{source_type}.log",
        linenumber=1,
        source_type=source_type,
        timestamp=ts,
        host=host,
        event_type=event_type,
        action=action,
        user=user,
        pid=proc_pid,
        image_path=image_path,
        parent_image=parent_image,
        command_line=command_line,
        target_path=target_path,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=dst_port,
        domain=domain,
        url=url,
        uid=uid,
        actor_id=actor_id,
        object_id=object_id,
        extra=dict(extra or {}),
    )


def _make_state(
    graph: ScenarioEntityGraph,
    clusters: list[EntityCluster],
    *,
    models: list[str] | None = None,
    tier: int = 1,
    rem_budget: float = 1.0,
) -> InvestigationState:
    cfg = PipelineConfig.load()
    avail = models or [
        "deepseek-v4.1-flash",
        "glm-5.3",
        "glm-5.3-flash",
        "hy4",
        "hy4-flash",
    ]
    budget = BudgetTracker(max_budget_cny=10.0, total_time_limit_seconds=600.0)
    client = OpenAICompatClient(
        base_url="http://localhost:9999/v1",
        api_key="k",
        budget=budget,
        max_retries=0,
    )
    basket = EvidenceBasket(graph)
    basket.register_visible_clusters([c.cluster_id for c in clusters], is_initial=True)
    ctx = ScenarioRunContext(
        scenario_name=graph.scenario_name,
        index_path=Path("Label_Index.json"),
        data_dir=Path("."),
        config=cfg,
        runtime_env=RuntimeEnv(
            answer_path="",
            data_path="",
            openai_base_url="http://localhost:9999/v1",
            openai_api_key="k",
            openai_models=avail,
        ),
        budget=budget,
        llm_client=client,
        scenario_budget_cny=rem_budget,
        scenario_time_limit_seconds=380.0,
        cross_scenario_baseline=CrossScenarioBaseline(num_online_scenarios=5),
    )
    return InvestigationState(
        ctx=ctx,
        scenario_deadline=None,
        can_use_llm=True,
        tier=tier,
        graph=graph,
        basket=basket,
        toolbox=ForensicToolbox(graph, basket),
        router=ModelRouter(client=client, config=cfg, available_models=avail),
        initial_clusters=list(clusters),
        rem_budget=rem_budget,
    )


class TestV23Features(unittest.TestCase):
    def test_v23_single_truth_cost_and_fit_panel_to_budget(self) -> None:
        self.assertEqual(DEFAULT_ANALYZER, "aptagent_v25")
        cfg = PipelineConfig.load()
        self.assertEqual(cfg.analyzer, "aptagent_v25")
        models = [
            "deepseek-v4.1-flash",
            "glm-5.3",
            "glm-5.3-flash",
            "hy4",
            "hy4-flash",
        ]
        budget = BudgetTracker(max_budget_cny=10.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(
            base_url="http://localhost:9999/v1",
            api_key="k",
            budget=budget,
            max_retries=0,
        )
        router = ModelRouter(client=client, config=cfg, available_models=models)

        large_msgs = [
            {"role": "system", "content": "S" * 4000},
            {"role": "user", "content": "U" * 24000},
        ]
        for mdl in models:
            for eff in ("none", "low", "medium", "high"):
                est_cat = estimate_request_cost_cny(mdl, large_msgs, effort=eff, max_tokens=6144)
                est_rtr = router.estimate_call_cost(mdl, large_msgs, effort=eff, max_tokens=6144)
                self.assertTrue(math.isclose(est_cat, est_rtr, rel_tol=1e-12, abs_tol=1e-12))

        est_glm = router.estimate_call_cost("glm-5.3", large_msgs, effort="low", max_tokens=6144)
        with mock.patch("urllib.request.urlopen", side_effect=OSError("mock_net")) as mocked_open:
            out_under = client.chat_completion_outcome(
                model="glm-5.3",
                messages=large_msgs,
                reasoning_effort="low",
                max_tokens=6144,
                scenario_budget_remaining_cny=est_glm - 1e-6,
            )
            self.assertEqual(out_under.error, "scenario_budget_exhausted")
            self.assertEqual(mocked_open.call_count, 0)

            out_over = client.chat_completion_outcome(
                model="glm-5.3",
                messages=large_msgs,
                reasoning_effort="low",
                max_tokens=6144,
                scenario_budget_remaining_cny=est_glm + 1e-6,
            )
            self.assertNotEqual(out_over.error, "scenario_budget_exhausted")
            self.assertEqual(mocked_open.call_count, 1)
        client._provider_cooldown_until.clear()

        base_panel: list[str | None] = ["deepseek-v4.1-flash", "glm-5.3", "hy4"]
        c_ds = router.estimate_call_cost("deepseek-v4.1-flash", large_msgs, effort="low", max_tokens=6144)
        c_glm_f = router.estimate_call_cost("glm-5.3-flash", large_msgs, effort="low", max_tokens=6144)
        c_hy4 = router.estimate_call_cost("hy4", large_msgs, effort="low", max_tokens=6144)
        c_hy4_f = router.estimate_call_cost("hy4-flash", large_msgs, effort="low", max_tokens=6144)

        mid_budget = c_ds + c_glm_f + c_hy4 + 0.002
        fit_mid, costs_mid = router.fit_panel_to_budget(
            "adjudicator",
            base_panel,
            [large_msgs] * 3,
            budget_cny=mid_budget,
        )
        self.assertEqual(fit_mid, ["deepseek-v4.1-flash", "glm-5.3-flash", "hy4"])
        self.assertLessEqual(sum(costs_mid), mid_budget)

        tight_budget = c_ds + c_glm_f + c_hy4_f + 0.002
        fit_tight, costs_tight = router.fit_panel_to_budget(
            "adjudicator",
            base_panel,
            [large_msgs] * 3,
            budget_cny=tight_budget,
        )
        self.assertEqual(fit_tight, ["deepseek-v4.1-flash", "glm-5.3-flash", "hy4-flash"])
        self.assertLessEqual(sum(costs_tight), tight_budget)
        self.assertEqual(fit_tight[0], "deepseek-v4.1-flash")

        g = ScenarioEntityGraph("v23-fit-e2e")
        ev = _ev("p1", command_line="A" * 1600, image_path="/tmp/implant")
        g.events["p1"] = ev
        c1 = EntityCluster(
            cluster_id="C001",
            hosts=["wks-01"],
            start_ts=1704100000.0,
            end_ts=1704100005.0,
            score=5.0,
            event_ids=["p1"],
            core_witness_ids=["p1"],
            max_rule_score=0.80,
        )
        g.clusters = [c1]
        g.cluster_by_id = {"C001": c1}
        st = _make_state(g, [c1], tier=1, rem_budget=0.07)
        st.proposal = InvestigationProposal(
            verdict="attack",
            confirmed_clusters=[c1],
            attack_summary="tight budget test",
            confidence=0.85,
        )
        seen_models: list[str] = []

        def _fake_chat(**kwargs: object) -> CallOutcome:
            mdl = str(kwargs.get("model") or "")
            eff = str(kwargs.get("reasoning_effort") or "low")
            seen_models.append(mdl)
            body = '{"action":"verdict","verdict":"attack","confirmed_clusters":["C001"],"confidence":0.9}'
            return CallOutcome(
                response=LLMResponse(body, mdl, eff, 100, 50, 0.001, json.loads(body)),
                error="",
                charged_cny=0.001,
            )

        with mock.patch.object(st.router.client, "chat_completion_outcome", side_effect=_fake_chat):
            adjudicate_node(st)
        self.assertIn("deepseek-v4.1-flash", seen_models)
        self.assertEqual(st.final_confirmed_ids, ["p1"])

    def test_v23_repair_preserves_full_system_prompt_and_val2_errors(self) -> None:
        self.assertGreater(len(SYSTEM_INVESTIGATOR_PROMPT), 3500)
        self.assertGreater(len(SYSTEM_TA_SPECIALIST_PROMPT), 3500)
        cfg = PipelineConfig.load()
        budget = BudgetTracker(max_budget_cny=5.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(
            base_url="http://localhost:9999/v1",
            api_key="k",
            budget=budget,
            max_retries=0,
        )
        router = ModelRouter(
            client=client,
            config=cfg,
            available_models=["deepseek-v4.1-flash", "glm-5.3-flash"],
        )
        tail_marker = "SCHEMA_TAIL_GUARD_TOKEN_V23"
        long_sys = SYSTEM_INVESTIGATOR_PROMPT + f"\n{tail_marker}"
        self.assertGreater(len(long_sys), 4000)

        captured_repair_msgs: list[list[dict[str, str]]] = []
        call_n = 0

        def _fake_ok_repair(**kwargs: object) -> CallOutcome:
            nonlocal call_n
            call_n += 1
            msgs = kwargs.get("messages")
            if call_n == 1:
                bad = '{"action":"invalid_action","verdict":"maybe"}'
                return CallOutcome(
                    response=LLMResponse(bad, "deepseek-v4.1-flash", "low", 200, 30, 0.001, json.loads(bad)),
                    charged_cny=0.001,
                )
            assert isinstance(msgs, list)
            captured_repair_msgs.append(msgs)
            fixed = '{"action":"finalize","verdict":"attack","confirmed_clusters":["C001"]}'
            return CallOutcome(
                response=LLMResponse(fixed, "deepseek-v4.1-flash", "none", 200, 30, 0.001, json.loads(fixed)),
                charged_cny=0.001,
            )

        with mock.patch.object(client, "chat_completion_outcome", side_effect=_fake_ok_repair):
            res_ok = router.call_structured(
                role="investigator",
                messages=[
                    {"role": "system", "content": long_sys},
                    {"role": "user", "content": "Inspect C001"},
                ],
                model="deepseek-v4.1-flash",
                valid_clusters={"C001"},
                allow_repair=True,
            )
        self.assertTrue(res_ok.ok)
        self.assertTrue(res_ok.repaired)
        self.assertEqual(len(captured_repair_msgs), 1)
        repair_sys = captured_repair_msgs[0][0]["content"]
        self.assertEqual(repair_sys, long_sys)
        self.assertIn(tail_marker, repair_sys)

        def _fake_fail_repair(**kwargs: object) -> CallOutcome:
            role_arg = str(kwargs.get("role") or "")
            if role_arg.endswith("_repair"):
                still_bad = '{"action":"finalize","verdict":"attack","confirmed_clusters":["C999"]}'
                return CallOutcome(
                    response=LLMResponse(still_bad, "deepseek-v4.1-flash", "none", 100, 20, 0.001, json.loads(still_bad)),
                    charged_cny=0.001,
                )
            first_bad = '{"action":"bogus"}'
            return CallOutcome(
                response=LLMResponse(first_bad, "deepseek-v4.1-flash", "low", 100, 20, 0.001, json.loads(first_bad)),
                charged_cny=0.001,
            )

        with mock.patch.object(client, "chat_completion_outcome", side_effect=_fake_fail_repair):
            res_fail = router.call_structured(
                role="investigator",
                messages=[
                    {"role": "system", "content": long_sys},
                    {"role": "user", "content": "Inspect C001"},
                ],
                model="deepseek-v4.1-flash",
                valid_clusters={"C001"},
                allow_repair=True,
            )
        self.assertFalse(res_fail.ok)
        self.assertIn("| repair:", res_fail.error)
        self.assertIn("valid cluster", res_fail.error.lower())

    def test_v23_compactor_preserves_initial_lead_evidence(self) -> None:
        ledger = InvestigationLedger()
        ledger.add_hypothesis(
            StepHypothesis(
                step_id="S1",
                summary="observed lateral beacon",
                core_aliases=["E1"],
                cluster_ids=["C001"],
            )
        )
        cards = "\n".join(
            f"[C{i:03d}] ts=2024-01-01T10:00:00Z host=wks-{i % 5} evts=2 src=sysmon | routine event payload padding {i} " + ("x" * 60)
            for i in range(1, 95)
        )
        lead_block = (
            "<INITIAL_LEAD_EVIDENCE>\n"
            "=== LEAD C001 ===\n"
            "  E1 | Sysmon:1 | wks-01 | 2024-01-01T10:00:00Z | cmd=/tmp/implant --stage1\n"
            "  E44 | Sysmon:3 | wks-01 | 2024-01-01T10:00:05Z | dst=198.51.100.77:4444\n"
            "</INITIAL_LEAD_EVIDENCE>"
        )
        turn0_user = (
            "Scenario: isolated_enterprise_case\n"
            "<TELEMETRY_DATA>\n"
            f"{cards}\n"
            "</TELEMETRY_DATA>\n\n"
            f"{lead_block}\n\n"
            'Investigate and return action="query" or action="finalize".'
        )
        msgs = [
            {"role": "system", "content": "sys prompt"},
            {"role": "user", "content": turn0_user},
            {"role": "assistant", "content": '{"action":"query","calls":[{"tool":"inspect_cluster","args":{"cluster_id":"C001"}}]}'},
            {"role": "user", "content": "<TOOL_OUTPUT>\n" + ("routine line\n" * 400) + "</TOOL_OUTPUT>"},
            {"role": "assistant", "content": '{"action":"query","calls":[{"tool":"list_clusters","args":{}}]}'},
            {"role": "user", "content": "<TOOL_OUTPUT>\n" + ("more tool output\n" * 300) + "</TOOL_OUTPUT>"},
        ]
        compacted = compact_messages(msgs, ledger=ledger, max_total_chars=11000)
        self.assertEqual(compacted[0], msgs[0])
        self.assertEqual(compacted[1], msgs[1])
        head_user = compacted[1]["content"]
        self.assertIn(lead_block, head_user)
        self.assertIn("E1 | Sysmon:1", head_user)
        self.assertIn("E44 | Sysmon:3", head_user)
        self.assertLess(
            sum(len(m["content"]) for m in compacted),
            sum(len(m["content"]) for m in msgs),
        )

    def test_v23_schema_templates_and_baseline(self) -> None:
        self.assertFalse(hasattr(schema_mod, "ROUTINE_CLOUD_CDN_SUFFIXES"))
        self.assertFalse(hasattr(schema_mod, "is_tenant_cloud_domain"))
        for sfx in (
            ".amazonaws.com",
            ".cloudfront.net",
            ".cloudflare.com",
            ".azure.com",
            ".azureedge.net",
            ".googleapis.com",
        ):
            self.assertIn(sfx, BENIGN_INFRA_DOMAIN_SUFFIXES)
            self.assertTrue(is_benign_infra_domain(f"svc.prod{sfx}"))
        for non_infra in ("github.com", "raw.githubusercontent.com", "pastebin.com", "tunnel.ngrok.io"):
            self.assertFalse(is_benign_infra_domain(non_infra))

        for src, et, port in (
            ("sysmon", "Sysmon:3", "445"),
            ("ecar", "eCAR:FLOW:CONNECT", "3389"),
            ("zeek_conn", "zeek:conn", "5985"),
            ("zeek_conn", "zeek:conn", "22"),
        ):
            ev_lat = _ev(
                f"lat-{port}",
                source_type=src,
                event_type=et,
                src_ip="10.0.0.5",
                dst_ip="10.0.0.20",
                dst_port=port,
            )
            ek = build_entity_key(ev_lat)
            self.assertIsNone(ek)
        ev_ext_ip = _ev("ext-ip", source_type="zeek_conn", event_type="zeek:conn", src_ip="10.0.0.5", dst_ip="198.51.100.99", dst_port="443")
        self.assertEqual(build_entity_key(ev_ext_ip), "ent:ip|198.51.100.99")
        ev_cloud = _ev("ext-cdn", source_type="zeek_ssl", event_type="zeek:ssl", src_ip="10.0.0.5", dst_ip="52.94.236.248", dst_port="443", domain="d111111abcdef8.cloudfront.net")
        self.assertIsNone(build_entity_key(ev_cloud))

        tpl_h = hash_template("v23_prior_rule_tpl")
        bl_21 = CrossScenarioBaseline(
            num_online_scenarios=21,
            num_prior_scenarios=3,
            prior_df={tpl_h: 1},
            online_df={tpl_h: 3},
            online_total={tpl_h: 9},
            per_scenario_counts={"sc0": {tpl_h: 2}},
            modality_online_df={"sysmon": 21},
            per_scenario_modalities={"sc0": {"sysmon"}},
        )
        self.assertTrue(bl_21.should_suppress_rule("sc0", tpl_h, source_family="sysmon"))
        self.assertTrue(bl_21.is_strong_background("sc0", tpl_h, source_family="sysmon"))

        bl_21_unique = CrossScenarioBaseline(
            num_online_scenarios=21,
            num_prior_scenarios=3,
            prior_df={tpl_h: 2},
            online_df={tpl_h: 1},
            online_total={tpl_h: 2},
            per_scenario_counts={"sc0": {tpl_h: 2}},
            modality_online_df={"sysmon": 21},
            per_scenario_modalities={"sc0": {"sysmon"}},
        )
        self.assertFalse(bl_21_unique.should_suppress_rule("sc0", tpl_h, source_family="sysmon"))
        self.assertGreaterEqual(bl_21_unique.novelty_score("sc0", tpl_h, local_count=2, source_family="sysmon"), 0.70)

        lnx_common = hash_template("img|/usr/sbin/cron")
        lnx_unique = hash_template("img|/usr/local/bin/implant")
        bl_sparse_lnx = CrossScenarioBaseline(
            num_online_scenarios=21,
            num_prior_scenarios=3,
            prior_image_df={},
            online_image_df=Counter({lnx_common: 2, lnx_unique: 1}),
            per_scenario_images={"sc_lnx": {lnx_common, lnx_unique}},
            per_scenario_image_counts={"sc_lnx": {lnx_common: 2, lnx_unique: 1}},
            modality_online_df=Counter({"_proc": 21, "sysmon": 19, "auditd": 2}),
            per_scenario_modalities={"sc_lnx": {"auditd"}},
        )
        self.assertFalse(bl_sparse_lnx.is_novel_image("sc_lnx", lnx_common, source_family="auditd"))
        self.assertTrue(bl_sparse_lnx.is_novel_image("sc_lnx", lnx_unique, source_family="auditd"))

        daemon_below = hash_template("daemon_below")
        daemon_multi = hash_template("daemon_multi")
        daemon_single = hash_template("daemon_single")
        slow_apt = hash_template("slow_apt_12h")
        temp_daemon = hash_template("temp_daemon")
        scarce_ent = hash_template("ent:ip|198.51.100.77")
        bl_daemon = CrossScenarioBaseline(
            num_online_scenarios=2,
            per_scenario_counts={
                "sc0": {daemon_below: 18, daemon_multi: 20, daemon_single: 30, slow_apt: 2, temp_daemon: 30}
            },
            per_scenario_tpl_hours={
                "sc0": {
                    daemon_below: {10, 11, 12, 13},
                    daemon_multi: {10, 11, 12, 13},
                    daemon_single: {10, 11, 12, 13, 14, 15},
                    slow_apt: {10, 22},
                    temp_daemon: {10, 11, 12, 13, 14, 15},
                }
            },
            per_scenario_tpl_hosts={
                "sc0": {
                    daemon_below: {"wks-01", "wks-02"},
                    daemon_multi: {"wks-01", "wks-02"},
                    daemon_single: {"wks-01"},
                    slow_apt: {"wks-01"},
                    temp_daemon: {"wks-01", "wks-02"},
                }
            },
            per_scenario_entities={"sc0": {scarce_ent: 2}},
            online_entity_df=Counter({scarce_ent: 1}),
            temp_tpl_hashes={temp_daemon},
        )
        self.assertFalse(bl_daemon.is_single_scenario_daemon("sc0", daemon_below))
        self.assertTrue(bl_daemon.is_single_scenario_daemon("sc0", daemon_multi))
        self.assertTrue(bl_daemon.is_single_scenario_daemon("sc0", daemon_single))
        self.assertFalse(bl_daemon.is_single_scenario_daemon("sc0", slow_apt))
        self.assertFalse(bl_daemon.is_single_scenario_daemon("sc0", temp_daemon))
        self.assertFalse(bl_daemon.is_single_scenario_daemon("sc0", daemon_multi, entity_hash=scarce_ent))
        self.assertTrue(bl_daemon.should_suppress_rule("sc0", daemon_multi))
        self.assertEqual(bl_daemon.novelty_score("sc0", daemon_multi, local_count=20), 0.0)
        self.assertGreaterEqual(bl_daemon.novelty_score("sc0", slow_apt, local_count=2), 0.80)

    def test_v23_detectors_rules_and_sequences(self) -> None:
        ev_vscode_dll = _ev(
            "dll-ok",
            event_type="Sysmon:7",
            action="7",
            image_path=r"C:\Windows\System32\rundll32.exe",
            target_path=r"C:\Users\alice\AppData\Local\Programs\Microsoft VS Code\resources\helper.dll",
        )
        ev_evil_dll = _ev(
            "dll-bad",
            event_type="Sysmon:7",
            action="7",
            image_path=r"C:\Windows\System32\rundll32.exe",
            target_path=r"C:\Users\alice\AppData\Local\Temp\evil_stage.dll",
        )
        self.assertFalse(any(h.rule_id == "EVASION_USER_PATH_DLL_LOAD" for h in evaluate_universal_rules(ev_vscode_dll)))
        self.assertTrue(any(h.rule_id == "EVASION_USER_PATH_DLL_LOAD" for h in evaluate_universal_rules(ev_evil_dll)))

        det_split = C2BeaconDetector(min_hits=6)
        split_ids: set[str] = set()
        for i in range(6):
            pid = f"sp-{i}"
            split_ids.add(pid)
            det_split.observe(
                _ev(
                    pid,
                    source_type="zeek_conn",
                    event_type="zeek:conn",
                    action="SF",
                    host="sensor-01",
                    ts=1704100000.0 + i * 30.0,
                    src_ip="10.0.0.10" if i % 2 == 0 else "10.0.0.11",
                    dst_ip="198.51.100.88",
                    dst_port="4444",
                )
            )
        self.assertEqual(det_split.finalize(split_ids, rare_ext_ips={"198.51.100.88"}), [])

        det_single = C2BeaconDetector(min_hits=6)
        single_ids: set[str] = set()
        for i in range(6):
            pid = f"sg-{i}"
            single_ids.add(pid)
            det_single.observe(
                _ev(
                    pid,
                    source_type="zeek_conn",
                    event_type="zeek:conn",
                    action="SF",
                    host="sensor-01",
                    ts=1704100000.0 + i * 30.0,
                    src_ip="10.0.0.10",
                    dst_ip="198.51.100.88",
                    dst_port="4444",
                )
            )
        sg_hits = det_single.finalize(single_ids, rare_ext_ips={"198.51.100.88"})
        self.assertTrue(any(h.rule_id == "C2_PERIODIC_BEACONING" for h in sg_hits))

        ran_unk = RansomwareFileBurstDetector()
        ran_unk_ids: set[str] = set()
        for i in range(10):
            pid = f"ru-{i}"
            ran_unk_ids.add(pid)
            ran_unk.observe(
                _ev(
                    pid,
                    source_type="ecar",
                    event_type="eCAR:FILE:WRITE",
                    action="WRITE",
                    ts=1704100000.0 + i * 2.0,
                    image_path="/tmp/locker",
                    target_path=f"/home/alice/documents/report_{i}.qxz9",
                )
            )
        unk_hits = ran_unk.finalize(ran_unk_ids)
        self.assertEqual(unk_hits, [])

        ran_known = RansomwareFileBurstDetector()
        ran_known_ids: set[str] = set()
        for i in range(6):
            pid = f"rk-{i}"
            ran_known_ids.add(pid)
            ran_known.observe(
                _ev(
                    pid,
                    source_type="ecar",
                    event_type="eCAR:FILE:WRITE",
                    action="WRITE",
                    ts=1704100000.0 + i * 2.0,
                    image_path="/tmp/locker",
                    target_path=f"/home/alice/documents/report_{i}.locked",
                )
            )
        known_hits = ran_known.finalize(ran_known_ids)
        self.assertTrue(any(h.rule_id == "IMPACT_RANSOMWARE_BURST" and math.isclose(h.score, 0.90) for h in known_hits))

        ev_java_sh = _ev("ws-java", image_path="/bin/sh", parent_image="/usr/bin/java", command_line="sh -c echo ok")
        ev_node_sh = _ev("ws-node", image_path="/bin/sh", parent_image="/usr/bin/node", command_line="sh -c echo ok")
        ev_nginx_curl = _ev("ws-curl", image_path="/usr/bin/curl", parent_image="/usr/sbin/nginx", command_line="curl http://127.0.0.1/health")
        ev_nginx_bash = _ev("ws-real", image_path="/bin/bash", parent_image="/usr/sbin/nginx", command_line="bash -c id")
        self.assertFalse(any(h.rule_id == "EXEC_WEBSHELL_CHILD" for h in evaluate_universal_rules(ev_java_sh)))
        self.assertFalse(any(h.rule_id == "EXEC_WEBSHELL_CHILD" for h in evaluate_universal_rules(ev_node_sh)))
        self.assertFalse(any(h.rule_id == "EXEC_WEBSHELL_CHILD" for h in evaluate_universal_rules(ev_nginx_curl)))
        self.assertTrue(any(h.rule_id == "EXEC_WEBSHELL_CHILD" and math.isclose(h.score, 0.93) for h in evaluate_universal_rules(ev_nginx_bash)))

        ev_fw_add = _ev(
            "fw-add",
            image_path=r"C:\Windows\System32\netsh.exe",
            command_line='netsh advfirewall firewall add rule name="AllowApp" dir=in action=allow protocol=TCP localport=8080',
        )
        ev_fw_off = _ev(
            "fw-off",
            image_path=r"C:\Windows\System32\netsh.exe",
            command_line="netsh advfirewall set allprofiles state off",
        )
        hits_fw_add = evaluate_universal_rules(ev_fw_add)
        hits_fw_off = evaluate_universal_rules(ev_fw_off)
        self.assertTrue(any(h.rule_id == "IMPAIR_FIREWALL_RULE_CHANGE" and math.isclose(h.score, 0.84) for h in hits_fw_add))
        self.assertFalse(any(h.rule_id == "IMPAIR_DEFENSES_OR_LOGGING" for h in hits_fw_add))
        self.assertTrue(any(h.rule_id == "IMPAIR_DEFENSES_OR_LOGGING" and math.isclose(h.score, 0.93) for h in hits_fw_off))
        self.assertIn("IMPAIR_FIREWALL_RULE_CHANGE", BG_SUPPRESSIBLE_RULES)
        self.assertIn("PERSIST_MECHANISM", BG_SUPPRESSIBLE_RULES)
        self.assertIn("C2_SUSPICIOUS_PORT", BG_SUPPRESSIBLE_RULES)

        ev_c2_ext = _ev("c2-e", source_type="zeek_conn", event_type="zeek:conn", src_ip="10.0.0.5", dst_ip="198.51.100.55", dst_port="4444")
        ev_c2_int = _ev("c2-i", source_type="zeek_conn", event_type="zeek:conn", src_ip="10.0.0.5", dst_ip="10.0.0.55", dst_port="4444")
        ev_f_ext = _ev("f-e", source_type="sysmon", event_type="Sysmon:3", action="3", src_ip="10.0.0.5", dst_ip="198.51.100.55", dst_port="4444")
        ev_f_int = _ev("f-i", source_type="sysmon", event_type="Sysmon:3", action="3", src_ip="10.0.0.5", dst_ip="10.0.0.55", dst_port="4444")
        self.assertTrue(any(h.rule_id == "C2_SUSPICIOUS_PORT" and math.isclose(h.score, 0.86) for h in evaluate_universal_rules(ev_c2_ext)))
        self.assertTrue(any(h.rule_id == "C2_SUSPICIOUS_PORT" and math.isclose(h.score, 0.82) for h in evaluate_universal_rules(ev_c2_int)))
        self.assertTrue(any(h.rule_id == "C2_SUSPICIOUS_PORT" and math.isclose(h.score, 0.86) for h in evaluate_universal_rules(ev_f_ext)))
        self.assertTrue(any(h.rule_id == "C2_SUSPICIOUS_PORT" and math.isclose(h.score, 0.82) for h in evaluate_universal_rules(ev_f_int)))

        tmp_dir = Path.cwd() / ".test_v23_seq_sup_tmp"
        if tmp_dir.exists():
            shutil.rmtree(tmp_dir)
        (tmp_dir / "data" / "sensor").mkdir(parents=True, exist_ok=True)
        try:
            zeek_rows = [
                {
                    "ts": 1704100000.0 + i * 30.0,
                    "uid": f"Cseq{i}",
                    "id.orig_h": "10.0.0.5",
                    "id.orig_p": 40000 + i,
                    "id.resp_h": "198.51.100.66",
                    "id.resp_p": 443,
                    "proto": "tcp",
                    "conn_state": "SF",
                    "orig_bytes": 120,
                    "resp_bytes": 240,
                }
                for i in range(6)
            ]
            (tmp_dir / "data" / "sensor" / "zeek_conn.json").write_text(
                "\n".join(json.dumps(r) for r in zeek_rows) + "\n",
                encoding="utf-8",
            )
            idx_map = {
                f"bc-{i}": {"filepath": "data/sensor/zeek_conn.json", "linenumber": i + 1}
                for i in range(6)
            }
            idx_p = tmp_dir / "Label_Index.json"
            idx_p.write_text(json.dumps(idx_map), encoding="utf-8")

            sample_ev = _ev(
                "bc-0",
                source_type="zeek_conn",
                event_type="zeek:conn",
                action="SF",
                host="sensor",
                src_ip="10.0.0.5",
                dst_ip="198.51.100.66",
                dst_port="443",
                extra={"orig_bytes": 120},
            )
            tpl_k = build_template_key(sample_ev)
            assert tpl_k is not None
            tpl_h = hash_template(tpl_k)
            bl_sup = CrossScenarioBaseline(
                num_online_scenarios=21,
                num_prior_scenarios=3,
                prior_df={tpl_h: 2},
                online_df={tpl_h: 8},
                online_total={tpl_h: 40},
                per_scenario_counts={"sc-seq": {tpl_h: 6}},
                modality_online_df={"zeek": 21},
                per_scenario_modalities={"sc-seq": {"zeek"}},
            )
            self.assertTrue(bl_sup.should_suppress_rule("sc-seq", tpl_h, source_family="zeek"))
            g_sup = ScenarioEntityGraph.build(
                scenario_name="sc-seq",
                index_path=idx_p,
                data_dir=tmp_dir / "data",
                baseline=bl_sup,
            )
            self.assertFalse(
                any(
                    h.rule_id == "C2_PERIODIC_BEACONING"
                    for hits in g_sup.rule_hits_by_id.values()
                    for h in hits
                )
            )
            g_unsup = ScenarioEntityGraph.build(
                scenario_name="sc-seq",
                index_path=idx_p,
                data_dir=tmp_dir / "data",
                baseline=CrossScenarioBaseline(num_online_scenarios=1),
            )
            self.assertTrue(
                any(
                    h.rule_id == "C2_PERIODIC_BEACONING"
                    for hits in g_unsup.rule_hits_by_id.values()
                    for h in hits
                )
            )
        finally:
            if tmp_dir.exists():
                shutil.rmtree(tmp_dir)

    def test_v23_witness_bridges_and_stratified_ranking(self) -> None:
        g_wit = ScenarioEntityGraph("v23-wit")
        ev_c = _ev("pc", source_type="ecar", event_type="eCAR:PROCESS:CREATE", action="CREATE", ts=100.0, image_path=r"C:\App\worker.exe")
        ev_d4 = _ev("d4", source_type="ecar", event_type="eCAR:MODULE:LOAD", action="LOAD", ts=104.0, image_path=r"C:\App\worker.exe", target_path=r"C:\Windows\System32\winhttp.dll")
        ev_d9 = _ev("d9", source_type="ecar", event_type="eCAR:MODULE:LOAD", action="LOAD", ts=109.0, image_path=r"C:\App\worker.exe", target_path=r"C:\Windows\System32\crypt32.dll")
        for ev in (ev_c, ev_d4, ev_d9):
            g_wit.events[ev.physical_id] = ev
        n_ecar = ProcessNode(
            key="wks-01:ecar",
            host="wks-01",
            image=r"C:\App\worker.exe",
            create_ts=100.0,
            create_ids=["pc"],
            module_events=[ev_d4, ev_d9],
        )
        core_ecar, amb_ecar = classify_process_events(g_wit, n_ecar, is_container=False)
        self.assertIn("d4", core_ecar)
        self.assertNotIn("d9", core_ecar)
        self.assertIn("d9", amb_ecar)

        ev_s7 = _ev("s7-60", source_type="sysmon", event_type="Sysmon:7", action="7", ts=160.0, image_path=r"C:\App\worker.exe", target_path=r"C:\Windows\System32\rpcrt4.dll")
        g_wit.events["s7-60"] = ev_s7
        n_sel = ProcessNode(
            key="wks-01:sel",
            host="wks-01",
            image=r"C:\App\worker.exe",
            create_ts=100.0,
            create_ids=["pc"],
            module_events=[ev_s7],
            sysmon7_targets={ev_s7.target_path.replace("\\", "/").lower()},
        )
        core_sel, _ = classify_process_events(g_wit, n_sel, is_container=False)
        self.assertIn("s7-60", core_sel)

        g_fb = ScenarioEntityGraph("v23-file-bridge")
        ev_w1 = _ev("fw1", source_type="sysmon", event_type="Sysmon:11", action="11", ts=1000.0, image_path="/usr/bin/curl", target_path="/tmp/stage_tool.sh")
        ev_w2 = _ev("fw2", source_type="sysmon", event_type="Sysmon:11", action="11", ts=1000.0, image_path="/usr/bin/curl", target_path="/opt/vendor/safe_tool.sh")
        for ev in (ev_w1, ev_w2):
            g_fb.events[ev.physical_id] = ev
        p_writer = ProcessNode(key="h1:w", host="h1", image="/usr/bin/curl", create_ts=999.0, action_ids=["fw1", "fw2"])
        p_ok = ProcessNode(key="h1:ok", host="h1", image="/bin/bash", command_line="bash /tmp/stage_tool.sh", create_ts=4500.0)
        p_late = ProcessNode(key="h1:late", host="h1", image="/bin/bash", command_line="bash /tmp/stage_tool.sh", create_ts=5000.0)
        p_base_safe = ProcessNode(key="h1:bs", host="h1", image="/bin/bash", command_line="bash safe_tool.sh", create_ts=1200.0)
        for pn in (p_writer, p_ok, p_late, p_base_safe):
            g_fb.procs[pn.key] = pn
        dsu_fb = DisjointSet()
        for pk in g_fb.procs:
            dsu_fb.find(f"P:{pk}")
        _bridge_file_producers_and_drops(g_fb, {"h1:w"}, dsu_fb, set())
        self.assertEqual(dsu_fb.find("P:h1:w"), dsu_fb.find("P:h1:ok"))
        self.assertNotEqual(dsu_fb.find("P:h1:w"), dsu_fb.find("P:h1:late"))
        self.assertNotEqual(dsu_fb.find("P:h1:w"), dsu_fb.find("P:h1:bs"))

        g_ip = ScenarioEntityGraph("v23-ip-guard")
        shared_ip = "198.51.100.120"
        g_ip.ext_ip_total_hits[shared_ip] = 2
        g_ip.ext_ip_hosts[shared_ip] = {"h1", "h2"}
        g_ip.ext_ip_procs[shared_ip] = {"a.exe", "b.exe"}
        fl_a = _ev("fa", host="h1", event_type="Sysmon:3", action="3", ts=1000.0, dst_ip=shared_ip, dst_port="443")
        fl_b = _ev("fb", host="h2", event_type="Sysmon:3", action="3", ts=1200.0, dst_ip=shared_ip, dst_port="443")
        g_ip.events["fa"] = fl_a
        g_ip.events["fb"] = fl_b
        pa = ProcessNode(
            key="h1:pa",
            host="h1",
            image=r"C:\Temp\a.exe",
            create_ts=1000.0,
            flow_events=[fl_a],
            rule_hits=[CandidateHit("fa", "universal_rules", "EXEC_TEMP_BINARY", 0.90, ("TA0002",), "exec")],
        )
        pb = ProcessNode(key="h2:pb", host="h2", image=r"C:\Temp\b.exe", create_ts=1200.0, flow_events=[fl_b])
        g_ip.procs[pa.key] = pa
        g_ip.procs[pb.key] = pb

        dsu_no_prio = DisjointSet()
        dsu_no_prio.find("P:h1:pa")
        dsu_no_prio.find("P:h2:pb")
        _bridge_shared_rare_ext_ips(g_ip, set(), {}, dsu_no_prio)
        self.assertNotEqual(dsu_no_prio.find("P:h1:pa"), dsu_no_prio.find("P:h2:pb"))

        g_ip.ext_ip_c2_rule_ips.add(shared_ip)
        dsu_prio = DisjointSet()
        dsu_prio.find("P:h1:pa")
        dsu_prio.find("P:h2:pb")
        _bridge_shared_rare_ext_ips(g_ip, set(), {}, dsu_prio)
        self.assertEqual(dsu_prio.find("P:h1:pa"), dsu_prio.find("P:h2:pb"))

        g_rank = ScenarioEntityGraph("v23-rank")
        rank_clusters: list[EntityCluster] = []

        def _mk_c(
            idx: int,
            *,
            score: float,
            modalities: list[str],
            host: str = "wks-01",
            ext_ips: list[str] | None = None,
            evs: list[NormalizedEvent] | None = None,
            process_keys: list[str] | None = None,
        ) -> EntityCluster:
            cid = f"C{idx:04d}"
            alpha_tag = f"{chr(ord('a') + (idx // 26) % 26)}{chr(ord('a') + idx % 26)}"
            ev_list = evs or [
                _ev(
                    f"ev-{cid}",
                    source_type=modalities[0],
                    event_type="Sysmon:1",
                    host=host,
                    ts=1704100000.0 + idx,
                    image_path=f"/opt/app_{alpha_tag}/tool_{alpha_tag}",
                    command_line=f"tool_{alpha_tag} --run",
                    dst_ip=ext_ips[0] if ext_ips else "",
                    dst_port="443" if ext_ips else "",
                )
            ]
            for e in ev_list:
                g_rank.events[e.physical_id] = e
            if ext_ips:
                for ip in ext_ips:
                    g_rank.ext_ip_total_hits[ip] = 1
                    g_rank.ext_ip_hosts[ip] = {host}
                    g_rank.ext_ip_procs[ip] = {f"p-{cid}"}
            cl = EntityCluster(
                cluster_id=cid,
                hosts=[host],
                modalities=list(modalities),
                process_keys=list(process_keys or []),
                start_ts=1704100000.0 + idx,
                end_ts=1704100005.0 + idx,
                score=score,
                max_rule_score=0.0,
                max_novelty=0.60,
                has_novel_image=False,
                event_ids=[e.physical_id for e in ev_list],
                core_witness_ids=[e.physical_id for e in ev_list],
                ext_ips=list(ext_ips or []),
                signature=f"sig-{cid}",
                card_summary=f"[{cid}] {host} unique-{cid}",
            )
            rank_clusters.append(cl)
            g_rank.cluster_by_id[cid] = cl
            return cl

        for i in range(1, 51):
            _mk_c(i, score=10.0 - i * 0.01, modalities=["sysmon"], host=f"h-{i % 15:02d}")
        win_ep_only: set[str] = set()
        for i in range(51, 71):
            cl = _mk_c(i, score=5.0 - i * 0.001, modalities=["ecar", "sysmon", "win_security"], host="h-00")
            win_ep_only.add(cl.cluster_id)
        cross_domain_cids: set[str] = set()
        for i in range(71, 77):
            cl = _mk_c(i, score=4.0 - (i - 71) * 0.01, modalities=["sysmon", "zeek_http"], host="h-00")
            cross_domain_cids.add(cl.cluster_id)

        dns_only_cids: set[str] = set()
        for i in range(77, 87):
            ip = f"198.51.100.{i}"
            e_dns = _ev(f"dns-{i}", source_type="zeek_dns", event_type="zeek:dns", host="sensor", ts=1704100000.0 + i, dst_ip=ip, domain=f"q{i}.example")
            cl = _mk_c(i, score=3.8 - (i - 77) * 0.01, modalities=["zeek_dns"], host="sensor", ext_ips=[ip], evs=[e_dns])
            dns_only_cids.add(cl.cluster_id)
        real_flow_cids: set[str] = set()
        for i in range(87, 91):
            ip = f"198.51.100.{i}"
            e_conn = _ev(f"conn-{i}", source_type="zeek_conn", event_type="zeek:conn", host="sensor", ts=1704100000.0 + i, dst_ip=ip, dst_port="443")
            cl = _mk_c(i, score=3.2 - (i - 87) * 0.01, modalities=["zeek_conn"], host="sensor", ext_ips=[ip], evs=[e_conn])
            real_flow_cids.add(cl.cluster_id)
        for offset, mod in enumerate(("web_access", "web_error", "ids_alert", "auditd", "zeek_http", "zeek_ssl")):
            idx_m = 91 + offset
            e_mod = _ev(f"mod-{idx_m}", source_type=mod, event_type=mod, host="web-01", ts=1704100000.0 + idx_m, url=f"/api/item_{chr(ord('a') + offset)}")
            _mk_c(idx_m, score=2.2 - offset * 0.01, modalities=[mod], host="web-01", evs=[e_mod])

        self.assertGreater(
            _rare_ext_activity_tier(g_rank, g_rank.cluster_by_id[next(iter(real_flow_cids))]),
            _rare_ext_activity_tier(g_rank, g_rank.cluster_by_id[next(iter(dns_only_cids))]),
        )
        g_rank.clusters = sorted(rank_clusters, key=lambda c: (-c.score, c.cluster_id))
        picked = select_stratified_clusters(g_rank, max_clusters=45)
        picked_ids = {c.cluster_id for c in picked}
        self.assertEqual(len(picked_ids & cross_domain_cids), 6)
        self.assertFalse(picked_ids & win_ep_only)
        self.assertGreaterEqual(len(picked_ids & real_flow_cids), 2)
        self.assertEqual(len(picked_ids & dns_only_cids), 0)

    def test_v23_challenge_adjudicate_and_ta_calibration(self) -> None:
        g = ScenarioEntityGraph("v23-orch")
        e_atk = _ev("e-atk", host="wks-01", proc_pid="100", ts=1704100000.0, image_path="/tmp/implant", command_line="/tmp/implant")
        e_noise = _ev("e-noise", host="wks-01", proc_pid="100", ts=1704100005.0, event_type="Sysmon:22", action="22", image_path="/tmp/implant", domain="telemetry.example.org")
        e_keep = _ev("e-keep", host="wks-01", proc_pid="100", ts=1704100006.0, event_type="Sysmon:22", action="22", image_path="/tmp/implant", domain="c2.example.org")
        for ev in (e_atk, e_noise, e_keep):
            g.events[ev.physical_id] = ev
        g.rule_hits_by_id["e-atk"] = [CandidateHit("e-atk", "universal_rules", "EXEC_TEMP_BINARY", 0.90, ("TA0002",), "temp")]
        p_main = ProcessNode(
            key="wks-01:p1",
            host="wks-01",
            pid="100",
            image="/tmp/implant",
            parent_image="/bin/bash",
            create_ts=1704100000.0,
            create_ids=["e-atk"],
            action_ids=["e-noise", "e-keep"],
            has_novel_image=True,
            rule_hits=g.rule_hits_by_id["e-atk"],
        )
        g.procs[p_main.key] = p_main
        c1 = EntityCluster(
            cluster_id="C001",
            hosts=["wks-01"],
            process_keys=[p_main.key],
            start_ts=1704100000.0,
            end_ts=1704100010.0,
            score=7.0,
            event_ids=["e-atk", "e-noise", "e-keep"],
            core_witness_ids=["e-atk", "e-noise", "e-keep"],
            max_rule_score=0.90,
            has_novel_image=True,
            rule_hits=g.rule_hits_by_id["e-atk"],
        )
        g.clusters = [c1]
        g.cluster_by_id = {"C001": c1}

        bundle_msgs, is_weak = build_adjudicator_bundle(
            graph=g,
            basket=EvidenceBasket(g),
            confirmed_clusters=[c1],
            extra_pids=[],
            excluded_pids=set(),
            attack_summary="implant chain",
            pid_to_clusters={},
        )
        self.assertFalse(is_weak)
        btxt = bundle_msgs[1]["content"]
        self.assertNotIn("BLIND AUDIT MODE", btxt)
        self.assertNotIn("[RULE_OR_NOVEL_ANCHOR]", btxt)
        self.assertNotIn("process events)", btxt)
        self.assertIn("(pid=100 proc=implant parent=bash)", btxt)

        st = _make_state(g, [c1], tier=1, rem_budget=1.0)
        st.triage.attack_votes = 2
        st.triage.benign_votes = 1
        st.triage.total_valid = 3
        st.proposal = InvestigationProposal(
            verdict="attack",
            confirmed_clusters=[c1],
            attack_summary="implant chain",
            confidence=0.90,
        )
        alias_noise = st.basket.register_event("e-noise")
        alias_keep = st.basket.register_event("e-keep")
        ch_res = StructuredCallResult(
            ok=True,
            data={
                "action": "challenge",
                "verdict": "attack",
                "confirmed_clusters": ["C001"],
                "exclude_event_aliases": [alias_noise],
                "objections": ["cache write looks noisy"],
                "confidence": 0.86,
            },
            response=LLMResponse("{}", "glm-5.3", "low", 10, 10, 0.001),
            model="glm-5.3",
            cost_cny=0.001,
        )
        with mock.patch.object(st.router, "call_structured", return_value=ch_res):
            challenge_node(st)
        self.assertTrue(st.challenge.ran)
        self.assertFalse(st.challenge.conflict)
        self.assertEqual(st.challenge.exclude_pids, {"e-noise"})

        adj_idx = 0

        def _fake_adj(**kwargs: object) -> StructuredCallResult:
            nonlocal adj_idx
            adj_idx += 1
            mdl = str(kwargs.get("model") or "deepseek-v4.1-flash")
            excl = [alias_noise, alias_keep] if adj_idx == 1 else []
            return StructuredCallResult(
                ok=True,
                data={
                    "action": "verdict",
                    "verdict": "attack",
                    "confirmed_clusters": ["C001"],
                    "exclude_event_aliases": excl,
                    "confidence": 0.90,
                },
                response=LLMResponse("{}", mdl, "low", 10, 10, 0.001),
                model=mdl,
                cost_cny=0.001,
            )

        with mock.patch.object(st.router, "call_structured", side_effect=_fake_adj):
            adjudicate_node(st)
        self.assertNotIn("e-noise", st.final_confirmed_ids)
        self.assertIn("e-keep", st.final_confirmed_ids)
        self.assertIn("e-atk", st.final_confirmed_ids)

        g_comp = ScenarioEntityGraph("v23-comp60")
        g_comp.events["anc"] = _ev("anc", host="wks-01", ts=1704100000.0, image_path="/tmp/a")
        for i in range(61):
            g_comp.events[f"big-{i}"] = _ev(f"big-{i}", host="wks-01", ts=1704100100.0 + i)
        for i in range(60):
            g_comp.events[f"ok-{i}"] = _ev(f"ok-{i}", host="wks-01", ts=1704100200.0 + i)
        c_anc = EntityCluster(
            cluster_id="C001",
            hosts=["wks-01"],
            start_ts=1704100000.0,
            end_ts=1704100005.0,
            score=7.0,
            process_keys=["wks-01:a"],
            event_ids=["anc"],
            core_witness_ids=["anc"],
            max_rule_score=0.90,
        )
        c_61 = EntityCluster(
            cluster_id="C002",
            hosts=["wks-01"],
            start_ts=1704100100.0,
            end_ts=1704100161.0,
            score=5.0,
            process_keys=["wks-01:b1", "wks-01:b2"],
            event_ids=[f"big-{i}" for i in range(61)],
            core_witness_ids=[f"big-{i}" for i in range(61)],
            has_novel_image=True,
        )
        c_60 = EntityCluster(
            cluster_id="C003",
            hosts=["wks-01"],
            start_ts=1704100200.0,
            end_ts=1704100260.0,
            score=5.0,
            process_keys=["wks-01:c1", "wks-01:c2"],
            event_ids=[f"ok-{i}" for i in range(60)],
            core_witness_ids=[f"ok-{i}" for i in range(60)],
            has_novel_image=True,
        )
        g_comp.clusters = [c_anc, c_61, c_60]
        g_comp.cluster_by_id = {"C001": c_anc, "C002": c_61, "C003": c_60}
        comps = find_companion_clusters(g_comp, [c_anc])
        self.assertEqual([c.cluster_id for c in comps], ["C003"])

        def _run_comp_adj(conflict: bool, *, partial_support: bool = False) -> list[str]:
            st_c = _make_state(g_comp, [c_anc, c_60], tier=1, rem_budget=1.0)
            st_c.proposal = InvestigationProposal(verdict="attack", confirmed_clusters=[c_anc], confidence=0.90)
            st_c.challenge.ran = True
            st_c.challenge.conflict = conflict
            ok_res = StructuredCallResult(
                ok=True,
                data={"action": "verdict", "verdict": "attack", "confirmed_clusters": ["C001"], "confidence": 0.90},
                response=LLMResponse("{}", "deepseek-v4.1-flash", "low", 10, 10, 0.001),
                model="deepseek-v4.1-flash",
                cost_cny=0.001,
            )
            ok_with_c3 = StructuredCallResult(
                ok=True,
                data={"action": "verdict", "verdict": "attack", "confirmed_clusters": ["C001", "C003"], "confidence": 0.90},
                response=LLMResponse("{}", "deepseek-v4.1-flash", "low", 10, 10, 0.001),
                model="deepseek-v4.1-flash",
                cost_cny=0.001,
            )

            def _vote_fn(**kwargs: object) -> StructuredCallResult:
                if partial_support and kwargs.get("model") == "deepseek-v4.1-flash":
                    return ok_with_c3
                return ok_res

            with mock.patch.object(st_c.router, "call_structured", side_effect=_vote_fn):
                adjudicate_node(st_c)
            return [c.cluster_id for c in st_c.final_clusters]

        self.assertEqual(_run_comp_adj(conflict=False, partial_support=False), ["C001"])
        self.assertEqual(_run_comp_adj(conflict=False, partial_support=True), ["C001", "C003"])
        self.assertEqual(_run_comp_adj(conflict=True, partial_support=True), ["C001"])

        g_ta = ScenarioEntityGraph("v23-ta-step")
        m1 = _ev("m1", source_type="ecar", event_type="eCAR:PROCESS:CREATE", action="CREATE", host="wks-01", ts=1704100001.0, proc_pid="1234", actor_id="ecar-a1", image_path=r"C:\Temp\a.exe", command_line="a.exe -x")
        m2 = _ev("m2", source_type="sysmon", event_type="Sysmon:1", action="1", host="wks-01", ts=1704100002.0, proc_pid="1234", object_id="guid-2", image_path=r"C:\Temp\a.exe", command_line="a.exe -x")
        m3 = _ev("m3", source_type="win_security", event_type="WinSec:4688", action="4688", host="wks-01", ts=1704100003.0, proc_pid="1234", object_id="sec-3", image_path=r"C:\Temp\a.exe", command_line="a.exe -x")
        for ev in (m1, m2, m3):
            g_ta.events[ev.physical_id] = ev
        ta_msgs = build_ta_specialist_messages(
            graph=g_ta,
            basket=EvidenceBasket(g_ta),
            confirmed_ids=["m1", "m2", "m3"],
            attack_summary="mirror exec",
            pid_to_clusters={"m1": ["C001"], "m2": ["C001"], "m3": ["C001"]},
        )
        ta_body = ta_msgs[1]["content"]
        self.assertIn("[STEP 01]", ta_body)
        self.assertIn("events=3", ta_body)
        self.assertNotIn("[STEP 02]", ta_body)
        self.assertNotIn("CAND:", ta_body)

        ev_div = {
            "d1": _ev("d1", source_type="ecar", event_type="eCAR:PROCESS:CREATE", host="h1", ts=100.0, proc_pid="10", image_path="/tmp/a", command_line="a"),
            "d2": _ev("d2", source_type="ecar", event_type="eCAR:PROCESS:CREATE", host="h1", ts=102.0, proc_pid="10", image_path="/tmp/a", command_line="a"),
            "d3": _ev("d3", source_type="ecar", event_type="eCAR:PROCESS:CREATE", host="h1", ts=103.0, proc_pid="10", image_path="/tmp/a", command_line="a"),
            "d_orth": _ev("d_orth", source_type="sysmon", event_type="Sysmon:1", host="h2", ts=400.0, proc_pid="99", image_path="/tmp/b", command_line="b"),
            "d_step3": _ev("d_step3", source_type="auditd", event_type="auditd:EXECVE", host="h3", ts=700.0, proc_pid="88", image_path="/tmp/c", command_line="c"),
        }
        div_hits = {
            "d_orth": [CandidateHit("d_orth", "universal_rules", "EXEC_TEMP_BINARY", 0.92, ("TA0002",), "anchor")],
        }
        picked_div = select_diverse_evidence(
            ["d1", "d2", "d3", "d_orth", "d_step3"],
            events_by_id=ev_div,
            anchor_ids={"d_orth"},
            pid_to_cluster={"d1": "C001", "d2": "C001", "d3": "C001", "d_orth": "C002", "d_step3": "C003"},
            rule_hits_by_id=div_hits,
            ta="TA0002",
            limit=3,
        )
        self.assertEqual(picked_div[0], "d1")
        self.assertIn("d_orth", picked_div)
        self.assertIn("d_step3", picked_div)
        self.assertNotIn("d2", picked_div)

        st_ta = _make_state(g, [c1], tier=1, rem_budget=0.90)
        st_ta.final_confirmed_ids = ["e-atk", "e-keep"]
        st_ta.proposal = InvestigationProposal(verdict="attack", confirmed_clusters=[c1], attack_summary="ta strong isolation")
        observed_slots: list[tuple[str, bool | None]] = []

        def _capture_ta(**kwargs: object) -> StructuredCallResult:
            mdl = str(kwargs.get("model") or "")
            st_flag = kwargs.get("strong_tier")
            observed_slots.append((mdl, bool(st_flag) if st_flag is not None else None))
            e_al = st_ta.basket.register_event("e-atk", is_discovery=False)
            return StructuredCallResult(
                ok=True,
                data={"tactics": [{"ta": "TA0002", "confidence": 0.92, "evidence_aliases": [e_al]}]},
                response=LLMResponse("{}", mdl, "low", 10, 10, 0.001),
                model=mdl,
                cost_cny=0.001,
            )

        with mock.patch.object(st_ta.router, "call_structured", side_effect=_capture_ta):
            ta_attribute_node(st_ta)
        self.assertEqual(len(observed_slots), 5)
        for mdl, strong_flag in observed_slots:
            if is_flash_model(mdl):
                self.assertFalse(strong_flag)
            else:
                self.assertTrue(strong_flag)

    def test_v23_budget_simulator_concurrent_attribution(self) -> None:
        tmp_dir = Path.cwd() / ".test_v23_sim_tmp"
        if tmp_dir.exists():
            shutil.rmtree(tmp_dir)
        tmp_dir.mkdir(parents=True, exist_ok=True)
        try:
            log_p = tmp_dir / "concurrent.log"
            log_p.write_text(
                "\n".join(
                    [
                        "12:00:00 [INFO] aptagent.app.runner: [1/4] scenario=sc_alpha budget=1.0000 CNY (w=1.00) time_slice=380s tier=1",
                        "12:00:00 [INFO] aptagent.app.runner: [2/4] scenario=sc_beta budget=1.0000 CNY (w=1.00) time_slice=380s tier=1",
                        "12:00:01 [INFO] aptagent.llm: LLM ok: scen=sc_alpha role=triage model=deepseek-v4.1-flash effort=none pt=5000 ct=200 r_chars=0 c_chars=150 dt=1.2s cost=0.0116",
                        "12:00:01 [INFO] aptagent.llm: LLM ok: scen=sc_beta role=triage model=deepseek-v4.1-flash effort=low pt=6000 ct=300 r_chars=0 c_chars=180 dt=1.5s cost=0.0144",
                        "12:00:02 [WARNING] aptagent.llm: LLM call timed out (scen=sc_beta, role=triage, model=glm-5.3-flash, charged=0.0120, err=TimeoutError: sse)",
                        "12:00:02 [INFO] aptagent.llm: LLM ok: scen=sc_gamma role=adjudicator model=hy4 effort=low pt=7000 ct=400 r_chars=0 c_chars=220 dt=2.0s cost=0.0492",
                        "12:00:03 [INFO] aptagent.llm: LLM ok: scen=sc_alpha role=adjudicator model=glm-5.3 effort=low pt=7000 ct=400 r_chars=0 c_chars=220 dt=2.1s cost=0.0672",
                        "12:00:04 [INFO] aptagent.orchestration.triage: [sc_legacy] Triage status=attack attack=3/4 consensus=['C001'] leads=[]",
                        "12:00:05 [INFO] aptagent.llm: LLM ok: role=investigator model=deepseek-v4.1-flash effort=low pt=4000 ct=250 r_chars=0 c_chars=200 dt=1.1s cost=0.0100",
                    ]
                ),
                encoding="utf-8",
            )
            flat, by_scen = _extract_scenario_traces([log_p])
            self.assertEqual(len(flat), 6)
            self.assertEqual(set(by_scen.keys()), {"sc_alpha", "sc_beta", "sc_gamma", "sc_legacy"})
            self.assertNotIn("INFO", by_scen)
            self.assertNotIn("WARNING", by_scen)
            self.assertEqual(len(by_scen["sc_alpha"]), 2)
            self.assertEqual(len(by_scen["sc_beta"]), 2)
            self.assertEqual(len(by_scen["sc_gamma"]), 1)
            self.assertEqual(len(by_scen["sc_legacy"]), 1)
            self.assertTrue(any(rc.is_timeout for rc in by_scen["sc_beta"]))

            sim = simulate_log_to_five_model_platform([log_p], num_scenarios=4, mode="both")
            self.assertEqual(sim["calls"], 5)
            self.assertEqual(sim["timeout_calls"], 1)
            self.assertIn("stateful_stress21", sim)
            self.assertIn("stateful_mixed_17_4", sim)
        finally:
            if tmp_dir.exists():
                shutil.rmtree(tmp_dir)


if __name__ == "__main__":
    unittest.main()
