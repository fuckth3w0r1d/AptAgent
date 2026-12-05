from __future__ import annotations

import json
import math
import shutil
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from scripts.simulate_platform_budget import simulate_log_to_five_model_platform
from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.context.assembler import build_adjudicator_atom_bundle
from submission_agent.context.compactor import compact_messages
from submission_agent.detectors.sequence_detectors import (
    C2BeaconDetector,
    RansomwareFileBurstDetector,
)
from submission_agent.detectors.ta_semantics import (
    _classify_event_tactics,
    is_kerberoast_candidate_spn,
    parse_access_mask,
)
from submission_agent.env.baseline import CrossScenarioBaseline
from submission_agent.env.cluster_builder import _merge_interactive_shell_siblings
from submission_agent.env.cohesion_guard import filter_host_cohesion
from submission_agent.env.graph_builder import ScenarioEntityGraph
from submission_agent.env.models import ActionAtom, DisjointSet, EntityCluster, ProcessNode
from submission_agent.env.witness_extractor import build_cluster_action_atoms, cap_physical_ids
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.client import CallOutcome, LLMResponse, OpenAICompatClient
from submission_agent.llm.router import ModelRouter, StructuredCallResult
from submission_agent.llm.structured import validate_role_output
from submission_agent.orchestration.cluster_selection import find_companion_clusters
from submission_agent.orchestration.ledger import InvestigationLedger, StepHypothesis
from submission_agent.orchestration.nodes.adjudicate import adjudicate_node
from submission_agent.orchestration.nodes.challenge import challenge_node
from submission_agent.orchestration.state import (
    InvestigationProposal,
    InvestigationState,
    ScenarioRunContext,
)
from submission_agent.orchestration.ta_calibrator import aggregate_voted_tactics
from submission_agent.parsers.auditd import _decode_saddr, parse_auditd_record
from submission_agent.parsers.registry import (
    ParserRegistry,
    _parse_zeek_tsv_header,
    _parse_zeek_tsv_record,
)
from submission_agent.parsers.structured_logs import parse_suricata_eve_record
from submission_agent.parsers.windows_xml import parse_windows_xml_record
from submission_agent.parsers.zeek import parse_zeek_record
from submission_agent.schema import (
    CandidateHit,
    IndexedRef,
    NormalizedEvent,
    is_tenant_cloud_domain,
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
    image_path: str = "",
    command_line: str = "",
    target_path: str = "",
    src_ip: str = "",
    dst_ip: str = "",
    dst_port: str = "",
    domain: str = "",
    uid: str = "",
    object_id: str = "",
    logon_id: str = "",
    extra: dict[str, Any] | None = None,
) -> NormalizedEvent:
    return NormalizedEvent(
        physical_id=pid,
        filepath=f"data/{host}/log.json",
        linenumber=1,
        source_type=source_type,
        timestamp=ts,
        host=host,
        event_type=event_type,
        action=action,
        user=user,
        image_path=image_path,
        command_line=command_line,
        target_path=target_path,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=dst_port,
        domain=domain,
        uid=uid,
        object_id=object_id,
        logon_id=logon_id,
        extra=extra or {},
    )


def _make_state(
    graph: ScenarioEntityGraph,
    clusters: list[EntityCluster],
    *,
    models: list[str] | None = None,
    tier: int = 1,
    rem_budget: float = 0.80,
) -> InvestigationState:
    cfg = PipelineConfig.load()
    avail = models or ["deepseek-v4.1-flash", "glm-5.3", "glm-5.3-flash", "hy4", "hy4-flash"]
    budget = BudgetTracker(max_budget_cny=10.0, total_time_limit_seconds=600.0)
    client = OpenAICompatClient(base_url="http://localhost:9999/v1", api_key="dummy", budget=budget, max_retries=0)
    basket = EvidenceBasket(graph)
    toolbox = ForensicToolbox(graph, basket)
    ctx = ScenarioRunContext(
        scenario_name=graph.scenario_name,
        index_path=Path("Label_Index.json"),
        data_dir=Path("."),
        config=cfg,
        runtime_env=RuntimeEnv(
            answer_path="",
            data_path="",
            openai_base_url="http://localhost:9999/v1",
            openai_api_key="dummy",
            openai_models=avail,
        ),
        budget=budget,
        llm_client=client,
        scenario_budget_cny=rem_budget,
        scenario_time_limit_seconds=380.0,
        cross_scenario_baseline=CrossScenarioBaseline(num_online_scenarios=5),
    )
    st = InvestigationState(
        ctx=ctx,
        scenario_deadline=None,
        can_use_llm=True,
        tier=tier,
        graph=graph,
        basket=basket,
        toolbox=toolbox,
        router=ModelRouter(client=client, config=cfg, available_models=avail),
        initial_clusters=list(clusters),
        rem_budget=rem_budget,
    )
    basket.register_visible_clusters([c.cluster_id for c in clusters], is_initial=True)
    return st


class TestV21Features(unittest.TestCase):
    def test_wave1_parsers_and_schema(self) -> None:
        self.assertTrue(is_tenant_cloud_domain("payload.s3.amazonaws.com"))
        self.assertFalse(is_tenant_cloud_domain("evil.example"))

        ipv6_hex = "0A0020260000000020010DB8000000000000000000000001"
        self.assertEqual(_decode_saddr(ipv6_hex), ("2001:db8:0:0:0:0:0:1", "8230"))

        raw_aud = "node=srv-01 type=EXECVE msg=audit(1704100000.123:42): argc=2 a0=whoami a1=-a"
        aud_ev = parse_auditd_record(IndexedRef("a1", "audit.log", 1), {"raw_text": raw_aud})
        self.assertEqual(aud_ev.host, "srv-01")
        self.assertEqual(aud_ev.action, "EXECVE")

        sur_obj = {
            "timestamp": "2024-01-01T10:00:00Z",
            "event_type": "alert",
            "src_ip": "198.51.100.5",
            "src_port": 51234,
            "dest_ip": "10.0.0.8",
            "dest_port": 443,
            "alert": {"signature": "ET TROJAN Beacon", "severity": 1},
        }
        sur_ev = parse_suricata_eve_record(IndexedRef("s1", "data/net/eve.json", 1), sur_obj)
        self.assertEqual(sur_ev.source_type, "ids_alert")
        self.assertEqual(sur_ev.event_type, "suricata:alert")
        self.assertEqual(sur_ev.dst_port, "443")

        nd_parser, _ = ParserRegistry.resolve("data/net/events.ndjson", sample_lines=[json.dumps(sur_obj)])
        nd_ev = nd_parser(IndexedRef("nd1", "data/net/events.ndjson", 1), sur_obj)
        self.assertEqual(nd_ev.source_type, "ids_alert")

        tsv_hdr = "#separator \\x09\n#path\tconn\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state"
        tsv_line = "1704100000.0\tCuid123\t10.0.0.5\t55555\t198.51.100.7\t443\ttcp\t-\t-\t120\t240\tSF"
        sep, fields, stream = _parse_zeek_tsv_header(tsv_hdr.splitlines())
        tsv_ev = _parse_zeek_tsv_record(IndexedRef("tsv1", "data/net/conn.log", 1), {"raw_text": tsv_line}, sep=sep, fields=fields, stream=stream)
        self.assertEqual(tsv_ev.source_type, "zeek_conn")
        self.assertEqual(tsv_ev.uid, "Cuid123")

        zfile = parse_zeek_record(
            IndexedRef("zf1", "data/net/zeek_files.json", 1),
            {"ts": 1704100000.0, "fuid": "F999", "conn_uids": ["C777"], "filename": "payload.exe"},
            zeek_stream="files",
        )
        self.assertEqual(zfile.object_id, "F999")
        self.assertEqual(zfile.uid, "C777")

        xml_svc = (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            '<System><Provider Name="Service Control Manager"/><EventID>7045</EventID>'
            '<TimeCreated SystemTime="2024-01-01T10:00:00Z"/><Execution ProcessID="620"/>'
            '<Channel>System</Channel><Computer>WKS-01</Computer></System>'
            '<EventData><Data Name="ServiceName">EvilSvc</Data>'
            '<Data Name="ImagePath">C:\\Temp\\evil.exe</Data></EventData></Event>'
        )
        ev_7045 = parse_windows_xml_record(IndexedRef("w7045", "data/WKS/sys.xml", 1), {"raw_text": xml_svc})
        self.assertEqual(ev_7045.pid, "")
        self.assertEqual(ev_7045.extra.get("exec_pid"), "620")

        xml_ps = (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            '<System><Provider Name="Microsoft-Windows-PowerShell"/><EventID>4104</EventID>'
            '<TimeCreated SystemTime="2024-01-01T10:00:00Z"/><Execution ProcessID="4100"/>'
            '<Channel>Microsoft-Windows-PowerShell/Operational</Channel><Computer>WKS-01</Computer></System>'
            '<EventData><Data Name="ScriptBlockText">Invoke-WebRequest http://evil</Data></EventData></Event>'
        )
        ev_ps = parse_windows_xml_record(IndexedRef("w4104", "data/WKS/ps.xml", 1), {"raw_text": xml_ps})
        self.assertEqual(ev_ps.pid, "4100")

    def test_wave2_smooth_baseline_and_family_priors(self) -> None:
        scores: list[float] = []
        for n in range(5, 16):
            bl = CrossScenarioBaseline(
                num_online_scenarios=n,
                num_prior_scenarios=3,
                prior_df={"t1": 0},
                online_df={"t1": 2},
                online_total={"t1": 4},
                per_scenario_counts={"sc0": {"t1": 1}},
                modality_online_df={"sysmon": n},
                per_scenario_modalities={"sc0": {"sysmon"}},
                prior_family_scenarios={"sysmon": 3},
            )
            scores.append(bl.novelty_score("sc0", "t1", local_count=1, source_family="sysmon"))
        for i in range(len(scores) - 1):
            self.assertLessEqual(abs(scores[i + 1] - scores[i]), 0.16)

        bl_bg = CrossScenarioBaseline(
            num_online_scenarios=3,
            per_scenario_counts={"sc0": {"bg_h": 8}},
            per_scenario_tpl_spans={"sc0": {"bg_h": (1000, 1300)}},
        )
        self.assertTrue(bl_bg.is_within_scenario_background("sc0", "bg_h"))

    def test_wave3_ta_semantics_c2_beacon_and_ransomware(self) -> None:
        self.assertEqual(parse_access_mask("0x1010"), 0x1010)
        self.assertTrue(is_kerberoast_candidate_spn("MSSQLSvc/sql01.corp.local:1433"))
        self.assertFalse(is_kerberoast_candidate_spn("krbtgt/corp.local"))

        hits = [CandidateHit("x1", "universal_rules", "PERSIST_REG_RUN_KEY", 0.85, ("TA0003",), "run key")]
        ev_reg = _ev("x1", event_type="Sysmon:13", action="13", target_path=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Evil")
        tacs = _classify_event_tactics(ev_reg, is_multi_host=False, rule_hits=hits)
        self.assertIn("TA0003", tacs)

        c2 = C2BeaconDetector(min_hits=6)
        valid_c2: set[str] = set()
        for i in range(6):
            pid = f"bc-{i}"
            valid_c2.add(pid)
            c2.observe(
                _ev(
                    pid,
                    source_type="sysmon",
                    event_type="Sysmon:3",
                    action="3",
                    ts=1704100000.0 + i * 30.0,
                    image_path=r"C:\Temp\agent.exe",
                    src_ip="10.0.0.5",
                    dst_ip="198.51.100.77",
                    dst_port="443",
                )
            )
        c2_hits = c2.finalize(valid_c2)
        self.assertTrue(any(h.rule_id == "C2_PERIODIC_BEACONING" and math.isclose(h.score, 0.84) for h in c2_hits))

        ran = RansomwareFileBurstDetector()
        valid_ran: set[str] = set()
        for i in range(8):
            pid = f"rk-{i}"
            valid_ran.add(pid)
            ran.observe(
                _ev(
                    pid,
                    source_type="ecar",
                    event_type="eCAR:FILE:RENAME",
                    action="RENAME",
                    ts=1704100000.0 + i,
                    image_path=r"C:\Temp\crypt.exe",
                    target_path=f"C:\\Users\\alice\\Documents\\doc_{i}.qazxsw",
                )
            )
        ran_hits = ran.finalize(valid_ran)
        self.assertTrue(any(h.rule_id == "IMPACT_RANSOMWARE_BURST" for h in ran_hits))

    def test_wave4_action_atoms_and_cohesion_guard(self) -> None:
        g = ScenarioEntityGraph("v21-atoms")
        ev_ecar = _ev("p-ecar", source_type="ecar", event_type="eCAR:PROCESS:CREATE", action="CREATE", image_path=r"C:\Temp\dropper.exe")
        ev_term = _ev("p-term", source_type="ecar", event_type="eCAR:PROCESS:TERMINATE", action="TERMINATE", ts=1704100050.0, image_path=r"C:\Temp\dropper.exe")
        ev_sys = _ev("p-sys", source_type="sysmon", event_type="Sysmon:11", action="11", ts=1704100010.0, image_path=r"C:\Temp\dropper.exe", target_path=r"C:\Temp\stage.dll")
        ev_fcr = _ev("p-fcr", source_type="ecar", event_type="eCAR:FILE:CREATE", action="CREATE", ts=1704100011.0, image_path=r"C:\Temp\dropper.exe", target_path=r"C:\Temp\stage.dll")
        for ev in (ev_ecar, ev_term, ev_sys, ev_fcr):
            g.events[ev.physical_id] = ev
        g.rule_hits_by_id["p-ecar"] = [CandidateHit("p-ecar", "universal_rules", "EXEC_TEMP_BINARY", 0.90, ("TA0002",), "temp exec")]
        node = ProcessNode(
            key="wks-01:p1",
            host="wks-01",
            image=r"C:\Temp\dropper.exe",
            create_ts=1704100000.0,
            create_ids=["p-ecar"],
            term_ids=["p-term"],
            action_ids=["p-sys", "p-fcr"],
            has_novel_image=True,
        )
        g.procs[node.key] = node
        cl = EntityCluster(
            cluster_id="C001",
            hosts=["wks-01"],
            start_ts=1704100000.0,
            end_ts=1704100050.0,
            score=6.0,
            process_keys=[node.key],
            event_ids=["p-ecar", "p-term", "p-sys", "p-fcr"],
            core_witness_ids=["p-ecar", "p-term", "p-sys", "p-fcr"],
            max_rule_score=0.90,
            has_novel_image=True,
        )
        atoms = build_cluster_action_atoms(g, cl)
        self.assertEqual(len(atoms), 2)
        exec_atom = next(a for a in atoms if a.atom_type == "exec")
        file_atom = next(a for a in atoms if a.atom_type == "file")
        self.assertTrue(exec_atom.is_locked)
        self.assertEqual(exec_atom.tier, "T1_ANCHOR")
        self.assertIn("p-term", exec_atom.member_pids)
        self.assertEqual(set(file_atom.member_pids), {"p-sys", "p-fcr"})

        cl.action_atoms = atoms
        capped = cap_physical_ids(
            graph=g,
            clusters=[cl],
            excluded_pids=set(),
            extra_ids=[],
            must_keep_ids=["p-ecar"],
            max_physical_ids=2,
            apply_cohesion=False,
        )
        self.assertIn("p-ecar", capped)
        self.assertLessEqual(len(capped), 2)

        ev_tls = _ev("net-tls", source_type="zeek_ssl", event_type="zeek:ssl", action="ssl", dst_ip="142.250.16.160", dst_port="443", domain="metrics.newrelic.app")
        ev_dll = _ev("mod-sys", source_type="ecar", event_type="eCAR:MODULE:LOAD", action="LOAD", image_path=r"C:\Temp\dropper.exe", target_path=r"C:\Windows\System32\rpcrt4.dll")
        g.events["net-tls"] = ev_tls
        g.events["mod-sys"] = ev_dll
        g.ext_ip_total_hits["142.250.16.160"] = 1
        bystander_node = ProcessNode(
            key="wks-01:cargo",
            host="wks-01",
            image="/usr/bin/cargo",
            create_ts=1704100100.0,
            flow_events=[ev_tls],
        )
        cont_node = ProcessNode(
            key="wks-01:svchost",
            host="wks-01",
            image=r"C:\Windows\System32\svchost.exe",
            create_ts=1704100200.0,
            has_novel_image=True,
        )
        node.module_events.append(ev_dll)
        g.procs[bystander_node.key] = bystander_node
        g.procs[cont_node.key] = cont_node
        cl_mix = EntityCluster(
            cluster_id="C002",
            hosts=["wks-01"],
            start_ts=1704100000.0,
            end_ts=1704100200.0,
            score=6.0,
            process_keys=[node.key, bystander_node.key, cont_node.key],
            event_ids=["p-ecar", "mod-sys", "net-tls"],
            core_witness_ids=["p-ecar", "mod-sys", "net-tls"],
            max_rule_score=0.90,
            has_novel_image=True,
        )
        atoms_mix = build_cluster_action_atoms(g, cl_mix)
        tls_atom = next(a for a in atoms_mix if a.primary_pid == "net-tls")
        dll_atom = next(a for a in atoms_mix if a.primary_pid == "mod-sys")
        self.assertFalse(tls_atom.is_locked)
        self.assertTrue(dll_atom.is_locked)
        ev_cont_dll = _ev("mod-cont", source_type="ecar", event_type="eCAR:MODULE:LOAD", action="LOAD", image_path=r"C:\Windows\System32\svchost.exe", target_path=r"C:\Windows\System32\rpcrt4.dll")
        g.events["mod-cont"] = ev_cont_dll
        cont_node.module_events.append(ev_cont_dll)
        cl_cont = EntityCluster(
            cluster_id="C003",
            hosts=["wks-01"],
            start_ts=1704100200.0,
            end_ts=1704100205.0,
            score=2.0,
            process_keys=[cont_node.key],
            event_ids=["mod-cont"],
            core_witness_ids=["mod-cont"],
        )
        atoms_cont = build_cluster_action_atoms(g, cl_cont)
        self.assertFalse(atoms_cont[0].is_locked)

        g.events.update({f"ev-k{i}": _ev(f"ev-k{i}", host="wks-01") for i in range(76)})
        cl_76 = EntityCluster(
            cluster_id="C010",
            hosts=["wks-01"],
            start_ts=1704100300.0,
            end_ts=1704100360.0,
            score=5.5,
            process_keys=["wks-01:p_novel"],
            event_ids=[f"ev-k{i}" for i in range(76)],
            core_witness_ids=[f"ev-k{i}" for i in range(76)],
            has_novel_image=True,
        )
        g.clusters = [cl_mix, cl_76]
        comps_76 = find_companion_clusters(g, [cl_mix])
        self.assertEqual([c.cluster_id for c in comps_76], ["C010"])

        g_coh = ScenarioEntityGraph("v21-coh")
        e1 = _ev("a1", host="wks-01", ts=1704100000.0)
        e_term = _ev("t1", host="wks-01", ts=1704190000.0, event_type="Sysmon:5", action="5")
        e2 = _ev("b1", host="wks-02", ts=1704190005.0)
        for ev in (e1, e_term, e2):
            g_coh.events[ev.physical_id] = ev
        g_coh.rule_hits_by_id["a1"] = [CandidateHit("a1", "universal_rules", "EXEC_PS_ENCODED", 0.90, ("TA0002",), "anchor")]
        kept, pruned = filter_host_cohesion(g_coh, ["a1", "t1", "b1"])
        self.assertIn("a1", kept)
        self.assertNotIn("b1", kept)
        self.assertEqual(pruned, {"wks-02"})

    def test_wave5_challenge_adjudicate_atoms_and_compactor(self) -> None:
        g = ScenarioEntityGraph("v21-orch")
        e1 = _ev("e1", host="wks-01", image_path=r"C:\Temp\evil.exe")
        e2 = _ev("e2", host="wks-01", event_type="Sysmon:11", action="11", image_path=r"C:\Temp\evil.exe", target_path=r"C:\Temp\tmp.txt")
        e_ex = _ev("ex1", host="wks-01", event_type="Sysmon:3", action="3", dst_ip="198.51.100.88", dst_port="443")
        for ev in (e1, e2, e_ex):
            g.events[ev.physical_id] = ev
        g.rule_hits_by_id["e1"] = [CandidateHit("e1", "universal_rules", "EXEC_TEMP_BINARY", 0.90, ("TA0002",), "evil")]
        cl = EntityCluster(
            cluster_id="C001",
            hosts=["wks-01"],
            start_ts=1704100000.0,
            end_ts=1704100005.0,
            score=6.0,
            event_ids=["e1", "e2"],
            core_witness_ids=["e1", "e2"],
            max_rule_score=0.90,
            has_novel_image=True,
            action_atoms=[
                ActionAtom(atom_id="A1", cluster_id="C001", host="wks-01", proc_key="p1", atom_type="exec", ts=1.0, primary_pid="e1", member_pids=["e1"], non_term_pids=["e1"], tier="T1_ANCHOR", max_rule_score=0.90, is_locked=True),
                ActionAtom(atom_id="A2", cluster_id="C001", host="wks-01", proc_key="p1", atom_type="file", ts=2.0, primary_pid="e2", member_pids=["e2"], non_term_pids=["e2"], tier="T2_SKELETON", max_rule_score=0.0, is_locked=False),
            ],
        )
        g.clusters = [cl]
        g.cluster_by_id = {"C001": cl}
        st = _make_state(g, [cl], tier=1, rem_budget=0.80)
        st.proposal = InvestigationProposal(
            verdict="attack",
            confirmed_clusters=[cl],
            extra_pids=["ex1"],
            confidence=0.88,
            tool_turns=1,
        )

        st_skip = _make_state(g, [cl], tier=1, rem_budget=0.80)
        st_skip.proposal = st.proposal
        challenge_node(st_skip)
        self.assertFalse(st_skip.challenge.ran)

        st.triage.benign_votes = 1
        ch_resp = StructuredCallResult(
            ok=True,
            data={
                "verdict": "prune",
                "risk_level": "medium",
                "suspect_benign_clusters": [],
                "suspect_bystander_atoms": ["A2"],
                "objections": ["A2 looks routine"],
            },
            response=LLMResponse("{}", "glm-5.3", "low", 10, 10, 0.002),
            model="glm-5.3",
            cost_cny=0.002,
        )
        with mock.patch.object(st.router, "call_structured", return_value=ch_resp):
            challenge_node(st)
        self.assertTrue(st.challenge.ran)
        self.assertEqual(st.challenge.suspect_bystander_atoms, ["A2"])

        adj_resp = StructuredCallResult(
            ok=True,
            data={
                "action": "finalize",
                "verdict": "attack",
                "confirmed_clusters": ["C001"],
                "exclude_atom_ids": ["A1", "A2"],
                "confidence": 0.90,
            },
            response=LLMResponse("{}", "deepseek-v4.1-flash", "low", 10, 10, 0.001),
            model="deepseek-v4.1-flash",
            cost_cny=0.001,
        )
        with mock.patch.object(st.router, "call_structured", return_value=adj_resp):
            adjudicate_node(st)
        self.assertIn("e1", st.final_confirmed_ids)
        self.assertNotIn("e2", st.final_confirmed_ids)
        self.assertIn("ex1", st.final_confirmed_ids)

        ledger = InvestigationLedger()
        ledger.add_hypothesis(StepHypothesis(step_id="S1", summary="confirmed", core_aliases=["E1"], cluster_ids=["C001"]))
        big_head = "Scenario: test\n" + "\n".join(f"[C{i:03d}] line {i} routine info padding" for i in range(1, 350))
        msgs = [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": big_head},
            {"role": "assistant", "content": "call tool"},
            {"role": "user", "content": "tool out " * 500},
            {"role": "assistant", "content": "call 2"},
            {"role": "user", "content": "tool out 2 " * 500},
        ]
        compacted = compact_messages(msgs, ledger=ledger, max_total_chars=8000)
        self.assertLessEqual(len(compacted[1]["content"]), 6200)

    def test_wave6_router_aimd_structured_and_stateful_sim(self) -> None:
        val_ch = validate_role_output(
            "challenge",
            {
                "verdict": "prune",
                "risk_level": "HIGH",
                "suspect_benign_clusters": ["C001", "C999"],
                "suspect_bystander_atoms": ["A2"],
                "objections": ["noisy"],
            },
            valid_clusters={"C001"},
        )
        self.assertTrue(val_ch.ok)
        self.assertEqual(val_ch.normalized["suspect_benign_clusters"], ["C001"])
        self.assertEqual(val_ch.normalized["risk_level"], "high")

        val_ta = validate_role_output(
            "ta_specialist",
            {"tactics": [{"ta": "TA0002", "confidence": 0.9, "evidence_aliases": ["E1", "E999"]}]},
            valid_aliases={"E1"},
        )
        self.assertTrue(val_ta.ok)
        self.assertEqual(val_ta.normalized["tactics"][0]["evidence_aliases"], ["E1"])

        cfg = PipelineConfig.load()
        budget = BudgetTracker(max_budget_cny=10.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(base_url="http://localhost:9999/v1", api_key="k", budget=budget, max_retries=0, max_inflight_requests=6)
        client._shrink_inflight_limit("limit 3")
        self.assertEqual(client._max_inflight, 3)
        for _ in range(10):
            client._record_inflight_success()
        self.assertEqual(client._max_inflight, 4)

        router = ModelRouter(
            client=client,
            config=cfg,
            available_models=["deepseek-v4.1-flash", "glm-5.3", "glm-5.3-flash", "hy4", "hy4-flash"],
        )
        called_models: list[str] = []

        def _fake_chat(**kwargs: object) -> CallOutcome:
            mdl = str(kwargs.get("model") or "")
            called_models.append(mdl)
            if len(called_models) == 1:
                return CallOutcome(
                    response=None,
                    timed_out=False,
                    error="scenario_budget_exhausted",
                    charged_cny=0.0,
                )
            return CallOutcome(
                response=LLMResponse(
                    '{"action":"finalize","verdict":"attack","confirmed_clusters":["C001"]}',
                    mdl,
                    "none",
                    10,
                    10,
                    0.001,
                    {"action": "finalize", "verdict": "attack", "confirmed_clusters": ["C001"]},
                ),
                error="",
                charged_cny=0.001,
            )

        with mock.patch.object(client, "chat_completion_outcome", side_effect=_fake_chat):
            res = router.call_structured(
                role="adjudicator",
                messages=[{"role": "user", "content": "x" * 2000}],
                model="glm-5.3",
                scenario_budget_remaining_cny=0.05,
                strong_tier=True,
                valid_clusters={"C001"},
            )
        self.assertTrue(res.ok)
        self.assertEqual(called_models, ["glm-5.3", "glm-5.3-flash"])

        tmp_dir = Path.cwd() / ".test_v21_sim_tmp"
        if tmp_dir.exists():
            shutil.rmtree(tmp_dir)
        tmp_dir.mkdir(parents=True, exist_ok=True)
        try:
            log_p = tmp_dir / "v21.log"
            log_p.write_text(
                "\n".join(
                    [
                        "12:00:00 [INFO] aptagent.app.runner: [1/1] scenario=sc_demo budget=0.9000 CNY (w=1.00) time_slice=380s tier=1",
                        "12:00:01 [INFO] aptagent.llm: LLM ok: role=triage model=deepseek-v4.1-flash effort=low pt=6000 ct=300 r_chars=0 c_chars=200 dt=1.0s cost=0.0120",
                        "12:00:02 [INFO] aptagent.llm: LLM ok: role=challenge model=glm-5.3 effort=low pt=4000 ct=250 r_chars=0 c_chars=200 dt=1.0s cost=0.0300",
                        "12:00:03 [INFO] aptagent.llm: LLM ok: role=adjudicator model=hy4 effort=none pt=8000 ct=350 r_chars=0 c_chars=250 dt=1.0s cost=0.0300",
                    ]
                ),
                encoding="utf-8",
            )
            sim = simulate_log_to_five_model_platform([log_p], num_scenarios=1, mode="both")
            self.assertIn("stateful_mixed_17_4", sim)
            self.assertIn("stateful_stress21", sim)
            stress = sim["stateful_stress21"]
            assert isinstance(stress, dict)
            self.assertEqual(stress["scenarios_replayed"], 21)
            self.assertTrue(stress["safe_for_b_board"])
        finally:
            if tmp_dir.exists():
                shutil.rmtree(tmp_dir)

    def test_wave7_assembler_ext_ip_lock_zeek_and_ta0002_backfill(self) -> None:
        g = ScenarioEntityGraph("v21-w7-ext")
        ev_dev_exec = _ev(
            "dev-exec",
            host="srv-01",
            ts=1704100000.0,
            image_path="/usr/bin/cargo",
            command_line="cargo clippy",
        )
        ev_dev_flow = _ev(
            "dev-flow",
            event_type="Sysmon:3",
            action="3",
            host="srv-01",
            ts=1704100001.0,
            image_path="/usr/bin/cargo",
            command_line="cargo clippy",
            dst_ip="142.250.10.20",
            dst_port="443",
            domain="metrics.newrelic.app",
            uid="ZUID_DEV_1",
        )
        ev_dev_zeek = _ev(
            "dev-zeek",
            source_type="zeek_ssl",
            event_type="zeek:ssl",
            action="ssl",
            host="sensor",
            ts=1704100001.0,
            dst_ip="142.250.10.20",
            dst_port="443",
            domain="metrics.newrelic.app",
            uid="ZUID_DEV_1",
        )
        ev_c2_flow = _ev(
            "c2-flow",
            source_type="zeek_ssl",
            event_type="zeek:ssl",
            action="ssl",
            host="sensor",
            ts=1704100005.0,
            image_path="/tmp/.cache/agent",
            dst_ip="198.51.100.77",
            dst_port="443",
            uid="ZUID_C2_1",
        )
        for ev in (ev_dev_exec, ev_dev_flow, ev_dev_zeek, ev_c2_flow):
            g.events[ev.physical_id] = ev
        g.zeek_by_uid["ZUID_DEV_1"] = ["dev-zeek"]
        g.zeek_by_uid["ZUID_C2_1"] = ["c2-flow"]
        g.ext_ip_c2_rule_ips.add("198.51.100.77")
        c2_hit = CandidateHit(
            physical_id="c2-flow",
            detector="universal",
            rule_id="C2_SELF_SIGNED_IP_CERT",
            score=0.90,
            tactics=("TA0011",),
            reason="self-signed IP cert",
        )
        g.rule_hits_by_id["c2-flow"] = [c2_hit]
        g.procs["pk-dev"] = ProcessNode(
            key="pk-dev",
            host="srv-01",
            image="/usr/bin/cargo",
            command_line="cargo clippy",
            create_ids=["dev-exec"],
            flow_events=[ev_dev_flow],
            zeek_uids={"ZUID_DEV_1"},
            has_novel_image=False,
        )
        g.procs["pk-c2"] = ProcessNode(
            key="pk-c2",
            host="srv-01",
            image="/tmp/.cache/agent",
            flow_events=[ev_c2_flow],
            zeek_uids={"ZUID_C2_1"},
            has_novel_image=False,
            rule_hits=[c2_hit],
        )
        cl = EntityCluster(
            cluster_id="C001",
            hosts=["srv-01"],
            start_ts=1704100000.0,
            end_ts=1704100005.0,
            score=4.0,
            process_keys=["pk-dev", "pk-c2"],
            core_witness_ids=["dev-exec", "dev-flow", "dev-zeek", "c2-flow"],
            event_ids=["dev-exec", "dev-flow", "dev-zeek", "c2-flow"],
        )
        g.clusters = [cl]
        basket = EvidenceBasket(g)
        _, proc_id_to_pids, locked_proc_ids, _, _, _ = build_adjudicator_atom_bundle(
            graph=g,
            basket=basket,
            confirmed_clusters=[cl],
            extra_pids=[],
            excluded_pids=set(),
            attack_summary="suspected c2",
            pid_to_clusters={},
            max_events=80,
        )
        dev_ptags = [pt for pt, pids in proc_id_to_pids.items() if "dev-exec" in pids]
        c2_ptags = [pt for pt, pids in proc_id_to_pids.items() if "c2-flow" in pids]
        self.assertEqual(len(dev_ptags), 1)
        self.assertEqual(len(c2_ptags), 1)
        self.assertNotIn(dev_ptags[0], locked_proc_ids)
        self.assertIn("dev-zeek", proc_id_to_pids[dev_ptags[0]])
        self.assertIn(c2_ptags[0], locked_proc_ids)

        ev_flow_only = _ev(
            "flow1",
            source_type="zeek_conn",
            event_type="zeek:conn",
            action="conn",
            dst_ip="198.51.100.77",
            dst_port="443",
        )
        ev_p1 = _ev(
            "p1",
            source_type="ecar",
            event_type="eCAR:PROCESS:CREATE",
            action="CREATE",
            host="srv-01",
            ts=1704100010.0,
            image_path="/usr/bin/curl",
            command_line="curl 198.51.100.77",
        )
        ev_p2 = _ev(
            "p2",
            source_type="sysmon",
            event_type="Sysmon:1",
            action="1",
            host="srv-01",
            ts=1704100025.0,
            image_path="/usr/bin/id",
            command_line="id",
        )
        ev_p3 = _ev(
            "p3",
            source_type="auditd",
            event_type="auditd:EXECVE",
            action="EXECVE",
            host="srv-02",
            ts=1704100040.0,
            image_path="/bin/uname",
            command_line="uname -a",
        )
        events_by_id = {ev.physical_id: ev for ev in (ev_flow_only, ev_p1, ev_p2, ev_p3)}
        voted = aggregate_voted_tactics(
            [[{"ta": "TA0002", "confidence": 0.9, "evidence_aliases": ["flow1"]}]] * 3,
            alias_to_pid={"flow1": "flow1"},
            confirmed_ids=["flow1", "p1", "p2", "p3"],
            events_by_id=events_by_id,
            rule_hits_by_id={},
            ta_evidence_limit=3,
            sample_families=["deepseek", "hy4", "glm"],
        )
        self.assertEqual(len(voted.get("TA0002", [])), 3)
        self.assertTrue(any(pid in {"p1", "p2", "p3"} for pid in voted["TA0002"]))

        g_sh = ScenarioEntityGraph("v21-w7-shell")
        n_bash = ProcessNode(
            key="app-01:bash",
            host="app-01",
            image="/bin/bash",
            command_line="-bash",
            child_keys=["app-01:lina1", "app-01:lina2", "app-01:nano"],
        )
        n_l1 = ProcessNode(
            key="app-01:lina1",
            host="app-01",
            parent_key="app-01:bash",
            parent_image="/bin/bash",
            image="/usr/local/bin/lina",
            has_novel_image=True,
        )
        n_l2 = ProcessNode(
            key="app-01:lina2",
            host="app-01",
            parent_key="app-01:bash",
            parent_image="/bin/bash",
            image="/usr/local/bin/show",
            has_novel_image=True,
        )
        n_nano = ProcessNode(
            key="app-01:nano",
            host="app-01",
            parent_key="app-01:bash",
            parent_image="/bin/bash",
            image="/usr/bin/nano",
            command_line="nano /etc/app.conf",
            has_novel_image=False,
            max_novelty=0.95,
        )
        for pn in (n_bash, n_l1, n_l2, n_nano):
            g_sh.procs[pn.key] = pn
        dsu_sh = DisjointSet()
        _merge_interactive_shell_siblings(
            g_sh,
            {"app-01:lina1", "app-01:lina2", "app-01:nano"},
            dsu_sh,
        )
        self.assertEqual(dsu_sh.find("P:app-01:lina1"), dsu_sh.find("P:app-01:lina2"))
        self.assertNotEqual(dsu_sh.find("P:app-01:lina1"), dsu_sh.find("P:app-01:nano"))

        cfg_rt = PipelineConfig.load()
        bgt_rt = BudgetTracker(max_budget_cny=5.0, total_time_limit_seconds=300.0)
        cli_rt = OpenAICompatClient(base_url="http://localhost:9999/v1", api_key="dummy", budget=bgt_rt, max_retries=0)
        rtr_rt = ModelRouter(client=cli_rt, config=cfg_rt, available_models=["glm-5.3-flash", "deepseek-v4.1-flash"])
        seen_efforts: list[tuple[str, str]] = []

        def _fake_fallback_chat(**kwargs: Any) -> CallOutcome:
            mdl = str(kwargs["model"])
            eff = str(kwargs["reasoning_effort"])
            seen_efforts.append((mdl, eff))
            if "glm" in mdl:
                return CallOutcome(response=None, error="TimeoutError: deadline", timed_out=True, charged_cny=0.001)
            return CallOutcome(
                response=LLMResponse(
                    '{"action":"finalize","verdict":"attack","confirmed_clusters":["C001"]}',
                    mdl,
                    eff,
                    10,
                    10,
                    0.001,
                    {"action": "finalize", "verdict": "attack", "confirmed_clusters": ["C001"]},
                ),
                error="",
                charged_cny=0.001,
            )

        with mock.patch.object(cli_rt, "chat_completion_outcome", side_effect=_fake_fallback_chat):
            res_rt = rtr_rt.call_structured(
                role="triage",
                messages=[{"role": "user", "content": "check"}],
                model="glm-5.3-flash",
                effort_override="none",
                scenario_budget_remaining_cny=0.5,
                valid_clusters={"C001"},
            )
        self.assertTrue(res_rt.ok)
        self.assertEqual(seen_efforts, [("glm-5.3-flash", "low"), ("deepseek-v4.1-flash", "none")])

        voted_3of5 = aggregate_voted_tactics(
            [[{"ta": "TA0002", "confidence": 0.78, "evidence_aliases": ["flow1"]}]] * 3
            + [[{"ta": "TA0011", "confidence": 0.90, "evidence_aliases": ["flow1"]}]] * 2,
            alias_to_pid={"flow1": "flow1"},
            confirmed_ids=["flow1", "p1", "p2", "p3"],
            events_by_id=events_by_id,
            rule_hits_by_id={},
            ta_evidence_limit=3,
            sample_families=["deepseek", "hy4", "glm", "deepseek", "hy4"],
        )
        self.assertEqual(len(voted_3of5.get("TA0002", [])), 3)
        voted_2of5 = aggregate_voted_tactics(
            [[{"ta": "TA0002", "confidence": 0.78, "evidence_aliases": ["flow1"]}]] * 2
            + [[{"ta": "TA0011", "confidence": 0.90, "evidence_aliases": ["flow1"]}]] * 3,
            alias_to_pid={"flow1": "flow1"},
            confirmed_ids=["flow1", "p1", "p2", "p3"],
            events_by_id=events_by_id,
            rule_hits_by_id={},
            ta_evidence_limit=3,
            sample_families=["deepseek", "hy4", "glm", "deepseek", "hy4"],
        )
        self.assertNotIn("TA0002", voted_2of5)

        g_comp = ScenarioEntityGraph("v21-w7-comp")
        ev_anc = _ev(
            "anc1",
            source_type="zeek_x509",
            event_type="zeek:x509",
            action="x509",
            host="app-01",
            ts=1704100000.0,
            dst_ip="198.51.100.77",
        )
        ev_n1 = _ev("n1", host="app-01", ts=1704100020.0, image_path="/usr/local/bin/lina")
        ev_n2 = _ev("n2", host="app-01", ts=1704100030.0, image_path="/usr/local/bin/show")
        for ev in (ev_anc, ev_n1, ev_n2):
            g_comp.events[ev.physical_id] = ev
        g_comp.procs["app-01:anc"] = ProcessNode(
            key="app-01:anc",
            host="app-01",
            image="/usr/bin/java",
            create_ids=["anc1"],
            rule_hits=[
                CandidateHit(
                    physical_id="anc1",
                    detector="universal",
                    rule_id="C2_SELF_SIGNED_IP_CERT",
                    score=0.90,
                    tactics=("TA0011",),
                    reason="self-signed IP cert",
                )
            ],
        )
        g_comp.procs["app-01:n1"] = ProcessNode(
            key="app-01:n1",
            host="app-01",
            image="/usr/local/bin/lina",
            create_ids=["n1"],
            has_novel_image=True,
        )
        g_comp.procs["app-01:n2"] = ProcessNode(
            key="app-01:n2",
            host="app-01",
            image="/usr/local/bin/show",
            create_ids=["n2"],
            has_novel_image=True,
        )
        c_anc = EntityCluster(
            cluster_id="C001",
            hosts=["app-01"],
            start_ts=1704100000.0,
            end_ts=1704100005.0,
            score=6.0,
            process_keys=["app-01:anc"],
            event_ids=["anc1"],
            core_witness_ids=["anc1"],
            max_rule_score=0.90,
            modalities=["zeek_x509", "ecar"],
        )
        c_comp = EntityCluster(
            cluster_id="C002",
            hosts=["app-01"],
            start_ts=1704100020.0,
            end_ts=1704100030.0,
            score=4.5,
            process_keys=["app-01:n1", "app-01:n2"],
            event_ids=["n1", "n2"],
            core_witness_ids=["n1", "n2"],
            has_novel_image=True,
            max_rule_score=0.0,
        )
        g_comp.clusters = [c_anc, c_comp]
        g_comp.cluster_by_id = {"C001": c_anc, "C002": c_comp}

        adj_keep = StructuredCallResult(
            ok=True,
            data={
                "action": "verdict",
                "verdict": "attack",
                "confirmed_clusters": ["C001"],
                "confidence": 0.90,
            },
            response=LLMResponse("{}", "deepseek-v4.1-flash", "low", 10, 10, 0.001),
            model="deepseek-v4.1-flash",
            cost_cny=0.001,
        )
        st_keep = _make_state(g_comp, [c_anc, c_comp], tier=1, rem_budget=0.80)
        st_keep.proposal = InvestigationProposal(
            verdict="attack",
            confirmed_clusters=[c_anc],
            confidence=0.88,
            tool_turns=1,
        )
        with mock.patch.object(st_keep.router, "call_structured", return_value=adj_keep):
            adjudicate_node(st_keep)
        self.assertEqual([c.cluster_id for c in st_keep.final_clusters], ["C001", "C002"])

        st_challenged = _make_state(g_comp, [c_anc, c_comp], tier=1, rem_budget=0.80)
        st_challenged.proposal = InvestigationProposal(
            verdict="attack",
            confirmed_clusters=[c_anc],
            confidence=0.88,
            tool_turns=1,
        )
        st_challenged.challenge.ran = True
        st_challenged.challenge.suspect_benign_clusters = ["C002"]
        with mock.patch.object(st_challenged.router, "call_structured", return_value=adj_keep):
            adjudicate_node(st_challenged)
        self.assertEqual([c.cluster_id for c in st_challenged.final_clusters], ["C001"])


if __name__ == "__main__":
    unittest.main()
