from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from submission_agent.detectors.sequence_detectors import (
    AuthBruteToCompromiseDetector,
    PersistenceInstallSequenceDetector,
    WebScanToExploitDetector,
    ZeekReconBurstDetector,
)
from submission_agent.detectors.universal_rules import evaluate_universal_rules
from submission_agent.env import (
    CrossScenarioBaseline,
    EntityCluster,
    ProcessNode,
    ScenarioEntityGraph,
    build_entity_key,
    build_template_key,
    cap_physical_ids,
    classify_cadence,
    classify_process_events,
    hash_template,
)
from submission_agent.env.causal_bridges import apply_smb_ad_and_slow_session_bridges
from submission_agent.env.cohesion_guard import filter_host_cohesion
from submission_agent.env.models import CONTAINER_BASENAMES, DisjointSet
from submission_agent.schema import CandidateHit, NormalizedEvent, path_basename


class TestEnvAndDetectors(unittest.TestCase):
    def test_template_normalization_and_entity_key(self) -> None:
        e1 = NormalizedEvent(
            physical_id="pr-1",
            filepath="data/WKS-ENG-021.example.local/ecar.json",
            linenumber=1,
            source_type="ecar",
            host="wks-eng-021",
            event_type="eCAR:PROCESS:CREATE",
            action="CREATE",
            user="priya.patel",
            image_path=r"C:\Users\priya.patel\AppData\Local\App\app.exe",
            parent_image=r"C:\Windows\explorer.exe",
            command_line=r"C:\Users\priya.patel\AppData\Local\App\app.exe --host WKS-ENG-021.example.local --ip 10.20.20.21",
        )
        e2 = NormalizedEvent(
            physical_id="pr-2",
            filepath="data/WKS-RND-018.example.local/ecar.json",
            linenumber=1,
            source_type="ecar",
            host="wks-rnd-018",
            event_type="eCAR:PROCESS:CREATE",
            action="CREATE",
            user="jing.wang",
            image_path=r"C:\Users\jing.wang\AppData\Local\App\app.exe",
            parent_image=r"C:\Windows\explorer.exe",
            command_line=r"C:\Users\jing.wang\AppData\Local\App\app.exe --host WKS-RND-018.example.local --ip 10.20.30.99",
        )
        self.assertEqual(build_template_key(e1), build_template_key(e2))

        small_ext_conn = NormalizedEvent(
            physical_id="z-1",
            filepath="data/NET/conn.json",
            linenumber=1,
            source_type="zeek_conn",
            host="net",
            event_type="zeek:conn",
            action="conn",
            src_ip="10.0.0.5",
            dst_ip="198.51.100.77",
            dst_port="443",
            extra={"orig_bytes": 1200},
        )
        self.assertIsNotNone(build_template_key(small_ext_conn))
        self.assertEqual(build_entity_key(small_ext_conn), "ent:ip|198.51.100.77")

    def test_soft_prior_and_entity_scarcity_and_cadence(self) -> None:
        b = CrossScenarioBaseline(num_online_scenarios=12, num_prior_scenarios=3)
        h_prior = hash_template("only-in-a-board-prior")
        h_rare_ent = hash_template("ent:ip|198.51.100.77")
        b.prior_df[h_prior] = 2
        b.online_df[h_prior] = 1
        b.per_scenario_counts["s1"] = {h_prior: 1}
        b.online_entity_df[h_rare_ent] = 1
        b.per_scenario_entities["s1"] = {h_rare_ent: 2}

        self.assertFalse(b.is_strong_background("s1", h_prior))
        self.assertGreater(b.novelty_score("s1", h_prior, entity_hash=h_rare_ent), 0.70)

        h_shared_bg = hash_template("bg-tpl")
        b.online_df[h_shared_bg] = 10
        b.per_scenario_counts["s1"][h_shared_bg] = 2
        self.assertEqual(b.novelty_score("s1", h_shared_bg), 0.0)

        cad_p, med_gap, cv = classify_cadence([1000.0, 1300.0, 1600.0, 1900.0, 2200.0])
        self.assertEqual(cad_p, "PERIODIC_BG")
        self.assertAlmostEqual(med_gap, 300.0, places=1)
        self.assertLess(cv, 0.05)

        cad_a, _, _ = classify_cadence([1000.0, 1005.0, 1012.0])
        self.assertEqual(cad_a, "short_burst")

    def test_vendor_bundle_dll_not_false_positive_and_sequence_detectors(self) -> None:
        benign_ide_dll = NormalizedEvent(
            physical_id="ide-1",
            filepath="data/WKS-01/ecar.json",
            linenumber=1,
            source_type="ecar",
            host="wks-01",
            event_type="eCAR:MODULE:LOAD",
            action="LOAD",
            image_path=r"C:\Program Files\VendorIDE\bin\ide64.exe",
            target_path=r"C:\Users\alice\AppData\Local\VendorIDE\runtime\helper.dll",
        )
        self.assertEqual(evaluate_universal_rules(benign_ide_dll), [])

        auth_det = AuthBruteToCompromiseDetector()
        valid: set[str] = set()
        for i in range(6):
            pid = f"f-{i}"
            valid.add(pid)
            auth_det.observe(
                NormalizedEvent(
                    physical_id=pid,
                    filepath="data/LNX/syslog.log",
                    linenumber=i + 1,
                    source_type="syslog",
                    host="lnx-01",
                    timestamp=1700000000.0 + i * 5.0,
                    event_type="syslog:sshd",
                    action="sshd",
                    user="admin",
                    src_ip="203.0.113.10",
                    extra={"auth_outcome": "failed"},
                )
            )
        valid.add("ok-1")
        auth_det.observe(
            NormalizedEvent(
                physical_id="ok-1",
                filepath="data/LNX/syslog.log",
                linenumber=7,
                source_type="syslog",
                host="lnx-01",
                timestamp=1700000040.0,
                event_type="syslog:sshd",
                action="sshd",
                user="admin",
                src_ip="203.0.113.10",
                extra={"auth_outcome": "accepted"},
            )
        )
        auth_hits = auth_det.finalize(valid)
        self.assertTrue(any(h.rule_id == "CRED_BRUTE_TO_COMPROMISE" and h.physical_id == "ok-1" for h in auth_hits))

        web_det = WebScanToExploitDetector()
        web_valid: set[str] = set()
        for i in range(12):
            pid = f"w-{i}"
            web_valid.add(pid)
            web_det.observe(
                NormalizedEvent(
                    physical_id=pid,
                    filepath="data/WEB/access.log",
                    linenumber=i + 1,
                    source_type="web_access",
                    host="web-01",
                    timestamp=1700001000.0 + i * 2.0,
                    event_type="web:GET",
                    action="404",
                    src_ip="203.0.113.55",
                    url=f"/probe_{i}.php",
                    extra={"status_code": "404"},
                )
            )
        web_valid.add("w-ok")
        web_det.observe(
            NormalizedEvent(
                physical_id="w-ok",
                filepath="data/WEB/access.log",
                linenumber=13,
                source_type="web_access",
                host="web-01",
                timestamp=1700001050.0,
                event_type="web:POST",
                action="200",
                src_ip="203.0.113.55",
                url="/upload.php?cmd=id",
                extra={"status_code": "200"},
            )
        )
        web_hits = web_det.finalize(web_valid)
        self.assertTrue(any(h.rule_id == "INIT_WEB_SCAN_TO_EXPLOIT" and h.physical_id == "w-ok" for h in web_hits))

        p_det = PersistenceInstallSequenceDetector()
        p_ev = NormalizedEvent(
            physical_id="wmi-1",
            filepath="data/WIN/wmi.xml",
            linenumber=1,
            source_type="win_xml",
            host="win-01",
            timestamp=1700002000.0,
            event_type="WinWMI:5861",
            action="5861",
            target_path="CommandLineEventConsumer.Name=Updater",
        )
        p_det.observe(p_ev)
        p_hits = p_det.finalize({"wmi-1"})
        self.assertTrue(any(h.rule_id == "PERSIST_WMI_SUBSCRIPTION" for h in p_hits))

    def test_core_witness_vs_ambient_and_store_zero_loss_and_slow_bridge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            h1 = data_dir / "WKS-01.example.local"
            h2 = data_dir / "SRV-01.example.local"
            h1.mkdir(parents=True)
            h2.mkdir(parents=True)

            lines_h1 = [
                json.dumps(
                    {
                        "timestamp_ms": 1704100000000,
                        "hostname": "WKS-01",
                        "object": "PROCESS",
                        "action": "CREATE",
                        "objectID": "oid-host",
                        "pid": 2001,
                        "principal": "alice",
                        "properties": {
                            "image_path": r"C:\Program Files\BusyTool\tool.exe",
                            "command_line": r"C:\Program Files\BusyTool\tool.exe",
                            "logon_id": "0x1111",
                        },
                    }
                ),
                json.dumps(
                    {
                        "timestamp_ms": 1704100005000,
                        "hostname": "WKS-01",
                        "object": "MODULE",
                        "action": "LOAD",
                        "actorID": "oid-host",
                        "pid": 2001,
                        "principal": "alice",
                        "properties": {
                            "image_path": r"C:\Program Files\BusyTool\tool.exe",
                            "file_path": r"C:\Users\Public\evil_inject.dll",
                        },
                    }
                ),
            ]
            for i in range(14):
                lines_h1.append(
                    json.dumps(
                        {
                            "timestamp_ms": 1704100100000 + i * 1000,
                            "hostname": "WKS-01",
                            "object": "MODULE",
                            "action": "LOAD",
                            "actorID": "oid-host",
                            "pid": 2001,
                            "principal": "alice",
                            "properties": {
                                "image_path": r"C:\Program Files\BusyTool\tool.exe",
                                "file_path": rf"C:\Windows\System32\syslib_{i}.dll",
                            },
                        }
                    )
                )
            lines_h1.append(
                json.dumps(
                    {
                        "timestamp_ms": 1704100020000,
                        "hostname": "WKS-01",
                        "object": "FLOW",
                        "action": "CONNECT",
                        "actorID": "oid-host",
                        "pid": 2001,
                        "principal": "alice",
                        "properties": {
                            "image_path": r"C:\Program Files\BusyTool\tool.exe",
                            "src_ip": "10.0.0.10",
                            "src_port": 50000,
                            "dst_ip": "198.51.100.88",
                            "dst_port": 443,
                            "direction": "OUTBOUND",
                        },
                    }
                )
            )
            (h1 / "ecar.json").write_text("\n".join(lines_h1) + "\n", encoding="utf-8")

            lines_h2 = [
                json.dumps(
                    {
                        "timestamp_ms": 1704105400000,
                        "hostname": "SRV-01",
                        "object": "USER_SESSION",
                        "action": "LOGIN",
                        "principal": "alice",
                        "properties": {"src_ip": "10.0.0.10", "logon_id": "0x2222"},
                    }
                ),
                json.dumps(
                    {
                        "timestamp_ms": 1704105410000,
                        "hostname": "SRV-01",
                        "object": "PROCESS",
                        "action": "CREATE",
                        "objectID": "oid-srv",
                        "pid": 3001,
                        "principal": "alice",
                        "properties": {
                            "image_path": r"C:\Windows\System32\wevtutil.exe",
                            "command_line": "wevtutil.exe cl Security",
                            "logon_id": "0x2222",
                        },
                    }
                ),
            ]
            (h2 / "ecar.json").write_text("\n".join(lines_h2) + "\n", encoding="utf-8")

            idx: dict[str, dict[str, object]] = {}
            for i in range(1, len(lines_h1) + 1):
                idx[f"h1-{i}"] = {"filepath": "data/WKS-01.example.local/ecar.json", "linenumber": i}
            for i in range(1, len(lines_h2) + 1):
                idx[f"h2-{i}"] = {"filepath": "data/SRV-01.example.local/ecar.json", "linenumber": i}
            idx_path = root / "Label_Index.json"
            idx_path.write_text(json.dumps(idx), encoding="utf-8")

            graph = ScenarioEntityGraph.build(
                scenario_name="s-core-amb",
                index_path=idx_path,
                data_dir=data_dir,
                baseline=CrossScenarioBaseline(num_online_scenarios=1),
            )
            self.assertEqual(len(graph.store), len(idx))
            slots, tot = graph.store.search_indicator("syslib_7.dll")
            self.assertEqual(tot, 1)
            self.assertEqual(len(slots), 1)
            self.assertIn("evil_inject.dll", graph.store.read_raw_record("h1-2"))

            c_main = [c for c in graph.clusters if "h1-2" in c.core_witness_ids]
            self.assertEqual(len(c_main), 1)
            self.assertIn("h1-1", c_main[0].core_witness_ids)
            self.assertIn("h1-2", c_main[0].core_witness_ids)
            self.assertIn("h1-17", c_main[0].core_witness_ids)
            self.assertGreaterEqual(len(c_main[0].ambient_ids), 10)
            self.assertNotIn("h2-2", c_main[0].core_witness_ids)
            self.assertTrue(any(any("h2-2" in c.core_witness_ids for c in graph.clusters) for _ in [0]))
            self.assertTrue(len(graph.slow_causal_host_links) >= 1)

            capped = cap_physical_ids(
                graph=graph,
                clusters=c_main,
                excluded_pids=set(),
                extra_ids=[],
                must_keep_ids=[],
                max_physical_ids=50,
                use_core_witness_only=True,
            )
            self.assertIn("h1-2", capped)
            self.assertIn("h1-17", capped)
            self.assertNotIn("h1-10", capped)

    def test_kerberoast_local_freq_and_high_signal_repeat_merge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            dc_dir = data_dir / "DC-01.example.local"
            dc_dir.mkdir(parents=True)

            def _ev_4769(ts: str, svc: str, ip: str, user: str) -> str:
                return (
                    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
                    f'<System><EventID>4769</EventID><TimeCreated SystemTime="{ts}"/><Computer>DC-01</Computer></System>'
                    f'<EventData><Data Name="TargetUserName">{user}</Data>'
                    f'<Data Name="ServiceName">{svc}</Data>'
                    f'<Data Name="TicketEncryptionType">0x17</Data>'
                    f'<Data Name="IpAddress">{ip}</Data></EventData></Event>'
                )

            xml_events = [
                _ev_4769("2025-01-01T10:00:00Z", "common_svc", "10.0.0.10", "u1"),
                _ev_4769("2025-01-01T10:00:01Z", "common_svc", "10.0.0.11", "u2"),
                _ev_4769("2025-01-01T10:00:02Z", "common_svc", "10.0.0.12", "u3"),
                _ev_4769("2025-01-01T10:00:03Z", "rare_sql_svc", "10.0.0.20", "attacker"),
            ]
            (dc_dir / "windows_event_security.xml").write_text(
                "<Events>\n" + "\n".join(xml_events) + "\n</Events>",
                encoding="utf-8",
            )
            ecar_lines = [
                json.dumps(
                    {
                        "timestamp_ms": 1735725610000 + i * 60000,
                        "hostname": "DC-01",
                        "object": "PROCESS",
                        "action": "CREATE",
                        "objectID": f"oid-r{i}",
                        "pid": 900 + i,
                        "principal": "attacker",
                        "properties": {
                            "image_path": r"C:\Windows\System32\wevtutil.exe",
                            "command_line": f"wevtutil.exe cl Security {i}",
                        },
                    }
                )
                for i in range(3)
            ]
            (dc_dir / "ecar.json").write_text("\n".join(ecar_lines) + "\n", encoding="utf-8")
            idx = {
                "k0": {"filepath": "data/DC-01.example.local/windows_event_security.xml", "linenumber": 1},
                "k1": {"filepath": "data/DC-01.example.local/windows_event_security.xml", "linenumber": 2},
                "k2": {"filepath": "data/DC-01.example.local/windows_event_security.xml", "linenumber": 3},
                "k3": {"filepath": "data/DC-01.example.local/windows_event_security.xml", "linenumber": 4},
                "e1": {"filepath": "data/DC-01.example.local/ecar.json", "linenumber": 1},
                "e2": {"filepath": "data/DC-01.example.local/ecar.json", "linenumber": 2},
                "e3": {"filepath": "data/DC-01.example.local/ecar.json", "linenumber": 3},
            }
            idx_path = root / "Label_Index.json"
            idx_path.write_text(json.dumps(idx), encoding="utf-8")

            graph = ScenarioEntityGraph.build(
                scenario_name="s",
                index_path=idx_path,
                data_dir=data_dir,
                baseline=CrossScenarioBaseline(num_online_scenarios=1),
            )
            self.assertNotIn("k0", graph.rule_hits_by_id)
            self.assertNotIn("k1", graph.rule_hits_by_id)
            self.assertNotIn("k2", graph.rule_hits_by_id)
            self.assertIn("k3", graph.rule_hits_by_id)
            merged_e = [c for c in graph.clusters if "e1" in c.event_ids]
            self.assertEqual(len(merged_e), 1)
            self.assertTrue({"e1", "e2", "e3"}.issubset(set(merged_e[0].event_ids)))

    def test_v12_universal_rules_fp_suppression_and_attack_v19(self) -> None:
        dc_4662 = NormalizedEvent(
            physical_id="dc-1",
            filepath="data/DC/windows_event_security.xml",
            linenumber=1,
            source_type="win_security",
            host="dc",
            event_type="WinSec:4662",
            action="4662",
            user="DC01$",
            extra={"Properties": "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"},
        )
        self.assertEqual(evaluate_universal_rules(dc_4662), [])

        sysmon_lsass = NormalizedEvent(
            physical_id="sm-1",
            filepath="data/WKS/windows_event_sysmon.xml",
            linenumber=1,
            source_type="sysmon",
            host="wks",
            event_type="Sysmon:10",
            action="10",
            image_path=r"C:\Windows\Sysmon64.exe",
            target_path=r"C:\Windows\system32\lsass.exe",
            extra={"GrantedAccess": "0x1010"},
        )
        self.assertEqual(evaluate_universal_rules(sysmon_lsass), [])

        edge_rt = NormalizedEvent(
            physical_id="rt-1",
            filepath="data/WKS/windows_event_sysmon.xml",
            linenumber=2,
            source_type="sysmon",
            host="wks",
            event_type="Sysmon:8",
            action="8",
            image_path=r"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe",
            target_path=r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        )
        self.assertEqual(evaluate_universal_rules(edge_rt), [])

        ev_4719 = NormalizedEvent(
            physical_id="imp-1",
            filepath="data/WKS/windows_event_security.xml",
            linenumber=3,
            source_type="win_security",
            host="wks",
            event_type="WinSec:4719",
            action="4719",
            extra={"AuditPolicyChanges": "Success removed"},
        )
        self.assertTrue(any(h.rule_id == "IMPAIR_AUDIT_POLICY_4719" and "TA0112" in h.tactics for h in evaluate_universal_rules(ev_4719)))

        ev_reg_impair = NormalizedEvent(
            physical_id="imp-2",
            filepath="data/WKS/windows_event_sysmon.xml",
            linenumber=4,
            source_type="sysmon",
            host="wks",
            event_type="Sysmon:13",
            action="13",
            target_path=r"HKLM\System\CurrentControlSet\Services\EventLog\Start",
            extra={"Details": "DWORD (0x00000004)"},
        )
        self.assertTrue(any(h.rule_id == "IMPAIR_REGISTRY_SECURITY" and "TA0112" in h.tactics for h in evaluate_universal_rules(ev_reg_impair)))

        ev_uac = NormalizedEvent(
            physical_id="uac-1",
            filepath="data/WKS/windows_event_sysmon.xml",
            linenumber=5,
            source_type="sysmon",
            host="wks",
            event_type="Sysmon:13",
            action="13",
            target_path=r"HKCU\Software\Classes\ms-settings\Shell\Open\command\(Default)",
            extra={"Details": r"C:\Windows\System32\cmd.exe"},
        )
        self.assertTrue(any(h.rule_id == "PRIVESC_UAC_BYPASS" and "TA0004" in h.tactics for h in evaluate_universal_rules(ev_uac)))

        ev_promisc = NormalizedEvent(
            physical_id="snf-1",
            filepath="data/LNX/syslog.log",
            linenumber=1,
            source_type="syslog",
            host="lnx",
            event_type="syslog:kernel",
            action="kernel",
            summary="device eth0 entered promiscuous mode",
        )
        self.assertTrue(any(h.rule_id == "COLLECT_NET_SNIFF_PROMISC" and "TA0009" in h.tactics for h in evaluate_universal_rules(ev_promisc)))

        ev_c2_port_int = NormalizedEvent(
            physical_id="c2-0",
            filepath="data/NET/conn.json",
            linenumber=1,
            source_type="zeek_conn",
            host="net",
            event_type="zeek:conn",
            action="SF",
            src_ip="10.0.0.5",
            dst_ip="10.0.0.99",
            dst_port="4444",
        )
        self.assertTrue(
            any(h.rule_id == "C2_SUSPICIOUS_PORT" and "TA0011" in h.tactics for h in evaluate_universal_rules(ev_c2_port_int))
        )

        ev_c2_port = NormalizedEvent(
            physical_id="c2-1",
            filepath="data/NET/conn.json",
            linenumber=2,
            source_type="zeek_conn",
            host="net",
            event_type="zeek:conn",
            action="SF",
            src_ip="10.0.0.5",
            dst_ip="198.51.100.99",
            dst_port="4444",
        )
        self.assertTrue(any(h.rule_id == "C2_SUSPICIOUS_PORT" and "TA0011" in h.tactics for h in evaluate_universal_rules(ev_c2_port)))

        ev_ransom = NormalizedEvent(
            physical_id="ran-1",
            filepath="data/LNX/root.bash_history",
            linenumber=1,
            source_type="bash_history",
            host="lnx",
            event_type="bash_history",
            action="exec",
            command_line="for f in /srv/data/*; do openssl enc -aes-256-cbc -in $f -out $f.enc; rm -f $f; done",
        )
        self.assertTrue(any(h.rule_id == "IMPACT_RECOVERY_INHIBIT" and "TA0040" in h.tactics for h in evaluate_universal_rules(ev_ransom)))

    def test_v12_zeek_recon_anchor_gating_and_dirty_ambient_pruning(self) -> None:
        z_det = ZeekReconBurstDetector()
        valid: set[str] = set()
        for i in range(8):
            pid = f"zc-{i}"
            valid.add(pid)
            z_det.observe(
                NormalizedEvent(
                    physical_id=pid,
                    filepath="data/NET/conn.json",
                    linenumber=i + 1,
                    source_type="zeek_conn",
                    host="net",
                    timestamp=1700000000.0 + i * 2.0,
                    event_type="zeek:conn",
                    action="conn",
                    src_ip="203.0.113.44",
                    dst_ip="192.168.1.20",
                    dst_port="9000",
                )
            )
        self.assertEqual(z_det.finalize(valid, anchor_ips_ts={}), [])
        anchored_hits = z_det.finalize(
            valid,
            anchor_ips_ts={"192.168.1.20": [1700000400.0]},
            novel_pids=valid,
        )
        self.assertEqual(len(anchored_hits), 8)
        self.assertTrue(all(h.rule_id == "RECON_NET_SCAN_BURST" for h in anchored_hits))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            h1 = data_dir / "WKS-01.example.local"
            h1.mkdir(parents=True)
            sysmon_xml = [
                '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
                '<System><EventID>1</EventID><TimeCreated SystemTime="2025-01-01T10:00:00Z"/><Computer>WKS-01</Computer></System>'
                '<EventData><Data Name="ProcessGuid">{aaaa-1}</Data><Data Name="ProcessId">100</Data>'
                '<Data Name="Image">C:\\Windows\\System32\\wevtutil.exe</Data>'
                '<Data Name="CommandLine">wevtutil.exe cl Security</Data></EventData></Event>',
                '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
                '<System><EventID>12</EventID><TimeCreated SystemTime="2025-01-01T10:00:01Z"/><Computer>WKS-01</Computer></System>'
                '<EventData><Data Name="ProcessGuid">{aaaa-1}</Data><Data Name="ProcessId">100</Data>'
                '<Data Name="Image">C:\\Windows\\System32\\wevtutil.exe</Data>'
                '<Data Name="TargetObject">HKLM\\SOFTWARE\\Microsoft\\CTF\\TIP\\RoutineKey</Data></EventData></Event>',
                '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
                '<System><EventID>10</EventID><TimeCreated SystemTime="2025-01-01T10:00:02Z"/><Computer>WKS-01</Computer></System>'
                '<EventData><Data Name="SourceProcessGUID">{aaaa-1}</Data><Data Name="SourceProcessId">100</Data>'
                '<Data Name="SourceImage">C:\\Windows\\System32\\wevtutil.exe</Data>'
                '<Data Name="TargetImage">C:\\Windows\\System32\\svchost.exe</Data></EventData></Event>',
                '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
                '<System><EventID>13</EventID><TimeCreated SystemTime="2025-01-01T10:00:03Z"/><Computer>WKS-01</Computer></System>'
                '<EventData><Data Name="ProcessGuid">{aaaa-1}</Data><Data Name="ProcessId">100</Data>'
                '<Data Name="Image">C:\\Windows\\System32\\wevtutil.exe</Data>'
                '<Data Name="TargetObject">HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Persist</Data>'
                '<Data Name="Details">C:\\Users\\Public\\p.exe</Data></EventData></Event>',
            ]
            (h1 / "windows_event_sysmon.xml").write_text(
                "<Events>\n" + "\n".join(sysmon_xml) + "\n</Events>",
                encoding="utf-8",
            )
            idx = {
                "s1": {"filepath": "data/WKS-01.example.local/windows_event_sysmon.xml", "linenumber": 1},
                "s2": {"filepath": "data/WKS-01.example.local/windows_event_sysmon.xml", "linenumber": 2},
                "s3": {"filepath": "data/WKS-01.example.local/windows_event_sysmon.xml", "linenumber": 3},
                "s4": {"filepath": "data/WKS-01.example.local/windows_event_sysmon.xml", "linenumber": 4},
            }
            idx_path = root / "Label_Index.json"
            idx_path.write_text(json.dumps(idx), encoding="utf-8")
            graph = ScenarioEntityGraph.build(
                scenario_name="s-dirty",
                index_path=idx_path,
                data_dir=data_dir,
                baseline=CrossScenarioBaseline(num_online_scenarios=1),
            )
            c_list = [c for c in graph.clusters if "s1" in c.core_witness_ids]
            self.assertEqual(len(c_list), 1)
            self.assertIn("s4", c_list[0].core_witness_ids)
            self.assertNotIn("s2", c_list[0].core_witness_ids)
            self.assertNotIn("s3", c_list[0].core_witness_ids)
            self.assertIn("s2", c_list[0].ambient_ids)
            self.assertIn("s3", c_list[0].ambient_ids)


class TestV23Environment(unittest.TestCase):
    def setUp(self) -> None:
        self.graph = ScenarioEntityGraph("synthetic")

    def record(
        self, pid: str, event_type: str, source: str = "ecar", host: str = "workstation",
        ts: float = 1000.0, **fields,
    ) -> NormalizedEvent:
        ev = NormalizedEvent(
            physical_id=pid, filepath="synthetic.log", linenumber=len(self.graph.events) + 1,
            source_type=source, host=host, timestamp=ts, event_type=event_type, **fields,
        )
        self.graph.events[pid] = ev
        return ev

    def test_linked_java_child_keeps_nearest_actions_and_all_novel_drops(self) -> None:
        node = ProcessNode(key="child", host="workstation", image="/usr/bin/java", create_ts=800.0, is_create_seed=True)
        drops = []
        for i in range(15):
            ev = self.record(f"drop-{i}", "eCAR:FILE:WRITE", target_path=f"/srv/staging/part{i}.bin")
            drops.append(ev.physical_id)
            self.graph.novelty_scores[ev.physical_id] = 0.2
        node.seed_ids = [drops[0]]
        ordinary = [
            self.record(f"rename-{i}", "eCAR:FILE:RENAME", ts=900.0 + i, target_path=f"/srv/inbox/{i}.txt").physical_id
            for i in range(17)
        ]
        self.record("routine-read", "eCAR:FILE:READ", ts=999.0, target_path="/srv/inbox/routine.txt")
        self.record("novel-read", "eCAR:FILE:READ", ts=999.0, target_path="/srv/inbox/uncommon.txt")
        self.graph.novelty_scores["novel-read"] = 0.78
        for drop_count, count, cap, reads in ((1, 7, 6, []), (15, 17, 4, ["routine-read", "novel-read"])):
            with self.subTest(drop_count=drop_count, ordinary_count=count):
                node.action_ids = drops[:drop_count] + ordinary[:count] + reads
                core, ambient = classify_process_events(
                    self.graph, node, is_container=path_basename(node.image) in CONTAINER_BASENAMES,
                )
                expected_core = set(drops[:drop_count] + ordinary[count - cap : count])
                expected_ambient = set(ordinary[: count - cap])
                if reads:
                    expected_core.add("novel-read")
                    expected_ambient.add("routine-read")
                self.assertEqual(set(core), expected_core)
                self.assertEqual(set(ambient), expected_ambient)

    def test_dns_background_filter_for_children_daemons_and_helpers(self) -> None:
        domain = "shared.example.test"
        self.graph.ext_dom_total_hits[domain] = 150
        self.record("query", "Sysmon:22", "sysmon", domain=domain)
        self.record("infra", "Sysmon:22", "sysmon", domain="updates.microsoft.com.")
        self.record("rare", "Sysmon:22", "sysmon", domain="rare.example.test")
        for image in ("worker.exe", "svchost.exe", "conhost.exe"):
            with self.subTest(image=image):
                node = ProcessNode(key="p", host="workstation", image=image, action_ids=["query", "infra", "rare"])
                core, ambient = classify_process_events(self.graph, node, is_container=image in CONTAINER_BASENAMES)
                expected_core = ["rare"] if image == "worker.exe" else []
                self.assertEqual(core, expected_core)
                self.assertEqual(set(ambient), {"query", "infra", "rare"} - set(expected_core))

    def test_low_volume_flows_and_lifecycle_modules(self) -> None:
        image = "C:/Users/Alice/worker.exe"
        node = ProcessNode(key="p", host="workstation", image=image, create_ts=1000.0)
        node.module_events = [
            self.record("self", "eCAR:MODULE:LOAD", target_path=image),
            self.record("late", "Sysmon:7", "sysmon", ts=1700.0, target_path="C:/Windows/System32/rpcrt4.dll"),
            self.record("startup", "eCAR:MODULE:LOAD", ts=1005.0, target_path="C:/Windows/System32/user32.dll"),
            self.record("after-startup", "eCAR:MODULE:LOAD", ts=1006.0, target_path="C:/Windows/System32/kernel32.dll"),
        ]
        node.flow_events = [
            self.record(pid, "eCAR:FLOW:CONNECT", dst_ip="10.1.2.3", dst_port="8080")
            for pid in ("novel-flow", "routine-flow")
        ]
        self.graph.novelty_scores["novel-flow"] = 0.15
        core, ambient = classify_process_events(self.graph, node, is_container=False)
        self.assertEqual(set(core), {"self", "late", "startup", "novel-flow"})
        self.assertEqual(set(ambient), {"after-startup", "routine-flow"})
        node.has_novel_image = True
        core, _ = classify_process_events(self.graph, node, is_container=False)
        self.assertIn("routine-flow", core)

    def test_container_zeek_cap_counts_uids_and_keeps_novel_connections(self) -> None:
        node = ProcessNode(key="p", host="workstation", image="/usr/sbin/sshd")
        node.flow_events = [
            self.record(f"flow-{i}", "eCAR:FLOW:CONNECT", dst_ip="10.1.2.3", dst_port="8080")
            for i in range(7)
        ]
        for i in range(41):
            uid = f"uid-{i:02d}"
            ev = self.record(f"conn-{i}", "zeek:conn", "zeek_conn", uid=uid, dst_ip="10.1.2.3",
                             dst_port="8080" if i == 0 else "445")
            node.zeek_uids.add(uid)
            self.graph.zeek_by_uid[uid].append(ev.physical_id)
        self.graph.novelty_scores["conn-0"] = 0.2
        self.record("http", "zeek:http", "zeek_http", uid="uid-00")
        self.graph.zeek_by_uid["uid-00"].append("http")
        node.zeek_uids.add("ordinary")
        self.record("ordinary", "zeek:conn", "zeek_conn", uid="ordinary", dst_ip="10.1.2.3", dst_port="8080")
        self.graph.zeek_by_uid["ordinary"].append("ordinary")
        core, ambient = classify_process_events(self.graph, node, is_container=True)
        self.assertEqual(set(core), {f"conn-{i}" for i in range(6)} | {"http"})
        self.assertIn("ordinary", ambient)

    def bridge(self) -> tuple[DisjointSet, set[str], list[dict[str, str]]]:
        dsu = DisjointSet()
        claimed: set[str] = set()
        links = apply_smb_ad_and_slow_session_bridges(
            self.graph, dsu=dsu, seed_proc_keys=set(self.graph.procs),
            seed_procs_ts_by_host={}, claimed_event_ids=claimed,
        )
        return dsu, claimed, links

    def test_ad_actor_bridge_without_source_ip(self) -> None:
        for key, user in (("client", "alice"), ("system", "SYSTEM"), ("machine", "dc01$")):
            self.graph.procs[key] = ProcessNode(
                key=key, host="workstation", user=user, create_ts=1000.0, has_novel_image=True,
            )
        codes = ("4662", "4720", "4728", "4732", "4756", "1102")
        for code in codes:
            self.record(code, f"WinSec:{code}", "win_security", "dc", 4600.0,
                        user="target", extra={"subject_user": "ALICE@example.test"})
        self.record("early", "WinSec:4662", "win_security", "dc", 940.0, user="alice")
        self.record("local", "WinSec:1102", "win_security", "WORKSTATION.example.test", 5000.0, user="alice")
        self.record("too-early", "WinSec:4662", "win_security", "dc", 939.0, user="alice")
        self.record("late", "WinSec:4662", "win_security", "dc", 4601.0, user="alice")
        self.record("system", "WinSec:4662", "win_security", "dc", 1001.0, user="SYSTEM")
        self.record("machine", "WinSec:4662", "win_security", "dc", 1001.0, user="dc01$")
        self.record("wrong-ip", "WinSec:4662", "win_security", "dc", 1001.0, user="alice", src_ip="10.0.0.9")
        self.graph.ip_to_host["10.0.0.9"] = "unrelated"
        self.graph.novelty_scores.update(dict.fromkeys(self.graph.events, 0.6))
        dsu, claimed, links = self.bridge()
        self.assertEqual(claimed, {*codes, "early", "local"})
        for pid in claimed:
            self.assertEqual(dsu.find(f"E:{pid}"), dsu.find("P:client"))
        self.assertTrue(any(link["src_host"] == "workstation" and link["dst_host"] == "dc" for link in links))

    def test_slow_login_unions_only_inside_1800_second_window(self) -> None:
        self.graph.ip_to_host["10.0.0.2"] = "workstation"
        self.record("login", "WinSec:4624", "win_security", "server", 2800.0, src_ip="10.0.0.2", user="alice")
        self.graph.logins_by_host_src_ip[("server", "10.0.0.2")].append("login")
        for lag, merged in ((1800.0, True), (1801.0, False)):
            with self.subTest(lag=lag):
                for host, ts in (("workstation", 2800.0 - lag), ("server", 4600.0)):
                    self.graph.procs[host] = ProcessNode(key=host, host=host, user="alice", create_ts=ts,
                                                         has_novel_image=True)
                dsu, _, links = self.bridge()
                self.assertEqual(dsu.find("P:workstation") == dsu.find("P:server"), merged)
                self.assertEqual("login" in self.graph.procs["server"].aux_ids, merged)
                self.assertTrue(any(link["type"] == "slow_session_lateral" for link in links))

    def test_secondary_host_corroboration_and_rare_lateral_window(self) -> None:
        for host, sources in (
            ("main", ("sysmon",)),
            ("windows", ("sysmon", "win_security", "ecar", "win_xml")),
            ("linux", ("auditd", "bash_history", "syslog")),
            ("cross", ("sysmon", "zeek_conn")),
            ("rare", ("sysmon",)),
            ("rules", ("sysmon", "sysmon")),
            ("duplicate", ("sysmon", "sysmon")),
            ("weak", ("sysmon", "zeek_conn")),
            ("victim", ("ecar",)),
            ("stale", ("ecar",)),
        ):
            for i, source in enumerate(sources):
                pid = self.record(f"{host}-{i}", "synthetic", source, host, 10000.0).physical_id
                if host not in {"victim", "stale"}:
                    score = {"main": 0.91, "windows": 0.80, "weak": 0.74}.get(host, 0.75)
                    rule = f"rule-{i}" if host == "rules" else "rule"
                    self.graph.rule_hits_by_id[pid] = [CandidateHit(pid, "test", rule, score)]
        self.graph.events["rare-0"].dst_ip = "203.0.113.17"
        self.graph._lateral_pair_timestamps = {("rules", "victim"): [2800.0], ("rules", "stale"): [2799.0]}
        kept, pruned = filter_host_cohesion(self.graph, list(self.graph.events), window_before_s=0)
        self.assertEqual(pruned, {"windows", "linux", "duplicate", "weak", "stale"})
        self.assertEqual(set(kept), {pid for pid, ev in self.graph.events.items() if ev.host not in pruned})

    def test_cap_prefers_the_termination_of_a_selected_action_process(self) -> None:
        self.record("other-term", "Sysmon:5", "sysmon")
        self.record("action", "eCAR:FILE:WRITE")
        self.record("matched-term", "Sysmon:5", "sysmon")
        self.graph.procs["child"] = ProcessNode(
            key="child", host="workstation", create_ids=["outside-selection"], action_ids=["action"],
            term_ids=["matched-term"],
        )
        self.graph.rule_hits_by_id["action"] = [CandidateHit("action", "test", "RULE", 0.82)]
        cluster = EntityCluster(
            cluster_id="C1", hosts=["workstation"], start_ts=1000, end_ts=1000, score=2.0,
            process_keys=["child"], core_witness_ids=list(self.graph.events),
        )
        selected = cap_physical_ids(
            graph=self.graph, clusters=[cluster], excluded_pids=set(), extra_ids=[], must_keep_ids=[],
            max_physical_ids=2,
        )
        self.assertEqual(selected, ["action", "matched-term"])


if __name__ == "__main__":
    unittest.main()
