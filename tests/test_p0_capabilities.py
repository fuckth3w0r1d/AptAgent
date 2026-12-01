from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from submission_agent.detectors import (
    DetectionContext,
    RarityAnomalyDetector,
    SigmaSQLiteDetector,
)
from submission_agent.knowledge import retrieve_attack_v19_hints
from submission_agent.parsers import iter_normalized_events
from submission_agent.schema import NormalizedEvent
from submission_agent.store import ForensicStore


class TestP0Capabilities(unittest.TestCase):
    def test_parsers_extract_syslog_ecar_winsec_and_dhcp_host_map(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            lnx_dir = data_dir / "APP-LNX-02.example.local"
            win_dir = data_dir / "WKS-01.example.local"
            net_dir = data_dir / "SENSOR-NET-01"
            lnx_dir.mkdir(parents=True)
            win_dir.mkdir(parents=True)
            net_dir.mkdir(parents=True)

            (lnx_dir / "syslog.log").write_text(
                "\n".join(
                    [
                        "<86>1 2024-01-01T10:13:50Z APP-LNX-02 login 3232 - - pam_unix(login:session): session opened for user sarah.oconnell(uid=5534) by LOGIN(uid=0)",
                        "<86>1 2024-01-01T10:13:52Z APP-LNX-02 systemd-logind 22698 - - New session 78530 of user sarah.oconnell.",
                        "Jan  1 10:14:00 APP-LNX-02 sshd[4444]: Accepted publickey for alice from ::ffff:10.20.20.21 port 51234 ssh2",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (win_dir / "ecar.json").write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "timestamp_ms": 1704104000000,
                                "hostname": "WKS-01",
                                "object": "REGISTRY",
                                "action": "MODIFY",
                                "pid": 5000,
                                "principal": "alice",
                                "properties": {
                                    "image_path": "C:\\Windows\\System32\\reg.exe",
                                    "registry_key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
                                    "registry_value": "C:\\Users\\alice\\Temp\\beacon.exe",
                                },
                            }
                        ),
                        json.dumps(
                            {
                                "timestamp_ms": 1704104005000,
                                "hostname": "WKS-01",
                                "object": "PROCESS",
                                "action": "OPEN",
                                "pid": 5100,
                                "principal": "alice",
                                "properties": {
                                    "image_path": "C:\\Users\\alice\\Temp\\dump.exe",
                                    "target_image_path": "C:\\Windows\\System32\\lsass.exe",
                                    "granted_access": "0x1010",
                                    "target_pid": "600",
                                },
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (win_dir / "windows_event_security.xml").write_text(
                """<Events>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4769</EventID>
    <TimeCreated SystemTime="2024-01-01T10:15:00Z"/>
    <Computer>DC-01.example.local</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">alice</Data>
    <Data Name="ServiceName">MSSQLSvc/db01.example.local</Data>
    <Data Name="TicketEncryptionType">0x17</Data>
    <Data Name="IpAddress">::ffff:10.20.20.21</Data>
  </EventData>
</Event>
</Events>""",
                encoding="utf-8",
            )
            (net_dir / "dhcp.json").write_text(
                json.dumps(
                    {
                        "ts": 1704104000.0,
                        "uids": ["Cdhcp1"],
                        "client_addr": "10.20.20.21",
                        "assigned_addr": "10.20.20.21",
                        "server_addr": "10.20.10.10",
                        "host_name": "WKS-01",
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            index = {
                "pr-pam": {"filepath": "data/APP-LNX-02.example.local/syslog.log", "linenumber": 1},
                "pr-logind": {"filepath": "data/APP-LNX-02.example.local/syslog.log", "linenumber": 2},
                "pr-sshd": {"filepath": "data/APP-LNX-02.example.local/syslog.log", "linenumber": 3},
                "pr-reg": {"filepath": "data/WKS-01.example.local/ecar.json", "linenumber": 1},
                "pr-lsass": {"filepath": "data/WKS-01.example.local/ecar.json", "linenumber": 2},
                "pr-kerb": {"filepath": "data/WKS-01.example.local/windows_event_security.xml", "linenumber": 1},
                "pr-dhcp": {"filepath": "data/SENSOR-NET-01/dhcp.json", "linenumber": 1},
            }
            index_path = root / "Label_Index.json"
            index_path.write_text(json.dumps(index), encoding="utf-8")

            events = list(iter_normalized_events(index_path, data_dir))
            by_id = {e.physical_id: e for e in events}

            self.assertEqual(by_id["pr-pam"].user, "sarah.oconnell")
            self.assertEqual(by_id["pr-pam"].action_bucket(), "LOGIN:sarah.oconnell")
            self.assertEqual(by_id["pr-logind"].user, "sarah.oconnell")
            self.assertEqual(by_id["pr-logind"].action_bucket(), "LOGIN:sarah.oconnell")
            self.assertEqual(by_id["pr-sshd"].user, "alice")
            self.assertEqual(by_id["pr-sshd"].src_ip, "10.20.20.21")
            self.assertIsNotNone(by_id["pr-sshd"].timestamp)

            self.assertIn("CurrentVersion\\Run\\Updater", by_id["pr-reg"].target_path)
            self.assertEqual(by_id["pr-lsass"].extra.get("granted_access"), "0x1010")
            self.assertEqual(by_id["pr-kerb"].src_ip, "10.20.20.21")
            self.assertEqual(by_id["pr-kerb"].extra.get("TicketEncryptionType"), "0x17")

            store, _ = ForensicStore.open_or_build(
                scenario_name="s_p0_parse",
                events_factory=lambda: iter(events),
            )
            try:
                host_map = store.get_host_ip_map()
                self.assertEqual(host_map["ip_to_host"].get("10.20.20.21"), "wks-01")
                self.assertIn("10.20.20.21", host_map["host_to_ips"].get("wks-01", []))

                sigma_det = SigmaSQLiteDetector()
                sigma_det.reset()
                det_ctx = DetectionContext(scenario_name="s_p0_parse")
                for evt in events:
                    sigma_det.process_event(evt, det_ctx)
                hits = sigma_det.evaluate_store(store, det_ctx)
                hit_map = {h.physical_id: h for h in hits}
                self.assertIn("pr-reg", hit_map)
                self.assertIn("TA0003", hit_map["pr-reg"].tactics)
                self.assertIn("pr-lsass", hit_map)
                self.assertIn("TA0006", hit_map["pr-lsass"].tactics)
                self.assertIn("pr-kerb", hit_map)
                self.assertIn("TA0006", hit_map["pr-kerb"].tactics)
            finally:
                store.close()

    def test_sigma_defense_impairment_and_webshell(self) -> None:
        events = [
            NormalizedEvent(
                physical_id="pr-impair-reg",
                filepath="data/W1/sysmon.xml",
                linenumber=1,
                source_type="sysmon",
                timestamp=1000.0,
                host="w1",
                event_type="Sysmon:13",
                pid="3000",
                image_path="C:\\Windows\\System32\\powershell.exe",
                target_path="HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection\\DisableRealtimeMonitoring",
                extra={"Details": "DWORD (0x00000001)"},
            ),
            NormalizedEvent(
                physical_id="pr-webshell",
                filepath="data/WEB-01/web_access.log",
                linenumber=1,
                source_type="web_access",
                timestamp=1005.0,
                host="web-01",
                event_type="web:POST",
                src_ip="198.51.100.44",
                url="/uploads/shell.php?cmd=whoami",
                summary="web:POST /uploads/shell.php?cmd=whoami status=200",
            ),
            NormalizedEvent(
                physical_id="pr-lnx-impair",
                filepath="data/LNX-01/bash_history/root.bash_history",
                linenumber=1,
                source_type="bash_history",
                timestamp=1010.0,
                host="lnx-01",
                event_type="bash_history",
                command_line="systemctl stop auditd && iptables -F",
            ),
        ]
        store, _ = ForensicStore.open_or_build(
            scenario_name="s_sigma_impair",
            events_factory=lambda: iter(events),
        )
        try:
            det = SigmaSQLiteDetector()
            det.reset()
            ctx = DetectionContext(scenario_name="s_sigma_impair")
            for evt in events:
                det.process_event(evt, ctx)
            hits = det.evaluate_store(store, ctx)
            by_id = {h.physical_id: h for h in hits}
            self.assertIn("pr-impair-reg", by_id)
            self.assertIn("TA0112", by_id["pr-impair-reg"].tactics)
            self.assertIn("pr-webshell", by_id)
            self.assertIn("TA0001", by_id["pr-webshell"].tactics)
            self.assertIn("pr-lnx-impair", by_id)
            self.assertIn("TA0112", by_id["pr-lnx-impair"].tactics)

            hints = retrieve_attack_v19_hints(events)
            self.assertTrue(any("TA0112" in h for h in hints))
            self.assertTrue(any("TA0001" in h for h in hints))
        finally:
            store.close()

    def test_anomaly_domain_c2_dns_tunnel_exfil_and_bruteforce(self) -> None:
        events = [
            NormalizedEvent(
                physical_id="pr-dns-c2",
                filepath="data/SENSOR/dns.json",
                linenumber=1,
                source_type="zeek_dns",
                timestamp=1000.0,
                host="sensor",
                event_type="zeek:dns",
                src_ip="10.0.0.10",
                domain="sync-cdn.evil-c2.xyz",
                extra={"answers": ["198.51.100.77"]},
            ),
            NormalizedEvent(
                physical_id="pr-ps-c2",
                filepath="data/W1/ecar.json",
                linenumber=1,
                source_type="ecar",
                timestamp=1001.0,
                host="w1",
                event_type="eCAR:FLOW:CONNECT",
                pid="4100",
                image_path="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                dst_ip="198.51.100.77",
                dst_port="443",
            ),
            NormalizedEvent(
                physical_id="pr-dns-tunnel",
                filepath="data/SENSOR/dns.json",
                linenumber=2,
                source_type="zeek_dns",
                timestamp=1002.0,
                host="sensor",
                event_type="zeek:dns",
                src_ip="10.0.0.10",
                domain="a9f8c7b6e5d41234567890abcdef9876543210fedcba.tunnel.badguy.org",
            ),
            NormalizedEvent(
                physical_id="pr-exfil",
                filepath="data/SENSOR/conn.json",
                linenumber=1,
                source_type="zeek_conn",
                timestamp=1005.0,
                host="sensor",
                event_type="zeek:conn",
                src_ip="10.0.0.10",
                dst_ip="203.0.113.88",
                dst_port="443",
                extra={"orig_bytes": 25_000_000, "resp_bytes": 120_000},
            ),
            *[
                NormalizedEvent(
                    physical_id=f"pr-fail-{i}",
                    filepath="data/LNX-01/syslog.log",
                    linenumber=i + 1,
                    source_type="syslog",
                    timestamp=2000.0 + i,
                    host="lnx-01",
                    event_type="syslog:sshd",
                    user="admin",
                    src_ip="10.0.0.99",
                    extra={"auth_outcome": "failed"},
                )
                for i in range(9)
            ],
            NormalizedEvent(
                physical_id="pr-auth-ok",
                filepath="data/LNX-01/syslog.log",
                linenumber=20,
                source_type="syslog",
                timestamp=2025.0,
                host="lnx-01",
                event_type="syslog:sshd",
                user="admin",
                src_ip="10.0.0.99",
                extra={"auth_outcome": "accepted"},
            ),
        ]

        det = RarityAnomalyDetector()
        det.reset()
        ctx = DetectionContext(scenario_name="s_anom_p0")
        for evt in events:
            det.process_event(evt, ctx)
        hits = det.finalize(ctx)
        by_id = {h.physical_id: h for h in hits}

        self.assertIn("pr-ps-c2", by_id)
        self.assertEqual(by_id["pr-ps-c2"].rule_id, "ANOMALY_SUSPICIOUS_PROC_DOMAIN_C2")
        self.assertIn("pr-dns-tunnel", by_id)
        self.assertEqual(by_id["pr-dns-tunnel"].rule_id, "ANOMALY_DNS_TUNNEL_QUERY")
        self.assertIn("pr-exfil", by_id)
        self.assertEqual(by_id["pr-exfil"].rule_id, "ANOMALY_EXTERNAL_EXFIL_TRANSFER")
        self.assertIn("pr-auth-ok", by_id)
        self.assertEqual(by_id["pr-auth-ok"].rule_id, "ANOMALY_AUTH_BRUTEFORCE_SUCCESS")


if __name__ == "__main__":
    unittest.main()
