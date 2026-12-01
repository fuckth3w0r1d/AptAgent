from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.correlator import ProvenanceCorrelator
from submission_agent.detectors import DetectionContext, DetectorRegistry
from submission_agent.detectors.sigma_sqlite import _DEFAULT_RULES_DIR, load_compiled_sigma_rules
from submission_agent.parsers.index_loader import (
    XML_EVENT_RE,
    _iter_xml_event_blocks,
    iter_raw_records_grouped,
)
from submission_agent.pipeline.investigative import _complete_exact_mirrors, _parse_ta_map
from submission_agent.runner import run_scenarios
from submission_agent.schema import CandidateHit, NormalizedEvent
from submission_agent.store import ForensicStore


class TestV3Enhancements(unittest.TestCase):
    def test_v3_sigma_ad_evasion_lateral_and_zeek_rules(self) -> None:
        events = [
            NormalizedEvent(
                physical_id="pr-pth",
                filepath="data/WKS-01/winsec.xml",
                linenumber=1,
                source_type="winsec",
                timestamp=1700000001.0,
                host="wks-01",
                event_type="WinSec:4624",
                action="LOGIN",
                user="CORP\\admin",
                summary="NewCredentials logon",
                extra={"LogonType": "9", "LogonProcessName": "seclogo"},
            ),
            NormalizedEvent(
                physical_id="pr-wmi",
                filepath="data/WKS-01/sysmon.xml",
                linenumber=2,
                source_type="sysmon",
                timestamp=1700000002.0,
                host="wks-01",
                event_type="Sysmon:19",
                action="WMI_FILTER",
                target_path="SELECT * FROM __InstanceModificationEvent",
                summary="WMI filter created",
            ),
            NormalizedEvent(
                physical_id="pr-pipe",
                filepath="data/WKS-01/sysmon.xml",
                linenumber=3,
                source_type="sysmon",
                timestamp=1700000003.0,
                host="wks-01",
                event_type="Sysmon:17",
                action="PIPE_CREATED",
                target_path="\\msagent_98a1",
                summary="Pipe created",
            ),
            NormalizedEvent(
                physical_id="pr-webshell-drop",
                filepath="data/WEB-01/sysmon.xml",
                linenumber=4,
                source_type="sysmon",
                timestamp=1700000004.0,
                host="web-01",
                event_type="Sysmon:11",
                action="FILE_CREATE",
                image_path="C:\\Windows\\System32\\inetsrv\\w3wp.exe",
                target_path="C:\\inetpub\\wwwroot\\cmd.aspx",
                summary="File created in wwwroot",
            ),
            NormalizedEvent(
                physical_id="pr-smb-admin",
                filepath="data/SENSOR/smb_files.json",
                linenumber=5,
                source_type="zeek_smb_files",
                timestamp=1700000005.0,
                host="sensor-01",
                event_type="zeek:smb_files",
                action="SMB_FILE",
                target_path="\\\\10.0.0.5\\ADMIN$\\implant.exe",
                summary="SMB file write",
            ),
            NormalizedEvent(
                physical_id="pr-audit-clear",
                filepath="data/DC-01/winsec.xml",
                linenumber=6,
                source_type="winsec",
                timestamp=1700000006.0,
                host="dc-01",
                event_type="WinSec:1102",
                action="AUDIT_LOG_CLEARED",
                user="CORP\\admin",
                summary="Audit log was cleared",
            ),
            NormalizedEvent(
                physical_id="pr-systemd",
                filepath="data/LNX-01/audit.log",
                linenumber=7,
                source_type="auditd",
                timestamp=1700000007.0,
                host="lnx-01",
                event_type="auditd:EXECVE",
                action="EXEC",
                command_line="tee /etc/systemd/system/update-agent.service",
                summary="systemd unit write",
            ),
        ]

        store, _ = ForensicStore.open_or_build(
            scenario_name="test-v3-sigma",
            events_factory=lambda: iter(events),
        )
        try:
            det = DetectorRegistry.create("sigma", {})
            self.assertGreaterEqual(len(load_compiled_sigma_rules(str(_DEFAULT_RULES_DIR))), 55)
            det_ctx = DetectionContext(scenario_name="test-v3-sigma", config={})
            hits = det.evaluate_store(store, det_ctx)
            hit_ids = {h.physical_id for h in hits}
            self.assertIn("pr-pth", hit_ids)
            self.assertIn("pr-wmi", hit_ids)
            self.assertIn("pr-pipe", hit_ids)
            self.assertIn("pr-webshell-drop", hit_ids)
            self.assertIn("pr-smb-admin", hit_ids)
            self.assertIn("pr-audit-clear", hit_ids)
            self.assertIn("pr-systemd", hit_ids)
        finally:
            store.close()

    def test_backward_lateral_traceback_recovers_source_pivot_tree(self) -> None:
        events = [
            NormalizedEvent(
                physical_id="pr-wks-parent",
                filepath="data/WKS-01/ecar.json",
                linenumber=1,
                source_type="ecar",
                timestamp=1700000100.0,
                host="wks-01",
                event_type="eCAR:PROCESS:CREATE",
                action="CREATE",
                pid="700",
                ppid="100",
                image_path="C:\\Windows\\System32\\cmd.exe",
                command_line="cmd.exe /c run_pivot.bat",
                src_ip="10.0.0.10",
                summary="cmd pivot launcher",
            ),
            NormalizedEvent(
                physical_id="pr-wks-pivot",
                filepath="data/WKS-01/ecar.json",
                linenumber=2,
                source_type="ecar",
                timestamp=1700000102.0,
                host="wks-01",
                event_type="eCAR:PROCESS:CREATE",
                action="CREATE",
                pid="777",
                ppid="700",
                image_path="C:\\Users\\Public\\pivot_tool.exe",
                parent_image="C:\\Windows\\System32\\cmd.exe",
                command_line="pivot_tool.exe -target 10.0.0.5",
                src_ip="10.0.0.10",
                summary="pivot tool launched",
            ),
            NormalizedEvent(
                physical_id="pr-wks-flow",
                filepath="data/WKS-01/ecar.json",
                linenumber=3,
                source_type="ecar",
                timestamp=1700000104.0,
                host="wks-01",
                event_type="eCAR:FLOW:CONNECT",
                action="CONNECT",
                pid="777",
                image_path="C:\\Users\\Public\\pivot_tool.exe",
                src_ip="10.0.0.10",
                dst_ip="10.0.0.5",
                dst_port=5985,
                summary="outbound WinRM to DC",
                extra={"direction": "OUTBOUND"},
            ),
            NormalizedEvent(
                physical_id="pr-dc-inbound-flow",
                filepath="data/DC-01/ecar.json",
                linenumber=3,
                source_type="ecar",
                timestamp=1700000104.5,
                host="dc-01",
                event_type="eCAR:FLOW:CONNECT",
                action="CONNECT",
                pid="4",
                src_ip="10.0.0.10",
                dst_ip="10.0.0.5",
                dst_port=5985,
                summary="inbound WinRM on DC",
                extra={"direction": "INBOUND"},
            ),
            NormalizedEvent(
                physical_id="pr-dc-login",
                filepath="data/DC-01/winsec.xml",
                linenumber=1,
                source_type="winsec",
                timestamp=1700000105.0,
                host="dc-01",
                event_type="WinSec:4624",
                action="LOGIN",
                user="CORP\\admin",
                src_ip="10.0.0.10",
                dst_ip="10.0.0.5",
                summary="network logon from wks-01",
                extra={"LogonType": "3"},
            ),
            NormalizedEvent(
                physical_id="pr-dc-seed",
                filepath="data/DC-01/ecar.json",
                linenumber=2,
                source_type="ecar",
                timestamp=1700000108.0,
                host="dc-01",
                event_type="eCAR:PROCESS:CREATE",
                action="CREATE",
                pid="900",
                ppid="400",
                image_path="C:\\Windows\\System32\\ntdsutil.exe",
                parent_image="C:\\Windows\\System32\\wsmprovhost.exe",
                command_line="ntdsutil ac i ntds ifm create full c:\\temp\\ntds",
                src_ip="10.0.0.5",
                summary="ntdsutil dump on DC",
            ),
        ]

        store, _ = ForensicStore.open_or_build(
            scenario_name="test-back-lateral",
            events_factory=lambda: iter(events),
        )
        try:
            ip_map = store.get_host_ip_map()
            self.assertEqual(ip_map["host_to_ips"].get("dc-01"), ["10.0.0.5"])
            self.assertEqual(ip_map["host_to_ips"].get("wks-01"), ["10.0.0.10"])
            hits = [
                CandidateHit(
                    physical_id="pr-dc-seed",
                    detector="sigma_sqlite",
                    rule_id="SIGMA_NTDS",
                    score=0.96,
                    tactics=["TA0006"],
                    reason="NTDS dump",
                )
            ]
            chains = ProvenanceCorrelator().correlate(hits, store, {})
            self.assertEqual(len(chains), 1)
            members = set(chains[0].member_ids)
            self.assertIn("pr-dc-seed", members)
            self.assertIn("pr-dc-login", members)
            self.assertIn("pr-wks-flow", members)
            self.assertIn("pr-wks-pivot", members)
            self.assertIn("pr-wks-parent", members)
        finally:
            store.close()

    def test_cross_window_strong_ioc_stitching_and_guard(self) -> None:
        events = [
            NormalizedEvent(
                physical_id="pr-t0",
                filepath="data/WKS-01/ecar.json",
                linenumber=1,
                source_type="ecar",
                timestamp=1700000000.0,
                host="wks-01",
                event_type="FLOW:START",
                action="START",
                pid="101",
                image_path="C:\\ProgramData\\beacon.exe",
                src_ip="10.0.0.10",
                dst_ip="198.51.100.77",
                dst_port=443,
                summary="stage1 c2 beacon",
            ),
            NormalizedEvent(
                physical_id="pr-t3h",
                filepath="data/WKS-02/ecar.json",
                linenumber=2,
                source_type="ecar",
                timestamp=1700010800.0,
                host="wks-02",
                event_type="FLOW:START",
                action="START",
                pid="202",
                image_path="C:\\ProgramData\\beacon2.exe",
                src_ip="10.0.0.11",
                dst_ip="198.51.100.77",
                dst_port=443,
                summary="stage2 c2 beacon 3h later",
            ),
            NormalizedEvent(
                physical_id="pr-unrelated-low",
                filepath="data/WKS-03/ecar.json",
                linenumber=3,
                source_type="ecar",
                timestamp=1700020000.0,
                host="wks-03",
                event_type="FLOW:START",
                action="START",
                pid="303",
                image_path="C:\\Windows\\System32\\curl.exe",
                src_ip="10.0.0.12",
                dst_ip="10.0.0.5",
                dst_port=80,
                summary="internal private ip flow",
            ),
        ]

        store, _ = ForensicStore.open_or_build(
            scenario_name="test-ioc-stitch",
            events_factory=lambda: iter(events),
        )
        try:
            hits = [
                CandidateHit(
                    physical_id="pr-t0",
                    detector="sigma_sqlite",
                    rule_id="R1",
                    score=0.92,
                    tactics=["TA0011"],
                    reason="c2 1",
                ),
                CandidateHit(
                    physical_id="pr-t3h",
                    detector="sigma_sqlite",
                    rule_id="R2",
                    score=0.90,
                    tactics=["TA0011"],
                    reason="c2 2",
                ),
                CandidateHit(
                    physical_id="pr-unrelated-low",
                    detector="anomaly",
                    rule_id="A1",
                    score=0.72,
                    tactics=["TA0007"],
                    reason="low score",
                ),
            ]
            chains = ProvenanceCorrelator().correlate(hits, store, {"merge_gap_seconds": 2400})
            self.assertEqual(len(chains), 2)
            stitched = [c for c in chains if "pr-t0" in c.member_ids][0]
            self.assertIn("pr-t3h", stitched.member_ids)
            self.assertNotIn("pr-unrelated-low", stitched.member_ids)
        finally:
            store.close()

    def test_rich_overview_ta_mapper_why_and_lifecycle_completion(self) -> None:
        events = [
            NormalizedEvent(
                physical_id="pr-create",
                filepath="data/WKS-01/ecar.json",
                linenumber=1,
                source_type="ecar",
                timestamp=1700000010.0,
                host="wks-01",
                event_type="eCAR:PROCESS:CREATE",
                action="CREATE",
                pid="4242",
                ppid="100",
                image_path="C:\\Users\\Public\\loader.exe",
                command_line="loader.exe --stage",
                summary="loader create",
            ),
            NormalizedEvent(
                physical_id="pr-drop",
                filepath="data/WKS-01/ecar.json",
                linenumber=2,
                source_type="ecar",
                timestamp=1700000011.0,
                host="wks-01",
                event_type="eCAR:FILE:CREATE",
                action="CREATE",
                pid="4242",
                image_path="C:\\Users\\Public\\loader.exe",
                target_path="C:\\ProgramData\\dropper.dll",
                summary="dropper dll created",
            ),
            NormalizedEvent(
                physical_id="pr-term",
                filepath="data/WKS-01/ecar.json",
                linenumber=3,
                source_type="ecar",
                timestamp=1700000015.0,
                host="wks-01",
                event_type="eCAR:PROCESS:TERMINATE",
                action="TERMINATE",
                pid="4242",
                image_path="C:\\Users\\Public\\loader.exe",
                summary="loader terminate",
            ),
            NormalizedEvent(
                physical_id="pr-dns",
                filepath="data/SENSOR/dns.json",
                linenumber=1,
                source_type="zeek_dns",
                timestamp=1700000012.0,
                host="sensor-01",
                event_type="zeek:dns",
                action="DNS",
                domain="rare-c2.example.org",
                summary="rare external dns",
            ),
            NormalizedEvent(
                physical_id="pr-ext-login",
                filepath="data/DC-01/winsec.xml",
                linenumber=1,
                source_type="winsec",
                timestamp=1700000013.0,
                host="dc-01",
                event_type="WinSec:4624",
                action="LOGIN",
                user="CORP\\svc",
                src_ip="203.0.113.45",
                summary="external login",
                extra={"LogonType": "10"},
            ),
            NormalizedEvent(
                physical_id="pr-svchost-c",
                filepath="data/WKS-01/ecar.json",
                linenumber=4,
                source_type="ecar",
                timestamp=1700000016.0,
                host="wks-01",
                event_type="PROCESS:CREATE",
                action="CREATE",
                pid="5555",
                image_path="C:\\Windows\\System32\\svchost.exe",
                summary="daemon create",
            ),
            NormalizedEvent(
                physical_id="pr-svchost-f",
                filepath="data/WKS-01/ecar.json",
                linenumber=5,
                source_type="ecar",
                timestamp=1700000017.0,
                host="wks-01",
                event_type="FLOW:START",
                action="START",
                pid="5555",
                image_path="C:\\Windows\\System32\\svchost.exe",
                summary="daemon flow",
            ),
        ]

        store, _ = ForensicStore.open_or_build(
            scenario_name="test-overview-lifecycle",
            events_factory=lambda: iter(events),
        )
        try:
            overview_text = store.get_scenario_overview_text()
            self.assertIn("rare-c2.example.org", overview_text)
            self.assertIn("dropper.dll", overview_text)
            self.assertIn("203.0.113.45", overview_text)

            completed = _complete_exact_mirrors(
                store,
                ["pr-drop", "pr-svchost-f"],
                max_ids=40,
            )
            self.assertIn("pr-create", completed)
            self.assertIn("pr-term", completed)
            self.assertNotIn("pr-svchost-c", completed)

            parsed_ta = _parse_ta_map(
                {
                    "ta_physical_ids": {
                        "TA0002": {"ids": ["E1"], "why": "loader process execution"},
                        "TA0011": ["E2"],
                        "INVALID": {"ids": ["E1"], "why": "bad tactic"},
                    }
                },
                allowed_ids={"pr-create", "pr-dns"},
                out_cfg={"ta_evidence_limit": 3},
                alias_map={"E1": "pr-create", "E2": "pr-dns"},
            )
            self.assertEqual(
                parsed_ta,
                {"TA0002": ["pr-create"], "TA0011": ["pr-dns"]},
            )
        finally:
            store.close()

    def test_streaming_xml_loader_and_async_prefetch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            xml_path = root / "sample.xml"
            xml_content = (
                "<Events>\n"
                "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\n"
                "  <System><EventID>1</EventID></System>\n"
                "  <EventData><Data Name='CommandLine'>whoami</Data></EventData>\n"
                "</Event>\n"
                "<Event><System><EventID>4688</EventID></System>"
                "<EventData><Data Name='NewProcessName'>cmd.exe</Data></EventData></Event>\n"
                "<Event xmlns=\"http://example.test\">\n"
                "  <EventData><Data>chunk-split</Data></EventData>\n"
                "</Event>\n"
                "</Events>\n"
            )
            xml_path.write_text(xml_content, encoding="utf-8")

            expected = XML_EVENT_RE.findall(xml_content)
            for chunk_size in (7, 13, 29, 256):
                streamed = list(_iter_xml_event_blocks(xml_path, chunk_size=chunk_size))
                self.assertEqual(streamed, expected)

            data_root = root / "dataset"
            answer_root = root / "answers"
            for idx, s_name in enumerate(["s_1_ok", "s_2_bad", "s_3_ok"]):
                s_dir = data_root / s_name
                h_dir = s_dir / "data" / "WKS-01"
                h_dir.mkdir(parents=True)
                if s_name == "s_2_bad":
                    (h_dir / "windows_event_sysmon.xml").write_text(
                        "<Events><Event><System><EventID>1</EventID></System></Event></Events>",
                        encoding="utf-8",
                    )
                    (s_dir / "Label_Index.json").write_text(
                        json.dumps(
                            {
                                "pr-oob": {
                                    "filepath": "data/WKS-01/windows_event_sysmon.xml",
                                    "linenumber": 5,
                                }
                            }
                        ),
                        encoding="utf-8",
                    )
                else:
                    (h_dir / "windows_event_sysmon.xml").write_text(
                        "<Events>"
                        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
                        "<System><EventID>1</EventID><TimeCreated SystemTime='2024-01-01T00:00:01Z'/>"
                        "<Computer>WKS-01</Computer></System>"
                        "<EventData><Data Name='ProcessId'>101</Data>"
                        "<Data Name='Image'>C:\\Windows\\System32\\cmd.exe</Data>"
                        "<Data Name='CommandLine'>cmd.exe /c echo ok</Data></EventData>"
                        "</Event>"
                        "</Events>",
                        encoding="utf-8",
                    )
                    (s_dir / "Label_Index.json").write_text(
                        json.dumps(
                            {
                                f"pr-{idx}": {
                                    "filepath": "data/WKS-01/windows_event_sysmon.xml",
                                    "linenumber": 1,
                                }
                            }
                        ),
                        encoding="utf-8",
                    )

            with self.assertRaises(ValueError):
                list(
                    iter_raw_records_grouped(
                        data_root / "s_2_bad" / "Label_Index.json",
                        data_root / "s_2_bad" / "data",
                    )
                )

            cfg = PipelineConfig.load(profile="rule_only")
            env = RuntimeEnv(
                openai_base_url="",
                openai_api_key="",
                openai_models=[],
                data_path=str(data_root),
                answer_path=str(answer_root),
            )
            exit_code, meta = run_scenarios(
                data_root=data_root,
                answer_root=answer_root,
                config=cfg,
                runtime_env=env,
                prefetch_next=True,
            )
            self.assertEqual(exit_code, 1)
            self.assertTrue((answer_root / "done.txt").is_file())
            self.assertFalse(meta["s_1_ok"].get("error", False))
            self.assertTrue(meta["s_2_bad"].get("error", False))
            self.assertFalse(meta["s_3_ok"].get("error", False))
            self.assertEqual(
                json.loads((answer_root / "s_2_bad" / "predict.json").read_text(encoding="utf-8")),
                {"ta_physical_ids": {}, "physical_id_set": []},
            )
            self.assertEqual(list(answer_root.rglob("*.sqlite*")), [])


if __name__ == "__main__":
    unittest.main()
