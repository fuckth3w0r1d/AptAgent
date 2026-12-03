from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from submission_agent.graph.entity_graph import EntityCluster, ProcessNode, ScenarioEntityGraph
from submission_agent.harness.agent_loop import _maybe_compact_messages, _serialize_assistant_turn
from submission_agent.llm import cluster_prompts
from submission_agent.llm.client import LLMResponse
from submission_agent.parsers.ecar import parse_ecar_record
from submission_agent.parsers.registry import iter_normalized_events
from submission_agent.parsers.windows_xml import parse_windows_xml_record
from submission_agent.parsers.zeek import parse_zeek_record
from submission_agent.schema import CandidateHit, IndexedRef, NormalizedEvent


class TestV8PhaseC(unittest.TestCase):
    def test_c1_pattern_grouping_and_anomaly_priority(self) -> None:
        graph = ScenarioEntityGraph("c1_pattern_test")
        graph.endpoint_hosts = {"app-01", "srv-02"}
        graph.ext_ip_total_hits["198.51.100.77"] = 2
        graph.ext_ip_total_hits["142.250.10.1"] = 120

        clusters: list[EntityCluster] = []
        for i in range(1, 41):
            pid = f"hc-{i:03d}"
            is_anom = i == 25
            target = "198.51.100.77" if is_anom else f"api-{i}.vendor-service.example.net"
            dst_ip = "198.51.100.77" if is_anom else "142.250.10.1"
            ev = NormalizedEvent(
                pid,
                "f",
                i,
                "ecar",
                timestamp=1000.0 + i,
                host="app-01",
                event_type="eCAR:PROCESS:CREATE",
                image_path="/usr/bin/java",
                parent_image="/usr/lib/systemd/systemd",
                command_line=f"/usr/bin/java -jar /opt/app/healthcheck.jar --target {target}",
                dst_ip=dst_ip,
                dst_port="443",
            )
            graph.events[pid] = ev
            pkey = f"pk-hc-{i:03d}"
            pnode = ProcessNode(
                key=pkey,
                host="app-01",
                image="/usr/bin/java",
                parent_image="/usr/lib/systemd/systemd",
                command_line=ev.command_line,
                create_ts=ev.timestamp,
                create_ids=[pid],
            )
            ev_ids = [pid]
            rule_hits: list[CandidateHit] = []
            if is_anom:
                xpid = "hc-x509"
                xev = NormalizedEvent(
                    xpid,
                    "f",
                    999,
                    "zeek_x509",
                    timestamp=1025.5,
                    host="net-sensor",
                    event_type="zeek:x509",
                    extra={
                        "certificate.subject": "CN=198.51.100.77",
                        "certificate.issuer": "CN=198.51.100.77",
                    },
                )
                graph.events[xpid] = xev
                ev_ids.append(xpid)
                hit = CandidateHit(pid, "rule", "C2_SELF_SIGNED_IP_CERT", 0.92, ("TA0011",))
                rule_hits.append(hit)
                pnode.rule_hits.append(hit)
            graph.procs[pkey] = pnode
            c = EntityCluster(
                cluster_id=f"C{i:03d}",
                hosts=["app-01"],
                start_ts=ev.timestamp,
                end_ts=ev.timestamp,
                score=4.9 if is_anom else (2.5 - i * 0.01),
                process_keys=[pkey],
                event_ids=ev_ids,
                seed_ids=[pid],
                rule_hits=rule_hits,
                max_rule_score=0.92 if is_anom else 0.0,
                modalities=["ecar", "zeek_x509"] if is_anom else ["ecar"],
                card_summary=f"[C{i:03d}] host=app-01 | {ev.command_line}",
            )
            clusters.append(c)

        for j in range(1, 16):
            idx = 40 + j
            pid = f"div-{j:02d}"
            ev = NormalizedEvent(
                pid,
                "f",
                idx,
                "ecar",
                timestamp=2000.0 + j,
                host="srv-02",
                event_type="eCAR:PROCESS:CREATE",
                image_path=f"/usr/local/bin/unique_tool_{chr(96 + j)}",
                parent_image="/bin/bash",
                command_line=f"/usr/local/bin/unique_tool_{chr(96 + j)} --action={chr(96 + j)}",
            )
            graph.events[pid] = ev
            pkey = f"pk-div-{j:02d}"
            graph.procs[pkey] = ProcessNode(
                key=pkey,
                host="srv-02",
                image=ev.image_path,
                parent_image=ev.parent_image,
                command_line=ev.command_line,
                create_ts=ev.timestamp,
                create_ids=[pid],
            )
            clusters.append(
                EntityCluster(
                    cluster_id=f"C{idx:03d}",
                    hosts=["srv-02"],
                    start_ts=ev.timestamp,
                    end_ts=ev.timestamp,
                    score=1.8 - j * 0.02,
                    process_keys=[pkey],
                    event_ids=[pid],
                    seed_ids=[pid],
                    modalities=["ecar"],
                    card_summary=f"[C{idx:03d}] host=srv-02 | {ev.command_line}",
                )
            )

        clusters.sort(key=lambda item: (-item.score, item.cluster_id))
        graph.clusters = clusters
        graph.cluster_by_id = {c.cluster_id: c for c in clusters}

        strat = graph.select_stratified_clusters(max_clusters=20)
        strat_ids = [c.cluster_id for c in strat]
        self.assertEqual(strat_ids[0], "C025")
        hc_selected = [c for c in strat if "healthcheck.jar" in c.card_summary]
        self.assertEqual(len(hc_selected), 2)
        div_selected = [c for c in strat if "unique_tool_" in c.card_summary]
        self.assertEqual(len(div_selected), 15)

        cards_text = graph.render_cluster_cards(clusters=strat)
        self.assertIn("pattern_group: 40 similar clusters", cards_text)
        self.assertIn("C025(", cards_text)
        self.assertIn("self_signed_ip_cert", cards_text)

    def test_c2_cluster_card_fields_proc_priority_none_ts_and_merge(self) -> None:
        graph = ScenarioEntityGraph("c2_card_test")
        graph.ext_ip_total_hits["203.0.113.44"] = 3
        pkeys: list[str] = []
        evs: list[NormalizedEvent] = []
        for i in range(1, 6):
            pid = f"sh-{i}"
            ev = NormalizedEvent(
                pid,
                "f",
                i,
                "ecar",
                timestamp=1000.0 + i,
                host="wks-1",
                event_type="eCAR:PROCESS:CREATE",
                user="CORP\\alice",
                image_path="/bin/bash",
                command_line=f"/bin/bash -i #{i}",
            )
            graph.events[pid] = ev
            evs.append(ev)
            pk = f"pk-sh-{i}"
            graph.procs[pk] = ProcessNode(
                key=pk,
                host="wks-1",
                user=ev.user,
                image=ev.image_path,
                command_line=ev.command_line,
                create_ts=ev.timestamp,
                create_ids=[pid],
            )
            pkeys.append(pk)

        ev_none = NormalizedEvent(
            "none-ts",
            "f",
            10,
            "ecar",
            timestamp=None,
            host="wks-1",
            event_type="eCAR:PROCESS:CREATE",
            user="CORP\\alice",
            image_path="/usr/bin/env",
            command_line="/usr/bin/env",
        )
        graph.events["none-ts"] = ev_none
        evs.append(ev_none)
        graph.procs["pk-none"] = ProcessNode(
            key="pk-none",
            host="wks-1",
            user="CORP\\alice",
            image=ev_none.image_path,
            command_line=ev_none.command_line,
            create_ts=None,
            create_ids=["none-ts"],
        )
        pkeys.append("pk-none")

        ev_mal = NormalizedEvent(
            "mal-1",
            "f",
            11,
            "ecar",
            timestamp=1180.0,
            host="wks-1",
            event_type="eCAR:PROCESS:CREATE",
            user="CORP\\alice",
            image_path="/tmp/dropper",
            parent_image="/bin/bash",
            command_line="/tmp/dropper --exfil",
            dst_ip="203.0.113.44",
            dst_port="8443",
        )
        graph.events["mal-1"] = ev_mal
        evs.append(ev_mal)
        h_low = CandidateHit("sh-1", "rule", "AAA_LOW_RULE", 0.72, ("TA0007",))
        h_high = CandidateHit("mal-1", "rule", "ZZZ_HIGH_RULE", 0.95, ("TA0006", "TA0010"))
        graph.procs["pk-mal"] = ProcessNode(
            key="pk-mal",
            host="wks-1",
            user="CORP\\alice",
            image=ev_mal.image_path,
            parent_image=ev_mal.parent_image,
            command_line=ev_mal.command_line,
            create_ts=ev_mal.timestamp,
            create_ids=["mal-1"],
            has_novel_image=True,
            rule_hits=[h_high],
        )
        pkeys.append("pk-mal")

        _, card = graph._build_cluster_card(
            cluster_id="C001",
            hosts=["wks-1"],
            evs=evs,
            pkeys=pkeys,
            uniq_hits=[h_low, h_high],
            modalities=["ecar"],
            login_ids=[],
            has_novel_img=True,
            max_novelty=0.98,
            max_rule_score=0.95,
        )
        self.assertIn("u=alice", card)
        self.assertIn("r=0.95", card)
        self.assertIn("nov=0.98", card)
        self.assertIn("dur=3m", card)
        self.assertIn("ips=203.0.113.44:8443", card)
        self.assertIn("rules=ZZZ_HIGH_RULE(TA0006/TA0010),AAA_LOW_RULE(TA0007)", card)
        highlights_part = card.split(" | ", 1)[1]
        self.assertTrue(highlights_part.startswith("bash->dropper("))
        self.assertNotIn("/usr/bin/env", highlights_part)

        ev_b = NormalizedEvent(
            "mal-2",
            "f",
            12,
            "sysmon",
            timestamp=1250.0,
            host="srv-2",
            event_type="Sysmon:1",
            user="CORP\\bob",
            image_path="C:\\Temp\\dropper.exe",
            command_line="C:\\Temp\\dropper.exe --stage2",
        )
        graph.events["mal-2"] = ev_b
        h_extra = CandidateHit("mal-2", "rule", "BBB_SECOND_RULE", 0.91, ("TA0002",))
        c1 = EntityCluster(
            cluster_id="RAW1",
            hosts=["wks-1"],
            start_ts=1001.0,
            end_ts=1180.0,
            score=5.0,
            process_keys=["pk-mal"],
            event_ids=["mal-1"],
            seed_ids=["mal-1"],
            rule_hits=[h_high],
            max_novelty=0.95,
            max_rule_score=0.95,
            has_novel_image=True,
            signature="same-sig",
            card_summary="[RAW1] old",
            modalities=["ecar"],
        )
        c2 = EntityCluster(
            cluster_id="RAW2",
            hosts=["srv-2"],
            start_ts=1250.0,
            end_ts=1250.0,
            score=4.5,
            process_keys=[],
            event_ids=["mal-2"],
            seed_ids=["mal-2"],
            rule_hits=[h_extra],
            max_novelty=0.90,
            max_rule_score=0.91,
            has_novel_image=True,
            signature="same-sig",
            card_summary="[RAW2] old",
            modalities=["sysmon"],
        )
        merged = graph._dedupe_and_rank_clusters([c1, c2])
        self.assertEqual(len(merged), 1)
        self.assertIn("host=srv-2,wks-1", merged[0].card_summary)
        self.assertIn("BBB_SECOND_RULE(TA0002)", merged[0].card_summary)
        self.assertIn("evts=2", merged[0].card_summary)

    def test_c3_to_prompt_line_order_length_dual_dst_src_ip_and_bytes(self) -> None:
        ev_ssl = NormalizedEvent(
            "z-1",
            "f",
            1,
            "zeek_ssl",
            timestamp=1700000000.0,
            host="sensor-01.corp.example",
            event_type="zeek:ssl",
            src_ip="10.0.1.20",
            dst_ip="198.51.100.55",
            dst_port="443",
            domain="c2.evil-domain.net",
            extra={"orig_bytes": 4096, "resp_bytes": 912345, "duration": 14.5, "history": "ShADadFf"},
        )
        line_ssl = ev_ssl.to_prompt_line(alias="E7")
        self.assertTrue(line_ssl.startswith("E7 | zeek:ssl | sensor-01 | 2023-11-14T22:13:20Z | "))
        self.assertNotIn("src=zeek_ssl", line_ssl)
        self.assertIn("dst=c2.evil-domain.net(198.51.100.55):443", line_ssl)
        self.assertIn("src_ip=10.0.1.20", line_ssl)
        self.assertIn("bytes=4096/912345", line_ssl)
        self.assertIn("dur=14.5s", line_ssl)
        self.assertIn("hist=ShADadFf", line_ssl)

        ev_login = NormalizedEvent(
            "l-1",
            "f",
            2,
            "ecar",
            timestamp=1700000010.0,
            host="srv-01.corp.example",
            event_type="eCAR:USER_SESSION:LOGIN",
            user="admin",
            src_ip="10.0.1.99",
            extra={"outcome": "FAILURE", "failure_reason": "bad_password"},
        )
        line_login = ev_login.to_prompt_line(alias="E8")
        self.assertIn("src_ip=10.0.1.99", line_login)
        self.assertIn("fail=bad_password", line_login)

        long_cmd = "powershell.exe -nop -w hidden -enc " + ("A" * 240)
        ev_proc = NormalizedEvent(
            "p-1",
            "f",
            3,
            "sysmon",
            timestamp=1700000020.0,
            host="wks-01.corp.example",
            event_type="Sysmon:1",
            user="CORP\\alice",
            image_path="C:\\Users\\Public\\svchost.exe",
            parent_image="C:\\Windows\\System32\\cmd.exe",
            command_line=long_cmd,
            extra={"OriginalFileName": "PowerShell.EXE"},
        )
        line_proc = ev_proc.to_prompt_line(alias="E9")
        self.assertLessEqual(len(line_proc), 400)
        self.assertIn("cmd=powershell.exe -nop -w hidden -enc " + ("A" * 180), line_proc)
        self.assertIn("orig=PowerShell.EXE", line_proc)

    def test_c4_history_preserves_full_json_and_compaction_keeps_signals(self) -> None:
        big_payload = {
            "action": "finalize",
            "verdict": "attack",
            "confirmed_clusters": ["C001", "C002"],
            "include_event_aliases": [f"E{i}" for i in range(1, 35)],
            "exclude_event_aliases": [],
            "attack_chain_summary": "x" * 900,
            "draft_tactics": [
                {"ta": "TA0002", "confidence": 0.95, "evidence_aliases": ["E1", "E2", "E3"]},
                {"ta": "TA0011", "confidence": 0.92, "evidence_aliases": ["E20", "E34"]},
            ],
        }
        raw_txt = json.dumps(big_payload)
        resp = LLMResponse(
            model="deepseek-v4.1-flash",
            reasoning_effort="low",
            content=raw_txt,
            raw_json=big_payload,
            prompt_tokens=10,
            completion_tokens=10,
            cost_cny=0.001,
            latency_seconds=0.1,
        )
        serialized = _serialize_assistant_turn(resp, big_payload)
        self.assertGreater(len(serialized), 700)
        parsed = json.loads(serialized)
        self.assertEqual(parsed["draft_tactics"][1]["evidence_aliases"], ["E20", "E34"])

        noise_lines = "\n".join(f"  E{i} | eCAR:FILE:READ | wks-1 | 2024-01-01T00:00:00Z | target=/tmp/f{i}" for i in range(1, 50))
        tool_msg = (
            "<TOOL_OUTPUT>\n"
            "inspect_cluster(C001, offset=0, limit=40) | hosts=wks-1\n"
            "  E50 | Sysmon:1 | wks-1 | 2024-01-01T00:00:01Z | cmd=evil.exe [C001 NEW_BIN RULE:LOLBIN]\n"
            + noise_lines
            + "\n</TOOL_OUTPUT>"
        )
        messages = [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "u0"},
            {"role": "assistant", "content": "a1"},
            {"role": "user", "content": tool_msg},
            {"role": "assistant", "content": "a2"},
            {"role": "user", "content": "u2"},
            {"role": "assistant", "content": "a3"},
            {"role": "user", "content": "u3"},
        ]
        _maybe_compact_messages(messages, max_chars=85000)
        self.assertIn("E49", messages[3]["content"])

        _maybe_compact_messages(messages, max_chars=500)
        compacted = messages[3]["content"]
        self.assertIn("remain valid for citation", compacted)
        self.assertIn("RULE:LOLBIN", compacted)
        self.assertIn("inspect_cluster(C001", compacted)
        self.assertNotIn("E49", compacted)

    def test_c6_parser_fields_and_4104_reassembly(self) -> None:
        sysmon1_xml = (
            "<Event><System><EventID>1</EventID><Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
            "<Computer>WKS-01.corp.local</Computer><TimeCreated SystemTime='2024-01-01T10:00:00Z'/></System>"
            "<EventData><Data Name='ProcessGuid'>{1111-2222}</Data><Data Name='Image'>C:\\Users\\Public\\fake.exe</Data>"
            "<Data Name='CommandLine'>fake.exe /run</Data><Data Name='ParentCommandLine'>cmd.exe /c start</Data>"
            "<Data Name='OriginalFileName'>powershell.exe</Data><Data Name='IntegrityLevel'>High</Data>"
            "<Data Name='CurrentDirectory'>C:\\Users\\Public\\</Data></EventData></Event>"
        )
        ev1 = parse_windows_xml_record(IndexedRef("s1", "H/sysmon.xml", 1), {"raw_text": sysmon1_xml}, source_type="sysmon")
        self.assertEqual(ev1.extra.get("ParentCommandLine"), "cmd.exe /c start")
        self.assertEqual(ev1.extra.get("OriginalFileName"), "powershell.exe")
        self.assertEqual(ev1.extra.get("IntegrityLevel"), "High")
        self.assertEqual(ev1.extra.get("CurrentDirectory"), "C:\\Users\\Public\\")

        sysmon7_xml = (
            "<Event><System><EventID>7</EventID><Channel>Microsoft-Windows-Sysmon/Operational</Channel></System>"
            "<EventData><Data Name='Image'>C:\\app\\svc.exe</Data><Data Name='ImageLoaded'>C:\\app\\bad.dll</Data>"
            "<Data Name='Signed'>false</Data><Data Name='SignatureStatus'>Unsigned</Data></EventData></Event>"
        )
        ev7 = parse_windows_xml_record(IndexedRef("s7", "H/sysmon.xml", 2), {"raw_text": sysmon7_xml}, source_type="sysmon")
        self.assertEqual(ev7.extra.get("Signed"), "false")
        self.assertEqual(ev7.extra.get("SignatureStatus"), "Unsigned")

        sysmon8_xml = (
            "<Event><System><EventID>8</EventID><Channel>Microsoft-Windows-Sysmon/Operational</Channel></System>"
            "<EventData><Data Name='SourceProcessGuid'>{AAAA-BBBB}</Data>"
            "<Data Name='TargetProcessGuid'>{CCCC-DDDD}</Data>"
            "<Data Name='SourceImage'>C:\\tmp\\inj.exe</Data><Data Name='TargetImage'>C:\\Windows\\System32\\lsass.exe</Data></EventData></Event>"
        )
        ev8 = parse_windows_xml_record(IndexedRef("s8", "H/sysmon.xml", 3), {"raw_text": sysmon8_xml}, source_type="sysmon")
        self.assertEqual(ev8.object_id, "{aaaa-bbbb}")

        sysmon15_xml = (
            "<Event><System><EventID>15</EventID><Channel>Microsoft-Windows-Sysmon/Operational</Channel></System>"
            "<EventData><Data Name='TargetFilename'>C:\\Users\\a\\doc.pdf:Zone.Identifier</Data>"
            "<Data Name='Contents'>[ZoneTransfer] ZoneId=3</Data></EventData></Event>"
        )
        ev15 = parse_windows_xml_record(IndexedRef("s15", "H/sysmon.xml", 4), {"raw_text": sysmon15_xml}, source_type="sysmon")
        self.assertIn("ZoneId=3", ev15.extra.get("Contents", ""))

        ev4648_xml = (
            "<Event><System><EventID>4648</EventID><Channel>Security</Channel><Computer>WKS-01</Computer></System>"
            "<EventData><Data Name='TargetServerName'>DC-01</Data>"
            "<Data Name='NetworkAddress'>10.10.1.50</Data><Data Name='NetworkPort'>49152</Data></EventData></Event>"
        )
        ev4648 = parse_windows_xml_record(IndexedRef("w4648", "H/sec.xml", 5), {"raw_text": ev4648_xml}, source_type="win_security")
        self.assertEqual(ev4648.src_ip, "10.10.1.50")
        self.assertEqual(ev4648.src_port, "49152")

        ev4624_xml = (
            "<Event><System><EventID>4624</EventID><Channel>Security</Channel></System>"
            "<EventData><Data Name='TargetLogonId'>0x1234</Data><Data Name='TargetLinkedLogonId'>0x5678</Data></EventData></Event>"
        )
        ev4624 = parse_windows_xml_record(IndexedRef("w4624", "H/sec.xml", 6), {"raw_text": ev4624_xml}, source_type="win_security")
        self.assertEqual(ev4624.extra.get("TargetLinkedLogonId"), "0x5678")

        ev5145_xml = (
            "<Event><System><EventID>5145</EventID><Channel>Security</Channel></System>"
            "<EventData><Data Name='ShareName'>\\\\*\\ADMIN$</Data><Data Name='RelativeTargetName'>svc.exe</Data></EventData></Event>"
        )
        ev5145 = parse_windows_xml_record(IndexedRef("w5145", "H/sec.xml", 7), {"raw_text": ev5145_xml}, source_type="win_security")
        self.assertEqual(ev5145.target_path, "\\\\*\\ADMIN$\\svc.exe")
        self.assertEqual(ev5145.extra.get("ShareName"), "\\\\*\\ADMIN$")

        ecar_ev = parse_ecar_record(
            IndexedRef("ec-1", "H/ecar.json", 1),
            {
                "timestamp_ms": 1700000000000,
                "hostname": "WKS-01",
                "object": "PROCESS",
                "action": "OPEN",
                "properties": {
                    "target_process_uuid": "uuid-lsass-1",
                    "status_code": "0xc0000022",
                    "failure_reason": "access_denied",
                },
            },
        )
        self.assertEqual(ecar_ev.extra.get("target_process_uuid"), "uuid-lsass-1")
        self.assertEqual(ecar_ev.extra.get("status_code"), "0xc0000022")
        self.assertEqual(ecar_ev.extra.get("failure_reason"), "access_denied")

        zeek_conn = parse_zeek_record(
            IndexedRef("zc-1", "S/conn.json", 1),
            {"ts": 1700000000.0, "id.orig_h": "10.0.0.5", "id.resp_h": "198.51.100.1", "duration": 22.4, "history": "ShADad", "orig_ip_bytes": 5000, "resp_ip_bytes": 8000},
            zeek_stream="conn",
        )
        self.assertEqual(zeek_conn.extra.get("duration"), 22.4)
        self.assertEqual(zeek_conn.extra.get("history"), "ShADad")
        self.assertEqual(zeek_conn.extra.get("orig_ip_bytes"), 5000)

        zeek_http = parse_zeek_record(
            IndexedRef("zh-1", "S/http.json", 1),
            {"ts": 1700000000.0, "request_body_len": 123456, "response_body_len": 789},
            zeek_stream="http",
        )
        self.assertEqual(zeek_http.extra.get("request_body_len"), 123456)
        self.assertEqual(zeek_http.extra.get("response_body_len"), 789)

        zeek_x509 = parse_zeek_record(
            IndexedRef("zx-1", "S/x509.json", 1),
            {
                "ts": 1700000000.0,
                "san.dns": ["a.example.com"],
                "certificate.not_valid_before": 1700000000,
                "certificate.not_valid_after": 1731536000,
            },
            zeek_stream="x509",
        )
        self.assertEqual(zeek_x509.extra.get("san.dns"), ["a.example.com"])
        self.assertEqual(zeek_x509.extra.get("certificate.not_valid_after"), 1731536000)

        base_tmp = Path(".local-output")
        base_tmp.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=base_tmp) as tmp:
            root = Path(tmp)
            ps_file = root / "data" / "WKS-01" / "powershell.xml"
            ps_file.parent.mkdir(parents=True, exist_ok=True)
            part1 = (
                "<Event><System><EventID>4104</EventID><Channel>Microsoft-Windows-PowerShell/Operational</Channel>"
                "<Computer>WKS-01</Computer><TimeCreated SystemTime='2024-01-01T10:00:00Z'/></System>"
                "<EventData><Data Name='ScriptBlockId'>sb-99</Data><Data Name='MessageNumber'>1</Data>"
                "<Data Name='MessageTotal'>2</Data><Data Name='ScriptBlockText'>Invoke-Expre</Data></EventData></Event>"
            )
            part2 = (
                "<Event><System><EventID>4104</EventID><Channel>Microsoft-Windows-PowerShell/Operational</Channel>"
                "<Computer>WKS-01</Computer><TimeCreated SystemTime='2024-01-01T10:00:01Z'/></System>"
                "<EventData><Data Name='ScriptBlockId'>sb-99</Data><Data Name='MessageNumber'>2</Data>"
                "<Data Name='MessageTotal'>2</Data><Data Name='ScriptBlockText'>ssion $payload</Data></EventData></Event>"
            )
            ps_file.write_text(part1 + "\n" + part2 + "\n", encoding="utf-8")
            idx_path = root / "Label_Index.json"
            idx_path.write_text(
                json.dumps(
                    {
                        "ps-2": {"filepath": "WKS-01/powershell.xml", "linenumber": 2},
                        "ps-1": {"filepath": "WKS-01/powershell.xml", "linenumber": 1},
                    }
                ),
                encoding="utf-8",
            )
            loaded = list(iter_normalized_events(idx_path, root / "data"))
            self.assertEqual(len(loaded), 2)
            self.assertEqual(loaded[0].extra.get("ScriptBlockText"), "Invoke-Expression $payload")
            self.assertEqual(loaded[0].command_line, "Invoke-Expression $payload")
            self.assertTrue(loaded[0].extra.get("script_block_assembled"))
            self.assertTrue(loaded[1].extra.get("script_block_continuation"))

    def test_c7_prompts_de_overfitted(self) -> None:
        joined = "\n".join(
            [
                cluster_prompts.ATTACK_V19_TAXONOMY,
                cluster_prompts._TA_BOUNDARY_RULES,
                cluster_prompts.SYSTEM_INITIAL_VOTE_PROMPT,
                cluster_prompts.SYSTEM_INVESTIGATOR_PROMPT,
                cluster_prompts.SYSTEM_VERIFIER_PROMPT,
                cluster_prompts.SYSTEM_TA_SPECIALIST_PROMPT,
            ]
        )
        for forbidden in (
            "cat /etc/shadow",
            "C2_SELF_SIGNED_IP_CERT",
            "repeated implant modification",
            "security appliance",
            "crash dumps",
        ):
            self.assertNotIn(forbidden, joined)


if __name__ == "__main__":
    unittest.main()
