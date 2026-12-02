from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from xml.sax.saxutils import escape

from submission_agent.parsers import iter_normalized_events, load_events_by_ids
from submission_agent.parsers.registry import ParserRegistry
from submission_agent.schema import IndexedRef


class TestWave1Parsers(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.data = root / "data"
        self.index = root / "Label_Index.json"
        self.entries = {}

    def add_file(self, path, content, ids):
        target = self.data / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        for line, pid in enumerate(ids, 1):
            self.entries[pid] = {"filepath": f"data/{path}", "linenumber": line}
        self.index.write_text(json.dumps(self.entries), encoding="utf-8")

    def test_dotfile_history_uses_logical_position_and_parent_user(self):
        self.add_file("H/home/alice/.bash_history", "#1700000000\necho one\necho two\n#1700000005\nid\n", ["first", "last"])
        rows = load_events_by_ids(self.index, self.data, {"last", "first"})
        self.assertEqual(rows["first"].command_line, "echo one\necho two")
        self.assertEqual((rows["last"].source_type, rows["last"].user, rows["last"].timestamp, rows["last"].command_line),
                         ("bash_history", "alice", 1700000005.0, "id"))

    def test_rsyslog_and_web_aliases_route_from_the_index(self):
        login = "1970-01-01T01:02:03.250+01:00 node sshd[71]: Accepted publickey for ada from 192.0.2.10 port 4210 ssh2\n"
        for name in ("secure", "messages", "auth.log", "syslog"):
            self.add_file(f"H/{name}", login, [name])
        native_squid = "123.25 93 192.0.2.10 TCP_MISS/200 80 GET http://example.test/read - HIER_DIRECT/192.0.2.20 text/plain\n"
        for name in ("squid.log", "proxy.log", "squid/access.log"):
            self.add_file(f"H/{name}", native_squid, [name])
        self.add_file("H/access.log", "1970-01-01T01:02:03.250 +0100 192.0.2.10 TCP_TUNNEL/200 80 CONNECT example.test:443 - HIER_DIRECT/192.0.2.20 -\n", ["iso-squid"])
        rows = load_events_by_ids(self.index, self.data, set(self.entries))
        for name in ("secure", "messages", "auth.log", "syslog"):
            with self.subTest(name=name):
                ev = rows[name]
                self.assertEqual((ev.source_type, ev.host, ev.pid, ev.user, ev.timestamp),
                                 ("syslog", "node", "71", "ada", 123.25))
        for name in ("squid.log", "proxy.log", "squid/access.log", "iso-squid"):
            with self.subTest(name=name):
                ev = rows[name]
                self.assertEqual((ev.source_type, ev.timestamp, ev.domain, ev.dst_ip),
                                 ("web_access", 123.25, "example.test", "192.0.2.20"))

    def test_windows_channels_and_provider_fallback(self):
        for channel, provider, prefix in (
            ("Security", "", "WinSec"), ("", "Microsoft-Windows-Sysmon", "Sysmon"),
            ("", "Microsoft-Windows-PowerShell", "WinPS"), ("System", "", "WinSys"),
            ("Microsoft-Windows-TaskScheduler/Operational", "", "TaskScheduler"),
            ("", "Microsoft-Windows-Windows Defender", "Defender"),
            ("Microsoft-Windows-WinRM/Operational", "", "WinRM"),
            ("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", "", "RDP"),
            ("Application", "", "Application"), ("Vendor/Diagnostic", "", "WinXML"),
        ):
            with self.subTest(channel=channel, provider=provider):
                xml = f'<Event><System><Channel>{channel}</Channel><Provider Name="{provider}"/><EventID>1149</EventID></System></Event>'
                ev = ParserRegistry.resolve("events.xml")(IndexedRef("original", "events.xml", 3), {"raw_text": xml})
                self.assertEqual((ev.physical_id, ev.linenumber, ev.event_type), ("original", 3, f"{prefix}:1149"))

    def test_windows_extracts_userdata_and_case_insensitive_ids(self):
        xml = """<Event><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>8</EventID></System>
        <EventData><Data Name="SourceProcessGuid">{AABB}</Data><Data Name="ParentProcessGUID">{CCDD}</Data>
        <Data Name="targetProcessGUID">{EEFF}</Data></EventData>
        <UserData><EventXML xmlns="Event_NS"><User>user1</User><Details><IpAddress>::ffff:192.0.2.1</IpAddress></Details>
        <SessionID>12</SessionID></EventXML></UserData></Event>"""
        self.add_file("H/events.xml", xml, ["id-1"])
        ev, = iter_normalized_events(self.index, self.data)
        self.assertEqual((ev.object_id, ev.actor_id, ev.extra.get("TargetProcessGuid")), ("{aabb}", "{ccdd}", "{eeff}"))
        self.assertEqual((ev.user, ev.src_ip, ev.session_id), ("user1", "192.0.2.1", "12"))

    def test_powershell_script_and_part_metadata_stay_with_each_physical_id(self):
        script = "  Write-Output 'begin'\n" + ("$value = 'A & B'\n" * 130) + "Write-Output 'end'  "
        def block(number, text):
            return (f'<Event><System><Channel>Microsoft-Windows-PowerShell/Operational</Channel><EventID>4104</EventID></System>'
                    f'<EventData><Data Name="ScriptBlockText">{escape(text)}</Data><Data Name="ScriptBlockId">block-7</Data>'
                    f'<Data Name="MessageNumber">{number}</Data><Data Name="MessageTotal">2</Data></EventData></Event>')
        self.add_file("H/log.xml", block(1, script) + block(2, "part two"), ["first-id", "second-id"])
        first, second = iter_normalized_events(self.index, self.data)
        self.assertEqual((first.physical_id, first.command_line, first.extra.get("ScriptBlockText")), ("first-id", script, script))
        self.assertEqual((second.physical_id, second.extra.get("ScriptBlockId"), second.extra.get("MessageNumber"),
                          second.extra.get("MessageTotal")), ("second-id", "block-7", "2", "2"))

    def test_xml_framing_ignores_literal_event_tags_in_script_cdata(self):
        script = 'Write-Output "<Event>example</Event>"'
        xml = ('<Event><System><Channel>Windows PowerShell</Channel><EventID>4104</EventID></System>'
               f'<EventData><Data Name="ScriptBlockText"><![CDATA[{script}]]></Data></EventData></Event>')
        self.add_file("H/log.xml", xml + xml, ["a", "b"])
        self.assertEqual([(ev.physical_id, ev.command_line) for ev in iter_normalized_events(self.index, self.data)],
                         [("a", script), ("b", script)])

    def test_audit_context_enriches_interleaved_lines_without_merging_their_ids(self):
        lines = ('node=h1 type=SYSCALL msg=audit(123.25:7): syscall=59 exe="/usr/bin/printf" comm="printf" auid=1001 uid=0 pid=10 ppid=9 ses=4\n'
                 'node=h2 type=SYSCALL msg=audit(123.25:7): pid=90 ppid=89 exe="/usr/bin/ls"\n'
                 'node=h1 type=EXECVE msg=audit(123.25:7): argc=2 a0="printf" a1="a b"\n'
                 'node=h1 type=PATH msg=audit(123.25:7): name="/tmp/a b"\n'
                 'node=h2 type=PROCTITLE msg=audit(123.25:7): proctitle=6C73002D6C\n')
        self.add_file("collector/audit.log", lines, ["sys", "other", "exec", "path", "title"])
        rows = {ev.physical_id: ev for ev in iter_normalized_events(self.index, self.data)}
        self.assertEqual(set(rows), set(self.entries))
        for pid in ("sys", "exec", "path"):
            with self.subTest(pid=pid):
                ev = rows[pid]
                self.assertEqual((ev.source_type, ev.timestamp, ev.host, ev.pid, ev.ppid, ev.session_id),
                                 ("auditd", 123.25, "h1", "10", "9", "4"))
                self.assertEqual((ev.image_path, ev.target_path, ev.extra.get("audit_serial"),
                                  ev.extra.get("syscall"), ev.extra.get("auid"), ev.extra.get("uid")),
                                 ("/usr/bin/printf", "/tmp/a b", "7", "59", "1001", "0"))
                self.assertIn("printf", ev.command_line)
                self.assertIn("a b", ev.command_line)
        self.assertEqual(rows["path"].event_type, "audit:PATH")
        self.assertEqual((rows["other"].command_line, rows["other"].pid, rows["title"].target_path), ("ls -l", "90", ""))
        only_path = load_events_by_ids(self.index, self.data, {"path"})
        self.assertEqual(only_path["path"], rows["path"])

    def test_epoch_and_iso_inputs_return_seconds_and_invalid_values_stay_unknown(self):
        for filename, field in (("ecar.json", "timestamp_ms"), ("conn.json", "ts")):
            parser = ParserRegistry.resolve(filename)
            ref = IndexedRef("r", filename, 1)
            for raw, expected in ((123, 123), ("123.25", 123.25), ("1970-01-01T01:02:03+01:00", 123.0),
                                  (None, None), ("bad", None), (True, None), ("nan", None), (float("inf"), None)):
                with self.subTest(filename=filename, raw=raw):
                    self.assertEqual(parser(ref, {field: raw}).timestamp, expected)
        ref = IndexedRef("r", "ecar.json", 1)
        parse = ParserRegistry.resolve(ref.filepath)
        self.assertEqual(parse(ref, {"timestamp_ms": "1700000000000"}).timestamp, 1700000000.0)
        self.assertEqual(parse(ref, {"timestamp": "1970-01-01T00:01:00Z"}).timestamp, 60.0)

    def test_module_path_is_not_an_actor_image(self):
        ref = IndexedRef("dll-event", "ecar.json", 1)
        event = ParserRegistry.resolve(ref.filepath)(ref, {
            "object": "MODULE", "action": "LOAD", "actorID": "process-id",
            "properties": {"module_path": "C:\\temp\\example.dll"}
        })
        self.assertEqual((event.image_path, event.target_path, event.actor_id), ("", "C:\\temp\\example.dll", "process-id"))

    def test_tolerant_scan_reports_rejected_refs_and_recovers_after_bad_event(self):
        from submission_agent.schema import ScanCoverage

        self.add_file("H/events.xml", "<Event><bad></Event><Event><System><EventID>1</EventID></System></Event>", ["bad-event", "good-event"])
        self.entries.update({"oob": {"filepath": "data/H/events.xml", "linenumber": 3},
                             "absent": {"filepath": "data/H/absent.log", "linenumber": 1},
                             "bad-index": {"filepath": "data/H/events.xml", "linenumber": 0}})
        self.index.write_text(json.dumps(self.entries), encoding="utf-8")
        coverage = ScanCoverage()
        errors = []
        rows = list(iter_normalized_events(self.index, self.data, coverage=coverage,
                                           on_record_error=lambda ref, exc: errors.append(ref.physical_id)))
        self.assertEqual([row.physical_id for row in rows], ["good-event"])
        self.assertCountEqual(errors, ["bad-event", "oob", "absent", "bad-index"])
        self.assertEqual((coverage.indexed_records, coverage.parsed_events, coverage.skipped_records,
                          coverage.truncated_by_deadline), (5, 1, 4, False))

    def test_interrupt_counts_only_selected_ids_and_keeps_emitted_progress(self):
        from submission_agent.schema import ScanCoverage

        self.add_file("H/ecar.json", "{}\n{}\n{}\n", ["one", "two", "three"])
        coverage = ScanCoverage()
        rows = iter_normalized_events(self.index, self.data, only_ids={"one", "three", "unknown"},
                                      coverage=coverage, should_stop=lambda: coverage.parsed_events >= 1)
        self.assertEqual([row.physical_id for row in rows], ["one"])
        self.assertEqual((coverage.indexed_records, coverage.parsed_events, coverage.skipped_records,
                          coverage.truncated_by_deadline), (2, 1, 0, True))
