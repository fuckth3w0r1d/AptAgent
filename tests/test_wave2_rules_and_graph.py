import base64
from pathlib import Path

import pytest

from submission_agent.detectors.universal_rules import evaluate_universal_rules
from submission_agent.graph import entity_graph
from submission_agent.graph.entity_graph import EntityCluster, ProcessNode, ScenarioEntityGraph
from submission_agent.novelty.baseline import CrossScenarioBaseline
from submission_agent.parsers.zeek import parse_zeek_record
from submission_agent.schema import CandidateHit, IndexedRef, NormalizedEvent


def event(kind, physical_id="record", ts=100, host="desk", **fields):
    family, _, action = kind.partition(":")
    source = {"Sysmon": "sysmon", "WinSec": "win_security", "WinSys": "win_xml",
              "WinPS": "win_xml", "eCAR": "ecar", "audit": "auditd"}.get(family, family)
    return NormalizedEvent(physical_id, "events", 1, source, event_type=kind, host=host,
                           timestamp=ts, action=action.rsplit(":", 1)[-1], **fields)


def hits(ev):
    return {h.rule_id: h for h in evaluate_universal_rules(ev)}


def proc(name, ts=100, host="desk", **fields):
    fields.setdefault("image_path", "/opt/" + name)
    return event("eCAR:PROCESS:CREATE", name, ts, host, object_id=name, **fields)


@pytest.fixture
def build(monkeypatch):
    # Feed normalized records in file order, including deliberately out-of-order times.
    def run(*records, baseline=None):
        def stream(index_path, data_dir, *, coverage, should_stop):
            coverage.indexed_records = coverage.parsed_events = len(records)
            yield from records
        monkeypatch.setattr(entity_graph, "iter_normalized_events", stream)
        return ScenarioEntityGraph.build(scenario_name="fixture", index_path=Path("index"),
                                         data_dir=Path("."), baseline=baseline or CrossScenarioBaseline())
    return run


def together(graph, *ids):
    return any(set(ids).issubset(c.event_ids) for c in graph.clusters)


@pytest.mark.parametrize("flag,quote", [("-enc", '"'), ("-ec", "'")])
def test_4104_uses_entire_typed_script_block(flag, quote):
    token = base64.b64encode("whoami".encode("utf-16le")).decode()
    script = "# padding\n" * 100 + f"{flag} {quote}{token}{quote}"
    record = event("WinPS:4104", command_line=script[:240], extra={"ScriptBlockText": script})
    assert "EXEC_PS_ENCODED" in hits(record)
    assert "EXEC_PS_ENCODED" not in hits(event("Sysmon:1", command_line=script))
    benign = base64.b64encode("Get-Date".encode("utf-16le")).decode()
    assert "EXEC_PS_ENCODED" not in hits(event("WinPS:4104", command_line=f"-enc {benign}"))
    assert "EXEC_PS_ENCODED" in hits(event("Sysmon:1", command_line=f'powershell.exe {flag} "{token}"'))


def test_4104_cradle_needs_script_action():
    body = "$client.DownloadString($uri)"
    assert "EXEC_PS_CRADLE" in hits(event("WinPS:4104", command_line=body))
    assert "EXEC_PS_CRADLE" not in hits(event("WinPS:4104", command_line="Get-Date"))
    assert "EXEC_PS_CRADLE" not in hits(event("Sysmon:1", command_line=body))


@pytest.mark.parametrize("kind,field,mask", [
    ("Sysmon:10", "GrantedAccess", "0x001fffff"), ("Sysmon:10", "GrantedAccess", "0x147a"),
    ("Sysmon:10", "GrantedAccess", "0x1f3fff"), ("Sysmon:10", "GrantedAccess", "4112"),
    ("eCAR:PROCESS:OPEN", "access_mask", 0x1010), ("eCAR:PROCESS:OPEN", "granted_access", "0x10"),
])
def test_lsass_requires_read_bit_target_and_non_system_reader(kind, field, mask):
    args = dict(target_path=r"C:\Windows\System32\lsass.exe", image_path=r"C:\Tools\probe.exe")
    assert "CRED_LSASS_ACCESS" in hits(event(kind, extra={field: mask}, **args))
    for query in ("0x1000", "0x0400", "broken", "-1"):
        assert "CRED_LSASS_ACCESS" not in hits(event(kind, extra={field: query}, **args))
    for safe in (r"C:\Windows\System32\svchost.exe", r"C:\Program Files\Windows Defender\MsMpEng.exe"):
        assert "CRED_LSASS_ACCESS" not in hits(event(kind, extra={field: mask}, **(args | {"image_path": safe})))
    assert "CRED_LSASS_ACCESS" not in hits(event(kind, extra={field: mask}, **(args | {"target_path": "my-lsass.exe"})))


@pytest.mark.parametrize("kind,field", [("WinSys:7045", "ImagePath"), ("WinSec:4697", "ServiceFileName")])
def test_service_install_checks_only_image_or_command(kind, field):
    def rules(path):
        return hits(event(kind, target_path=path, extra={field: path, "ServiceName": "powershell"}))
    assert rules(r'%TEMP%\agent.exe')["PERSIST_SUSPICIOUS_SERVICE"].tactics == ("TA0003",)
    assert "PERSIST_SUSPICIOUS_SERVICE" in rules(r'C:\Windows\System32\cmd /c job')
    assert "PERSIST_SUSPICIOUS_SERVICE" not in rules(r'"C:\Program Files\Vendor\service.exe" --service')


@pytest.mark.parametrize("kind,key", [
    ("Sysmon:13", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater"),
    ("eCAR:REGISTRY:EDIT", r"HKLM\SYSTEM\CurrentControlSet\Services\demo\ImagePath"),
    ("Sysmon:12", r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\demo.exe\Debugger"),
    ("Sysmon:14", r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell"),
    ("eCAR:REGISTRY:SET", r"HKLM\Software\Microsoft\Active Setup\Installed Components\{demo}\StubPath"),
    ("Sysmon:13", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs"),
])
def test_registry_requires_persistence_key_and_written_payload(kind, key):
    attr = "Details" if kind.startswith("Sysmon") else "value"
    def check(path, value, typ=kind):
        return "PERSIST_REGISTRY_RUNKEY" in hits(event(typ, target_path=path, extra={attr: value}))
    assert check(key, r"C:\Users\Public\stage.ps1")
    assert not check(key, r'"C:\Program Files\Vendor\updater.exe"')
    assert not check(key, r"C:\Temp\notes.txt")
    assert not check(r"HKCU\Software\Editor\CurrentVersion\Runtime\Zoom", r"C:\Temp\stage.ps1")
    assert not check(key, r"C:\Temp\stage.ps1", "eCAR:REGISTRY:READ")


@pytest.mark.parametrize("kind,path,match", [
    ("Sysmon:11", r"C:\inetpub\wwwroot\app\handler.ashx", True),
    ("eCAR:FILE:CREATE", "/var/www/html/admin/test.php", True),
    ("Sysmon:11", r"C:\inetpub\wwwroot\images\logo.png", False),
    ("Sysmon:11", r"C:\Users\dev\notes\test.aspx", False),
    ("Sysmon:11", r"C:\Users\x\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\job.cmd", True),
    ("eCAR:FILE:CREATE", "/etc/cron.daily/job.sh", True),
    ("eCAR:FILE:CREATE", "/etc/systemd/system/example.service", True),
    ("eCAR:FILE:CREATE", "/etc/systemd/system/README.txt", False),
])
def test_drop_checks_both_directory_and_payload_type(kind, path, match):
    assert ("PERSIST_OR_WEBSHELL_DROP" in hits(event(kind, target_path=path))) == match


@pytest.mark.parametrize("parent,child,cmd,match", [
    ("php-fpm", "id", "id", True), ("tomcat", "curl", "curl", True), ("w3wp.exe", "cmd.exe", "cmd", True),
    ("httpd", "sh", "sh", True), ("apache2", "whoami", "whoami", True), ("nginx", "wget", "wget", True),
    ("java", "bash", "bash -i", True), ("python3", "nc", "nc", True), ("node", "npm", "npm run build", False),
    ("dotnet", "sh", "sh -c 'go build ./...'", False), ("java", "sh", "sh -c 'mvn package'", False),
    ("python", "pip", "pip install wheel", False), ("java", "javac", "javac Main.java", False),
    ("nginx-helper", "id", "id", False), ("httpd", "showconfig", "showconfig", False),
])
def test_webshell_child_checks_exact_images_and_build_command(parent, child, cmd, match):
    record = event("Sysmon:1", parent_image="/bin/" + parent, image_path="/bin/" + child, command_line=cmd)
    assert ("EXEC_WEBSHELL_CHILD" in hits(record)) == match


@pytest.mark.parametrize("uri,match", [
    ("/view/%252e%252e%252f%252e%252e%252fexample", True), ("/api/check?host=example%3Bid", True),
    ("/admin/p.php?lang=en&cmd=whoami", True), ("/api/check?host=example%3Bnotes", False),
    ("/docs/search.php?q=shipping", False),
])
def test_web_uri_decoding_needs_traversal_or_command(uri, match):
    assert ("INIT_WEB_EXPLOIT_OR_SHELL" in hits(event("web_access", url=uri))) == match


@pytest.mark.parametrize("command", ["cmd", "cscript", "certutil", r"C:\Users\dev\job.exe"])
def test_schtask_checks_execution_fields(command):
    def task(cmd):
        return hits(event("WinSec:4698", extra={"TaskContent": "<Task><Author>C:\\Users\\dev</Author>"
                          f"<Actions><Exec><Command>{cmd}</Command></Exec></Actions></Task>"}))
    assert "PERSIST_SUSPICIOUS_SCHTASK_4698" in task(command)
    assert "PERSIST_SUSPICIOUS_SCHTASK_4698" not in task(r"C:\Windows\System32\cleanmgr.exe")


@pytest.mark.parametrize("stream,raw,change", [
    ("kerberos", {"request_type": "TGS", "service": "HTTP/app", "cipher": "rc4-hmac", "success": True}, {"cipher": "aes256"}),
    ("ntlm", {"username": "alice", "success": True, "id.orig_h": "203.0.113.7"}, {"success": False}),
    ("smb_files", {"action": "SMB::FILE_WRITE", "path": r"\\desk\ADMIN$", "name": r"Temp\agent.exe"}, {"action": "SMB::FILE_OPEN"}),
    ("dce_rpc", {"endpoint": "svcctl", "operation": "RCreateServiceW"}, {"operation": "RQueryServiceStatus"}),
    ("dce_rpc", {"endpoint": "atsvc", "operation": "NetrJobAdd"}, {"operation": "NetrJobEnum"}),
    ("dns", {"query": "ac9d3f7b2e81a4f657b9930c.example.org", "qtype_name": "TXT"}, {"query": "mail.example.org"}),
    ("x509", {"certificate.subject": "CN=ac9d3f7b2e81a4f657b9930c.example.org",
              "certificate.issuer": "CN=ac9d3f7b2e81a4f657b9930c.example.org"}, {"certificate.issuer": "CN=Example CA"}),
])
def test_zeek_requires_protocol_specific_corroboration(stream, raw, change):
    def detect(fields):
        data = {"id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.2", **fields}
        return hits(parse_zeek_record(IndexedRef("z", stream + ".json", 1), data, zeek_stream=stream))
    matched = detect(raw)
    assert matched
    if stream in {"dns", "x509", "ntlm", "kerberos"}:
        assert max(h.score for h in matched.values()) < 0.78
    assert not detect(raw | change)
    if stream == "smb_files":
        assert not detect(raw | {"name": "manual.pdf"})
        assert not detect(raw | {"path": r"\\desk\docs"})


def test_only_open_or_accepted_auth_enters_every_login_index():
    g = ScenarioEntityGraph("ssh")
    messages = ["Accepted publickey for alice", "pam_unix(sshd:session): session opened for user alice",
                "New session 12 of user alice.", "Failed password for alice", "Invalid user alice", "Connection closed"]
    for i, msg in enumerate(messages):
        g._index_syslog_event(event("syslog:sshd", str(i), summary=msg, user="alice", src_ip="10.0.0.1", session_id="12"))
    for index in (g.syslog_by_session, g.syslog_auth_by_host_user, g.logins_by_host_src_ip):
        assert list(index.values()) == [["0", "1", "2"]]


@pytest.mark.parametrize("consumer", ["read", "load", "exec", "argument"])
def test_file_consumers_use_latest_prior_write_only(build, consumer):
    path = "/opt/staged/component.bin"
    def consume(name, ts):
        if consumer == "exec":
            return [proc(name, ts, image_path=path, command_line=path + " " + name)]
        if consumer == "argument":
            return [proc(name, ts, command_line=name + " " + path)]
        kind = "eCAR:FILE:READ" if consumer == "read" else "eCAR:MODULE:LOAD"
        return [proc(name, ts), event(kind, name + "-use", ts + 0.1, target_path=path,
                                      actor_id=name, object_id="file", image_path="/opt/" + name)]
    def write(name, ts):
        return event("eCAR:FILE:WRITE", name + "-write", ts, target_path=path, actor_id=name, object_id="file")
    g = build(proc("older", 1), proc("newer", 2), write("newer", 30), write("older", 10),
              *consume("early", 9), *consume("middle", 20), *consume("late", 40))
    assert not together(g, "early", "older")
    assert together(g, "middle", "older")
    assert together(g, "late", "newer")
    assert not together(g, "older", "newer")


@pytest.mark.parametrize("logon,session,user,at,expected", [
    ("0x42", "", "mia", 120, True), ("0x43", "", "mia", 120, False),
    ("0x43", "22", "mia", 120, False), ("", "22", "other", 120, True),
    ("", "", "mia", 120, True), ("", "", "other", 120, False), ("", "", "mia", 190, False),
])
def test_lateral_login_identity_controls_hard_edge(build, logon, session, user, at, expected):
    g = build(proc("sender"), event("eCAR:FLOW:CONNECT", "flow", 100, actor_id="sender", src_ip="10.0.0.1",
                                    dst_ip="10.0.0.2", dst_port="445", extra={"direction": "OUTBOUND"}),
              event("WinSec:4624", "login", 102, "server", user="EXAMPLE\\mia", src_ip="10.0.0.1", logon_id="0x42", session_id="22"),
              proc("receiver", at, "server", logon_id=logon, session_id=session, user=user),
              event("eCAR:FLOW:CONNECT", "inventory", 200, "server", actor_id="receiver",
                    src_ip="10.0.0.2", dst_ip="10.0.0.3", extra={"direction": "OUTBOUND"}))
    assert together(g, "sender", "receiver") == expected
    if expected:
        c = next(c for c in g.clusters if "sender" in c.event_ids)
        assert c.cross_host_edges and "login" in c.event_ids


@pytest.mark.parametrize("kind", ["WinSec:4688", "audit:EXECVE"])
def test_fallback_processes_wire_unique_live_parent_and_reject_conflicts(build, kind):
    ev = lambda id_, ts, pid, ppid, img, **kw: event(kind, id_, ts, pid=pid, ppid=ppid, image_path=img, **kw)
    records = [ev("parent", 10, "5", "1", "/opt/parent"), ev("child", 12, "6", "5", "/opt/child", parent_image="/opt/parent"),
               ev("conflict", 13, "7", "5", "/opt/no", parent_image="/elsewhere/parent"),
               ev("reuse", 20, "5", "1", "/opt/other"), ev("ambiguous", 22, "8", "5", "/opt/ambiguous")]
    if kind == "audit:EXECVE":
        records.append(event("audit:SYSCALL", "open", 25, pid="9", image_path="/opt/unrelated", extra={"syscall": "openat"}))
    g = build(*reversed(records))
    by_id = {i: n for n in g.procs.values() for i in n.create_ids}
    assert set(by_id) == {"parent", "child", "conflict", "reuse", "ambiguous"}
    assert by_id["child"].parent_key == by_id["parent"].key
    assert not by_id["conflict"].parent_key and not by_id["ambiguous"].parent_key


def test_fallback_dedupes_primary_guid_and_audit_serial_but_respects_pid_reuse(build):
    g = build(event("WinSec:4688", "win", 20, pid="5", image_path="x.exe", object_id="{a}"),
              event("Sysmon:1", "sys", 10, pid="5", image_path="x.exe", object_id="{a}"),
              event("audit:SYSCALL", "call", 40, "linux", pid="6", image_path="/opt/x", extra={"SYSCALL": "execve", "audit_serial": "77"}),
              event("audit:EXECVE", "args", 40, "linux", pid="6", image_path="/opt/x", extra={"audit_serial": "77"}),
              event("audit:EXECVE", "again", 42, "linux", pid="6", image_path="/opt/x", extra={"audit_serial": "78"}))
    assert {frozenset(n.create_ids) for n in g.procs.values()} == {frozenset(("win", "sys")), frozenset(("call", "args")), frozenset(("again",))}


@pytest.mark.parametrize("kind", ["Sysmon:8", "Sysmon:10", "eCAR:THREAD:REMOTE_CREATE", "eCAR:PROCESS:OPEN"])
def test_injection_keeps_direction_and_abstains_on_ambiguous_target_pid(build, kind):
    sysmon = kind.startswith("Sysmon")
    spawn = "Sysmon:1" if sysmon else "eCAR:PROCESS:CREATE"
    others = [event(spawn, name, ts, pid=pid, image_path=name, object_id=name)
              for name, ts, pid in [("origin.exe", 10, "10"), ("target.exe", 11, "20"), ("second.exe", 12, "20")]]
    ids = {"object_id": "origin.exe"} if sysmon else {"actor_id": "origin.exe"}
    addr = {"TargetProcessGuid": "target.exe"} if sysmon else {"target_pid": "20"}
    g = build(*others[:2], event(kind, "access", 15, image_path="origin.exe", target_path="target.exe", extra=addr, **ids))
    origin = next(c for c in g.clusters if "origin.exe" in c.event_ids)
    dest = next(c for c in g.clusters if "target.exe" in c.event_ids)
    assert "access" in origin.event_ids
    assert dest.cluster_id in origin.related_cluster_ids
    assert origin.cluster_id not in dest.related_cluster_ids
    assert dest.cluster_id in origin.card_summary
    # Both incarnations have the same PID and neither has terminated.
    bad = build(*others, event(kind, "unclear", 15, image_path="origin.exe", extra={"target_pid": "20"}, **ids))
    source = next(c for c in bad.clusters if "origin.exe" in c.event_ids)
    assert not source.related_cluster_ids


@pytest.mark.parametrize("count,wire_hosts,linked", [(1, 1, True), (3, 1, False), (1, 3, False)])
def test_external_rarity_counts_processes_and_wire_hosts_not_beacons(build, count, wire_hosts, linked):
    ip = "203.0.113.52"
    records = []
    for i in range(count):
        name = f"agent{i}"
        records.append(proc(name, 90, command_line=name))
        for j in range(50 if i == 0 else 1):
            records.append(event("eCAR:FLOW:CONNECT", f"f{i}-{j}", 100 + j, actor_id=name, src_ip="10.0.0.1",
                                 dst_ip=ip, dst_port="443", extra={"direction": "OUTBOUND"}))
    for i in range(wire_hosts):
        z = event("zeek:ssl", f"wire{i}", 110 + i, "sensor", uid=f"U{i}", src_ip=f"10.0.0.{i+1}", dst_ip=ip, dst_port="443")
        z.source_type = "zeek_ssl"
        records.append(z)
    assert together(build(*records), "agent0", "wire0") == linked


def test_zeek_uid_budget_includes_signal_and_both_time_endpoints():
    g = ScenarioEntityGraph("uid")
    node = ProcessNode("process", "desk")
    for i in range(45):
        uid = f"U{i:02}"
        # Lexically early U00 is a middle observation, U43 and U44 delimit time.
        ts = {43: 0, 44: 100}.get(i, i + 1)
        z = event("zeek:conn", uid, ts, uid=uid, src_ip="10.0.0.1", src_port=str(i), dst_ip="203.0.113.7", dst_port="443")
        z.source_type = "zeek_conn"
        g.events[uid] = z
        g._index_zeek_event(z)
        node.zeek_uids.add(uid)
        node.flow_events.append(event("Sysmon:3", "flow" + uid, ts, src_ip=z.src_ip, src_port=z.src_port, dst_ip=z.dst_ip, dst_port=z.dst_port))
    g.novelty_scores["U41"] = .8
    g.rule_hits_by_id["U42"] = [CandidateHit("U42", "test", "special", .9)]
    ids = g._collect_process_events(node)
    selected = [x for x in ids if x.startswith("U")]
    assert len(selected) == 40 and {"U41", "U42", "U43", "U44"} <= set(selected)


@pytest.mark.parametrize("parent,cmd,join", [("python", "bash -i", True), ("unknown", "bash -c date", True), ("sshd", "-bash", False)])
def test_shell_parent_controls_sibling_isolation(build, parent, cmd, join):
    g = build(proc("launcher", 1, image_path="/bin/" + parent),
              proc("shell", 2, actor_id="launcher", image_path="/bin/bash", command_line=cmd),
              proc("left", 3, actor_id="shell", command_line="nltest /dclist"),
              proc("right", 4, actor_id="shell", command_line="dsquery user"))
    assert together(g, "left", "right") == join
    if join:
        assert together(g, "launcher", "left", "right")


@pytest.mark.parametrize("large", [False, True])
def test_same_signature_keeps_extremes_and_new_actions_within_merge_cap(large):
    g = ScenarioEntityGraph("repeats")
    clusters = []
    for i in range(3 if large else 8):
        ids = []
        for j in range(41 if large else 1):
            eid = f"r{i}-{j}"
            kind = "eCAR:REGISTRY:EDIT" if i == 1 else "Sysmon:11"
            g.events[eid] = event(kind, eid, 100 * i + j)
            ids.append(eid)
        hi = CandidateHit(ids[0], "test", "new" if i == 1 else "usual", .94 if i == 0 else .90)
        clusters.append(EntityCluster(f"K{i}", ["desk"], i * 100, i * 100 + len(ids) - 1, 4 - i / 10,
                                      event_ids=ids, signature="identical", rule_hits=[hi], max_rule_score=hi.score))
    ranked = g._dedupe_and_rank_clusters(clusters)
    retained = {x for c in ranked for x in c.event_ids}
    assert {"r0-0", "r1-0", f"r{len(clusters)-1}-0"} <= retained
    assert all(len(c.event_ids) <= 120 for c in ranked)


def test_single_spn_burst_remains_medium_weight_in_graph(build):
    g = build(*(event("WinSec:4769", f"t{i}", i, user="u", target_path="svc", src_ip="10.0.0.1",
                      extra={"TicketEncryptionType": "0x17"}) for i in range(4)))
    for i in range(4):
        assert any(h.rule_id == "CRED_KERBEROAST_RC4" and .45 <= h.score < .78 for h in g.rule_hits_by_id[f"t{i}"])


def test_novel_terminal_siblings_need_independent_authenticated_session(build):
    baseline = CrossScenarioBaseline()
    baseline.family_scenario_counts["process_image"] = 2
    identity = dict(user="mia", logon_id="0x45", session_id="7")
    records = [proc("term", 102, parent_image="/bin/login", image_path="/bin/bash", command_line="-bash", **identity),
               proc("one", 250, actor_id="term", **identity), proc("two", 350, actor_id="term", **identity),
               proc("other", 450, actor_id="term", **(identity | {"logon_id": "0x99"}))]
    assert not together(build(*records, baseline=baseline), "one", "two")
    auth = event("eCAR:USER_SESSION:LOGIN", "auth", 100, **identity, extra={"outcome": "success"})
    g = build(auth, *records, baseline=baseline)
    assert together(g, "auth", "one", "two")
    assert not together(g, "two", "other")


def test_primary_process_identity_and_conflicting_parent_guid(build):
    g = build(proc("known", 10, pid="5", image_path="x.exe"),
              event("Sysmon:1", "alias", 20, pid="5", image_path="x.exe", object_id="known", logon_id="0x21"))
    assert len(g.procs) == 1
    assert next(iter(g.procs.values())).logon_id == "0x21"
    g = build(event("WinSec:4688", "parent", 10, pid="5", image_path="parent.exe"),
              event("Sysmon:1", "child", 15, pid="6", ppid="5", image_path="child.exe", parent_image="parent.exe",
                    actor_id="{unobserved}", object_id="{child}"),
              event("WinSec:4689", "exit", 20, pid="5"),
              event("WinSec:4688", "after-exit", 22, pid="7", ppid="5", image_path="other.exe"))
    nodes = {n.create_ids[0]: n for n in g.procs.values()}
    assert nodes["child"].parent_key == nodes["parent"].key
    assert not nodes["after-exit"].parent_key


def test_writable_registry_lookalike_key_is_not_autorun():
    fake = r"HKCU\Software\Editor\CurrentVersion\Run\LastCommand"
    assert "PERSIST_REGISTRY_RUNKEY" not in hits(event("Sysmon:13", target_path=fake, extra={"Details": r"C:\Temp\editor.ps1"}))


def test_unattributed_background_processes_still_count_toward_external_rarity(build):
    wire = event("zeek:ssl", "wire", 105, "sensor", uid="U", src_ip="10.0.0.1", dst_ip="203.0.113.11", dst_port="443")
    wire.source_type = "zeek_ssl"
    def flow(actor):
        return event("eCAR:FLOW:CONNECT", f"flow-{actor}", 100, actor_id=actor, src_ip=wire.src_ip, dst_ip=wire.dst_ip,
                     dst_port="443", extra={"direction": "OUTBOUND"})
    g = build(proc("known", 90), flow("known"), flow("unseen1"), flow("unseen2"), wire)
    assert not together(g, "known", "wire")


def test_identical_image_signatures_cannot_erase_injection_direction(build):
    g = build(event("Sysmon:1", "a", 10, pid="10", image_path="worker.exe", object_id="{a}"),
              event("Sysmon:1", "b", 11, pid="20", image_path="worker.exe", object_id="{b}"),
              event("Sysmon:8", "access", 12, pid="10", object_id="{a}", image_path="worker.exe",
                    target_path="worker.exe", extra={"TargetProcessGuid": "{b}"}))
    source = next(c for c in g.clusters if "a" in c.event_ids)
    target = next(c for c in g.clusters if "b" in c.event_ids)
    assert source is not target and source.related_cluster_ids == [target.cluster_id]


def test_injection_with_ambiguous_source_pid_adds_no_directed_edge(build):
    g = build(event("Sysmon:1", "a", 10, pid="10", image_path="a.exe", object_id="{a}"),
              event("Sysmon:1", "b", 11, pid="10", image_path="b.exe", object_id="{b}"),
              event("Sysmon:1", "dest", 11, pid="20", image_path="worker.exe", object_id="{dest}"),
              event("Sysmon:8", "access", 15, pid="10", target_path="worker.exe", extra={"TargetProcessGuid": "{dest}"}))
    assert not any(c.related_cluster_ids for c in g.clusters)


def test_kerberoast_excludes_infrastructure_spns_and_keeps_service_spn():
    for spn in ("host/WKS-RND-018", "ldap/WKS-RND-018", "cifs/WKS-RND-018", "DNS/WKS-RND-018"):
        assert "CRED_KERBEROAST_RC4" not in hits(
            event("WinSec:4769", target_path=spn, extra={"TicketEncryptionType": "0x17"})
        )
    assert "CRED_KERBEROAST_RC4" in hits(
        event("WinSec:4769", target_path="MSSQLSvc/DB-01.corp.local:1433", extra={"TicketEncryptionType": "0x17"})
    )


def test_wsmprovhost_container_attaches_create_and_4624_for_malicious_child_via_ppid(build):
    login = event("WinSec:4624", "winrm-login", 100, host="srv-db-02", user="alex",
                  logon_id="0x7711aa", src_ip="10.30.10.21", extra={"LogonType": "3"})
    host_proc = event("eCAR:PROCESS:CREATE", "winrm-host", 101, host="srv-db-02", user="alex",
                      pid="8410", ppid="720", logon_id="0x7711aa",
                      image_path=r"C:\Windows\System32\wsmprovhost.exe")
    child = event("eCAR:PROCESS:CREATE", "sam-dump", 103, host="srv-db-02", user="alex",
                  pid="8455", ppid="8410", image_path=r"C:\Windows\System32\reg.exe",
                  command_line=r"reg save hklm\sam C:\ProgramData\sam.hiv")
    g = build(login, host_proc, child)
    assert together(g, "sam-dump", "winrm-host")
    assert together(g, "sam-dump", "winrm-login")
