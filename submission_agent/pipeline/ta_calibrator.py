from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Collection, Iterator
from typing import Any

from submission_agent.detectors.universal_rules import evaluate_universal_rules
from submission_agent.novelty.templates import EXFIL_UPLOAD_BYTES, MEDIUM_UPLOAD_BYTES, ip_class, zeek_byte_count
from submission_agent.parsers.common import normalize_host, parse_event_timestamp
from submission_agent.schema import CandidateHit, NormalizedEvent
from submission_agent.validation import TACTIC_RE

HIGH_PRIOR_TACTICS = frozenset({"TA0002", "TA0005"})
VALID_ATTACK_V19_TACTICS = frozenset(
    {
        "TA0043",
        "TA0042",
        "TA0001",
        "TA0002",
        "TA0003",
        "TA0004",
        "TA0005",
        "TA0006",
        "TA0007",
        "TA0008",
        "TA0009",
        "TA0011",
        "TA0010",
        "TA0040",
        "TA0112",
    }
)
_TERM_EVENT_TYPES = frozenset({"eCAR:PROCESS:TERMINATE", "Sysmon:5", "WinSec:4689"})
_EXEC_EVENT_TYPES = frozenset({"eCAR:PROCESS:CREATE", "Sysmon:1", "WinSec:4688", "WinPS:4104", "bash_history", "audit:EXECVE"})
_LATERAL_PORTS = frozenset({"22", "135", "139", "445", "3389", "5985", "5986"})
_FLOW_TYPES = frozenset({"eCAR:FLOW:CONNECT", "Sysmon:3"})
_FILE_WRITES = frozenset({"eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "eCAR:FILE:MODIFY", "Sysmon:11"})
_FILE_DELETES = frozenset({"eCAR:FILE:DELETE", "Sysmon:23", "Sysmon:26"})
_MODULE_TYPES = frozenset({"Sysmon:7", "eCAR:MODULE:LOAD"})
_STRUCTURED_RULE_TYPES = _MODULE_TYPES | {
    "Sysmon:8", "eCAR:THREAD:REMOTE_CREATE", "Sysmon:10", "eCAR:PROCESS:OPEN",
    "WinSec:4769", "Sysmon:12", "Sysmon:13", "Sysmon:14",
}
_PROTOCOL_RULE_SOURCES = frozenset({"zeek_kerberos", "zeek_ntlm", "zeek_smb_files", "zeek_dce_rpc", "zeek_dns"})
_CREDENTIAL_FILE = re.compile(
    r"(?:^|/)(?:etc/(?:g?shadow)|ntds\.dit|config/(?:sam|security)|login data|logins\.json|key4\.db|"
    r"\.ssh/id_(?:rsa|ed25519|ecdsa))(?=$|[\s'\"])"
)
_AUTOSTART_FILE = re.compile(
    r"/(?:etc/(?:crontab|cron\.(?:d|hourly|daily|weekly|monthly)/|rc\.local|profile\.d/|ld\.so\.preload)|"
    r"var/spool/cron/|(?:etc|lib|usr/lib)/systemd/(?:system|user)/|\.config/(?:systemd/user|autostart)/|"
    r"\.ssh/authorized_keys|start menu/programs/startup/)"
)
_WEBROOT_SCRIPT = re.compile(
    r"(?:^/var/www/|^/usr/share/nginx/html/|/inetpub/wwwroot/|/webapps/|/htdocs/)"
    r".*\.(?:jspx?|aspx?|ashx|asax|php|war|cgi)$"
)
_REPLICATION_RIGHT = re.compile(
    r"\b(?:1131f6a[ad]-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c|"
    r"ds-replication-get-changes(?:-all|-in-filtered-set)?|replicating directory changes(?: all)?)\b", re.I,
)
_SENSITIVE_DATA = re.compile(
    r"(?:/(?:documents|desktop|finance|payroll|confidential|secrets|private|reports)/|"
    r"\.(?:kdbx?|pfx|p12|pem|pst|ost|xlsx?|docx?|pdf)$)"
)
_SCANNER = re.compile(r"\b(?:nmap|masscan|zgrab\d*|nikto|nessus|nuclei|openvas|gobuster|dirbuster|wpscan)\b", re.I)
_SECURITY_SERVICE = (
    r"(?:auditd|rsyslogd?|syslog(?:-ng)?|systemd-journald|firewalld|ufw|windefend|defender|sense|"
    r"eventlog|wazuh-agent|falcon-sensor|csfalconservice|msmpeng|mssense|wdnissvc|mpssvc|"
    r"sysmon(?:64)?|securityhealthservice)(?:\.service|\.exe)?\b"
)
_IMPAIR_COMMAND = re.compile(
    r"\b(?:wevtutil(?:\.exe)?\s+(?:cl|clear-log)|clear-eventlog(?:\s+-logname)?)\s+[\w'\"/-]|"
    r"\b(?:auditpol(?:\.exe)?\s+/(?:clear\b|set\b[^\n]*(?:success|failure):disable)|"
    r"ufw\s+disable\b|setenforce\s+0\b)|"
    rf"\b(?:systemctl\s+(?:stop|mask|disable)|sc(?:\.exe)?\s+(?:stop|delete)|net(?:\.exe)?\s+stop|"
    rf"(?:stop-service|stop-process)(?:\s+-(?:force|name|displayname))*)\s+(?:--[\w-]+\s+)*['\"]?{_SECURITY_SERVICE}|"
    rf"\bservice\s+{_SECURITY_SERVICE}\s+stop\b|"
    rf"\btaskkill(?:\.exe)?\b[^\n;|]*/im\s+['\"]?{_SECURITY_SERVICE}|"
    rf"\bsc(?:\.exe)?\s+config\s+['\"]?{_SECURITY_SERVICE}['\"]?\s+start=\s*disabled\b|"
    r"\bset-mppreference\b[^\n;|]*-disable(?:realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning)"
    r"(?:\s+|:)\$?(?:true|1)\b|"
    r"\badd-mppreference\b[^\n;|]*-exclusion(?:path|process|extension)\s+\S|"
    r"\bnetsh(?:\.exe)?\s+advfirewall\s+set\s+\S+\s+state\s+off\b|"
    r"\bset-netfirewallprofile\b[^\n;|]*-enabled\s+\$?false\b"
)
_FIREWALL_FLUSH = re.compile(r"\bip6?tables\s+(?:(?:-t|--table)\s+\S+\s+)?(?:-F|--flush)(?:\s|$)")
_RECURSIVE_LS = re.compile(r"\bls\s+(?:--recursive\b|-[a-zA-Z]*R[a-zA-Z]*\b)")
_AUDIT_LOG_FILE = re.compile(r"(?:/var/log/(?:audit/audit\.log|auth\.log|secure|syslog|messages)|/winevt/logs/[^/]+\.evtx)$")
_IMPAIR_LOG_COMMAND = re.compile(r"(?:\b(?:truncate\s+-s\s*0|shred|rm\s+-[a-z]*f[a-z]*)\b[^\n;|]*|>\s*)/var/log/(?:audit/|auth\.log|secure\b|syslog\b|messages\b)")
_COMMAND_PATTERNS = {
    "TA0003": re.compile(
        r"\b(?:schtasks(?:\.exe)?\s+/(?:create|change)|register-scheduledtask|new-service|"
        r"sc(?:\.exe)?\s+(?:create\b|config\b[^\n;|]*binpath)|systemctl\s+(?:--user\s+)?enable)\b|"
        r"\bcrontab\s+(?:-u\s+\S+\s+)?(?:-e\b|-(?:\s|$)|[^-\s]\S*)|"
        r"\breg(?:\.exe)?\s+add\b[^\n;|]*/currentversion/run(?:once)?\b"
    ),
    "TA0004": re.compile(
        r"\b(?:sudo|su|runas(?:\.exe)?)\s+(?!(?:-[vl]\b|--(?:list|version)\b))\S|"
        r"\bstart-process\b[^\n;|]*-verb\s+runas\b|"
        r"\bchmod\s+(?:[ug]\+s|[2467][0-7]{3})\s|\bsetcap\s+[^\n;|]*cap_(?:setuid|setgid|sys_admin|dac_override)"
    ),
    "TA0005": re.compile(
        r"\b(?:attrib(?:\.exe)?\s+[^\n;|]*\+h\b|touch\s+-r\s+\S+\s+\S+|"
        r"unset\s+histfile\b|history\s+-c\b)"
    ),
    "TA0006": re.compile(
        r"\b(?:cmdkey(?:\.exe)?\s+/list|vaultcmd(?:\.exe)?\s+/listcreds|"
        r"reg(?:\.exe)?\s+save\s+(?:hklm|hkey_local_machine)/(?:sam|security|system))\b"
    ),
    "TA0007": re.compile(
        r"\b(?:whoami|systeminfo|tasklist|ipconfig|netstat|hostname|uname|lscpu|lsblk|ifconfig|"
        r"get-(?:computerinfo|localuser|localgroup(?:member)?|process|net(?:tcpconnection|ipconfiguration)|"
        r"ad(?:user|group(?:member)?|computer|domain(?:controller)?|forest|trust))|"
        r"ldapsearch|arp-scan|nmap|masscan|test-netconnection)(?:\.exe)?(?=$|[\s'\"])|"
        r"\b(?:nltest(?:\.exe)?\s+/|dsquery(?:\.exe)?\s+(?:computer|user|group|subnet)|"
        r"net(?:1|\.exe)?\s+(?:view|user|group|localgroup)(?![^\n;|]*/(?:add|delete)\b)|"
        r"ip\s+(?:addr|route|neigh)\b|getent\s+(?:passwd|group)|id(?:\s|$)|ss\s+-)"
    ),
    "TA0008": re.compile(
        r"\b(?:enter-pssession|new-pssession|invoke-command)\b[^\n;|]*-(?:computername|hostname|session)\s+|"
        r"\b(?:winrs(?:\.exe)?\s+-r:|wmic(?:\.exe)?\s+/node:|"
        r"(?:ssh|scp|smbclient)\s+[^\n;|]*(?:[\w.-]+@[\w.-]+|//[\w.-]+/))"
    ),
    "TA0009": re.compile(
        r"\b(?:7z(?:a|r)?|rar|winrar)(?:\.exe)?\s+a\b|\b(?:compress-archive|get-clipboard|pbpaste)\b|"
        r"\btar(?:\.exe)?\s+(?:--create\b|-?[a-z]*c[a-z]*\s)|"
        r"\bzip(?:\.exe)?\s+(?!-(?:info|t|d|u)\b)(?:-[\w-]+\s+)*\S+\.zip\b|"
        r"\b(?:xclip|xsel)\b[^\n;|]*(?:--output|-(?:o|out)\b)|"
        r"\b(?:get-childitem\b[^\n;|]*-recurse|dir\s+[^\n;|]*/s\b|"
        r"(?:xcopy|robocopy)(?:\.exe)?\s+[^\n;|]*/(?:e|s|mir)\b)"
    ),
    "TA0040": re.compile(
        r"\b(?:vssadmin(?:\.exe)?\s+delete\s+shadows|wmic(?:\.exe)?\s+shadowcopy\s+delete|"
        r"wbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup)|sc(?:\.exe)?\s+delete\s+\S+|"
        r"remove-service\s+\S+|(?:cipher(?:\.exe)?\s+[^\n;|]*/e\b)|"
        r"gpg(?:2|\.exe)?\s+(?:--[\w-]+\s+\S+\s+)*--encrypt\b|"
        r"openssl\s+enc\s+-aes[\w-]*(?![^\n;|]*\s-d\b)[^\n;|]*\s-in\s+[^\n;|]*\s-out\s+|"
        r"dd\s+[^\n;|]*if=/dev/(?:zero|urandom)\b[^\n;|]*of=/dev/(?:sd|nvme|vd|hd|mapper/)|"
        r"(?:shred|wipefs|mkfs(?:\.\w+)?)\s+[^\n;|]*/dev/(?:sd|nvme|vd|hd|mapper/)|"
        r"(?:systemctl\s+(?:stop|mask|disable)|net(?:\.exe)?\s+stop)\s+(?:postgres(?:ql)?|mysqld?|"
        r"mssqlserver|vss|veeam[\w.-]*|wbengine)\b)"
    ),
    "TA0042": re.compile(
        r"\b(?:aws\s+(?:ec2\s+(?:run-instances|allocate-address)|route53domains\s+register-domain)|"
        r"az\s+vm\s+create|gcloud\s+compute\s+instances\s+create|msfvenom\b[^\n;|]*(?:-o|--out)\s+\S+)|"
        r"\b(?:cp|mv|install|copy)\s+[^\n;|]*\.(?:exe|dll|bin|so|ps1|sh|hta)\b[^\n;|]*\s+['\"]?"
        r"(?:/var/www/|/usr/share/nginx/html/|[a-z]:/inetpub/wwwroot/)"
    ),
}
_READ_COMMAND = re.compile(r"\b(?:cat|head|tail|grep|awk|cp|copy|type|get-content|copy-item)\s")
_STAGING_COPY = re.compile(r"\b(?:cp|copy|xcopy|robocopy|copy-item|move-item)\b")
_STAGING_DEST = re.compile(r"^(?:/(?:var/)?tmp/|/dev/shm/|[a-z]:/(?:users/public|windows/temp|programdata|users/[^/]+/appdata/local/temp)/|%(?:tmp|temp)%/)")
_FINAL_OPERAND = re.compile(r"""(?:^|\s)(?:"([^"]+)"|'([^']+)'|([^\s'"|;&]+))\s*$""")
_ARCHIVE_PATH = re.compile(r"\.(?:7z|rar|tar|tar\.gz|tgz|zip)$")
_HTTP_PORTS = frozenset({"80", "443"})


def _step_bucket(ev: NormalizedEvent) -> tuple[str, str, int]:
    ts_bucket = int((ev.timestamp or 0.0) // 15.0)
    actor = ev.actor_id or ev.object_id or ev.pid or ev.uid or ev.physical_id
    return (ev.host, actor, ts_bucket)


def _command(ev: NormalizedEvent) -> str:
    if ev.event_type in _EXEC_EVENT_TYPES or ev.source_type == "syslog":
        return str(ev.extra.get("ScriptBlockText") or ev.command_line or ev.image_path).lower().replace("\\", "/")
    return ""


def _impairs_control(ev: NormalizedEvent, cmd: str) -> bool:
    if ev.event_type in {"WinSec:1102", "Defender:5001"}:
        return True
    target = ev.target_path.lower().replace("\\", "/")
    if ev.event_type in _FILE_DELETES and _AUDIT_LOG_FILE.search(target):
        return True
    return bool(_IMPAIR_COMMAND.search(cmd) or _IMPAIR_LOG_COMMAND.search(cmd)
                or (cmd and _FIREWALL_FLUSH.search(ev.command_line)))


def _used_replication_right(ev: NormalizedEvent) -> bool:
    if not _REPLICATION_RIGHT.search(str(ev.extra.get("Properties", ""))):
        return False
    mask = ev.extra.get("AccessMask") or ev.extra.get("GrantedAccess")
    if mask is None:
        return True
    try:
        return bool(int(str(mask), 0) & 0x100)  # ADS_RIGHT_DS_CONTROL_ACCESS
    except ValueError:
        return False


def _remote_credential_target(ev: NormalizedEvent) -> bool:
    target = str(ev.extra.get("TargetServerName") or ev.domain or ev.dst_ip).strip().lower().lstrip("\\")
    if "/" in target:  # Service principal names can qualify the target, e.g. TERMSRV/host.
        target = target.partition("/")[2]
    target = target.partition("\\")[0].rstrip(".")
    return bool(target and target not in {"-", "::", "::1", "0.0.0.0", ev.src_ip} and not target.startswith("127.")
                and normalize_host(target) not in {"localhost", normalize_host(ev.host)})


def _event_semantics(ev: NormalizedEvent, managed_assets: Collection[str]) -> Iterator[tuple[str, float]]:
    et, src = ev.event_type, ev.source_type
    action = ev.action.lower()
    cmd = _command(ev)
    target = ev.target_path.lower().replace("\\", "/")
    src_class = ip_class(ev.src_ip, managed_assets)
    dst_class = ip_class(ev.dst_ip, managed_assets)
    accepted_ssh = src == "syslog" and action == "sshd" and ev.extra.get("auth_outcome") == "accepted"

    if et in _EXEC_EVENT_TYPES:
        yield "TA0002", .55
    if cmd:
        for tactic, pattern in _COMMAND_PATTERNS.items():
            if pattern.search(cmd):
                yield tactic, .78
        if _READ_COMMAND.search(cmd) and _CREDENTIAL_FILE.search(cmd):
            yield "TA0006", .80
        if _RECURSIVE_LS.search(ev.command_line):
            yield "TA0009", .78
        if (">" in cmd or _STAGING_COPY.search(cmd) or re.search(r"\b(?:tee|install)\s", cmd)) and (operand := _FINAL_OPERAND.search(cmd)):
            destination = operand[1] or operand[2] or operand[3]
            if _AUTOSTART_FILE.search(destination):
                yield "TA0003", .76
            if (_STAGING_COPY.search(cmd) and _STAGING_DEST.search(destination)
                    and (_CREDENTIAL_FILE.search(cmd) or _SENSITIVE_DATA.search(cmd) or re.search(r"\s-(?:r|a)\b", cmd))):
                yield "TA0009", .80

    # Reuse the detector's typed checks for access masks, writable DLL paths, encodings and
    # protocol operations. These observations can support an already-nominated tactic. Only
    # the graph's context-adjusted hits are eligible for rule rescue.
    if (et in _STRUCTURED_RULE_TYPES or et.startswith("eCAR:REGISTRY:") or src in _PROTOCOL_RULE_SOURCES
            or (cmd and et in _EXEC_EVENT_TYPES)):
        for hit in evaluate_universal_rules(ev, managed_assets=managed_assets):
            if hit.rule_id == "C2_HIGH_ENTROPY_DNS":
                # The resolver can be internal. Long data-bearing TXT queries distinguish the
                # outbound channel from an ordinary TXT lookup or a single NXDOMAIN.
                if (str(ev.extra.get("qtype_name") or ev.action).upper() == "TXT"
                        and len(ev.domain.partition(".")[0]) >= 32 and "." in ev.domain
                        and "._domainkey." not in ev.domain.lower() and not ev.domain.lower().endswith(".arpa")):
                    yield "TA0010", .77
            for tactic in hit.tactics:
                if tactic in {"TA0005", "TA0006", "TA0007", "TA0008", "TA0040", "TA0011"}:
                    yield tactic, min(.82, hit.score)
                elif tactic == "TA0003" and (et.startswith("eCAR:REGISTRY:") or et in {"Sysmon:12", "Sysmon:13", "Sysmon:14"}):
                    yield tactic, .80

    if (src in {"web_access", "zeek_http", "zeek_smtp"} and src_class == "ext") or (accepted_ssh and src_class == "ext"):
        yield "TA0001", .78 if accepted_ssh else .42

    if et in {"WinSec:4698", "WinSec:4702", "WinSys:7045", "WinSec:4697", "TaskScheduler:106", "TaskScheduler:140"}:
        yield "TA0003", .76
    elif et in _FILE_WRITES and (_AUTOSTART_FILE.search(target) or _WEBROOT_SCRIPT.search(target)):
        yield "TA0003", .78

    if src == "syslog" and action in {"sudo", "su"} and not re.search(r"failed|failure|denied|not allowed|incorrect password", cmd):
        yield "TA0004", .72
    if et == "WinSec:4672" and re.search(r"Se(?:Debug|Tcb|Impersonate|AssignPrimaryToken)Privilege", str(ev.extra.get("PrivilegeList", "")), re.I):
        yield "TA0004", .60

    if et in _FILE_DELETES and (target.endswith(("/.bash_history", "/.zsh_history")) or _AUDIT_LOG_FILE.search(target)):
        yield "TA0005", .80
    if et == "Sysmon:2":
        before = parse_event_timestamp(ev.extra.get("PreviousCreationUtcTime"))
        after = parse_event_timestamp(ev.extra.get("CreationUtcTime"))
        if before is not None and after is not None:
            if after < before:
                yield "TA0005", .82
        elif target and _STAGING_DEST.search(target) and target.endswith((".dll", ".exe", ".sys", ".ps1", ".vbs")):
            yield "TA0005", .74
    if et == "eCAR:FILE:READ" and _CREDENTIAL_FILE.search(target):
        yield "TA0006", .80
    if et == "WinSec:4662" and _used_replication_right(ev):
        yield "TA0006", .82

    if et == "WinSec:4648" and _remote_credential_target(ev):
        yield "TA0008", .78
    remote_logon = et in {"RDP:1149", "WinRM:91"} or (
        et in {"WinSec:4624", "eCAR:USER_SESSION:LOGIN"}
        and str(ev.extra.get("LogonType") or ev.extra.get("logon_type") or "") in {"", "3", "9", "10"}
        and str(ev.extra.get("outcome", "")).lower() not in {"failed", "failure", "denied"}
    )
    if ((remote_logon or accepted_ssh) and src_class == "int") or (
        (et in _FLOW_TYPES or src == "zeek_conn") and dst_class == "int" and ev.dst_port in _LATERAL_PORTS
        and src_class != "ext" and str(ev.extra.get("conn_state", "")).upper() not in {"S0", "REJ", "RSTO", "RSTR"}
    ):
        yield "TA0008", .70 if remote_logon or accepted_ssh else .50

    if et == "Sysmon:24" or (et in _FILE_WRITES and _ARCHIVE_PATH.search(target) and _STAGING_DEST.search(target)):
        yield "TA0009", .72

    if dst_class == "ext" and (et in _FLOW_TYPES or src.startswith("zeek_")) or src == "zeek_x509":
        yield "TA0011", .42
    if dst_class == "ext" and src_class in {"int", "none"}:
        sent = zeek_byte_count(ev.extra.get("orig_bytes"))
        received = zeek_byte_count(ev.extra.get("resp_bytes"))
        nonstandard = ev.dst_port.isdecimal() and 0 < int(ev.dst_port) <= 65535 and ev.dst_port not in _HTTP_PORTS
        if ((src == "zeek_conn" and (sent >= EXFIL_UPLOAD_BYTES or (
                nonstandard and sent >= MEDIUM_UPLOAD_BYTES and sent > 4 * received)))
                or (src == "zeek_http" and nonstandard and action in {"put", "post", "patch"})):
            yield "TA0010", .80

    if (src_class == "ext" and (dst_class == "int" or (src == "web_access" and not ev.dst_ip))
            and src in {"zeek_http", "web_access"} and _SCANNER.search(str(ev.extra.get("user_agent", "")))):
        yield "TA0043", .80

    if _impairs_control(ev, cmd):
        yield "TA0112", .98 if et == "WinSec:1102" else .82


def _correlated_evidence(events: Collection[NormalizedEvent], managed_assets: Collection[str]) -> Iterator[tuple[str, str]]:
    # Only distinct sensitive files from one actor or distinct network targets from one
    # external origin qualify. A sliding window preserves groups across clock-minute boundaries.
    groups: dict[tuple[str, str, str], list[tuple[float, str, str]]] = defaultdict(list)
    for ev in events:
        if ev.timestamp is None:
            continue
        target = ev.target_path.lower().replace("\\", "/")
        if ev.event_type == "eCAR:FILE:READ" and _SENSITIVE_DATA.search(target) and (ev.actor_id or ev.pid):
            key = ("TA0009", ev.host, ev.actor_id or ev.pid)
            groups[key].append((ev.timestamp, target, ev.physical_id))
        elif (ev.source_type == "zeek_conn" and str(ev.extra.get("conn_state") or ev.action).upper() in {"S0", "REJ", "RSTO", "RSTR"}
              and ev.dst_port and ip_class(ev.src_ip, managed_assets) == "ext" and ip_class(ev.dst_ip, managed_assets) == "int"):
            key = ("TA0043", ev.host, ev.src_ip)
            groups[key].append((ev.timestamp, f"{ev.dst_ip}:{ev.dst_port}", ev.physical_id))
    for (tactic, _, _), rows in groups.items():
        if len(rows) < 3:
            continue
        rows.sort(key=lambda row: row[0])
        counts: dict[str, int] = defaultdict(int)
        start = emitted = 0
        for end, (timestamp, target, _) in enumerate(rows):
            counts[target] += 1
            while timestamp - rows[start][0] > 60:
                old_target = rows[start][1]
                counts[old_target] -= 1
                if not counts[old_target]:
                    del counts[old_target]
                start += 1
            if len(counts) >= 3:
                for i in range(max(start, emitted), end + 1):
                    yield tactic, rows[i][2]
                emitted = end + 1


def _tactic_support(
    confirmed_ids: list[str], events_by_id: dict[str, NormalizedEvent],
    rule_hits_by_id: dict[str, list[CandidateHit]], managed_assets: Collection[str],
) -> tuple[dict[str, dict[str, float]], dict[str, dict[str, float]], dict[str, dict[str, float]]]:
    semantic: dict[str, dict[str, float]] = defaultdict(dict)
    rules: dict[str, dict[str, float]] = defaultdict(dict)
    rescue: dict[str, dict[str, float]] = defaultdict(dict)
    events = {pid: events_by_id[pid] for pid in confirmed_ids if pid in events_by_id}
    for pid, ev in events.items():
        for tactic, score in _event_semantics(ev, managed_assets):
            semantic[tactic][pid] = max(score, semantic[tactic].get(pid, 0.0))
        if ev.event_type == "WinSec:1102":
            rescue["TA0112"][pid] = .98
        for hit in rule_hits_by_id.get(pid, ()):
            if hit.physical_id != pid:
                continue
            for tactic in hit.tactics:
                if tactic not in VALID_ATTACK_V19_TACTICS or (tactic == "TA0112" and pid not in semantic.get(tactic, {})):
                    continue
                rules[tactic][pid] = max(hit.score, rules[tactic].get(pid, 0.0))
                semantic[tactic][pid] = max(hit.score, semantic[tactic].get(pid, 0.0))
                # The volume rule's native score is .84. Common single-ticket or
                # background-discounted hits fall below the strong mapping threshold.
                threshold = .84 if hit.rule_id == "EXFIL_LARGE_EXT_UPLOAD" else .85
                if hit.score >= threshold:
                    rescue[tactic][pid] = max(hit.score, rescue[tactic].get(pid, 0.0))
    for tactic, pid in _correlated_evidence(events.values(), managed_assets):
        semantic[tactic][pid] = max(.78, semantic[tactic].get(pid, 0.0))
    return semantic, rules, rescue


def build_semantic_ta_pool(
    confirmed_ids: list[str],
    *,
    events_by_id: dict[str, NormalizedEvent],
    rule_hits_by_id: dict[str, list[CandidateHit]],
    managed_assets: Collection[str] = (),
) -> dict[str, list[str]]:
    semantic, _, _ = _tactic_support(confirmed_ids, events_by_id, rule_hits_by_id, managed_assets)
    return {ta: sorted(scores, key=scores.__getitem__, reverse=True) for ta, scores in semantic.items()}


def _operation(ev: NormalizedEvent) -> str:
    if ev.event_type.startswith("eCAR:FILE:"):
        return ev.event_type.removeprefix("eCAR:")
    if ev.event_type in {"Sysmon:11", "Sysmon:23", "Sysmon:26"}:
        return "FILE:CREATE" if ev.event_type == "Sysmon:11" else "FILE:DELETE"
    if ev.source_type.startswith("zeek_"):
        return f"{ev.source_type}:{ev.action.lower()}"
    return ev.action_bucket().partition(":")[0]


def select_diverse_evidence(
    ranked_ids: list[str],
    *,
    events_by_id: dict[str, NormalizedEvent],
    fallback_pool: list[str] | None = None,
    limit: int = 3,
    evidence_scores: dict[str, float] | None = None,
    direct_ids: Collection[str] = (),
) -> list[str]:
    if limit <= 0:
        return []
    candidates = list(dict.fromkeys(pid for pid in (*ranked_ids, *(fallback_pool or ())) if pid in events_by_id))
    if not candidates:
        return []
    scores = evidence_scores or {}
    non_term = [pid for pid in candidates if events_by_id[pid].event_type not in _TERM_EVENT_TYPES]
    if non_term:
        allowed = set(non_term).union(direct_ids)
        candidates = [pid for pid in candidates if pid in allowed]
    anchor = max(non_term or candidates, key=lambda pid: scores.get(pid, 0.0))
    selected = [anchor]
    candidates.remove(anchor)
    features = {pid: (_step_bucket(events_by_id[pid]), events_by_id[pid].source_type, _operation(events_by_id[pid]))
                for pid in [anchor, *candidates]}
    step, source, action = features[anchor]
    steps, sources, actions = {step}, {source}, {action}

    def gain(pid: str) -> tuple[int, float]:
        step, source, action = features[pid]
        return (3 * (step not in steps) + 2 * (source not in sources) + (action not in actions), scores.get(pid, 0.0))

    while candidates and len(selected) < limit:
        chosen = max(candidates, key=gain)
        candidates.remove(chosen)
        selected.append(chosen)
        step, source, action = features[chosen]
        steps.add(step)
        sources.add(source)
        actions.add(action)
    return selected


def calibrate_llm_tactics(
    raw_tactics: Any,
    *,
    alias_to_pid: dict[str, str],
    confirmed_ids: list[str],
    events_by_id: dict[str, NormalizedEvent],
    rule_hits_by_id: dict[str, list[CandidateHit]],
    managed_assets: Collection[str] = (),
    ta_evidence_limit: int = 3,
    min_high_prior_conf: float = 0.60,
    min_general_conf: float = 0.72,
    verdict: str = "attack",
) -> dict[str, list[str]]:
    confirmed_set = set(confirmed_ids).intersection(events_by_id)
    if verdict != "attack" or not confirmed_set or ta_evidence_limit <= 0:
        return {}

    def evidence_ids(tokens: Any) -> list[str]:
        # Explicit tactic evidence is scored independently of the physical set.
        # Direct physical IDs remain supported for callers passing confirmed IDs.
        if not isinstance(tokens, list):
            tokens = [tokens]
        ids: list[str] = []
        for token in tokens:
            if not isinstance(token, str):
                continue
            alias = token.strip()
            pid = alias_to_pid.get(alias) or alias_to_pid.get(alias.upper())
            if pid is None and alias in confirmed_set:
                pid = alias
            if pid in events_by_id and pid not in ids:
                ids.append(pid)
        return ids

    semantic, rules, rescue = _tactic_support(confirmed_ids, events_by_id, rule_hits_by_id, managed_assets)

    parsed_entries: list[tuple[str, float, list[str]]] = []
    if isinstance(raw_tactics, list):
        for item in raw_tactics:
            if not isinstance(item, dict):
                continue
            ta = str(item.get("ta") or item.get("tactic") or "").strip().upper()
            if not TACTIC_RE.fullmatch(ta) or ta not in VALID_ATTACK_V19_TACTICS:
                continue
            try:
                conf = float(item.get("confidence", 0.8))
            except (TypeError, ValueError):
                conf = 0.8
            raw_aliases = item.get("evidence_aliases") or item.get("evidence_ids") or []
            parsed_entries.append((ta, conf, evidence_ids(raw_aliases)))
    elif isinstance(raw_tactics, dict):
        for raw_ta, raw_aliases in raw_tactics.items():
            ta = str(raw_ta).strip().upper()
            if not TACTIC_RE.fullmatch(ta) or ta not in VALID_ATTACK_V19_TACTICS:
                continue
            parsed_entries.append((ta, 0.85, evidence_ids(raw_aliases)))

    # Model-cited aliases have their own reviewed scope. They can survive the physical
    # cap. Automatic nominations and all semantic/rule backfill use only confirmed events.
    proposals: dict[str, list[str]] = {}
    for ta, conf, llm_ids in parsed_entries:
        threshold = min_high_prior_conf if ta in HIGH_PRIOR_TACTICS or ta in rules else min_general_conf
        if conf >= threshold:
            proposals.setdefault(ta, []).extend(llm_ids)

    out: dict[str, list[str]] = {}
    for ta, llm_ids in proposals.items():
        scores = dict(semantic.get(ta, {}))
        cited = []
        for pid in dict.fromkeys(llm_ids):
            ev = events_by_id[pid]
            if ta == "TA0112" and not _impairs_control(ev, _command(ev)):
                continue
            if (ta == "TA0005" and ev.target_path and pid not in scores
                    and (ev.event_type in _MODULE_TYPES or ev.event_type in _FILE_WRITES | _FILE_DELETES
                         or ev.event_type == "eCAR:FILE:READ")
                    and not any(tactic == ta for tactic, _ in _event_semantics(ev, managed_assets))):
                continue
            cited.append(pid)
            scores[pid] = max(.70, scores.get(pid, 0.0)) + .01
        picked = select_diverse_evidence(
            cited, events_by_id=events_by_id, fallback_pool=list(scores),
            evidence_scores=scores, direct_ids=rules.get(ta, ()), limit=ta_evidence_limit,
        )
        if picked:
            out[ta] = picked

    for ta, strong in rescue.items():
        if ta in out:
            continue
        picked = select_diverse_evidence(
            list(strong), events_by_id=events_by_id, fallback_pool=list(semantic[ta]),
            evidence_scores=strong, direct_ids=strong, limit=ta_evidence_limit,
        )
        if picked:
            out[ta] = picked

    if not out and (execution := semantic.get("TA0002")):
        out["TA0002"] = select_diverse_evidence(
            list(execution), events_by_id=events_by_id, evidence_scores=execution, limit=ta_evidence_limit,
        )
    return out


def build_deterministic_tactics(
    confirmed_ids: list[str],
    *,
    events_by_id: dict[str, NormalizedEvent],
    rule_hits_by_id: dict[str, list[CandidateHit]],
    managed_assets: Collection[str] = (),
    ta_evidence_limit: int = 3,
) -> dict[str, list[str]]:
    semantic, rules, _ = _tactic_support(confirmed_ids, events_by_id, rule_hits_by_id, managed_assets)
    out: dict[str, list[str]] = {}
    for ta, scores in sorted(rules.items()):
        # Stable physical-ID order breaks ties between duplicate high-scoring detector hits.
        ranked = sorted(scores, key=lambda pid: (-scores[pid], pid))
        picked = select_diverse_evidence(
            ranked, events_by_id=events_by_id, fallback_pool=list(semantic[ta]), evidence_scores=scores,
            direct_ids=scores, limit=ta_evidence_limit,
        )
        if picked:
            out[ta] = picked

    # Keep deterministic nominations limited to the established intrinsic observations.
    # The remaining 15-tactic pool supplies additional evidence after nomination.
    for ta in ("TA0002", "TA0001", "TA0003", "TA0112"):
        scores = semantic.get(ta)
        if ta in out or not scores:
            continue
        if ta != "TA0002" and not any(
            (ta == "TA0003" and events_by_id[pid].event_type == "WinSec:4698")
            or (ta == "TA0112" and events_by_id[pid].event_type == "WinSec:1102")
            or (ta == "TA0001" and events_by_id[pid].source_type == "syslog"
                and events_by_id[pid].extra.get("auth_outcome") == "accepted")
            for pid in scores
        ):
            continue
        picked = select_diverse_evidence(list(scores), events_by_id=events_by_id, evidence_scores=scores, limit=ta_evidence_limit)
        if picked:
            out[ta] = picked
    return out
