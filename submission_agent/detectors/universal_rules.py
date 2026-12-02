from __future__ import annotations

import base64
import re
from dataclasses import dataclass

from submission_agent.novelty.templates import ip_class
from submission_agent.schema import CandidateHit, NormalizedEvent

_PS_ENCODED_RE = re.compile(
    r"powershell(?:\.exe)?\b.*?-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]{16,})",
    re.IGNORECASE,
)
_PS_SUSPICIOUS_DECODED_RE = re.compile(
    r"(?:downloadstring|downloadfile|invoke-expression|\biex\b|invoke-webrequest|\biwr\b|"
    r"net\.webclient|frombase64string|start-bitstransfer|amsi|mimikatz|sekurlsa|"
    r"tcpclient|system\.net\.sockets|virtualalloc|reflection\.assembly|https?://|"
    r"schtasks|certutil|rundll32|regsvr32|mshta|add-mppreference|set-mppreference|"
    r"new-object\s+net\.|hidden|bypass|whoami|nltest|dsquery|lsass|invoke-command)",
    re.IGNORECASE,
)
_IP_CN_RE = re.compile(r"CN=(?:\d{1,3}\.){3}\d{1,3}\b", re.IGNORECASE)
_SUSPICIOUS_WEB_URI_RE = re.compile(
    r"(?:\.(?:jsp|jspx|asp|aspx|php|cgi|ashx)\?(?:cmd|exec|diag|c|q|action)=|"
    r"cmd\.exe|/bin/(?:ba)?sh|\$\{jndi:|\.\./\.\./|union\s+select|webshell|shell\.php|cmd\.jsp)",
    re.IGNORECASE,
)
_SUSPICIOUS_DLL_PATH_RE = re.compile(
    r"(?:\\users\\|\\temp\\|\\appdata\\|\\programdata\\|\\public\\|\\downloads\\).*\.dll$",
    re.IGNORECASE,
)
_SUSPICIOUS_LINUX_EXEC_PATH_RE = re.compile(
    r"^(?:/dev/shm/|/tmp/|/var/tmp/)",
    re.IGNORECASE,
)

BG_SUPPRESSIBLE_RULES = frozenset(
    {
        "CRED_KERBEROAST_RC4",
        "EVASION_USER_PATH_DLL_LOAD",
        "EVASION_REMOTE_THREAD",
        "EXEC_TEMP_SHM_BINARY",
        "EXFIL_LARGE_EXT_UPLOAD",
        "INIT_EXT_SSH_LOGIN",
        "DISCOVERY_RECON_TOOLS",
        "LATERAL_REMOTE_EXEC",
        "LATERAL_WINRM_SESSION",
    }
)


def _is_same_appdata_bundle(image_path: str, dll_path: str) -> bool:
    if not image_path or not dll_path:
        return False
    img = image_path.replace("\\", "/").lower()
    dll = dll_path.replace("\\", "/").lower()
    if any(tok in dll for tok in ("/temp/", "/tmp/", "/downloads/", "/public/")):
        return False
    if "/appdata/" not in img or "/appdata/" not in dll:
        return False
    img_parts = [p for p in img.split("/appdata/", 1)[1].split("/") if p]
    dll_parts = [p for p in dll.split("/appdata/", 1)[1].split("/") if p]
    return len(img_parts) >= 3 and len(dll_parts) >= 3 and img_parts[:2] == dll_parts[:2]


@dataclass(frozen=True, slots=True)
class UniversalRule:
    rule_id: str
    reason: str
    score: float
    tactics: tuple[str, ...]
    patterns: tuple[re.Pattern[str], ...]
    match_all: bool = False
    exclude_patterns: tuple[re.Pattern[str], ...] = ()
    sources: tuple[str, ...] = ()
    fields: tuple[str, ...] = ("command_line", "summary")


def _rx(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, re.IGNORECASE) for p in patterns)


UNIVERSAL_RULES: tuple[UniversalRule, ...] = (
    UniversalRule(
        rule_id="EXEC_PS_CRADLE",
        reason="PowerShell download cradle or reflective execution",
        score=0.92,
        tactics=("TA0002", "TA0005"),
        patterns=_rx(
            r"powershell(?:\.exe)?\b.*(?:frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b\s*\()",
        ),
    ),
    UniversalRule(
        rule_id="EXEC_LOLBIN_PROXY",
        reason="LOLBin download or proxy execution",
        score=0.90,
        tactics=("TA0002", "TA0005"),
        patterns=_rx(
            r"\bcertutil(?:\.exe)?\b.*(?:-urlcache|-decode|-decodehex|-split)",
            r"\bmshta(?:\.exe)?\b.*(?:https?://|javascript:|vbscript:|\.hta\b)",
            r"\bbitsadmin(?:\.exe)?\b.*(?:/transfer|/addfile)",
            r"\bregsvr32(?:\.exe)?\b.*(?:/i:https?://|scrobj\.dll)",
            r"\brundll32(?:\.exe)?\b.*(?:javascript:|comsvcs\.dll|url\.dll|advpack\.dll|\\temp\\|\\public\\|\\appdata\\)",
            r"\bwmic(?:\.exe)?\b.*process\s+call\s+create",
        ),
    ),
    UniversalRule(
        rule_id="EVASION_DLL_STAGING_SYSTEM",
        reason="Copy or move DLL into Windows or system service directory",
        score=0.88,
        tactics=("TA0005", "TA0002"),
        patterns=_rx(r"\b(?:copy|xcopy|robocopy|move)\b.*\.dll\b.*\\windows\\"),
    ),
    UniversalRule(
        rule_id="CRED_DUMP_AND_LSASS",
        reason="Credential dumping tooling, LSASS dump, or SAM/NTDS/shadow extraction",
        score=0.95,
        tactics=("TA0006",),
        patterns=_rx(
            r"\bmimikatz\b|\bsekurlsa\b|\bkerberos::|\brubeus\b|\bsecretsdump\b",
            r"comsvcs\.dll.*minidump|procdump.*lsass",
            r"\breg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)\b",
            r"\bntdsutil\b.*(?:ifm|activate\s+instance\s+ntds|ac\s+i\s+ntds)",
            r"\bvssadmin(?:\.exe)?\s+create\s+shadow\b",
            r"\b/etc/shadow\b.*(?:cat|grep|awk|cp|scp|curl|nc|base64)|(?:cat|grep|cp|scp)\b.*\b/etc/shadow\b",
        ),
    ),
    UniversalRule(
        rule_id="IMPAIR_DEFENSES_OR_LOGGING",
        reason="Active disabling or clearing of security controls, firewall, or audit logs",
        score=0.93,
        tactics=("TA0112",),
        patterns=_rx(
            r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b",
            r"set-mppreference\b.*-disable(?:realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning)",
            r"\bauditpol(?:\.exe)?\s+/clear\b",
            r"\bsystemctl\s+(?:stop|disable|mask)\s+(?:rsyslogd?|auditd|ufw|firewalld|falcon-sensor|defender)\b",
            r"\b(?:iptables\s+-f|ufw\s+disable|setenforce\s+0)\b",
        ),
    ),
    UniversalRule(
        rule_id="STEALTH_ARTIFACT_WIPE",
        reason="Shell history or log file wiping",
        score=0.88,
        tactics=("TA0005",),
        patterns=_rx(
            r"\b(?:shred|rm\s+-rf?)\b.*(?:\.bash_history|/var/log/(?:auth|secure|syslog|messages))",
            r"\bhistory\s+-c\b|unset\s+histfile",
        ),
    ),
    UniversalRule(
        rule_id="PERSIST_MECHANISM",
        reason="Scheduled task, registry run key, service, cron, or SSH key persistence",
        score=0.86,
        tactics=("TA0003",),
        patterns=_rx(
            r"\bschtasks(?:\.exe)?\s+/create\b.*(?:/tr\s+.*(?:powershell|cmd|wscript|cscript|mshta|rundll32|\\temp\\|\\public\\|\\appdata\\|\\programdata\\))",
            r"\breg(?:\.exe)?\s+add\b.*\\currentversion\\run(?:once)?\b",
            r"\bsc(?:\.exe)?\s+(?:create|config)\b.*binpath=",
            r">>\s*~?/?(?:\.ssh/authorized_keys|/root/\.ssh/authorized_keys)",
            r"\bcrontab\b.*(?:/dev/shm/|/tmp/|/var/tmp/|curl\b|wget\b|base64\b)",
            r"/etc/ld\.so\.preload",
        ),
    ),
    UniversalRule(
        rule_id="LATERAL_REMOTE_EXEC",
        reason="Remote execution tool or administrative share lateral movement",
        score=0.90,
        tactics=("TA0008", "TA0002"),
        patterns=_rx(
            r"\b(?:psexec|paexec|wmiexec|smbexec|atexec|evil-winrm)(?:\.exe|\.py)?\b",
            r"\bnet(?:\.exe)?\s+use\s+\\\\[^\\\s]+\\(?:admin\$|c\$|ipc\$)\b",
            r"\bwinrs(?:\.exe)?\s+-r:",
        ),
    ),
    UniversalRule(
        rule_id="LATERAL_WINRM_SESSION",
        reason="PowerShell remote session or remote command invocation",
        score=0.80,
        tactics=("TA0008", "TA0002"),
        patterns=_rx(
            r"\b(?:enter-pssession|invoke-command)\s+-computername\b",
        ),
        exclude_patterns=_rx(
            r"-scriptblock\s*\{\s*(?:get-(?:service|process|eventlog|winevent|computerinfo|hotfix|item|childitem|volume|disk|netadapter|netipaddress|wmiobject|ciminstance|counter|date)|test-(?:connection|netconnection))\b[^;|`]*\}",
        ),
    ),
    UniversalRule(
        rule_id="C2_REVERSE_SHELL_OR_STAGER",
        reason="Reverse shell, script pipe execution, or staging binary into memory/temp path",
        score=0.92,
        tactics=("TA0011", "TA0002"),
        patterns=_rx(
            r"/dev/tcp/\d{1,3}(?:\.\d{1,3}){3}/\d+",
            r"\b(?:nc|ncat|netcat)\b.*(?:\s-e\s|\s-c\s|/bin/(?:ba)?sh)",
            r"\bpython[23]?\s+-c\b.*(?:socket\.socket|pty\.spawn|subprocess)",
            r"\b(?:curl|wget)\b.*\|\s*(?:ba)?sh\b",
            r"\b(?:curl|wget)\b.*(?:-o|-O)\s*(?:/dev/shm/|/tmp/|/var/tmp/)",
        ),
    ),
    UniversalRule(
        rule_id="DISCOVERY_RECON_TOOLS",
        reason="High-signal domain or privilege reconnaissance tools",
        score=0.80,
        tactics=("TA0007",),
        patterns=_rx(
            r"\b(?:sharphound|bloodhound|adfind|seatbelt|winpeas|linpeas)\b",
            r"\bnltest(?:\.exe)?\s+/(?:dclist|domain_trusts)\b",
            r"\bnet(?:\.exe)?\s+group\s+[\"']?(?:domain admins|enterprise admins)[\"']?\s+/domain\b",
            r"\bdsquery\s+(?:user|group|computer|subnet)\b",
        ),
    ),
    UniversalRule(
        rule_id="IMPACT_RECOVERY_INHIBIT",
        reason="Shadow copy deletion or recovery inhibition",
        score=0.94,
        tactics=("TA0040",),
        patterns=_rx(
            r"\bvssadmin(?:\.exe)?\s+delete\s+shadows\b",
            r"\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup)\b",
            r"\bbcdedit(?:\.exe)?\s+/set\b.*recoveryenabled\s+no\b",
        ),
    ),
)

_CMD_EVENT_TYPES = frozenset(
    {
        "eCAR:PROCESS:CREATE",
        "Sysmon:1",
        "WinSec:4688",
        "WinPS:4104",
        "bash_history",
    }
)


def _decode_ps_base64(b64_token: str) -> str:
    padded = b64_token.strip()
    rem = len(padded) % 4
    if rem:
        padded += "=" * (4 - rem)
    try:
        raw = base64.b64decode(padded, validate=False)
    except Exception:
        return ""
    for enc in ("utf-16-le", "utf-8"):
        try:
            text = raw.decode(enc)
            if text and sum(c.isprintable() or c.isspace() for c in text) / len(text) > 0.8:
                return text
        except UnicodeDecodeError:
            continue
    return ""


def evaluate_universal_rules(event: NormalizedEvent) -> list[CandidateHit]:
    hits: list[CandidateHit] = []
    et = event.event_type
    src = event.source_type

    if et in {"Sysmon:10", "eCAR:PROCESS:OPEN"}:
        tgt_low = event.target_path.lower()
        acc = str(event.extra.get("GrantedAccess") or event.extra.get("granted_access") or "").lower()
        img_low = event.image_path.lower()
        if (
            tgt_low.endswith("lsass.exe")
            and acc
            in {
                "0x1010",
                "0x1410",
                "0x1438",
                "0x143a",
                "0x1fffff",
                "0x1f0fff",
                "0x1038",
            }
            and not any(
                safe in img_low
                for safe in (
                    "\\windows\\system32\\svchost.exe",
                    "\\windows\\system32\\csrss.exe",
                    "\\windows\\system32\\wininit.exe",
                    "\\windows\\system32\\services.exe",
                    "\\windows\\system32\\lsass.exe",
                    "\\windows\\system32\\taskmgr.exe",
                    "\\windows\\system32\\wbem\\wmiprvse.exe",
                    "\\programdata\\microsoft\\windows defender\\",
                )
            )
        ):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="CRED_LSASS_ACCESS",
                    score=0.93,
                    tactics=("TA0006",),
                    reason=f"Suspicious LSASS memory access ({acc}) by {event.image_path}",
                )
            )
        return hits

    if et in {"Sysmon:8", "eCAR:THREAD:REMOTE_CREATE"}:
        img_low = event.image_path.lower()
        if not any(
            safe in img_low
            for safe in (
                "\\windows\\system32\\csrss.exe",
                "\\windows\\system32\\wininit.exe",
                "\\windows\\system32\\services.exe",
                "\\windows\\system32\\lsass.exe",
                "\\windows\\system32\\svchost.exe",
                "\\windows\\system32\\dllhost.exe",
                "\\windows\\system32\\searchindexer.exe",
                "\\windows\\system32\\taskhostw.exe",
                "\\windows\\system32\\wbem\\wmiprvse.exe",
                "\\programdata\\microsoft\\windows defender\\",
                "\\program files\\windows defender\\",
            )
        ):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="EVASION_REMOTE_THREAD",
                    score=0.90,
                    tactics=("TA0005", "TA0004"),
                    reason=f"Cross-process remote thread creation into {event.target_path}",
                )
            )
        return hits

    if et == "WinSec:4769":
        enc = str(event.extra.get("TicketEncryptionType", "")).lower()
        svc = str(event.target_path or event.extra.get("ServiceName", "")).lower()
        if enc in {"0x17", "23"} and svc and not svc.endswith("$") and svc != "krbtgt":
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="CRED_KERBEROAST_RC4",
                    score=0.78,
                    tactics=("TA0006",),
                    reason=f"RC4 (0x17) Kerberos TGS request for service {svc}",
                )
            )
        return hits

    if et == "WinSec:4698":
        tcontent = str(event.extra.get("TaskContent", "")).lower()
        if any(
            tok in tcontent
            for tok in (
                "\\temp\\",
                "\\appdata\\",
                "\\programdata\\",
                "\\public\\",
                "powershell",
                "mshta",
                "wscript",
                "rundll32",
                "cmd.exe",
            )
        ):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="PERSIST_SUSPICIOUS_SCHTASK_4698",
                    score=0.90,
                    tactics=("TA0003",),
                    reason=f"Scheduled task registered with suspicious payload: {event.target_path}",
                )
            )
        return hits

    if et == "WinSec:1102":
        hits.append(
            CandidateHit(
                physical_id=event.physical_id,
                detector="universal_rules",
                rule_id="IMPAIR_AUDIT_LOG_CLEARED",
                score=0.94,
                tactics=("TA0112",),
                reason="Windows Security audit log cleared (Event 1102)",
            )
        )
        return hits

    if et in {"eCAR:MODULE:LOAD", "Sysmon:7"}:
        if _SUSPICIOUS_DLL_PATH_RE.search(event.target_path) and not _is_same_appdata_bundle(
            event.image_path,
            event.target_path,
        ):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="EVASION_USER_PATH_DLL_LOAD",
                    score=0.80,
                    tactics=("TA0005",),
                    reason=f"DLL loaded from user-writable path: {event.target_path}",
                )
            )
        return hits

    if src in {"web_access", "zeek_http"}:
        if event.url and _SUSPICIOUS_WEB_URI_RE.search(event.url):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="INIT_WEB_EXPLOIT_OR_SHELL",
                    score=0.88,
                    tactics=("TA0001",),
                    reason=f"Suspicious web exploit/webshell request: {event.url[:120]}",
                )
            )
        return hits

    if src == "zeek_x509":
        subj = str(event.extra.get("certificate.subject", "")).strip()
        iss = str(event.extra.get("certificate.issuer", "")).strip()
        if subj and iss and subj == iss and _IP_CN_RE.search(subj):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="C2_SELF_SIGNED_IP_CERT",
                    score=0.90,
                    tactics=("TA0011",),
                    reason=f"Self-signed TLS certificate issued to bare IP: {subj}",
                )
            )
        return hits

    if src == "zeek_conn":
        if ip_class(event.dst_ip) == "ext":
            orig_bytes = int(event.extra.get("orig_bytes") or 0)
            if orig_bytes >= 5_000_000:
                hits.append(
                    CandidateHit(
                        physical_id=event.physical_id,
                        detector="universal_rules",
                        rule_id="EXFIL_LARGE_EXT_UPLOAD",
                        score=0.84,
                        tactics=("TA0010",),
                        reason=f"Large external outbound transfer ({orig_bytes} bytes) to {event.dst_ip}:{event.dst_port}",
                    )
                )
        return hits

    if src == "syslog" and event.action.lower() == "sshd":
        if event.extra.get("auth_outcome") == "accepted" and ip_class(event.src_ip) == "ext":
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="INIT_EXT_SSH_LOGIN",
                    score=0.82,
                    tactics=("TA0001",),
                    reason=f"Accepted SSH login from external IP {event.src_ip} for {event.user}",
                )
            )
        return hits

    if et not in _CMD_EVENT_TYPES and src != "syslog":
        return hits

    if et in {"eCAR:PROCESS:CREATE", "Sysmon:1", "WinSec:4688"}:
        pimg_low = event.parent_image.lower()
        img_low = event.image_path.lower()
        if any(
            w in pimg_low
            for w in ("\\w3wp.exe", "\\httpd.exe", "\\nginx.exe", "\\tomcat", "/httpd", "/nginx", "/apache2")
        ) and any(
            sh in img_low
            for sh in ("cmd.exe", "powershell.exe", "pwsh.exe", "/sh", "/bash", "/dash", "whoami", "net.exe")
        ):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="EXEC_WEBSHELL_CHILD",
                    score=0.93,
                    tactics=("TA0002", "TA0001"),
                    reason=f"Web server spawned shell/command process: {event.image_path}",
                )
            )
        if _SUSPICIOUS_LINUX_EXEC_PATH_RE.match(event.image_path):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="EXEC_TEMP_SHM_BINARY",
                    score=0.88,
                    tactics=("TA0002", "TA0005"),
                    reason=f"Execution of binary from temporary/memory path: {event.image_path}",
                )
            )

    cmd_text = event.command_line or event.summary
    if not cmd_text:
        return hits

    if "powershell" in cmd_text.lower():
        m = _PS_ENCODED_RE.search(cmd_text)
        if m:
            decoded = _decode_ps_base64(m.group(1))
            if decoded and _PS_SUSPICIOUS_DECODED_RE.search(decoded):
                hits.append(
                    CandidateHit(
                        physical_id=event.physical_id,
                        detector="universal_rules",
                        rule_id="EXEC_PS_ENCODED",
                        score=0.94,
                        tactics=("TA0002", "TA0005"),
                        reason=f"Decoded suspicious PowerShell EncodedCommand: {decoded[:100]}",
                    )
                )

    for rule in UNIVERSAL_RULES:
        if rule.sources and src not in rule.sources:
            continue
        if rule.exclude_patterns and any(p.search(cmd_text) for p in rule.exclude_patterns):
            continue
        matched = (
            all(p.search(cmd_text) for p in rule.patterns)
            if rule.match_all
            else any(p.search(cmd_text) for p in rule.patterns)
        )
        if matched:
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id=rule.rule_id,
                    score=rule.score,
                    tactics=rule.tactics,
                    reason=rule.reason,
                )
            )

    return hits
