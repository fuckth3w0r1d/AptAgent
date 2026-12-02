from __future__ import annotations

import base64
import math
import re
from collections import Counter
from collections.abc import Collection
from dataclasses import dataclass
from urllib.parse import unquote_plus

from submission_agent.novelty.templates import EXFIL_UPLOAD_BYTES, ip_class, zeek_byte_count
from submission_agent.schema import CandidateHit, NormalizedEvent

_PS_ENCODED_RE = re.compile(
    r"""(?<!\S)-(?:e|ec|enc|encodedcommand)\s+(?P<quote>["']?)(?P<token>[A-Za-z0-9+/]{16,}={0,2})(?P=quote)(?=$|[\s;)'"|])""",
    re.IGNORECASE,
)
_PS_EXE_RE = re.compile(r"\bpowershell(?:\.exe)?\b", re.I)
_PS_SCRIPT_CRADLE_RE = re.compile(
    r"\b(?:frombase64string|download(?:string|file)|iex)\s*\(|\binvoke-expression\b", re.I,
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
    r"\.(?:jspx?|aspx?|php|cgi|ashx)\?(?:[^#\s]*&)?(?:cmd|exec|shell|command)=[^&#\s]+|"
    r"(?:[?&](?:diag|c|q|action)=|[;|\x60]|\$\(|&&)\s*(?:whoami|id|uname|curl|wget|nc)\b|"
    r"cmd\.exe|/bin/(?:ba)?sh\b|\$\{jndi:|(?:\.\.[/\\]){2}|union\s+select|webshell|shell\.php|cmd\.jsp",
    re.IGNORECASE,
)
_INTERPRETER = r"""(?:^|[\\/\s"'(])(?:cmd|powershell|pwsh|mshta|rundll32|wscript|cscript|certutil)(?:\.exe)?(?=$|[\s/"'])"""
_STAGING_DIR = r"(?:[\\/](?:temp|public|appdata|programdata)[\\/]|%(?:temp|tmp|appdata|programdata)%)"
_ENCODED_ARGUMENT = r"""(?<!\S)-(?:enc(?:odedcommand)?|ec)\s+["']?[a-z0-9+/]{16}|frombase64string\s*\("""
_PAYLOAD_COMMAND_RE = re.compile(rf"{_INTERPRETER}|{_STAGING_DIR}|{_ENCODED_ARGUMENT}|[|<>]", re.I)
_REG_PERSISTENCE_RE = re.compile(
    r"/software/(?:wow6432node/)?microsoft/(?:windows/currentversion/run(?:once(?:ex)?|services(?:once)?)?(?:/|$)|"
    r"windows nt/currentversion/(?:image file execution options/[^/]+(?:/|$)|winlogon/(?:shell|userinit)$|windows/appinit_dlls$)|"
    r"active setup/installed components(?:/|$))|/system/(?:currentcontrolset|controlset\d{3})/services/[^/]+/imagepath$", re.I,
)
_REG_PAYLOAD_RE = re.compile(
    rf"{_INTERPRETER}|{_ENCODED_ARGUMENT}|"
    rf"""{_STAGING_DIR}[^"\r\n|<>]*?\.(?:exe|com|dll|scr|sys|msi)(?=$|[\s,"'])|"""
    r"""\.(?:ps1|vbs|vbe|js|jse|hta|cmd|bat|wsf)(?=$|[\s,"'])""", re.I,
)
_REG_WRITE_ACTIONS = frozenset({"ADD", "CREATE", "EDIT", "MODIFY", "RENAME", "SET", "SETVALUE", "SET_VALUE", "UPDATE", "WRITE"})
_WEBROOT_RE = re.compile(r"(?:^/var/www/|^/usr/share/nginx/html/|/inetpub/wwwroot/|/(?:tomcat[^/]*|catalina[^/]*)/webapps/|/(?:apache[^/]*|xampp)/htdocs/)")
_AUTOSTART_RE = re.compile(r"/start menu/programs/startup/|^/(?:etc/cron\.(?:d|daily|hourly|weekly|monthly)|var/spool/cron|(?:etc|usr/lib|lib)/systemd/(?:system|user))/|/\.config/systemd/user/")
_SCRIPT_EXTENSIONS = (".exe", ".com", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".sh", ".bash", ".py", ".pl")
_TASK_EXEC_RE = re.compile(r"<(?:\w+:)?(Command|Arguments)\b[^>]*>(.*?)</(?:\w+:)?\1\s*>", re.I | re.S)
_WEB_PARENT_RE = re.compile(r"(?:php-fpm(?:-?\d+(?:\.\d+)*)?|httpd|nginx|apache2|tomcat\d*|w3wp)(?:\.exe)?")
_RUNTIME_PARENT_RE = re.compile(r"(?:java|python(?:[23](?:\.\d+)?)?|node|dotnet)(?:\.exe)?")
_WEB_CHILDREN = frozenset({"cmd", "powershell", "pwsh", "sh", "bash", "dash", "zsh", "whoami", "id", "curl", "wget", "nc", "ncat", "netcat", "net"})
_BUILD_TOOL_RE = re.compile(r"""(?:^|[\s/'"\\])(?:go|npm|npx|pip[23]?|javac|maven|mvnw?|gradle[w]?)(?:\.exe|\.cmd)?(?=$|[\s'"])""", re.I)
_ADMIN_SHARE_EXEC_RE = re.compile(r"^(?://[^/]+/)?(?:admin|c|ipc)\$/.+\.(?:exe|dll|com|bat|cmd|ps1|vbs|msi|scr)$", re.I)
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
        "PERSIST_SUSPICIOUS_SERVICE",
        "PERSIST_REGISTRY_RUNKEY",
        "PERSIST_OR_WEBSHELL_DROP",
        "LATERAL_SMB_ADMIN_WRITE",
        "LATERAL_RPC_SERVICE_CONTROL",
        "CRED_ZEEK_RC4_TGS",
        "LATERAL_EXTERNAL_NTLM",
        "C2_SELF_SIGNED_NAME",
        "C2_HIGH_ENTROPY_DNS",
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
    # Keep the user profile and application directory. "Local/Programs" can contain many apps.
    image_dir = img.rpartition("/")[0]
    return dll.startswith(image_dir + "/")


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
        raw = base64.b64decode(padded, validate=True)
    except Exception:
        return ""
    for enc in (("utf-16-le", "utf-8") if b"\0" in raw else ("utf-8", "utf-16-le")):
        try:
            text = raw.decode(enc)
            if text and sum(c.isprintable() or c.isspace() for c in text) / len(text) > 0.8:
                return text
        except UnicodeDecodeError:
            continue
    return ""


def _has_vm_read(mask: object) -> bool:
    text = str(mask).strip().lower()
    try:
        access = int(text, 16 if text.startswith("0x") else 10)
    except ValueError:
        return False
    return 0 <= access <= 0xffffffff and bool(access & 0x0010)


def _high_entropy_label(name: str) -> bool:
    label = name.partition(".")[0].lower()
    if not re.fullmatch(r"[a-z0-9]{24,63}", label) or label.isalpha() or label.isdigit():
        return False
    size = len(label)
    return -sum((n / size) * math.log2(n / size) for n in Counter(label).values()) >= 3.5


_INFRA_KERBEROS_SPN_PREFIXES = (
    "host/",
    "cifs/",
    "ldap/",
    "dns/",
    "rpcss/",
    "wsman/",
    "gc/",
    "termsrv/",
    "restrictedkrbhost/",
    "krbtgt/",
)


def _is_kerberoastable_spn(svc: str) -> bool:
    low = svc.strip().lower()
    if not low or low.endswith("$") or low == "krbtgt":
        return False
    return not low.startswith(_INFRA_KERBEROS_SPN_PREFIXES)


def _zeek_protocol_hit(event: NormalizedEvent, managed_assets: Collection[str]) -> CandidateHit | None:
    src, data = event.source_type, event.extra
    action = event.action.lower()
    success = str(data.get("success", "")).lower()
    if success in {"false", "f", "0"}:
        return None
    if src == "zeek_kerberos":
        svc = str(data.get("service") or event.target_path).lower().partition("@")[0]
        if (action in {"tgs", "tgs_req", "tgs-req"} and _is_kerberoastable_spn(svc)
                and str(data.get("cipher", "")).lower() in
                {"rc4-hmac", "rc4-hmac-md5", "arcfour-hmac", "23", "0x17"}):
            return CandidateHit(event.physical_id, "universal_rules", "CRED_ZEEK_RC4_TGS", 0.65,
                                ("TA0006",), f"RC4 TGS for service {svc}")
    elif src == "zeek_ntlm":
        if (success in {"true", "t", "1"} and event.user and not event.user.endswith("$")
                and ip_class(event.src_ip, managed_assets) == "ext" and ip_class(event.dst_ip, managed_assets) == "int"):
            return CandidateHit(event.physical_id, "universal_rules", "LATERAL_EXTERNAL_NTLM", 0.60,
                                ("TA0008",), f"Successful external NTLM authentication to {event.dst_ip}")
    elif src == "zeek_dns":
        if (_high_entropy_label(event.domain) and (str(data.get("qtype_name", "")).upper() == "TXT"
                or str(data.get("rcode_name", "")).upper() == "NXDOMAIN")):
            return CandidateHit(event.physical_id, "universal_rules", "C2_HIGH_ENTROPY_DNS", 0.50,
                                ("TA0011",), f"Long high-entropy DNS label in TXT or NXDOMAIN: {event.domain}")
    elif event.src_ip and event.dst_ip and event.src_ip != event.dst_ip:
        if (src == "zeek_smb_files" and action.split("::")[-1] in {"write", "file_write", "create", "file_create"}
                and _ADMIN_SHARE_EXEC_RE.fullmatch(event.target_path.replace("\\", "/"))):
            return CandidateHit(event.physical_id, "universal_rules", "LATERAL_SMB_ADMIN_WRITE", 0.86,
                                ("TA0008",), f"Executable written to administrative share: {event.target_path}")
        if src == "zeek_dce_rpc":
            ep = str(data.get("endpoint", "")).lower().replace("\\", "/").rsplit("/", 1)[-1]
            op = str(data.get("operation") or action).lower()
            if ((ep == "svcctl" and re.fullmatch(r"r?(?:create|start|change)service(?:config)?[aw]?", op))
                    or (ep == "atsvc" and op == "netrjobadd")):
                return CandidateHit(event.physical_id, "universal_rules", "LATERAL_RPC_SERVICE_CONTROL", 0.86,
                                    ("TA0008",), f"Remote {ep} operation {op} on {event.dst_ip}")
    return None


def evaluate_universal_rules(event: NormalizedEvent, *, managed_assets: Collection[str] = ()) -> list[CandidateHit]:
    hits: list[CandidateHit] = []
    et = event.event_type
    src = event.source_type

    if et in {"Sysmon:10", "eCAR:PROCESS:OPEN"}:
        tgt_low = event.target_path.replace("\\", "/").rsplit("/", 1)[-1].lower()
        acc = next((event.extra[k] for k in ("GrantedAccess", "granted_access", "access_mask")
                    if event.extra.get(k) is not None), None)
        img_low = event.image_path.replace("/", "\\").lower()
        if (
            tgt_low == "lsass.exe" and _has_vm_read(acc)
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
                    "\\program files\\windows defender\\",
                    "\\program files\\windows defender advanced threat protection\\",
                    "\\program files\\crowdstrike\\",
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
        if enc in {"0x17", "23"} and _is_kerberoastable_spn(svc):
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
        actions = ([value for _, value in _TASK_EXEC_RE.findall(tcontent)]
                   if tcontent.lstrip().startswith("<") else [tcontent])
        if any(_PAYLOAD_COMMAND_RE.search(value) or "/users/" in value.replace("\\", "/") for value in actions):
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

    if et in {"WinSys:7045", "WinSec:4697"}:
        image = event.extra.get("ServiceFileName") or event.extra.get("ImagePath")
        if not image and event.target_path != event.extra.get("ServiceName"):
            image = event.target_path
        if any(_PAYLOAD_COMMAND_RE.search(text) for text in (str(image or ""), event.command_line)):
            hits.append(CandidateHit(event.physical_id, "universal_rules", "PERSIST_SUSPICIOUS_SERVICE", 0.88,
                                     ("TA0003",), f"Service installed with suspicious image or arguments: {image}"))
        return hits

    if et in {"Sysmon:12", "Sysmon:13", "Sysmon:14"} or et.startswith("eCAR:REGISTRY:"):
        if et.startswith("eCAR:") and et.rsplit(":", 1)[-1] not in _REG_WRITE_ACTIONS:
            return hits
        if str(event.extra.get("EventType", "")).lower().startswith("delete"):
            return hits
        key = event.target_path.replace("\\", "/")
        payload = event.extra.get("Details") or event.extra.get("value") or event.extra.get("registry_value")
        if event.extra.get("value") and event.extra.get("registry_value") and not _REG_PERSISTENCE_RE.search(key):
            key += "/" + str(event.extra["registry_value"])
        if payload and _REG_PERSISTENCE_RE.search(key) and _REG_PAYLOAD_RE.search(str(payload)):
            hits.append(CandidateHit(event.physical_id, "universal_rules", "PERSIST_REGISTRY_RUNKEY", 0.88,
                                     ("TA0003",), f"Suspicious payload written to persistence key {key}"))
        return hits

    if et in {"Sysmon:11", "eCAR:FILE:CREATE"}:
        path = event.target_path.replace("\\", "/").lower()
        web = path.endswith((".aspx", ".ashx", ".jsp", ".php", ".war")) and _WEBROOT_RE.search(path)
        if web or (_AUTOSTART_RE.search(path) and (
            path.endswith(_SCRIPT_EXTENSIONS) or ("/systemd/" in path and path.endswith((".service", ".timer")))
            or ("/startup/" in path and path.endswith(".lnk"))
        )):
            hits.append(CandidateHit(event.physical_id, "universal_rules", "PERSIST_OR_WEBSHELL_DROP", 0.86,
                                     ("TA0003",), f"Script or executable created in deployment path: {event.target_path}"))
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
        if _SUSPICIOUS_DLL_PATH_RE.search(event.target_path.replace("/", "\\")) and not _is_same_appdata_bundle(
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
        uri = event.url
        if "%" in uri or "+" in uri:
            uri = unquote_plus(uri)
            if "%" in uri:
                uri = unquote_plus(uri)
        if uri and _SUSPICIOUS_WEB_URI_RE.search(uri):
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
        elif subj and subj == iss:
            cn = re.search(r"(?:^|,)\s*CN=([^,]+)", subj, re.I)
            if cn and _high_entropy_label(cn[1]):
                hits.append(CandidateHit(event.physical_id, "universal_rules", "C2_SELF_SIGNED_NAME", 0.60,
                                         ("TA0011",), f"Self-signed certificate with high-entropy CN: {subj}"))
        return hits

    if src in {"zeek_kerberos", "zeek_ntlm", "zeek_dns", "zeek_smb_files", "zeek_dce_rpc"}:
        hit = _zeek_protocol_hit(event, managed_assets)
        return [hit] if hit else []

    if src == "zeek_conn":
        if ip_class(event.dst_ip, managed_assets) == "ext":
            orig_bytes = zeek_byte_count(event.extra.get("orig_bytes"))
            if orig_bytes >= EXFIL_UPLOAD_BYTES:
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
        if event.extra.get("auth_outcome") == "accepted" and ip_class(event.src_ip, managed_assets) == "ext":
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
        parent = event.parent_image.replace("\\", "/").rsplit("/", 1)[-1].lower()
        child = event.image_path or event.command_line.partition(" ")[0].strip("\"'")
        child = child.replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe")
        if (child in _WEB_CHILDREN and (_WEB_PARENT_RE.fullmatch(parent) or _RUNTIME_PARENT_RE.fullmatch(parent))
                and not _BUILD_TOOL_RE.search(event.command_line)):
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

    script_block = et == "WinPS:4104"
    cmd_text = (str(event.extra.get("ScriptBlockText") or "") if script_block else "") or event.command_line or event.summary
    if not cmd_text:
        return hits

    ps_exe = None if script_block else _PS_EXE_RE.search(cmd_text)
    if script_block or ps_exe:
        for m in _PS_ENCODED_RE.finditer(cmd_text, ps_exe.end() if ps_exe else 0):
            decoded = _decode_ps_base64(m["token"])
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
                break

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
        if matched or (script_block and rule.rule_id == "EXEC_PS_CRADLE" and _PS_SCRIPT_CRADLE_RE.search(cmd_text)):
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
