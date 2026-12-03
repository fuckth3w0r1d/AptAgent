from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote_plus

from submission_agent.schema import (
    CandidateHit,
    NormalizedEvent,
    decode_ps_encoded_command,
    ip_class,
)

_PS_SUSPICIOUS_DECODED_RE = re.compile(
    r"(?:downloadstring|downloadfile|invoke-expression|\biex\b|invoke-webrequest|\biwr\b|"
    r"net\.webclient|frombase64string|start-bitstransfer|amsi|mimikatz|sekurlsa|"
    r"tcpclient|system\.net\.sockets|virtualalloc|reflection\.assembly|https?://|"
    r"schtasks|certutil|rundll32|regsvr32|mshta|add-mppreference|set-mppreference|"
    r"new-object\s+net\.|hidden|bypass|whoami|nltest|dsquery|lsass|invoke-command)",
    re.IGNORECASE,
)
_PS4104_PATTERNS = tuple(
    re.compile(p, re.IGNORECASE | re.DOTALL)
    for p in (
        r"virtualalloc.*(?:marshal|memcpy|rtlmovememory|createthread|getdelegateforfunctionpointer|0x)",
        r"\[byte\[\]\].*(?:0x[0-9a-f]{2}\s*,\s*){6,}",
        r"frombase64string.*(?:invoke|assembly\]?::load|memorystream|iex\b|virtualalloc)",
        r"amsiutils|amsiinitfailed|amsiscanbuffer",
        r"(?:downloadstring|downloaddata|net\.webclient).*(?:invoke-expression|\biex\b|frombase64string)",
        r"(?:invoke-expression|\biex\b).*(?:downloadstring|downloaddata|net\.webclient|frombase64string)",
        r"\b(?:invoke-mimikatz|invoke-kerberoast|invoke-bloodhound|invoke-reflectivepeinjection|powerview|powersploit)\b",
    )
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
_JNA_TEMP_DLL_RE = re.compile(r"/appdata/local/temp/jna-\d+/jna\d+\.dll$", re.IGNORECASE)
_SUSPICIOUS_LINUX_EXEC_PATH_RE = re.compile(
    r"^(?:/dev/shm/|/tmp/|/var/tmp/)",
    re.IGNORECASE,
)
_IPV4_IN_TEXT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CURL_UPLOAD_RE = re.compile(
    r"\bcurl(?:\.exe)?\b.*(?:\s-T\s|\s--upload-file[\s=]|\s-F\s+\S+=@|\s--data-binary[\s=]@|\s-d\s+@|\s--data[\s=]@)",
    re.IGNORECASE,
)
_SCP_UPLOAD_RE = re.compile(
    r"\b(?:scp|rsync)\b.*(?:\.(?:tar|gz|tgz|zip|7z|rar|sql|bak|dump|db)\b|/etc/shadow|/tmp/|/dev/shm/|/var/tmp/).*\b(?:\d{1,3}\.){3}\d{1,3}:",
    re.IGNORECASE,
)
_RCLONE_EXFIL_RE = re.compile(r"\brclone(?:\.exe)?\b.*\b(?:copy|sync|move)\b", re.IGNORECASE)
_DCSYNC_GUIDS = (
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
    "89e95b76-444d-4c62-991a-0facbeda640c",
)
_PRIV_GROUP_TOKENS = (
    "domain admins",
    "enterprise admins",
    "administrators",
    "schema admins",
    "backup operators",
    "account operators",
    "remote desktop users",
)
_OFFICE_PARENTS = (
    "\\winword.exe",
    "\\excel.exe",
    "\\powerpnt.exe",
    "\\outlook.exe",
    "\\msaccess.exe",
    "\\mspub.exe",
)
_SCRIPT_CHILDREN = (
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "certutil.exe",
    "regsvr32.exe",
)
_BENIGN_DNS_SUFFIXES = (
    ".amazonaws.com",
    ".cloudfront.net",
    ".akamaiedge.net",
    ".akadns.net",
    ".akamai.net",
    ".azure.com",
    ".azureedge.net",
    ".microsoft.com",
    ".windowsupdate.com",
    ".googleapis.com",
    ".gstatic.com",
    ".digicert.com",
    ".apple.com",
    ".mozilla.com",
    ".in-addr.arpa",
    ".ip6.arpa",
)

_WEB_SCANNER_UA_RE = re.compile(
    r"(?:nikto/|sqlmap/|gobuster/|dirbuster|ffuf/|nuclei\b|wpscan|masscan/|nmap scripting engine|zgrab/|hydra\b)",
    re.IGNORECASE,
)
_SMTP_RISKY_EXTS = (
    ".hta",
    ".lnk",
    ".iso",
    ".img",
    ".vbs",
    ".js",
    ".jse",
    ".wsf",
    ".bat",
    ".cmd",
    ".ps1",
    ".exe",
    ".dll",
    ".scr",
    ".docm",
    ".xlsm",
    ".zip",
    ".rar",
    ".7z",
)
_MASQ_SENSITIVE_ORIG_NAMES = frozenset(
    {
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "rundll32.exe",
        "mshta.exe",
        "certutil.exe",
        "regsvr32.exe",
        "wmic.exe",
        "schtasks.exe",
        "net.exe",
        "net1.exe",
        "whoami.exe",
        "vssadmin.exe",
        "wevtutil.exe",
        "psexec.exe",
        "procdump.exe",
        "rubeus.exe",
        "mimikatz.exe",
    }
)
_MASQ_BENIGN_ALIASES = frozenset({("net.exe", "net1.exe"), ("net1.exe", "net.exe")})

BG_SUPPRESSIBLE_RULES = frozenset(
    {
        "CRED_ASREP_ROAST_4768",
        "CRED_KERBEROAST_RC4",
        "CRED_SHADOW_ACCESS",
        "CRED_AUTH_BRUTEFORCE",
        "EVASION_USER_PATH_DLL_LOAD",
        "EVASION_SYSTEM_BIN_WRITE",
        "EXFIL_LARGE_EXT_UPLOAD",
        "IMPAIR_AUDIT_POLICY_4719",
        "INIT_EXT_SSH_LOGIN",
        "INIT_EXT_WIN_LOGON",
        "INIT_SUSPICIOUS_EXT_SMTP",
        "DISCOVERY_RECON_TOOLS",
        "LATERAL_WINRM_SESSION",
        "LATERAL_WMI_WINRM_CHILD",
        "PERSIST_AD_PRIV_GROUP",
        "PERSIST_NEW_USER_4720",
        "PERSIST_REGISTRY_RUN",
        "PERSIST_RARE_SCHTASK_4698",
        "PERSIST_RARE_WIN_SERVICE",
        "COLLECT_ARCHIVE_SENSITIVE",
        "C2_DNS_TUNNEL_SUSPICIOUS",
        "C2_BITS_EXTERNAL_TRANSFER",
        "C2_SUSPICIOUS_PORT",
        "RECON_WEB_SCAN_BURST",
        "RECON_NET_SCAN_BURST",
    }
)
_KERB_INFRA_SPN_PREFIXES = (
    "host/",
    "ldap/",
    "cifs/",
    "dns/",
    "gc/",
    "time/",
    "wsman/",
    "restrictedkrbhost/",
)
_SYS_BIN_OS_WRITERS = frozenset(
    {
        "system",
        "trustedinstaller.exe",
        "tiworker.exe",
        "msiexec.exe",
        "dismhost.exe",
        "setup.exe",
        "svchost.exe",
        "wuauclt.exe",
        "usoclient.exe",
        "msmpeng.exe",
        "mpcmdrun.exe",
        "ngentask.exe",
        "mscorsvw.exe",
        "services.exe",
    }
)
_WEBROOT_PATH_MARKERS = ("/wwwroot/", "/htdocs/", "/var/www/", "/webapps/", "/inetpub/")
_WEBSHELL_SCRIPT_EXTS = (".aspx", ".ashx", ".jsp", ".jspx", ".php", ".war", ".asp")
_BENIGN_SYS_WRITE_PREFIXES = (
    "c:/windows/temp/",
    "c:/windows/winsxs/",
    "c:/windows/softwaredistribution/",
    "c:/windows/servicing/",
    "c:/windows/assembly/",
    "c:/windows/prefetch/",
    "c:/windows/installer/",
    "c:/windows/cbstemp/",
    "c:/windows/servic~1/",
)
_BENIGN_WIN_TASK_PREFIXES = (
    "\\microsoft\\windows\\",
    "c:\\windows\\system32\\",
    "c:\\windows\\servicing\\",
    "c:\\program files\\windows defender\\",
)
_BENIGN_WIN_SVC_PATHS = (
    "\\windows\\system32\\drivers\\",
    "\\windows\\system32\\svchost.exe",
    "c:\\windows\\servicing\\",
    "c:\\program files\\windows defender\\",
)
_SUSPICIOUS_C2_PORTS = frozenset({"4444", "4445", "6666", "1337", "31337"})
_SENSITIVE_EXFIL_FILE_RE = re.compile(
    r"(?:exfil|dump|loot|shadow|ntds|\bsam\b|\.(?:zip|rar|tgz|tar\.gz|7z|dmp)\b)",
    re.IGNORECASE,
)
_UAC_BYPASS_REG_RE = re.compile(
    r"(?:\\ms-settings\\shell\\open\\command|\\mscfile\\shell\\open\\command|\\appx82a6gwre4fdg3bt635tn5ctqjf8msdd2\\shell\\open\\command)",
    re.IGNORECASE,
)
_UAC_BYPASS_BINS = frozenset({"fodhelper.exe", "sdclt.exe", "computerdefaults.exe", "eventvwr.exe"})
_STANDARD_LINUX_SERVICES = frozenset(
    {
        "ssh",
        "sshd",
        "nginx",
        "apache2",
        "httpd",
        "mysql",
        "mariadb",
        "postgresql",
        "docker",
        "containerd",
        "cron",
        "crond",
        "rsyslog",
        "auditd",
        "ufw",
        "firewalld",
        "snapd",
        "networking",
        "networkmanager",
    }
)


def is_kerberoast_candidate_spn(svc: str, user: str = "") -> bool:
    s = (svc or "").strip().lower()
    if not s or s.endswith("$") or s == "krbtgt" or s.startswith("krbtgt/"):
        return False
    if any(s.startswith(pfx) for pfx in _KERB_INFRA_SPN_PREFIXES):
        return False
    u = (user or "").strip().lower()
    return not u.endswith("$")


def _parse_access_mask(raw: str) -> int | None:
    text = (raw or "").strip().lower()
    if not text:
        return None
    try:
        return int(text, 16) if text.startswith("0x") else int(text, 0)
    except ValueError:
        return None


def _decode_url_twice(raw_url: str) -> str:
    cur = raw_url
    for _ in range(2):
        nxt = unquote_plus(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur
_SHADOW_AUTH_DAEMONS = frozenset(
    {
        "sshd",
        "login",
        "sudo",
        "su",
        "passwd",
        "chpasswd",
        "unix_chkpwd",
        "systemd",
        "cron",
        "crond",
        "polkitd",
        "useradd",
        "usermod",
        "gdm",
        "lightdm",
    }
)
_REG_RUN_KEY_RE = re.compile(
    r"(?:\\currentversion\\run(?:once)?(?:\\|$)|\\image file execution options\\[^\\]+\\debugger$)",
    re.IGNORECASE,
)
_REG_SUSPICIOUS_VAL_TOKENS = (
    "\\temp\\",
    "\\appdata\\",
    "\\programdata\\",
    "\\public\\",
    "\\users\\",
    "\\downloads\\",
    "powershell",
    "cmd.exe",
    "mshta",
    "wscript",
    "cscript",
    "rundll32",
    "regsvr32",
    "certutil",
    "http://",
    "https://",
)
_REG_OS_WRITERS = frozenset({"svchost.exe", "services.exe", "trustedinstaller.exe", "msiexec.exe", "tiworker.exe"})
_PRIV_LINUX_USERS = frozenset({"", "root", "0", "shadow"})


def _safe_int(value: object, default: int = 0) -> int:
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    text = str(value).strip()
    if not text or text == "-":
        return default
    try:
        return int(text)
    except ValueError:
        try:
            return int(float(text))
        except ValueError:
            return default


def _is_same_appdata_bundle(image_path: str, dll_path: str) -> bool:
    if not image_path or not dll_path:
        return False
    img = image_path.replace("\\", "/").lower()
    dll = dll_path.replace("\\", "/").lower()
    if any(tok in dll for tok in ("/temp/", "/tmp/", "/downloads/", "/public/")):
        return False
    if "/appdata/" not in dll:
        return False
    dll_parts = [p for p in dll.split("/appdata/", 1)[1].split("/") if p]
    if len(dll_parts) < 3:
        return False
    if "/appdata/" in img:
        img_parts = [p for p in img.split("/appdata/", 1)[1].split("/") if p]
        return len(img_parts) >= 3 and img_parts[:2] == dll_parts[:2]
    for pfx in ("/program files/", "/program files (x86)/"):
        if pfx in img:
            pf_parts = [p for p in img.split(pfx, 1)[1].split("/") if p]
            if pf_parts and pf_parts[0] == dll_parts[1]:
                return True
    return False


def _has_external_ip(text: str) -> bool:
    return any(ip_class(m.group(0)) == "ext" for m in _IPV4_IN_TEXT_RE.finditer(text))


def _has_external_url_or_ip(text: str) -> bool:
    if _has_external_ip(text):
        return True
    for m in re.finditer(r"https?://([a-z0-9.-]+)", text, re.IGNORECASE):
        host = m.group(1).lower().rstrip(".")
        if not host or host == "localhost" or host.endswith(".local"):
            continue
        if _IPV4_IN_TEXT_RE.fullmatch(host):
            if ip_class(host) == "ext":
                return True
            continue
        if "." in host:
            return True
    return False


def _is_suspicious_dns_tunnel(domain: str) -> bool:
    d = (domain or "").strip().lower().rstrip(".")
    if not d or d.endswith((".local", ".internal", ".lan")):
        return False
    if any(d.endswith(sfx) for sfx in _BENIGN_DNS_SUFFIXES):
        return False
    labels = d.split(".")
    if len(labels) < 3:
        return False
    longest = max(labels[:-2], key=len)
    if len(longest) < 38:
        return False
    uniq = len(set(longest))
    has_digit = any(ch.isdigit() for ch in longest)
    has_alpha = any(ch.isalpha() for ch in longest)
    return uniq >= 14 and has_digit and has_alpha


@dataclass(frozen=True, slots=True)
class UniversalRule:
    rule_id: str
    reason: str
    score: float
    tactics: tuple[str, ...]
    patterns: tuple[re.Pattern[str], ...]
    exclude_patterns: tuple[re.Pattern[str], ...] = ()


def _rx(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, re.IGNORECASE) for p in patterns)


UNIVERSAL_RULES: tuple[UniversalRule, ...] = (
    UniversalRule(
        rule_id="EXEC_PS_CRADLE",
        reason="PowerShell download cradle or reflective execution",
        score=0.92,
        tactics=("TA0002", "TA0005"),
        patterns=_rx(
            r"(?:powershell|pwsh)(?:\.exe)?\b.*(?:frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b\s*\()",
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
            r"\brundll32(?:\.exe)?\b.*(?:javascript:|comsvcs\.dll|url\.dll|advpack\.dll|davclnt\.dll\s*,\s*davsetcookie|\\temp\\|\\public\\|\\appdata\\)",
            r"\bwmic(?:\.exe)?\b.*(?:process\s+call\s+create|/format:\s*[\"']?https?://)",
            r"\binstallutil(?:\.exe)?\b.*(?:/u\b|/logfile=)",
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
        reason="Credential dumping tooling, LSASS dump, or SAM/NTDS/key extraction",
        score=0.95,
        tactics=("TA0006",),
        patterns=_rx(
            r"\bmimikatz\b|\bsekurlsa\b|\bkerberos::|\brubeus\b|\bsecretsdump\b",
            r"comsvcs\.dll.*minidump|procdump.*lsass",
            r"\breg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)\b",
            r"\bntdsutil\b.*(?:ifm|activate\s+instance\s+ntds|ac\s+i\s+ntds)",
            r"\besentutl(?:\.exe)?\b.*(?:/vss\b|/y\b.*(?:sam|ntds\.dit|system|security))",
            r"\bvssadmin(?:\.exe)?\s+create\s+shadow\b",
            r"(?:cat|cp|scp|tar|base64|curl)\b.*(?:\.ssh/id_rsa|\.aws/credentials|\.kube/config)\b",
        ),
    ),
    UniversalRule(
        rule_id="CRED_SHADOW_ACCESS",
        reason="Linux /etc/shadow credential file access",
        score=0.86,
        tactics=("TA0006",),
        patterns=_rx(
            r"(?<![A-Za-z0-9_])/etc/shadow\b.*(?:cat|grep|awk|sed|head|tail|cp|scp|curl|nc|base64|tar|gzip)|(?:cat|grep|awk|sed|head|tail|cp|scp|tar|base64)\b.*(?<![A-Za-z0-9_])/etc/shadow\b",
        ),
    ),
    UniversalRule(
        rule_id="IMPAIR_DEFENSES_OR_LOGGING",
        reason="Active disabling or clearing of security controls, firewall, or audit logs",
        score=0.93,
        tactics=("TA0112",),
        patterns=_rx(
            r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log|sl|set-log)\b",
            r"set-mppreference\b.*-disable(?:realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning)",
            r"\bauditpol(?:\.exe)?\s+(?:/clear\b|/remove\b|/set\b.*:(?:disable|none)\b)",
            r"\bsystemctl\s+(?:stop|disable|mask)\s+(?:rsyslogd?|auditd|ufw|firewalld|falcon-sensor|defender)\b",
            r"\b(?:iptables\s+-f|ufw\s+disable|setenforce\s+0)\b",
        ),
    ),
    UniversalRule(
        rule_id="STEALTH_ARTIFACT_WIPE",
        reason="Shell history, artifact wiping, hidden file attribute, or direct ELF linker execution",
        score=0.88,
        tactics=("TA0005",),
        patterns=_rx(
            r"\b(?:shred|rm\s+-rf?)\b.*(?:\.bash_history|/var/log/(?:auth|secure|syslog|messages))",
            r"\bhistory\s+-c\b|unset\s+histfile",
            r"\bsdelete(?:64)?(?:\.exe)?\b",
            r"\battrib(?:\.exe)?\b.*\s\+h\b",
            r"/lib(?:64)?/ld-linux[^\s]*\.so\.\d+\s+/",
        ),
    ),
    UniversalRule(
        rule_id="PERSIST_MECHANISM",
        reason="Scheduled task, registry run key, service, cron, systemd, or SSH key persistence",
        score=0.86,
        tactics=("TA0003",),
        patterns=_rx(
            r"\bschtasks(?:\.exe)?\s+/create\b.*(?:/tr\s+.*(?:powershell|cmd|wscript|cscript|mshta|rundll32|\\temp\\|\\public\\|\\appdata\\|\\programdata\\))",
            r"\breg(?:\.exe)?\s+add\b.*\\currentversion\\run(?:once)?\b",
            r"\bsc(?:\.exe)?\s+(?:create|config)\b.*binpath=",
            r">>\s*~?/?(?:\.ssh/authorized_keys|/root/\.ssh/authorized_keys)",
            r"\bcrontab\b.*(?:/dev/shm/|/tmp/|/var/tmp/|curl\b|wget\b|base64\b)",
            r"/etc/ld\.so\.preload",
            r"(?:vim|vi|nano|tee|cp|mv|>)\s+[^\n]*/etc/systemd/system/[^\s]+\.service\b",
            r"(?:tee|>>)\s+/etc/(?:crontab|cron\.d/\S+)\b",
        ),
    ),
    UniversalRule(
        rule_id="PRIV_LINUX_ESCALATION",
        reason="Linux SUID bit, sudoers tampering, or privileged group addition",
        score=0.88,
        tactics=("TA0004", "TA0003"),
        patterns=_rx(
            r"\bchmod\s+(?:u\+s|\+s|47[57][57])\b",
            r"(?:>>|tee)\s+/etc/sudoers(?:\.d/\S+)?\b",
            r"\busermod\b.*-a?G\s*(?:sudo|wheel|root)\b",
        ),
    ),
    UniversalRule(
        rule_id="LATERAL_REMOTE_EXEC",
        reason="Remote execution tool or administrative share lateral movement",
        score=0.90,
        tactics=("TA0008", "TA0002"),
        patterns=_rx(
            r"\b(?:psexec(?:64)?|paexec|wmiexec|smbexec|atexec|evil-winrm)(?:\.exe|\.py)?\b",
            r"\bnet(?:\.exe)?\s+use\s+\\\\[^\\\s]+\\(?:admin\$|c\$|ipc\$)(?=$|\s|\\)",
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
        reason="Reverse shell, script pipe execution, SSH tunnel, or temp stager",
        score=0.92,
        tactics=("TA0011", "TA0002"),
        patterns=_rx(
            r"/dev/tcp/\d{1,3}(?:\.\d{1,3}){3}/\d+",
            r"\b(?:nc|ncat|netcat)\b.*(?:\s-e\s|\s-c\s|/bin/(?:ba)?sh)",
            r"\bpython[23]?\s+-c\b.*(?:socket\.socket|pty\.spawn|subprocess)",
            r"\b(?:curl|wget)\b.*\|\s*(?:ba)?sh\b",
            r"\b(?:curl|wget)\b.*(?:-o|-O)\s*(?:/dev/shm/|/tmp/|/var/tmp/)",
            r"\b(?:ssh|plink(?:\.exe)?)\b.*(?:\s-R\s+|\s-D\s+\d+)",
            r"invoke-webrequest\b.*https?://.*-outfile\s+[^\s]*\.(?:exe|dll|ps1|vbs|bat|scr)\b",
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
        rule_id="COLLECT_ARCHIVE_SENSITIVE",
        reason="Archiving sensitive directories, password-protected RAR, or local exfil staging",
        score=0.82,
        tactics=("TA0009",),
        patterns=_rx(
            r"\b(?:tar|zip|7z|rar)\b.*(?:/tmp/|/dev/shm/|/var/tmp/|\\temp\\|\\public\\).*(?:/etc/|/home/|/var/www/|shadow|finance|secret|backup|\.sql\b|users\\)",
            r"\brar(?:\.exe)?\s+a\b.*-hp\S+",
            r">>\s*[\"']?[^\s\"']*(?:exfil|loot|recon|dump)\.txt",
            r"\bcompress-archive\b.*(?:\\temp\\|\\public\\|\\appdata\\)",
            r"\bmakecab(?:\.exe)?\b.*(?:\\temp\\|\\public\\|\\programdata\\)",
            r"\b(?:mysqldump|pg_dump)(?:\.exe)?\b.*(?:\\temp\\|\\public\\|/tmp/|/dev/shm/)",
        ),
    ),
    UniversalRule(
        rule_id="IMPACT_RECOVERY_INHIBIT",
        reason="Shadow copy deletion, recovery inhibition, or ransomware file encryption",
        score=0.94,
        tactics=("TA0040",),
        patterns=_rx(
            r"\bvssadmin(?:\.exe)?\s+delete\s+shadows\b",
            r"\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup)\b",
            r"\bbcdedit(?:\.exe)?\s+/set\b.*recoveryenabled\s+no\b",
            r"\bencrypt\s+/(?:media|data|home|var|srv|mnt|opt)/",
            r"\b(?:openssl\s+enc\b|gpg\s+-[a-z]*c\b).*\b(?:rm\s+-[rf]+|shred\b)",
            r"\b(?:donotcry|lockbit|blackcat|ryuk|conti)\b",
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
        "auditd:SYSCALL",
        "auditd:EXECVE",
        "auditd:PROCTITLE",
        "auditd:USER_CMD",
    }
)


def evaluate_universal_rules(event: NormalizedEvent) -> list[CandidateHit]:
    hits: list[CandidateHit] = []
    et = event.event_type
    src = event.source_type

    if et in {"Sysmon:10", "eCAR:PROCESS:OPEN"}:
        tgt_low = event.target_path.lower()
        acc = str(event.extra.get("GrantedAccess") or event.extra.get("granted_access") or event.extra.get("access_mask") or "").lower()
        mask = _parse_access_mask(acc)
        img_low = event.image_path.lower()
        if (
            tgt_low.endswith("lsass.exe")
            and mask is not None
            and (mask & 0x0010) != 0
            and not any(
                safe in img_low
                for safe in (
                    "\\windows\\system32\\svchost.exe",
                    "\\windows\\system32\\csrss.exe",
                    "\\windows\\system32\\wininit.exe",
                    "\\windows\\system32\\services.exe",
                    "\\windows\\system32\\lsass.exe",
                    "\\windows\\system32\\taskmgr.exe",
                    "\\windows\\system32\\werfault.exe",
                    "\\windows\\system32\\lsm.exe",
                    "\\windows\\system32\\wbem\\wmiprvse.exe",
                    "\\windows\\sysmon.exe",
                    "\\windows\\sysmon64.exe",
                    "\\programdata\\microsoft\\windows defender\\",
                    "\\program files\\windows defender\\",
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
                "\\windows\\system32\\dwm.exe",
                "microsoftedgeupdate.exe",
                "googleupdate.exe",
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

    if et in {"Sysmon:19", "Sysmon:20", "Sysmon:21", "WinWMI:5861"}:
        hits.append(
            CandidateHit(
                physical_id=event.physical_id,
                detector="universal_rules",
                rule_id="PERSIST_WMI_SUBSCRIPTION",
                score=0.89,
                tactics=("TA0003",),
                reason=f"WMI permanent event subscription activity ({et})",
            )
        )
        return hits

    if et in {"WinApp:1040", "WinApp:1042"}:
        msi_text = f"{event.url} {event.target_path} {event.command_line}"
        if _has_external_url_or_ip(msi_text):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="INIT_REMOTE_MSI_INSTALL",
                    score=0.91 if _has_external_ip(msi_text) else 0.88,
                    tactics=("TA0001", "TA0002"),
                    reason=f"Remote MSI package installation via MsiInstaller: {msi_text[:120]}",
                )
            )
        return hits

    if et == "WinBits:59":
        bits_text = f"{event.url} {event.target_path} {event.command_line}"
        if _has_external_url_or_ip(bits_text):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="C2_BITS_EXTERNAL_TRANSFER",
                    score=0.82,
                    tactics=("TA0011",),
                    reason=f"External BITS transfer job: {bits_text[:120]}",
                )
            )
        return hits

    if et == "WinSec:5145":
        tgt_low = (event.target_path or "").lower()
        if any(sh in tgt_low for sh in ("\\admin$", "\\c$")) and any(
            tgt_low.endswith(ext) for ext in (".exe", ".dll", ".ps1", ".bat", ".vbs", ".msi")
        ):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="LATERAL_SMB_ADMIN_SHARE",
                    score=0.88,
                    tactics=("TA0008",),
                    reason=f"Executable/script accessed over administrative SMB share (5145): {event.target_path[:120]}",
                )
            )
        return hits

    if et == "WinSec:4768":
        enc = str(event.extra.get("TicketEncryptionType", "")).lower()
        pre = str(event.extra.get("PreAuthType", "")).strip()
        status = str(event.extra.get("Status", "")).strip().lower()
        u_low = event.user.strip().lower()
        if pre == "0" and enc in {"0x17", "23"} and status in {"", "0x0"} and u_low and not u_low.endswith("$"):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="CRED_ASREP_ROAST_4768",
                    score=0.82,
                    tactics=("TA0006",),
                    reason=f"Kerberos AS-REP request without pre-authentication (RC4) for {event.user}",
                )
            )
        return hits

    if et == "WinSec:4769":
        enc = str(event.extra.get("TicketEncryptionType", "")).lower()
        svc = str(event.target_path or event.extra.get("ServiceName", "")).lower()
        if enc in {"0x17", "23"} and is_kerberoast_candidate_spn(svc, event.user):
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
        task_name_low = (event.target_path or "").lower()
        if any(
            tok in tcontent
            for tok in (
                "\\temp\\",
                "\\appdata\\",
                "\\programdata\\",
                "\\public\\",
                "\\users\\",
                "/tmp/",
                "powershell",
                "pwsh",
                "mshta",
                "wscript",
                "cscript",
                "rundll32",
                "regsvr32",
                "certutil",
                "bitsadmin",
                "wmic",
                "cmd.exe",
                "curl",
                "python",
                "-enc",
                "frombase64string",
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
        elif (tcontent or task_name_low) and not any(
            pfx in tcontent or pfx in task_name_low for pfx in _BENIGN_WIN_TASK_PREFIXES
        ):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="PERSIST_RARE_SCHTASK_4698",
                    score=0.78,
                    tactics=("TA0003",),
                    reason=f"Scheduled task registered outside standard Windows paths: {event.target_path}",
                )
            )
        return hits

    if et in {"WinSys:7045", "WinSec:4697"}:
        svc_bin = f"{event.target_path} {event.extra.get('ServiceFileName', '')} {event.extra.get('ImagePath', '')}".lower().strip()
        if "psexesvc" in svc_bin:
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="LATERAL_REMOTE_EXEC",
                    score=0.92,
                    tactics=("TA0008", "TA0002"),
                    reason=f"PsExec remote service installed: {event.target_path[:120]}",
                )
            )
            return hits
        if any(
            tok in svc_bin
            for tok in (
                "cmd.exe",
                "powershell",
                "pwsh",
                "mshta",
                "rundll32",
                "regsvr32",
                "certutil",
                "bitsadmin",
                "wmic",
                "cscript",
                "wscript",
                "curl",
                "python",
                "\\temp\\",
                "\\appdata\\",
                "\\programdata\\",
                "\\public\\",
                "\\users\\",
                "/tmp/",
                "-enc",
                "frombase64string",
                "%comspec%",
            )
        ):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="PERSIST_WIN_SERVICE_CREATE",
                    score=0.90,
                    tactics=("TA0003", "TA0002"),
                    reason=f"Suspicious Windows service installed: {event.target_path[:120]}",
                )
            )
        elif svc_bin and not any(pfx in svc_bin for pfx in _BENIGN_WIN_SVC_PATHS):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="PERSIST_RARE_WIN_SERVICE",
                    score=0.80,
                    tactics=("TA0003",),
                    reason=f"Windows service installed outside standard system paths: {event.target_path[:120]}",
                )
            )
        return hits

    if et == "WinSec:4662":
        props = str(event.extra.get("Properties", "")).lower()
        u_low = event.user.strip().lower()
        u_short = u_low.rsplit("\\", 1)[-1]
        if (
            any(guid in props for guid in _DCSYNC_GUIDS)
            and u_short
            and not u_short.endswith("$")
            and u_short not in {"system", "-"}
        ):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="CRED_DCSYNC_REPLICATION",
                    score=0.94,
                    tactics=("TA0006",),
                    reason="Active Directory replication rights access (DCSync GUID)",
                )
            )
        return hits

    if et == "WinSec:4624":
        lt = str(event.extra.get("LogonType", "")).strip()
        lproc = str(event.extra.get("LogonProcessName", "")).lower()
        if lt == "9" and "seclogo" in lproc:
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="CRED_PTH_SECLOGO",
                    score=0.88,
                    tactics=("TA0006", "TA0008"),
                    reason="Logon Type 9 with seclogo (NewCredentials / Pass-the-Hash indicator)",
                )
            )
        if lt in {"10", "3"} and ip_class(event.src_ip) == "ext":
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="INIT_EXT_WIN_LOGON",
                    score=0.82,
                    tactics=("TA0001",),
                    reason=f"External Windows logon (LogonType={lt}) from {event.src_ip} for {event.user}",
                )
            )
        return hits

    if et in {"WinSec:4728", "WinSec:4732", "WinSec:4756"}:
        grp_text = f"{event.target_path} {event.user} {event.summary}".lower()
        if any(tok in grp_text for tok in _PRIV_GROUP_TOKENS):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="PERSIST_AD_PRIV_GROUP",
                    score=0.84,
                    tactics=("TA0003", "TA0004"),
                    reason=f"Privileged security group membership modification ({et})",
                )
            )
        return hits

    if et == "WinSec:4720":
        hits.append(
            CandidateHit(
                physical_id=event.physical_id,
                detector="universal_rules",
                rule_id="PERSIST_NEW_USER_4720",
                score=0.82,
                tactics=("TA0003",),
                reason=f"New Windows user account created: {event.user or event.target_path}",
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

    if et == "WinSec:4719":
        hits.append(
            CandidateHit(
                physical_id=event.physical_id,
                detector="universal_rules",
                rule_id="IMPAIR_AUDIT_POLICY_4719",
                score=0.85,
                tactics=("TA0112",),
                reason="System audit policy modified (Event 4719)",
            )
        )
        return hits

    if et in {"Sysmon:12", "Sysmon:13"} or (
        et.startswith("eCAR:REGISTRY:") and event.action.upper() in {"ADD", "EDIT", "SET", "MODIFY", "CREATE"}
    ):
        tgt_win = event.target_path.replace("/", "\\")
        tgt_low = tgt_win.lower()
        details = str(
            event.extra.get("Details")
            or event.extra.get("registry_value")
            or event.extra.get("value")
            or ""
        ).lower()
        if tgt_win and _UAC_BYPASS_REG_RE.search(tgt_win):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="PRIVESC_UAC_BYPASS",
                    score=0.93,
                    tactics=("TA0004",),
                    reason=f"UAC bypass registry hijack: {event.target_path[:120]}",
                )
            )
            return hits
        if tgt_win and "\\services\\eventlog\\start" in tgt_low and ("0x00000004" in details or details.strip() == "4"):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="IMPAIR_REGISTRY_SECURITY",
                    score=0.93,
                    tactics=("TA0112",),
                    reason=f"Windows EventLog service startup disabled via registry: {event.target_path[:120]}",
                )
            )
            return hits
        if et != "Sysmon:12" and tgt_win and _REG_RUN_KEY_RE.search(tgt_win):
            img_base = event.image_path.replace("\\", "/").rsplit("/", 1)[-1].lower()
            is_ifeo = "\\image file execution options\\" in tgt_low
            is_benign_os_val = bool(
                details
                and (
                    details.startswith(("c:\\windows\\system32\\", "\"c:\\windows\\system32\\", "c:\\program files\\windows defender\\"))
                    or (img_base in _REG_OS_WRITERS and not any(tok in details for tok in _REG_SUSPICIOUS_VAL_TOKENS))
                )
            )
            if is_ifeo or not is_benign_os_val:
                is_susp_val = is_ifeo or any(tok in details for tok in _REG_SUSPICIOUS_VAL_TOKENS)
                hits.append(
                    CandidateHit(
                        physical_id=event.physical_id,
                        detector="universal_rules",
                        rule_id="PERSIST_REGISTRY_RUN",
                        score=0.87 if is_susp_val else 0.83,
                        tactics=("TA0003",),
                        reason=f"Registry autorun/IFEO persistence modification: {event.target_path[:120]}",
                    )
                )
        return hits

    if et in {"Sysmon:11", "eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "eCAR:FILE:MODIFY"}:
        tgt_norm = event.target_path.replace("\\", "/").lower()
        if tgt_norm:
            if (
                ("/start menu/programs/startup/" in tgt_norm and not tgt_norm.endswith("/desktop.ini"))
                or (tgt_norm.startswith("/etc/systemd/system/") and tgt_norm.endswith((".service", ".timer")))
                or tgt_norm.endswith("/.ssh/authorized_keys")
                or tgt_norm.startswith("/etc/cron.d/")
                or tgt_norm.startswith("/var/spool/cron/")
            ):
                hits.append(
                    CandidateHit(
                        physical_id=event.physical_id,
                        detector="universal_rules",
                        rule_id="PERSIST_FILE_WRITE",
                        score=0.88,
                        tactics=("TA0003",),
                        reason=f"Persistence file written: {event.target_path[:120]}",
                    )
                )
            if any(m in tgt_norm for m in _WEBROOT_PATH_MARKERS) and tgt_norm.endswith(_WEBSHELL_SCRIPT_EXTS):
                hits.append(
                    CandidateHit(
                        physical_id=event.physical_id,
                        detector="universal_rules",
                        rule_id="PERSIST_WEBSHELL_DROP",
                        score=0.90,
                        tactics=("TA0003", "TA0001"),
                        reason=f"Web script dropped into web root: {event.target_path[:120]}",
                    )
                )
            img_norm = event.image_path.replace("\\", "/").lower()
            img_base = img_norm.rsplit("/", 1)[-1]
            is_pf_app_sys_dll_write = (
                et in {"eCAR:FILE:WRITE", "eCAR:FILE:MODIFY"}
                and img_norm.startswith(("c:/program files/", "c:/program files (x86)/"))
                and tgt_norm.startswith(("c:/windows/system32/", "c:/windows/syswow64/"))
            )
            if (
                tgt_norm.startswith("c:/windows/")
                and not tgt_norm.startswith(_BENIGN_SYS_WRITE_PREFIXES)
                and tgt_norm.endswith((".dll", ".exe"))
                and img_base not in _SYS_BIN_OS_WRITERS
                and not is_pf_app_sys_dll_write
            ):
                hits.append(
                    CandidateHit(
                        physical_id=event.physical_id,
                        detector="universal_rules",
                        rule_id="EVASION_SYSTEM_BIN_WRITE",
                        score=0.85,
                        tactics=("TA0005",),
                        reason=f"Executable/DLL written into Windows system directory: {event.target_path[:120]}",
                    )
                )
        return hits

    if et in {"eCAR:FILE:READ", "eCAR:FILE:OPEN"}:
        tgt_norm = event.target_path.replace("\\", "/").strip().lower()
        img_base = event.image_path.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if tgt_norm == "/etc/shadow" and img_base not in _SHADOW_AUTH_DAEMONS:
            u_low = event.user.strip().lower()
            is_priv = u_low in _PRIV_LINUX_USERS
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="CRED_SHADOW_ACCESS",
                    score=0.88 if is_priv else 0.80,
                    tactics=("TA0006",),
                    reason=f"Non-auth process read /etc/shadow: {event.image_path}",
                )
            )
        return hits

    if et in {"eCAR:MODULE:LOAD", "Sysmon:7"}:
        tgt_low = event.target_path.replace("/", "\\").lower()
        tgt_slash = event.target_path.replace("\\", "/").lower()
        img_slash = event.image_path.replace("\\", "/").lower()
        is_pf_jna = img_slash.startswith(("c:/program files/", "c:/program files (x86)/")) and bool(
            _JNA_TEMP_DLL_RE.search(tgt_slash)
        )
        if (
            _SUSPICIOUS_DLL_PATH_RE.search(event.target_path)
            and "\\programdata\\microsoft\\windows defender\\" not in tgt_low
            and not is_pf_jna
            and not _is_same_appdata_bundle(
                event.image_path,
                event.target_path,
            )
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
        if event.url:
            decoded_url = _decode_url_twice(event.url)
            if _SUSPICIOUS_WEB_URI_RE.search(decoded_url):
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
        ua_text = str(event.extra.get("user_agent") or "")
        if ua_text and _WEB_SCANNER_UA_RE.search(ua_text) and ip_class(event.src_ip) != "local":
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="RECON_WEB_SCANNER",
                    score=0.86,
                    tactics=("TA0043",),
                    reason=f"Automated web/vulnerability scanner user-agent: {ua_text[:100]}",
                )
            )
        return hits

    if src == "zeek_files":
        fsrc = str(event.extra.get("source") or "").strip().lower()
        fn_low = (event.target_path or "").strip().lower()
        if fsrc == "smtp" and ip_class(event.src_ip) == "ext" and any(fn_low.endswith(ext) for ext in _SMTP_RISKY_EXTS):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="INIT_SUSPICIOUS_EXT_SMTP",
                    score=0.82,
                    tactics=("TA0001",),
                    reason=f"Suspicious external SMTP attachment transferred: {event.target_path[:100]}",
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

    if src in {"zeek_conn", "zeek_ssl"}:
        if src == "zeek_conn" and ip_class(event.dst_ip) == "ext":
            orig_bytes = _safe_int(event.extra.get("orig_bytes"))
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
        if event.dst_port in _SUSPICIOUS_C2_PORTS and ip_class(event.dst_ip) in {"int", "ext"}:
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="C2_SUSPICIOUS_PORT",
                    score=0.86,
                    tactics=("TA0011",),
                    reason=f"Connection to high-risk C2/reverse-shell port {event.dst_ip}:{event.dst_port}",
                )
            )
        return hits

    if src == "zeek_dce_rpc":
        ep = str(event.extra.get("endpoint", "")).lower()
        op = str(event.extra.get("operation", "")).lower()
        if "drsuapi" in ep or "drsgetncchanges" in op:
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="CRED_DCSYNC_REPLICATION",
                    score=0.93,
                    tactics=("TA0006",),
                    reason=f"Zeek DCE-RPC DCSync operation: {ep}/{op}",
                )
            )
        return hits

    if src in {"zeek_smb_files", "zeek_smb_mapping"}:
        tgt_low = event.target_path.lower()
        if any(sh in tgt_low for sh in ("\\admin$", "\\c$")) and any(
            tgt_low.endswith(ext) for ext in (".exe", ".dll", ".ps1", ".bat", ".vbs", ".msi")
        ):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="LATERAL_SMB_ADMIN_SHARE",
                    score=0.88,
                    tactics=("TA0008",),
                    reason=f"Executable/script transferred over administrative SMB share: {event.target_path[:120]}",
                )
            )
        return hits

    if src == "zeek_dns" or et == "Sysmon:22":
        if event.domain and _is_suspicious_dns_tunnel(event.domain):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="C2_DNS_TUNNEL_SUSPICIOUS",
                    score=0.80,
                    tactics=("TA0011",),
                    reason=f"High-entropy long subdomain DNS query: {event.domain[:100]}",
                )
            )
        return hits

    if src == "syslog":
        if event.action.lower() == "sshd":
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
        if "entered promiscuous mode" in (event.summary or "").lower():
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="COLLECT_NET_SNIFF_PROMISC",
                    score=0.88,
                    tactics=("TA0009",),
                    reason=f"Network interface entered promiscuous sniffing mode: {event.summary[:100]}",
                )
            )
            return hits

    if et not in _CMD_EVENT_TYPES and src != "syslog":
        return hits

    if et in {"eCAR:PROCESS:CREATE", "Sysmon:1", "WinSec:4688"}:
        pimg_low = event.parent_image.lower()
        img_low = event.image_path.lower()
        pimg_base = pimg_low.replace("\\", "/").rsplit("/", 1)[-1]
        img_base = img_low.replace("\\", "/").rsplit("/", 1)[-1]
        if pimg_base in {"wsmprovhost.exe", "wmiprvse.exe"} and img_base in {"powershell.exe", "pwsh.exe", "cmd.exe"}:
            is_benign_winrm_wrapper = False
            if pimg_base == "wsmprovhost.exe" and event.command_line:
                dec_w = decode_ps_encoded_command(event.command_line) or ""
                dec_low = dec_w.lower()
                if dec_low and not _PS_SUSPICIOUS_DECODED_RE.search(dec_w) and (
                    ("$exec_wrapper_str" in dec_low and "chcp.com 65001" in dec_low)
                    or ("powercfg" in dec_low and "[console]::inputencoding" in dec_low)
                ):
                    is_benign_winrm_wrapper = True
            if not is_benign_winrm_wrapper:
                hits.append(
                    CandidateHit(
                        physical_id=event.physical_id,
                        detector="universal_rules",
                        rule_id="LATERAL_WMI_WINRM_CHILD",
                        score=0.88,
                        tactics=("TA0008", "TA0002"),
                        reason=f"Remote WMI/WinRM host ({pimg_base}) spawned shell: {event.image_path}",
                    )
                )
        if (
            (pimg_base in _UAC_BYPASS_BINS and img_base in {"powershell.exe", "pwsh.exe", "cmd.exe"})
            or (img_base in _UAC_BYPASS_BINS and pimg_base in {"powershell.exe", "pwsh.exe", "cmd.exe"})
        ):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="PRIVESC_UAC_BYPASS",
                    score=0.90,
                    tactics=("TA0004",),
                    reason=f"UAC bypass execution chain ({pimg_base} -> {img_base})",
                )
            )
        if any(
            w in pimg_low
            for w in (
                "\\w3wp.exe",
                "\\httpd.exe",
                "\\nginx.exe",
                "\\tomcat",
                "/httpd",
                "/nginx",
                "/apache2",
                "php-fpm",
            )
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
        if any(op in pimg_low for op in _OFFICE_PARENTS) and any(
            img_low.endswith(ch) or f"\\{ch}" in img_low for ch in _SCRIPT_CHILDREN
        ):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="EXEC_OFFICE_MACRO_CHILD",
                    score=0.91,
                    tactics=("TA0002", "TA0001"),
                    reason=f"Office application spawned scripting/shell child: {event.image_path}",
                )
            )
        if _SUSPICIOUS_LINUX_EXEC_PATH_RE.match(event.image_path) and not event.image_path.lower().startswith("/tmp/go-build"):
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
        orig_fn = str(event.extra.get("OriginalFileName") or "").strip().lower()
        img_base = img_low.replace("\\", "/").rsplit("/", 1)[-1]
        if (
            orig_fn in _MASQ_SENSITIVE_ORIG_NAMES
            and img_base
            and img_base != orig_fn
            and (orig_fn, img_base) not in _MASQ_BENIGN_ALIASES
        ):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="EVASION_MASQUERADE_ORIG_FILENAME",
                    score=0.86,
                    tactics=("TA0005", "TA0002"),
                    reason=f"Renamed system binary executed ({img_base} with OriginalFileName={orig_fn})",
                )
            )

    cmd_text = event.command_line or event.summary
    if not cmd_text:
        return hits

    if et == "WinPS:4104":
        if event.extra.get("script_block_continuation"):
            return hits
        script_text = str(event.extra.get("ScriptBlockText") or cmd_text)
        if any(pat.search(script_text) for pat in _PS4104_PATTERNS):
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id="EXEC_PS4104_MALICIOUS_SCRIPT",
                    score=0.93,
                    tactics=("TA0002", "TA0005"),
                    reason=f"Suspicious PowerShell 4104 script block: {script_text[:100]}",
                )
            )

    if (
        _CURL_UPLOAD_RE.search(cmd_text)
        and (_has_external_url_or_ip(cmd_text) or bool(_SENSITIVE_EXFIL_FILE_RE.search(cmd_text)))
    ) or (
        _SCP_UPLOAD_RE.search(cmd_text) and _has_external_ip(cmd_text)
    ) or _RCLONE_EXFIL_RE.search(cmd_text):
        hits.append(
            CandidateHit(
                physical_id=event.physical_id,
                detector="universal_rules",
                rule_id="EXFIL_CMD_UPLOAD",
                score=0.89,
                tactics=("TA0010",),
                reason=f"Command-line file upload/exfiltration: {cmd_text[:110]}",
            )
        )

    m_sys_en = re.search(r"\bsystemctl\s+(?:enable|start)\s+([a-zA-Z0-9_.-]+?)(?:\.service)?(?:\s|$)", cmd_text, re.IGNORECASE)
    if m_sys_en and m_sys_en.group(1).lower() not in _STANDARD_LINUX_SERVICES and not m_sys_en.group(1).lower().startswith("systemd-"):
        hits.append(
            CandidateHit(
                physical_id=event.physical_id,
                detector="universal_rules",
                rule_id="PERSIST_MECHANISM",
                score=0.83,
                tactics=("TA0003",),
                reason=f"Custom Linux systemd service enabled/started: {m_sys_en.group(1)}",
            )
        )

    cmd_low = cmd_text.lower()
    if "powershell" in cmd_low or "pwsh" in cmd_low or " -enc" in cmd_low or " /enc" in cmd_low or " -ec " in cmd_low or " /ec " in cmd_low:
        decoded = decode_ps_encoded_command(cmd_text)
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
        if rule.exclude_patterns and any(p.search(cmd_text) for p in rule.exclude_patterns):
            continue
        if any(p.search(cmd_text) for p in rule.patterns):
            rule_score = rule.score
            if rule.rule_id == "CRED_SHADOW_ACCESS":
                u_low = event.user.strip().lower()
                is_priv = (
                    u_low in _PRIV_LINUX_USERS
                    or "sudo" in cmd_text.lower()
                    or event.action.lower() == "sudo"
                )
                rule_score = 0.88 if is_priv else 0.80
            hits.append(
                CandidateHit(
                    physical_id=event.physical_id,
                    detector="universal_rules",
                    rule_id=rule.rule_id,
                    score=rule_score,
                    tactics=rule.tactics,
                    reason=rule.reason,
                )
            )

    return hits
