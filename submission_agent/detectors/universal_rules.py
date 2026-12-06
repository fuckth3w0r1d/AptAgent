from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote_plus

from submission_agent.detectors.ta_semantics import (
    DCSYNC_GUIDS,
    EXFIL_CONN_ASYM_MIN_BYTES,
    EXFIL_CONN_LARGE_BYTES,
    EXFIL_HTTP_POST_MIN_BYTES,
    LSASS_SAFE_PROCS,
    PRIV_GROUP_TOKENS,
    has_external_ip,
    has_external_url_or_ip,
    is_benign_ops_ps_wrapper,
    is_defender_5007_impair,
    is_external_ps_post_exfil,
    is_kerberoast_candidate_spn,
    is_masqueraded_orig_name,
    is_same_appdata_bundle,
    parse_access_mask,
)
from submission_agent.schema import (
    CandidateHit,
    NormalizedEvent,
    decode_ps_encoded_command,
    ip_class,
    is_strict_benign_infra_domain,
    norm_path,
    path_basename,
    safe_int,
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
        r"(?:invoke-expression|\biex\b).*(?:downloadstring|downloaddata|net\.webclient|frombase64string|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b)",
        r"\b(?:invoke-webrequest|iwr|invoke-restmethod|irm)\b.*(?:-outfile\s+[^\s'\";]+\.(?:exe|dll|ps1|vbs|bat|cmd|msi|scr)\b|\|\s*(?:invoke-expression|iex)\b)",
        r"net\.webclient.*(?:\.downloadfile\s*\(.*\.(?:exe|dll|ps1|vbs|bat|msi|scr)|\.downloadstring\s*\(.*https?://|\.downloaddata\s*\()",
        r"(?:net\.sockets\.tcpclient|new-object\s+[^\n;]*tcpclient).*(?:getstream|streamreader|streamwriter|invoke-expression|\biex\b|cmd\.exe|powershell)",
        r"\bstart-bitstransfer\b.*https?://.*\.(?:exe|dll|ps1|vbs|bat|msi|scr|zip)\b",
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
    r"(?:/users/|/temp/|/appdata/|/programdata/|/public/|/downloads/|/tmp/|/dev/shm/|/var/tmp/).*\.(?:dll|so)$",
    re.IGNORECASE,
)
_USER_DLL_APP_EXEMPT = (
    "/vscode/",
    "/microsoft vs code/",
    "/teams/",
    "/zoom/",
    "/chrome/",
    "/google/",
    "/edge/",
    "/slack/",
    "/site-packages/",
    "/python",
)
_JNA_TEMP_DLL_RE = re.compile(r"/appdata/local/temp/jna-\d+/jna\d+\.dll$", re.IGNORECASE)
_SUSPICIOUS_LINUX_EXEC_PATH_RE = re.compile(
    r"^(?:/dev/shm/|/tmp/|/var/tmp/)",
    re.IGNORECASE,
)
_WEBDAV_MOUNT_CMD_RE = re.compile(r"\bnet(?:\.exe)?\s+use\s+[a-z]:\s+https?://", re.IGNORECASE)
_CURL_UPLOAD_RE = re.compile(
    r"\bcurl(?:\.exe)?\b.*(?:\s-T\s|\s--upload-file[\s=]|\s-F\s+\S+=@|\s--data-binary[\s=]@|\s-d\s+@|\s--data[\s=]@)",
    re.IGNORECASE,
)
_SCP_UPLOAD_RE = re.compile(
    r"\b(?:scp|rsync)\b.*(?:\.(?:tar|gz|tgz|zip|7z|rar|sql|bak|dump|db)\b|/etc/shadow|/tmp/|/dev/shm/|/var/tmp/).*\b(?:\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9.-]+\.[a-z]{2,}):",
    re.IGNORECASE,
)
_RCLONE_EXFIL_RE = re.compile(r"\brclone(?:\.exe)?\b.*\b(?:copy|sync|move)\b", re.IGNORECASE)
_DCSYNC_GUIDS = DCSYNC_GUIDS
_PRIV_GROUP_TOKENS = PRIV_GROUP_TOKENS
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
_DEFENDER_SYS_PROCS = frozenset(
    {
        "msmpeng.exe",
        "mpcmdrun.exe",
        "svchost.exe",
        "nissrv.exe",
        "services.exe",
        "trustedinstaller.exe",
        "tiworker.exe",
    }
)
_MITRE_TACTIC_NAME_TO_ID = {
    "reconnaissance": "TA0043",
    "resource development": "TA0042",
    "initial access": "TA0001",
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege escalation": "TA0004",
    "defense evasion": "TA0005",
    "credential access": "TA0006",
    "discovery": "TA0007",
    "lateral movement": "TA0008",
    "collection": "TA0009",
    "command and control": "TA0011",
    "exfiltration": "TA0010",
    "impact": "TA0040",
    "impair defenses": "TA0112",
}

_WEB_SCANNER_UA_RE = re.compile(
    r"(?:nikto/|sqlmap/|gobuster/|dirbuster|ffuf/|nuclei\b|wpscan|masscan/|nmap scripting engine|zgrab/|hydra\b)",
    re.IGNORECASE,
)
_PS_EVASION_RE = re.compile(
    r"(?:amsiutils|amsiinitfailed|amsiscanbuffer|\bamsi\b.*bypass|etweventwrite|scriptblocklogging|virtualalloc|writeprocessmemory|createthread|reflectivepe|reflection\.assembly.*load)",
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
BG_SUPPRESSIBLE_RULES = frozenset(
    {
        "CRED_ASREP_ROAST_4768",
        "CRED_KERBEROAST_RC4",
        "CRED_AUTH_BRUTEFORCE",
        "CRED_SHADOW_ACCESS",
        "DEFENDER_THREAT_ALERT",
        "DISCOVERY_LOTL_BURST",
        "EVASION_USER_PATH_DLL_LOAD",
        "EVASION_SYSTEM_BIN_WRITE",
        "EVASION_TOOL_CLEANUP",
        "EXFIL_LARGE_EXT_UPLOAD",
        "EXFIL_HTTP_POST_UPLOAD",
        "EXFIL_HIGH_RATIO_EXT_UPLOAD",
        "EXFIL_WEBDAV_OR_PS_UPLOAD",
        "IMPAIR_AUDIT_POLICY_4719",
        "IMPAIR_CRASH_DUMP_CONFIG",
        "IMPAIR_DEFENDER_CONFIG_CHANGE",
        "IMPAIR_DEFENDER_REG_EXCLUSION",
        "IMPAIR_FIREWALL_RULE_CHANGE",
        "IMPAIR_LOGGING_SERVICE_WEAK",
        "INIT_EXT_SSH_LOGIN",
        "INIT_EXT_WIN_LOGON",
        "INIT_SUSPICIOUS_EXT_SMTP",
        "DISCOVERY_RECON_TOOLS",
        "LATERAL_RDP_LOGON",
        "LATERAL_SSH_MOVEMENT",
        "LATERAL_WINRM_SESSION",
        "LATERAL_DCOM_CHILD",
        "LATERAL_DCERPC_REMOTE_EXEC",
        "PERSIST_AD_PRIV_GROUP",
        "PERSIST_MECHANISM",
        "PERSIST_NEW_USER_4720",
        "PERSIST_REGISTRY_HIJACK",
        "PERSIST_REGISTRY_RUN",
        "PERSIST_REGISTRY_SERVICE",
        "PERSIST_RARE_SCHTASK_4698",
        "PERSIST_RARE_WIN_SERVICE",
        "PRIV_AD_LDAP_ABUSE",
        "COLLECT_ARCHIVE_SENSITIVE",
        "C2_DNS_TUNNEL_SUSPICIOUS",
        "C2_BITS_EXTERNAL_TRANSFER",
        "C2_PERIODIC_BEACONING",
        "C2_SUSPICIOUS_PORT",
        "EXEC_LINUX_SUDO_REMOTE_FETCH",
        "RECON_WEB_SCAN_BURST",
        "RECON_NET_SCAN_BURST",
    }
)
_TUNNEL_PROXY_RE = re.compile(
    r"\b(?:frpc|frps|chisel|ligolo|ngrok|cloudflared|gost|proxychains4?)\b",
    re.IGNORECASE,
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
        "redis",
        "redis-server",
        "tomcat",
        "tomcat9",
        "zabbix-agent",
        "zabbix-agent2",
        "php-fpm",
        "kubelet",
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
_REG_HIJACK_PERSIST_RE = re.compile(
    r"(?:\\microsoft\\windows nt\\currentversion\\winlogon\\(?:shell|userinit)$|\\microsoft\\windows nt\\currentversion\\windows\\appinit_dlls$|\\environment\\userinitmprlogonscript$|\\currentcontrolset\\control\\lsa\\(?:authentication packages|security packages|notification packages)$)",
    re.IGNORECASE,
)
_REG_SVC_IMAGEPATH_RE = re.compile(r"\\services\\[^\\]+\\imagepath$", re.IGNORECASE)
_REG_SEC_SVC_START_RE = re.compile(
    r"\\services\\(?:eventlog|windefend|sense|mpssvc|wscsvc|sysmon|sysmon64)\\start$",
    re.IGNORECASE,
)
_REG_STD_SVC_PATH_PREFIXES = (
    "\\systemroot\\",
    "system32\\",
    "c:\\windows\\",
    '"c:\\windows\\',
    "%systemroot%\\",
    '"%systemroot%\\',
    "%windir%\\",
    '"%windir%\\',
    "c:\\program files\\",
    '"c:\\program files\\',
    "c:\\program files (x86)\\",
    '"c:\\program files (x86)\\',
    "\\??\\c:\\windows\\",
)
_ADS_BENIGN_STREAMS = frozenset({"zone.identifier", "favicon", "smartscreen", "encryptable", "$data"})
_ADS_EXEC_EXTS = (".exe", ".dll", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".bat", ".cmd", ".hta", ".scr", ".msi", ".py", ".sh")
_ADS_SCRIPT_CONTENT_TOKENS = (
    "powershell",
    "cmd.exe",
    "wscript",
    "cscript",
    "mshta",
    "invoke-expression",
    "frombase64string",
    "downloadstring",
)
_LINUX_LOG_CFG_PATHS = frozenset({"/etc/rsyslog.conf", "/etc/audit/audit.rules", "/etc/audit/auditd.conf"})
_LINUX_LOG_CFG_EXEMPT_WRITERS = frozenset(
    {"dpkg", "apt", "apt-get", "yum", "dnf", "rpm", "rsyslogd", "auditd", "augenrules"}
)
_SYSTEMCTL_ENABLE_RE = re.compile(
    r"\bsystemctl\s+(?:enable|start)\s+([a-zA-Z0-9_.-]+?)(?:\.service)?(?:\s|$)",
    re.IGNORECASE,
)
_LINUX_FETCH_CHMOD_RE = re.compile(
    r"\b(?:curl|wget)\b.*https?://.*(?:&&|;)\s*chmod\s+(?:[augo]*\+x|[0-7]?[1357][0-7]{2})\b",
    re.IGNORECASE,
)
_LATERAL_SSH_RE = re.compile(
    r"(?:\bsshpass\s+-[pf]\b.*\b(?:ssh|scp)\b|\bssh\b.*\s-i\s+\S+|\bscp\b(?:\s+-[^\s]+)*\s+\S+\s+[^\s:@]+@[^\s:]+:)",
    re.IGNORECASE,
)
_TUNNEL_FAST_TOKENS = ("frpc", "frps", "chisel", "ligolo", "ngrok", "cloudflared", "gost", "proxychains")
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
_REG_LOLBIN_VAL_TOKENS = (
    "powershell",
    "pwsh",
    "cmd.exe",
    "rundll32",
    "mshta",
    "wscript",
    "cscript",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "msiexec",
)
_LINUX_REMOTE_FETCH_CMD_RE = re.compile(
    r"(?:^|[\s;/|&])(?:/[^\s]*/)?(?:wget|curl)\b",
    re.IGNORECASE,
)
_LINUX_FETCH_PAYLOAD_RE = re.compile(
    r"(?:\.(?:deb|rpm|sh|py|bin|tar\.gz|tgz|appimage)(?:$|\s|[\"';&|])|\s-[Oo]\s|\s--output(?:=|\s)|\bhttps?_proxy=|\|\s*(?:ba)?sh\b)",
    re.IGNORECASE,
)
_LINUX_PKG_REPO_MARKERS = (
    "/etc/apt/sources.list",
    "/etc/apt/trusted.gpg",
    "/etc/yum.repos.d/",
    "/usr/share/keyrings/",
    "apt-key",
)
_REG_OS_WRITERS = frozenset({"svchost.exe", "services.exe", "trustedinstaller.exe", "msiexec.exe", "tiworker.exe"})
_PRIV_LINUX_USERS = frozenset({"", "root", "0", "shadow"})


def _extract_command_exe_path(raw: str) -> str:
    text = (raw or "").strip()
    if not text:
        return ""
    if text[0] in {'"', "'"}:
        q = text[0]
        end = text.find(q, 1)
        if end > 1:
            return text[1:end].strip()
    return text.split(None, 1)[0].strip().strip('"\'')


def _is_same_appdata_self_autorun(image_path: str, details_raw: str) -> bool:
    exe_path = _extract_command_exe_path(details_raw)
    if not image_path or not exe_path:
        return False
    img = image_path.replace("\\", "/").lower()
    exe = exe_path.replace("\\", "/").lower()
    if any(tok in exe for tok in ("/temp/", "/tmp/", "/downloads/", "/public/")):
        return False
    if "/appdata/" not in img or "/appdata/" not in exe:
        return False
    img_parts = [p for p in img.split("/appdata/", 1)[1].split("/") if p]
    exe_parts = [p for p in exe.split("/appdata/", 1)[1].split("/") if p]
    return len(img_parts) >= 4 and len(exe_parts) >= 4 and img_parts[:3] == exe_parts[:3]


def _is_suspicious_dns_tunnel(domain: str) -> bool:
    d = (domain or "").strip().lower().rstrip(".")
    if not d or is_strict_benign_infra_domain(d):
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
    fast_tokens: tuple[str, ...] = ()


def _rx(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, re.IGNORECASE) for p in patterns)


UNIVERSAL_RULES: tuple[UniversalRule, ...] = (
    UniversalRule(
        rule_id="EXEC_PS_CRADLE",
        reason="PowerShell download cradle or reflective execution",
        score=0.92,
        tactics=("TA0002",),
        patterns=_rx(
            r"(?:powershell|pwsh)(?:\.exe)?\b.*(?:frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b\s*\(|\|\s*iex\b)",
        ),
        fast_tokens=("powershell", "pwsh"),
    ),
    UniversalRule(
        rule_id="EXEC_LINUX_STAGED_CMD",
        reason="Base64-decoded payload piped directly into shell or script interpreter",
        score=0.89,
        tactics=("TA0002", "TA0005"),
        patterns=_rx(
            r"\bbase64\b.*(?:\s-d\b|\s--decode\b).*\|.*(?:\b(?:ba|da|z)?sh\b|\beval\b|\bpython[23]?\b|\bperl\b)",
        ),
        fast_tokens=("base64",),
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
            r"\bmsiexec(?:\.exe)?\b.*(?:/i|/q)\s+https?://",
            r"\b(?:forfiles|msbuild|odbcconf)(?:\.exe)?\b.*(?:/c\s+.*(?:cmd|powershell|mshta)|\.csproj\b|/a\s+\{)",
        ),
        fast_tokens=(
            "certutil",
            "mshta",
            "bitsadmin",
            "regsvr32",
            "rundll32",
            "wmic",
            "installutil",
            "msiexec",
            "forfiles",
            "msbuild",
            "odbcconf",
        ),
    ),
    UniversalRule(
        rule_id="EVASION_DLL_STAGING_SYSTEM",
        reason="Copy or move DLL into Windows or system service directory",
        score=0.88,
        tactics=("TA0005", "TA0002"),
        patterns=_rx(r"\b(?:copy|xcopy|robocopy|move)\b.*\.dll\b.*\\windows\\"),
        fast_tokens=("\\windows\\",),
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
        fast_tokens=(
            "mimikatz",
            "sekurlsa",
            "kerberos::",
            "rubeus",
            "secretsdump",
            "comsvcs.dll",
            "procdump",
            "hklm\\",
            "ntdsutil",
            "esentutl",
            "vssadmin",
            ".ssh/id_rsa",
            ".aws/credentials",
            ".kube/config",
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
        fast_tokens=("/etc/shadow",),
    ),
    UniversalRule(
        rule_id="IMPAIR_DEFENSES_OR_LOGGING",
        reason="Active disabling or clearing of security controls, firewall, or audit logs",
        score=0.93,
        tactics=("TA0112",),
        patterns=_rx(
            r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log|sl|set-log)\b",
            r"set-mppreference\b.*-disable(?:realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning)",
            r"add-mppreference\b.*-exclusion(?:path|process|extension)\b",
            r"\b(?:sc(?:\.exe)?\s+(?:stop|delete)|net(?:\.exe)?\s+stop)\b.*(?:windefend|sense|sysmon|eventlog|mpssvc|wscsvc|crowdstrike|cbdefense|defender|sentinel)\b",
            r"\bsc(?:\.exe)?\s+config\b.*(?:windefend|sense|sysmon|eventlog|mpssvc|wscsvc|crowdstrike|cbdefense|defender|sentinel)\b.*(?:start=\s*(?:disabled|demand)|binpath=)",
            r"\bnetsh(?:\.exe)?\s+advfirewall\s+set\s+.*state\s+off\b",
            r"\b(?:clear-eventlog|remove-eventlog|auditctl\s+(?:-d|-e\s+0)|fltmc(?:\.exe)?\s+unload)\b",
            r"\bauditpol(?:\.exe)?\s+(?:/clear\b|/remove\b|/set\b.*:(?:disable|none)\b)",
            r"\bsystemctl\s+(?:stop|disable|mask)\s+(?:rsyslogd?|auditd|ufw|firewalld|falcon-sensor|defender|wazuh-agent)\b",
            r"\b(?:(?:iptables(?:-legacy|-nft)?|ip6tables)\s+(?:-[fx](?:\s|$)|-p\s+(?:input|output|forward)\s+accept\b)|ufw\s+disable|nft\s+flush|setenforce\s+0|firewall-cmd\b.*--stop\b)",
            r"\b(?:set-netfirewallprofile|disable-netfirewallrule)\b",
            r"(?:truncate\s+-s\s+0\s+|cat\s+/dev/null\s*>\s*|>\s+)/var/log/(?:auth|secure|syslog|messages|audit)",
            r"\b(?:pkill|killall)\b.*(?:\b(?:auditd|rsyslogd?|syslog-ng|wazuh-agentd?|ossec-\S+|falcon-sensor|sysmon|edr[-_]?(?:agent|sensor|daemon)|clamd)\b)",
            r"\btaskkill(?:\.exe)?\b.*(?:/f\b|/im\b).*(?:msmpeng|nissrv|sense|sysmon|sysmon64|csfalcon|falcon|wazuh|ossec|cb\.exe|sentinel|windefend|edr\.exe|edragent|edrsensor)",
            r"\bkill\s+(?:-9|-sigkill|-kill)\b.*(?:auditd|rsyslogd?|wazuh|ossec|falcon|sysmon|edr[-_]?(?:agent|sensor|daemon))",
            r"(?:>|>>|\btee\b|\bsed\s+-i\b|\brm\s+-[rf]*|\bmv\b|\btruncate\b)\s*[^\n]*(?:/etc/rsyslog\.conf|/etc/rsyslog\.d/|/etc/audit/audit\.rules|/etc/audit/rules\.d/|/etc/audit/auditd\.conf)",
            r"\breg(?:\.exe)?\s+add\b.*\\control\\crashcontrol\b.*/v\s+crashdumpenabled\b.*/d\s+0\b",
        ),
        fast_tokens=(
            "wevtutil",
            "mppreference",
            "windefend",
            "sense",
            "sysmon",
            "eventlog",
            "mpssvc",
            "wscsvc",
            "crowdstrike",
            "cbdefense",
            "defender",
            "sentinel",
            "advfirewall",
            "auditctl",
            "fltmc",
            "auditpol",
            "systemctl",
            "iptables",
            "ip6tables",
            "ufw",
            "nft",
            "setenforce",
            "firewall-cmd",
            "netfirewall",
            "/var/log/",
            "pkill",
            "killall",
            "taskkill",
            "kill",
            "/etc/rsyslog",
            "/etc/audit/",
            "crashcontrol",
        ),
    ),
    UniversalRule(
        rule_id="IMPAIR_FIREWALL_RULE_CHANGE",
        reason="Host firewall rule modified or removed",
        score=0.84,
        tactics=("TA0112",),
        patterns=_rx(
            r"\bnetsh(?:\.exe)?\s+advfirewall\s+firewall\s+(?:add|delete|set)\s+rule\b",
            r"\b(?:iptables(?:-legacy|-nft)?|ip6tables)\s+-d\s+(?:input|output|forward)\b",
            r"\bfirewall-cmd\b.*(?:--remove-(?:service|port|rich-rule|source|interface)|--panic-off\b)",
        ),
        fast_tokens=("advfirewall", "iptables", "ip6tables", "firewall-cmd"),
    ),
    UniversalRule(
        rule_id="IMPAIR_CRASH_DUMP_CONFIG",
        reason="System crash dump or core dump collection disabled or cleared",
        score=0.84,
        tactics=("TA0112",),
        patterns=_rx(
            r"\bsystemctl\s+(?:stop|disable|mask)\s+(?:kdump|systemd-coredump\S*|abrtd?)\b",
            r"\brm\s+-[rf]+\s+/var/crash/\*",
            r"\bstorage=none\b.*/etc/systemd/coredump\.conf",
        ),
        fast_tokens=("kdump", "coredump", "abrt", "/var/crash/"),
    ),
    UniversalRule(
        rule_id="STEALTH_ARTIFACT_WIPE",
        reason="Shell history, artifact wiping, hidden file attribute, or direct ELF linker execution",
        score=0.88,
        tactics=("TA0005",),
        patterns=_rx(
            r"\b(?:shred|rm\s+-[rf]+)\b.*(?:\.bash_history|/var/log/(?:auth|secure|syslog|messages))",
            r"\bhistory\s+-c\b|unset\s+histfile",
            r"\bsdelete(?:64)?(?:\.exe)?\b",
            r"\battrib(?:\.exe)?\b.*\s\+h\b",
            r"/lib(?:64)?/ld-linux[^\s]*\.so\.\d+\s+/",
        ),
        fast_tokens=(".bash_history", "/var/log/", "history", "histfile", "sdelete", "attrib", "ld-linux"),
    ),
    UniversalRule(
        rule_id="EVASION_TOOL_CLEANUP",
        reason="Deletion of staged payloads or archives from temporary directories",
        score=0.82,
        tactics=("TA0005",),
        patterns=_rx(
            r"\brm\s+-[rf]+\s+[^\n]*(?:/tmp/|/dev/shm/|/var/tmp/)\S+\.(?:exe|dll|elf|so|dmp|zip|7z|rar|tar|gz|tgz|sh|py|ps1|bin)\b",
            r"\bdel\s+/[fq]+\s+[^\n]*(?:\\temp\\|\\public\\|\\programdata\\)\S+\.(?:exe|dll|elf|ps1|bat|cmd|zip|7z|rar|tar|gz|tgz|sh|dmp)\b",
        ),
        fast_tokens=("/tmp/", "/dev/shm/", "/var/tmp/", "\\temp\\", "\\public\\", "\\programdata\\"),
    ),
    UniversalRule(
        rule_id="PRIV_SERVICE_BINPATH",
        reason="Service binary path reconfiguration for privilege escalation or persistence",
        score=0.88,
        tactics=("TA0004", "TA0003"),
        patterns=_rx(r"\bsc(?:\.exe)?\s+config\b.*binpath="),
        fast_tokens=("binpath=",),
    ),
    UniversalRule(
        rule_id="PRIV_TOKEN_IMPERSONATION",
        reason="Windows token impersonation or privilege escalation tool invoked",
        score=0.92,
        tactics=("TA0004",),
        patterns=_rx(
            r"\b(?:juicypotato|sweetpotato|godpotato|rottenpotato|roguepotato|badpotato|efspotato|sigmapotato|printspoofer|sharpup|elevatekit)(?:ng|64|32)?(?:\.exe)?\b",
            r"\b(?:getsystem|token::elevate|privilege::debug)\b",
            r"\bseimpersonateprivilege\b.*(?:createprocess|token|impersonat|potato|spoofer|pipe)",
        ),
        fast_tokens=(
            "potato",
            "printspoofer",
            "sharpup",
            "elevatekit",
            "getsystem",
            "token::elevate",
            "privilege::debug",
            "seimpersonateprivilege",
        ),
    ),
    UniversalRule(
        rule_id="PRIV_LINUX_GTFOBINS_OR_PKEXEC",
        reason="Linux pkexec exploit or sudo GTFOBins shell escalation",
        score=0.89,
        tactics=("TA0004",),
        patterns=_rx(
            r"\bpkexec\b(?:\s+[^\n]*(?:/bin/(?:ba|da|z)?sh\b|\bid\b|\bwhoami\b|\bchmod\s+[u+]*s|\bpwnkit\b)|\s*$)",
            r"\bsudo\b(?:\s+-[a-zA-Z0-9]+\s*\S*)*\s+(?:/\S*/)?find\b.*-exec\s+(?:/bin/)?(?:ba|da|z)?sh\b",
            r"\bsudo\b(?:\s+-[a-zA-Z0-9]+\s*\S*)*\s+(?:/\S*/)?(?:python[23]?|perl|ruby)\s+-[ce]\b.*(?:os\.system|os\.execl|pty\.spawn|subprocess|exec\s*\(\s*[\"'](?:/bin/)?(?:ba|da|z)?sh)",
            r"\bsudo\b(?:\s+-[a-zA-Z0-9]+\s*\S*)*\s+(?:/\S*/)?(?:awk|gawk|mawk)\b.*system\s*\(\s*[\"'](?:/bin/)?(?:ba|da|z)?sh",
            r"\bsudo\b(?:\s+-[a-zA-Z0-9]+\s*\S*)*\s+(?:/\S*/)?(?:vim|vi|nvim|less|more|man)\b.*(?:-c\s+[\"']?(?::!|:py|!)|--cmd\b).*(?:sh|bash|os\.system)",
            r"\bsudo\b(?:\s+-[a-zA-Z0-9]+\s*\S*)*\s+(?:/\S*/)?(?:env|strace|ltrace|gdb|tar|zip|nmap|node)\b.*(?:--checkpoint-action=exec=|/bin/(?:ba|da|z)?sh\b|child_process)",
            r"\bsudo\b(?:\s+-[a-zA-Z0-9]+\s*\S*)*\s+(?:/\S*/)?(?:bash|sh|zsh|dash)\s+-p\b",
        ),
        fast_tokens=("pkexec", "sudo"),
    ),
    UniversalRule(
        rule_id="PERSIST_MECHANISM",
        reason="Scheduled task, registry run key, service, cron, systemd, or SSH key persistence",
        score=0.86,
        tactics=("TA0003",),
        patterns=_rx(
            r"\bschtasks(?:\.exe)?\s+/create\b.*(?:/tr\s+.*(?:powershell|cmd|wscript|cscript|mshta|rundll32|\\temp\\|\\public\\|\\appdata\\|\\programdata\\))",
            r"\breg(?:\.exe)?\s+add\b.*\\currentversion\\run(?:once)?\b",
            r"\bsc(?:\.exe)?\s+create\b.*binpath=",
            r"(?:>>?|\btee\b(?:\s+-a)?)\s+[^\n]*\.ssh/authorized_keys\b",
            r"\bcrontab\b.*(?:/dev/shm/|/tmp/|/var/tmp/|curl\b|wget\b|base64\b)",
            r"/etc/ld\.so\.preload",
            r"(?:vim|vi|nano|tee|cp|mv|>)\s+[^\n]*/etc/systemd/system/[^\s]+\.service\b",
            r"(?:tee|>>|>)\s+/etc/(?:crontab|cron\.d/\S+|rc\.local)\b",
            r"\b(?:register-scheduledtask|new-service)\b.*(?:powershell|cmd|wscript|mshta|rundll32|\\temp\\|\\public\\|\\appdata\\)",
            r"\b(?:useradd|adduser)\b.*(?:-o\s+-u\s+0|-G\s*(?:sudo|wheel|root)\b)",
        ),
        fast_tokens=(
            "schtasks",
            "currentversion\\run",
            "binpath=",
            "authorized_keys",
            "crontab",
            "ld.so.preload",
            "/etc/systemd/system/",
            "/etc/cron",
            "/etc/rc.local",
            "register-scheduledtask",
            "new-service",
            "useradd",
            "adduser",
        ),
    ),
    UniversalRule(
        rule_id="PRIV_LINUX_ESCALATION",
        reason="Linux SUID bit, capabilities, container escape, sudoers tampering, or privileged group addition",
        score=0.88,
        tactics=("TA0004", "TA0003"),
        patterns=_rx(
            r"\bchmod\s+(?:u\+s|\+s|47[57][57])\b",
            r"(?:>>|tee)\s+/etc/sudoers(?:\.d/\S+)?\b",
            r"\busermod\b.*-a?G\s*(?:sudo|wheel|root)\b",
            r"\bsetcap\b.*cap_(?:setuid|sys_admin|sys_ptrace|dac_override)",
            r"\b(?:nsenter\s+--?t\s+1|docker\s+run\b.*-v\s+/:/\S+.*--privileged)\b",
        ),
        fast_tokens=("chmod", "/etc/sudoers", "usermod", "setcap", "nsenter", "docker"),
    ),
    UniversalRule(
        rule_id="LATERAL_REMOTE_EXEC",
        reason="Remote execution tool or administrative share lateral movement",
        score=0.90,
        tactics=("TA0008", "TA0002"),
        patterns=_rx(
            r"\b(?:psexec(?:64)?|paexec|wmiexec|smbexec|atexec|evil-winrm|impacket|crackmapexec)(?:\.exe|\.py)?\b",
            r"\bnet(?:\.exe)?\s+use\s+\\\\[^\\\s]+\\(?:admin\$|c\$|ipc\$)(?=$|\s|\\)",
            r"\b(?:copy|xcopy|robocopy|move|copy-item)\b.*\\\\[^\\\s]+\\(?:admin\$|c\$)(?:\\|\s|$)",
            r"\bwinrs(?:\.exe)?\s+-r:",
            r"\bwmic(?:\.exe)?\s+/node:[^\s]+\s+process\s+call\s+create\b",
            r"\bschtasks(?:\.exe)?\s+/create\b.*/s\s+[^\s]+",
            r"\bsc(?:\.exe)?\s+\\\\[^\\\s]+\s+(?:create|config|start)\b",
            r"\binvoke-cimmethod\b.*-computername\b",
        ),
        fast_tokens=(
            "psexec",
            "paexec",
            "wmiexec",
            "smbexec",
            "atexec",
            "evil-winrm",
            "impacket",
            "crackmapexec",
            "\\\\",
            "winrs",
            "/node:",
            "schtasks",
            "invoke-cimmethod",
        ),
    ),
    UniversalRule(
        rule_id="LATERAL_WINRM_SESSION",
        reason="PowerShell remote session or remote command invocation",
        score=0.80,
        tactics=("TA0008", "TA0002"),
        patterns=_rx(
            r"\b(?:enter-pssession|invoke-command|new-pssession|new-cimsession)\b.*-computername\b",
        ),
        exclude_patterns=_rx(
            r"-scriptblock\s*\{\s*(?:get-(?:service|process|eventlog|winevent|computerinfo|hotfix|item|childitem|volume|disk|netadapter|netipaddress|wmiobject|ciminstance|counter|date)|test-(?:connection|netconnection))\b[^;|`]*\}",
        ),
        fast_tokens=("-computername",),
    ),
    UniversalRule(
        rule_id="C2_REVERSE_SHELL_OR_STAGER",
        reason="Reverse shell, script pipe execution, SSH tunnel, or temp stager",
        score=0.92,
        tactics=("TA0011", "TA0002"),
        patterns=_rx(
            r"/dev/tcp/\d{1,3}(?:\.\d{1,3}){3}/\d+",
            r"\b(?:nc|ncat|netcat)\b.*(?:\s-e\s|\s-c\s|/bin/(?:ba)?sh)",
            r"\bpython[23]?\s+-c\b.*socket\.socket",
            r"\b(?:curl|wget)\b.*\|\s*(?:ba)?sh\b",
            r"\b(?:curl|wget)\b.*(?:-o|-O)\s*(?:/dev/shm/|/tmp/|/var/tmp/)",
            r"\b(?:ssh|plink(?:\.exe)?)\b.*(?:\s-R\s+|\s-D\s+\d+)",
            r"invoke-webrequest\b.*https?://.*-outfile\s+[^\s]*\.(?:exe|dll|ps1|vbs|bat|scr)\b",
        ),
        fast_tokens=("/dev/tcp/", "nc", "python", "curl", "wget", "ssh", "plink", "invoke-webrequest"),
    ),
    UniversalRule(
        rule_id="EXEC_PYTHON_PTY_SHELL",
        reason="Interactive Python PTY or subprocess shell execution",
        score=0.86,
        tactics=("TA0002",),
        patterns=_rx(
            r"\bpython[23]?\s+-c\b.*pty\.spawn",
            r"\bpython[23]?\s+-c\b.*subprocess.*(?:/bin/(?:ba|z|da)?sh\b|cmd\.exe|powershell|pwsh|dup2|connect\s*\(|fileno\s*\()",
            r"\bpython[23]?\s+-c\b.*(?:/bin/(?:ba|z|da)?sh\b|cmd\.exe|powershell|pwsh|dup2|connect\s*\(|fileno\s*\().*subprocess",
        ),
        exclude_patterns=_rx(r"socket\.socket"),
        fast_tokens=("python",),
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
        exclude_patterns=_rx(r"^\s*(?:rm|del|erase|remove-item)\b"),
        fast_tokens=(
            "sharphound",
            "bloodhound",
            "adfind",
            "seatbelt",
            "winpeas",
            "linpeas",
            "nltest",
            "domain admins",
            "enterprise admins",
            "dsquery",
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
        exclude_patterns=_rx(
            r"\\logs\\[^\s]*\.log.*\\backups\\",
            r"\b(?:mysqldump|pg_dump)(?:\.exe)?\b.*_backup\.sql\b(?!.*(?:\\temp\\|\\public\\|/tmp/|/dev/shm/))",
        ),
        fast_tokens=(
            "tar",
            "zip",
            "7z",
            "rar",
            "exfil",
            "loot",
            "recon",
            "dump",
            "compress-archive",
            "makecab",
            "mysqldump",
            "pg_dump",
        ),
    ),
    UniversalRule(
        rule_id="IMPACT_RECOVERY_INHIBIT",
        reason="Shadow copy deletion, recovery inhibition, or ransomware file encryption",
        score=0.94,
        tactics=("TA0040",),
        patterns=_rx(
            r"\bvssadmin(?:\.exe)?\s+delete\s+shadows\b",
            r"\bwmic(?:\.exe)?\s+shadowcopy\s+delete\b",
            r"get-(?:wmiobject|ciminstance)\s+win32_shadowcopy.*delete",
            r"\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup)\b",
            r"\bbcdedit(?:\.exe)?\s+/set\b.*recoveryenabled\s+no\b",
            r"\bencrypt\s+/(?:media|data|home|var|srv|mnt|opt)/",
            r"\b(?:openssl\s+enc\b|gpg\s+-[a-z]*c\b).*\b(?:rm\s+-[rf]+|shred\b)",
            r"\bdd\s+if=/dev/(?:zero|urandom)\s+of=/dev/(?:sd|vd|nvme|xvd)",
            r"\b(?:mkfs|wipefs)\b.*/dev/(?:sd|vd|nvme|xvd)",
            r"\b(?:donotcry|lockbit|blackcat|ryuk|conti)\b",
        ),
        fast_tokens=(
            "vssadmin",
            "shadowcopy",
            "wbadmin",
            "bcdedit",
            "encrypt",
            "openssl",
            "gpg",
            "/dev/zero",
            "/dev/urandom",
            "mkfs",
            "wipefs",
            "donotcry",
            "lockbit",
            "blackcat",
            "ryuk",
            "conti",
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
        "structured_json",
        "kv_log",
    }
)


def _hit(
    event: NormalizedEvent,
    rule_id: str,
    score: float,
    tactics: tuple[str, ...],
    reason: str,
) -> CandidateHit:
    return CandidateHit(
        physical_id=event.physical_id,
        detector="universal_rules",
        rule_id=rule_id,
        score=score,
        tactics=tactics,
        reason=reason,
    )


def _eval_process_access_and_thread(event: NormalizedEvent) -> list[CandidateHit] | None:
    et = event.event_type
    if et in {"Sysmon:10", "eCAR:PROCESS:OPEN"}:
        tgt_low = event.target_path.lower()
        acc = str(event.extra.get("GrantedAccess") or event.extra.get("granted_access") or event.extra.get("access_mask") or "").lower()
        mask = parse_access_mask(acc)
        img_low = event.image_path.lower()
        if (
            tgt_low.endswith("lsass.exe")
            and mask is not None
            and ((mask & 0x0010) != 0 or (mask & 0x0040) != 0)
            and not any(safe in img_low for safe in LSASS_SAFE_PROCS)
        ):
            return [_hit(event, "CRED_LSASS_ACCESS", 0.93, ("TA0006",), f"Suspicious LSASS memory access ({acc}) by {event.image_path}")]
        return []

    if et == "Sysmon:25":
        tamper_type = str(event.extra.get("Type") or event.action or "").strip()
        return [
            _hit(
                event,
                "EVASION_PROCESS_TAMPERING",
                0.91,
                ("TA0005",),
                f"Process tampering detected (Sysmon:25 {tamper_type}): {event.image_path}",
            )
        ]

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
            return [_hit(event, "EVASION_REMOTE_THREAD", 0.90, ("TA0005", "TA0004"), f"Cross-process remote thread creation into {event.target_path}")]
        return []
    return None


def _eval_windows_telemetry(event: NormalizedEvent) -> list[CandidateHit] | None:
    et = event.event_type
    if et in {"Sysmon:19", "Sysmon:20", "Sysmon:21", "WinWMI:5861"}:
        return [_hit(event, "PERSIST_WMI_SUBSCRIPTION", 0.89, ("TA0003",), f"WMI permanent event subscription activity ({et})")]

    if et in {"WinApp:1040", "WinApp:1042"}:
        msi_text = f"{event.url} {event.target_path} {event.command_line}"
        if has_external_url_or_ip(msi_text):
            return [
                _hit(
                    event,
                    "INIT_REMOTE_MSI_INSTALL",
                    0.91 if has_external_ip(msi_text) else 0.88,
                    ("TA0001", "TA0002"),
                    f"Remote MSI package installation via MsiInstaller: {msi_text[:120]}",
                )
            ]
        return []

    if et == "WinBits:59":
        bits_text = f"{event.url} {event.target_path} {event.command_line}"
        if has_external_url_or_ip(bits_text):
            return [_hit(event, "C2_BITS_EXTERNAL_TRANSFER", 0.82, ("TA0011",), f"External BITS transfer job: {bits_text[:120]}")]
        return []

    if et == "WinSec:5145":
        tgt_low = (event.target_path or "").lower()
        if any(sh in tgt_low for sh in ("\\admin$", "\\c$")) and any(
            tgt_low.endswith(ext) for ext in (".exe", ".dll", ".ps1", ".bat", ".vbs", ".msi")
        ):
            return [_hit(event, "LATERAL_SMB_ADMIN_SHARE", 0.88, ("TA0008",), f"Executable/script accessed over administrative SMB share (5145): {event.target_path[:120]}")]
        return []

    if et == "WinSec:4768":
        enc = str(event.extra.get("TicketEncryptionType", "")).lower()
        pre = str(event.extra.get("PreAuthType", "")).strip()
        status = str(event.extra.get("Status", "")).strip().lower()
        u_low = event.user.strip().lower()
        if pre == "0" and enc in {"0x17", "23"} and status in {"", "0x0"} and u_low and not u_low.endswith("$"):
            return [_hit(event, "CRED_ASREP_ROAST_4768", 0.82, ("TA0006",), f"Kerberos AS-REP request without pre-authentication (RC4) for {event.user}")]
        return []

    if et == "WinSec:4769":
        enc = str(event.extra.get("TicketEncryptionType", "")).lower()
        svc = str(event.target_path or event.extra.get("ServiceName", "")).lower()
        if enc in {"0x17", "23"} and is_kerberoast_candidate_spn(svc, event.user):
            return [_hit(event, "CRED_KERBEROAST_RC4", 0.78, ("TA0006",), f"RC4 (0x17) Kerberos TGS request for service {svc}")]
        return []

    if et == "WinSec:4698":
        tcontent = str(event.extra.get("TaskContent", "")).lower()
        task_name_low = (event.target_path or "").lower()
        if any(
            tok in tcontent
            for tok in (
                "\\temp\\", "\\appdata\\", "\\programdata\\", "\\public\\", "\\users\\", "/tmp/",
                "powershell", "pwsh", "mshta", "wscript", "cscript", "rundll32", "regsvr32",
                "certutil", "bitsadmin", "wmic", "cmd.exe", "curl", "python", "-enc", "frombase64string",
            )
        ):
            return [_hit(event, "PERSIST_SUSPICIOUS_SCHTASK_4698", 0.90, ("TA0003",), f"Scheduled task registered with suspicious payload: {event.target_path}")]
        if (tcontent or task_name_low) and not any(pfx in tcontent or pfx in task_name_low for pfx in _BENIGN_WIN_TASK_PREFIXES):
            return [_hit(event, "PERSIST_RARE_SCHTASK_4698", 0.78, ("TA0003",), f"Scheduled task registered outside standard Windows paths: {event.target_path}")]
        return []

    if et in {"WinSys:7045", "WinSec:4697"}:
        svc_bin = f"{event.target_path} {event.extra.get('ServiceFileName', '')} {event.extra.get('ImagePath', '')}".lower().strip()
        if "psexesvc" in svc_bin:
            return [_hit(event, "LATERAL_REMOTE_EXEC", 0.92, ("TA0008", "TA0002"), f"PsExec remote service installed: {event.target_path[:120]}")]
        if any(
            tok in svc_bin
            for tok in (
                "cmd.exe", "powershell", "pwsh", "mshta", "rundll32", "regsvr32", "certutil",
                "bitsadmin", "wmic", "cscript", "wscript", "curl", "python", "\\temp\\",
                "\\appdata\\", "\\programdata\\", "\\public\\", "\\users\\", "/tmp/", "-enc",
                "frombase64string", "%comspec%",
            )
        ):
            return [_hit(event, "PERSIST_WIN_SERVICE_CREATE", 0.90, ("TA0003", "TA0002"), f"Suspicious Windows service installed: {event.target_path[:120]}")]
        if svc_bin and not any(pfx in svc_bin for pfx in _BENIGN_WIN_SVC_PATHS):
            return [_hit(event, "PERSIST_RARE_WIN_SERVICE", 0.80, ("TA0003",), f"Windows service installed outside standard system paths: {event.target_path[:120]}")]
        return []

    if et == "WinSec:4662":
        props = str(event.extra.get("Properties", "")).lower()
        u_short = event.user.strip().lower().rsplit("\\", 1)[-1]
        if any(guid in props for guid in _DCSYNC_GUIDS) and u_short and not u_short.endswith("$") and u_short not in {"system", "-"}:
            return [_hit(event, "CRED_DCSYNC_REPLICATION", 0.94, ("TA0006",), "Active Directory replication rights access (DCSync GUID)")]
        return []

    if et == "WinSec:4624":
        out: list[CandidateHit] = []
        lt = str(event.extra.get("LogonType", "")).strip()
        lproc = str(event.extra.get("LogonProcessName", "")).lower()
        if lt == "9" and "seclogo" in lproc:
            out.append(_hit(event, "CRED_PTH_SECLOGO", 0.88, ("TA0006", "TA0008"), "Logon Type 9 with seclogo (NewCredentials / Pass-the-Hash indicator)"))
        if lt in {"10", "3"} and ip_class(event.src_ip) == "ext":
            out.append(_hit(event, "INIT_EXT_WIN_LOGON", 0.82, ("TA0001",), f"External Windows logon (LogonType={lt}) from {event.src_ip} for {event.user}"))
        return out

    if et in {"WinSec:4728", "WinSec:4732", "WinSec:4756"}:
        grp_text = f"{event.target_path} {event.user} {event.summary}".lower()
        if any(tok in grp_text for tok in _PRIV_GROUP_TOKENS):
            return [_hit(event, "PERSIST_AD_PRIV_GROUP", 0.84, ("TA0003", "TA0004"), f"Privileged security group membership modification ({et})")]
        return []

    if et == "WinSec:4720":
        return [_hit(event, "PERSIST_NEW_USER_4720", 0.82, ("TA0003",), f"New Windows user account created: {event.user or event.target_path}")]

    if et == "WinSec:1102":
        return [_hit(event, "IMPAIR_AUDIT_LOG_CLEARED", 0.94, ("TA0112",), "Windows Security audit log cleared (Event 1102)")]

    if et == "Sysmon:4":
        if str(event.extra.get("State", "")).strip().lower() == "stopped":
            return [_hit(event, "IMPAIR_LOGGING_SERVICE", 0.92, ("TA0112",), "Sysmon logging service stopped (Sysmon:4 State=Stopped)")]
        return []

    if et in {"WinSec:1100", "Sysmon:16"}:
        return [_hit(event, "IMPAIR_LOGGING_SERVICE_WEAK", 0.78, ("TA0112",), f"Logging service shutdown or reconfiguration ({et})")]

    if et == "WinSec:4719":
        audit_blob = (
            f"{event.extra.get('AuditPolicyChanges', '')} "
            f"{event.extra.get('SubcategoryGuid', '')} "
            f"{event.target_path} {event.summary}"
        ).lower()
        is_disable_audit = any(
            tok in audit_blob
            for tok in ("removed", "disable", "0x0800", "0x0400", "%%8448", "%%8450")
        )
        return [
            _hit(
                event,
                "IMPAIR_AUDIT_POLICY_4719",
                0.88 if is_disable_audit else 0.83,
                ("TA0112",),
                "System audit policy disabled or removed (Event 4719)"
                if is_disable_audit
                else "System audit policy modified (Event 4719)",
            )
        ]

    if et in {"WinSec:4946", "WinSec:4947", "WinSec:4948", "WinSec:4950"}:
        fw_blob = f"{event.target_path} {event.extra.get('SettingType', '')} {event.extra.get('SettingValue', '')} {event.extra.get('ApplicationPath', '')} {event.summary}".lower()
        is_disable_profile = "enablefirewall" in fw_blob and ("=0" in fw_blob.replace(" ", "") or "disable" in fw_blob or "off" in fw_blob)
        is_susp_app_rule = any(tok in fw_blob for tok in ("\\temp\\", "\\public\\", "\\appdata\\", "\\programdata\\", "/tmp/"))
        if is_disable_profile or is_susp_app_rule:
            return [_hit(event, "IMPAIR_FIREWALL_RULE_CHANGE", 0.84, ("TA0112",), f"Suspicious Windows Firewall rule/profile modification ({et}): {event.target_path[:100]}")]
        return []

    if et == "WinTS:1149":
        src_cls = ip_class(event.src_ip)
        if src_cls == "ext":
            return [_hit(event, "INIT_EXT_WIN_LOGON", 0.84, ("TA0001",), f"External RDP authentication (WinTS:1149) from {event.src_ip} for {event.user}")]
        if src_cls == "int":
            return [_hit(event, "LATERAL_RDP_LOGON", 0.80, ("TA0008",), f"Internal RDP authentication (WinTS:1149) from {event.src_ip} for {event.user}")]
        return []

    if et in {"WinDef:1116", "WinDef:1117"}:
        threat = str(event.extra.get("ThreatName") or event.target_path or event.summary or "").strip()
        if threat:
            return [_hit(event, "DEFENDER_THREAT_ALERT", 0.84, ("TA0002",), f"Windows Defender malware detection ({et}): {threat[:100]}")]
        return []

    if et == "WinDef:5001":
        return [_hit(event, "IMPAIR_DEFENDER_DISABLED", 0.90, ("TA0112",), "Windows Defender real-time protection disabled (WinDef:5001)")]

    if et == "WinDef:5007":
        if is_defender_5007_impair(event):
            return [_hit(event, "IMPAIR_DEFENDER_CONFIG_CHANGE", 0.83, ("TA0112",), f"Windows Defender protection disabled or exclusion added (WinDef:5007): {str(event.extra.get('New Value') or event.target_path)[:100]}")]
        return []

    if et == "WinSec:5136":
        attr_low = str(event.extra.get("AttributeLDAPDisplayName") or "").strip().lower()
        obj_low = f"{event.target_path} {event.extra.get('ObjectDN', '')} {event.summary}".lower()
        if attr_low in {"msds-allowedtoactonbehalfofotheridentity", "gpcfilesyspath", "gplink"} or (
            attr_low == "ntsecuritydescriptor" and "adminsdholder" in obj_low
        ):
            return [_hit(event, "PRIV_AD_LDAP_ABUSE", 0.84, ("TA0004", "TA0003"), f"Sensitive AD LDAP attribute modified ({attr_low})")]
        return []

    return None


def _eval_registry_rules(event: NormalizedEvent) -> list[CandidateHit] | None:
    et = event.event_type
    if et not in {"Sysmon:12", "Sysmon:13"} and not (
        et.startswith("eCAR:REGISTRY:") and event.action.upper() in {"ADD", "EDIT", "SET", "MODIFY", "CREATE"}
    ):
        return None
    tgt_win = event.target_path.replace("/", "\\")
    tgt_low = tgt_win.lower()
    details = str(event.extra.get("Details") or event.extra.get("registry_value") or event.extra.get("value") or "").lower()
    if tgt_win and _UAC_BYPASS_REG_RE.search(tgt_win):
        return [_hit(event, "PRIVESC_UAC_BYPASS", 0.93, ("TA0004",), f"UAC bypass registry hijack: {event.target_path[:120]}")]
    if tgt_win and _REG_SEC_SVC_START_RE.search(tgt_win) and ("0x00000004" in details or details.strip() == "4"):
        return [_hit(event, "IMPAIR_REGISTRY_SECURITY", 0.93, ("TA0112",), f"Security or logging service startup disabled via registry: {event.target_path[:120]}")]
    if (
        tgt_win
        and (
            "\\windows defender\\real-time protection\\disablerealtimemonitoring" in tgt_low
            or "\\policies\\microsoft\\windows defender\\disableantispyware" in tgt_low
        )
        and ("0x00000001" in details or details.strip() == "1")
    ):
        return [_hit(event, "IMPAIR_REGISTRY_SECURITY", 0.91, ("TA0112",), f"Windows Defender real-time protection disabled via registry: {event.target_path[:120]}")]
    if (
        et != "Sysmon:12"
        and tgt_win
        and "\\control\\crashcontrol\\crashdumpenabled" in tgt_low
        and ("0x00000000" in details or details.strip() == "0")
        and path_basename(event.image_path) not in _REG_OS_WRITERS
    ):
        return [_hit(event, "IMPAIR_CRASH_DUMP_CONFIG", 0.84, ("TA0112",), f"Windows crash dump disabled via registry: {event.target_path[:120]}")]
    if (
        et != "Sysmon:12"
        and tgt_win
        and "\\windows defender\\exclusions\\" in tgt_low
        and path_basename(event.image_path) not in _DEFENDER_SYS_PROCS
    ):
        return [_hit(event, "IMPAIR_DEFENDER_REG_EXCLUSION", 0.85, ("TA0112",), f"Windows Defender exclusion modified via registry: {event.target_path[:120]}")]
    if et != "Sysmon:12" and tgt_win and _REG_HIJACK_PERSIST_RE.search(tgt_win) and details.strip():
        img_base = path_basename(event.image_path)
        det_clean = details.strip(' "\'')
        is_default_winlogon = (
            (tgt_low.endswith("\\winlogon\\shell") and det_clean == "explorer.exe")
            or (tgt_low.endswith("\\winlogon\\userinit") and det_clean.rstrip(",") == "c:\\windows\\system32\\userinit.exe")
            or (
                (tgt_low.endswith("\\appinit_dlls") or tgt_low.endswith("\\userinitmprlogonscript"))
                and det_clean in {"", "(empty)"}
            )
            or (
                "\\control\\lsa\\" in tgt_low
                and img_base in _REG_OS_WRITERS
                and not any(tok in details for tok in _REG_SUSPICIOUS_VAL_TOKENS)
            )
        )
        if not is_default_winlogon:
            return [
                _hit(
                    event,
                    "PERSIST_REGISTRY_HIJACK",
                    0.89,
                    ("TA0003",),
                    f"Registry Winlogon/AppInit/LSA/LogonScript persistence modification: {event.target_path[:120]}",
                )
            ]
    if et != "Sysmon:12" and tgt_win and _REG_SVC_IMAGEPATH_RE.search(tgt_win) and details.strip():
        img_base = path_basename(event.image_path)
        has_susp_svc = (
            any(tok in details for tok in _REG_SUSPICIOUS_VAL_TOKENS)
            or any(tok in details for tok in _REG_LOLBIN_VAL_TOKENS)
            or "%comspec%" in details
            or "psexesvc" in details
        )
        if has_susp_svc:
            return [
                _hit(
                    event,
                    "PERSIST_REGISTRY_SERVICE",
                    0.89,
                    ("TA0003", "TA0004"),
                    f"Suspicious service ImagePath modified via registry: {event.target_path[:120]}",
                )
            ]
        det_stripped = details.strip()
        is_std_svc = det_stripped.startswith(_REG_STD_SVC_PATH_PREFIXES) or img_base in _REG_OS_WRITERS
        if not is_std_svc:
            return [
                _hit(
                    event,
                    "PERSIST_REGISTRY_SERVICE",
                    0.84,
                    ("TA0003",),
                    f"Non-standard service ImagePath modified via registry: {event.target_path[:120]}",
                )
            ]
    if et != "Sysmon:12" and tgt_win and _REG_RUN_KEY_RE.search(tgt_win):
        img_base = path_basename(event.image_path)
        is_ifeo = "\\image file execution options\\" in tgt_low
        has_susp_tok = any(tok in details for tok in _REG_SUSPICIOUS_VAL_TOKENS)
        uses_lolbin = any(tok in details for tok in _REG_LOLBIN_VAL_TOKENS)
        is_self_appdata_autorun = (
            not is_ifeo
            and not uses_lolbin
            and "http://" not in details
            and "https://" not in details
            and _is_same_appdata_self_autorun(event.image_path, details)
        )
        is_susp_val = is_ifeo or ((has_susp_tok or uses_lolbin) and not is_self_appdata_autorun)
        is_benign_os_val = (
            False
            if is_susp_val
            else bool(
                is_self_appdata_autorun
                or (
                    details
                    and (
                        details.startswith(
                            ("c:\\windows\\system32\\", '"c:\\windows\\system32\\', "c:\\program files\\windows defender\\")
                        )
                        or img_base in _REG_OS_WRITERS
                    )
                )
            )
        )
        if not is_benign_os_val:
            return [
                _hit(
                    event,
                    "PERSIST_REGISTRY_RUN",
                    0.88 if is_susp_val else 0.83,
                    ("TA0003",),
                    f"Registry autorun/IFEO persistence modification: {event.target_path[:120]}",
                )
            ]
    return []


def _eval_file_and_module_rules(event: NormalizedEvent) -> list[CandidateHit] | None:
    et = event.event_type
    if et == "Sysmon:15":
        tgt_norm = norm_path(event.target_path)
        last_colon = tgt_norm.rfind(":")
        last_slash = tgt_norm.rfind("/")
        if last_colon > 1 and last_colon > last_slash:
            stream_part = tgt_norm[last_colon + 1 :].strip()
            contents_low = str(event.extra.get("Contents") or "").strip().lower()
            if (
                stream_part
                and stream_part not in _ADS_BENIGN_STREAMS
                and (
                    stream_part.endswith(_ADS_EXEC_EXTS)
                    or contents_low.startswith("mz")
                    or any(tok in contents_low for tok in _ADS_SCRIPT_CONTENT_TOKENS)
                )
            ):
                return [
                    _hit(
                        event,
                        "EVASION_ADS_PAYLOAD_WRITE",
                        0.88,
                        ("TA0005",),
                        f"Executable or script Alternate Data Stream written (Sysmon:15): {event.target_path[:120]}",
                    )
                ]
        return []

    if et == "eCAR:FILE:DELETE":
        tgt_norm = norm_path(event.target_path)
        img_base = path_basename(event.image_path)
        if tgt_norm in _LINUX_LOG_CFG_PATHS and img_base not in _LINUX_LOG_CFG_EXEMPT_WRITERS:
            return [_hit(event, "IMPAIR_DEFENSES_OR_LOGGING", 0.88, ("TA0112",), f"Linux logging/audit config deleted: {event.target_path[:120]}")]
        return None

    if et in {"Sysmon:11", "eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "eCAR:FILE:MODIFY"}:
        out: list[CandidateHit] = []
        tgt_norm = norm_path(event.target_path)
        if not tgt_norm:
            return out
        img_base = path_basename(event.image_path)
        if tgt_norm in _LINUX_LOG_CFG_PATHS and img_base not in _LINUX_LOG_CFG_EXEMPT_WRITERS:
            out.append(_hit(event, "IMPAIR_DEFENSES_OR_LOGGING", 0.88, ("TA0112",), f"Linux logging/audit config modified: {event.target_path[:120]}"))
        if (
            ("/start menu/programs/startup/" in tgt_norm and not tgt_norm.endswith("/desktop.ini"))
            or (tgt_norm.startswith("/etc/systemd/system/") and tgt_norm.endswith((".service", ".timer")))
            or tgt_norm.endswith("/.ssh/authorized_keys")
            or tgt_norm.startswith("/etc/cron.d/")
            or tgt_norm.startswith("/var/spool/cron/")
        ):
            out.append(_hit(event, "PERSIST_FILE_WRITE", 0.88, ("TA0003",), f"Persistence file written: {event.target_path[:120]}"))
        if any(m in tgt_norm for m in _WEBROOT_PATH_MARKERS) and tgt_norm.endswith(_WEBSHELL_SCRIPT_EXTS):
            out.append(_hit(event, "PERSIST_WEBSHELL_DROP", 0.90, ("TA0003", "TA0001"), f"Web script dropped into web root: {event.target_path[:120]}"))
        img_norm = norm_path(event.image_path)
        is_pf_app_sys_dll_write = (
            et in {"eCAR:FILE:WRITE", "eCAR:FILE:MODIFY"}
            and img_norm.startswith(("c:/program files/", "c:/program files (x86)/"))
            and tgt_norm.startswith(("c:/windows/system32/", "c:/windows/syswow64/"))
        )
        if (
            tgt_norm.startswith("c:/windows/")
            and not tgt_norm.startswith(_BENIGN_SYS_WRITE_PREFIXES)
            and "/temporary asp.net files/" not in tgt_norm
            and tgt_norm.endswith((".dll", ".exe"))
            and img_base not in _SYS_BIN_OS_WRITERS
            and not is_pf_app_sys_dll_write
        ):
            out.append(_hit(event, "EVASION_SYSTEM_BIN_WRITE", 0.85, ("TA0005",), f"Executable/DLL written into Windows system directory: {event.target_path[:120]}"))
        return out

    if et in {"eCAR:FILE:READ", "eCAR:FILE:OPEN"}:
        tgt_norm = norm_path(event.target_path)
        img_base = path_basename(event.image_path)
        if tgt_norm == "/etc/shadow" and img_base not in _SHADOW_AUTH_DAEMONS:
            is_priv = event.user.strip().lower() in _PRIV_LINUX_USERS
            return [_hit(event, "CRED_SHADOW_ACCESS", 0.88 if is_priv else 0.80, ("TA0006",), f"Non-auth process read /etc/shadow: {event.image_path}")]
        return []

    if et in {"eCAR:MODULE:LOAD", "Sysmon:7"}:
        tgt_low = event.target_path.replace("/", "\\").lower()
        tgt_slash = norm_path(event.target_path)
        img_slash = norm_path(event.image_path)
        is_pf_jna = img_slash.startswith(("c:/program files/", "c:/program files (x86)/")) and bool(_JNA_TEMP_DLL_RE.search(tgt_slash))
        is_exempt_app = any(tok in tgt_slash for tok in _USER_DLL_APP_EXEMPT)
        if (
            _SUSPICIOUS_DLL_PATH_RE.search(tgt_slash)
            and "\\programdata\\microsoft\\windows defender\\" not in tgt_low
            and not is_pf_jna
            and not is_exempt_app
            and not is_same_appdata_bundle(event.image_path, event.target_path)
        ):
            return [_hit(event, "EVASION_USER_PATH_DLL_LOAD", 0.80, ("TA0005",), f"DLL loaded from user-writable path: {event.target_path}")]
        return []

    return None


def _eval_network_and_web_rules(event: NormalizedEvent) -> list[CandidateHit] | None:
    src = event.source_type
    et = event.event_type
    if src in {"web_access", "zeek_http"}:
        out: list[CandidateHit] = []
        if event.url and _SUSPICIOUS_WEB_URI_RE.search(_decode_url_twice(event.url)):
            out.append(_hit(event, "INIT_WEB_EXPLOIT_OR_SHELL", 0.88, ("TA0001",), f"Suspicious web exploit/webshell request: {event.url[:120]}"))
        ua_text = str(event.extra.get("user_agent") or "")
        if ua_text and _WEB_SCANNER_UA_RE.search(ua_text) and ip_class(event.src_ip) != "local":
            out.append(_hit(event, "RECON_WEB_SCANNER", 0.86, ("TA0043",), f"Automated web/vulnerability scanner user-agent: {ua_text[:100]}"))
        if src == "zeek_http" and event.action.upper() in {"POST", "PUT"} and ip_class(event.dst_ip) == "ext":
            req_len = safe_int(event.extra.get("request_body_len"))
            is_infra_dom = bool(event.domain and is_strict_benign_infra_domain(event.domain))
            if req_len >= EXFIL_HTTP_POST_MIN_BYTES and not is_infra_dom:
                out.append(_hit(event, "EXFIL_HTTP_POST_UPLOAD", 0.84, ("TA0010",), f"Large external HTTP {event.action.upper()} upload ({req_len} bytes) to {event.dst_ip}:{event.dst_port}"))
        return out

    if src == "web_error":
        sum_low = (event.summary or "").lower()
        if any(tok in sum_low for tok in ("webshell", "${jndi:", "cmd.exe", "/bin/sh", "/bin/bash", "eval(", "system(")):
            return [_hit(event, "INIT_WEB_EXPLOIT_OR_SHELL", 0.85, ("TA0001",), f"Suspicious web error exploit indicator: {event.summary[:120]}")]
        return []

    if src == "zeek_files":
        fsrc = str(event.extra.get("source") or "").strip().lower()
        fn_low = (event.target_path or "").strip().lower()
        if fsrc == "smtp" and ip_class(event.src_ip) == "ext" and any(fn_low.endswith(ext) for ext in _SMTP_RISKY_EXTS):
            return [_hit(event, "INIT_SUSPICIOUS_EXT_SMTP", 0.82, ("TA0001",), f"Suspicious external SMTP attachment transferred: {event.target_path[:100]}")]
        return []

    if src == "zeek_x509":
        subj = str(event.extra.get("certificate.subject", "")).strip()
        iss = str(event.extra.get("certificate.issuer", "")).strip()
        if subj and iss and subj == iss and _IP_CN_RE.search(subj):
            return [_hit(event, "C2_SELF_SIGNED_IP_CERT", 0.90, ("TA0011",), f"Self-signed TLS certificate issued to bare IP: {subj}")]
        return []

    if src in {"zeek_conn", "zeek_ssl"}:
        out = []
        if src == "zeek_conn" and ip_class(event.dst_ip) == "ext":
            orig_bytes = safe_int(event.extra.get("orig_bytes")) or safe_int(event.extra.get("orig_ip_bytes"))
            resp_bytes = safe_int(event.extra.get("resp_bytes")) or safe_int(event.extra.get("resp_ip_bytes"))
            is_infra_dom = bool(event.domain and is_strict_benign_infra_domain(event.domain))
            if not is_infra_dom:
                if orig_bytes >= EXFIL_CONN_LARGE_BYTES:
                    out.append(_hit(event, "EXFIL_LARGE_EXT_UPLOAD", 0.84, ("TA0010",), f"Large external outbound transfer ({orig_bytes} bytes) to {event.dst_ip}:{event.dst_port}"))
                elif orig_bytes >= EXFIL_CONN_ASYM_MIN_BYTES and orig_bytes >= 5 * max(resp_bytes, 1):
                    out.append(_hit(event, "EXFIL_HIGH_RATIO_EXT_UPLOAD", 0.82, ("TA0010",), f"Asymmetric high-upload external transfer ({orig_bytes}B out / {resp_bytes}B in) to {event.dst_ip}:{event.dst_port}"))
        d_cls = ip_class(event.dst_ip)
        if event.dst_port in _SUSPICIOUS_C2_PORTS and d_cls in {"int", "ext"}:
            c2_score = 0.86 if d_cls == "ext" else 0.82
            out.append(_hit(event, "C2_SUSPICIOUS_PORT", c2_score, ("TA0011",), f"Connection to high-risk C2/reverse-shell port {event.dst_ip}:{event.dst_port}"))
        return out

    if et in {"eCAR:FLOW:CONNECT", "Sysmon:3"}:
        out = []
        d_cls = ip_class(event.dst_ip)
        if d_cls == "ext":
            bytes_sent = safe_int(event.extra.get("bytes_sent"))
            bytes_recv = safe_int(event.extra.get("bytes_received"))
            is_infra_dom = bool(event.domain and is_strict_benign_infra_domain(event.domain))
            if not is_infra_dom:
                if bytes_sent >= EXFIL_CONN_LARGE_BYTES:
                    out.append(_hit(event, "EXFIL_LARGE_EXT_UPLOAD", 0.84, ("TA0010",), f"Large external outbound flow ({bytes_sent} bytes) to {event.dst_ip}:{event.dst_port}"))
                elif bytes_sent >= EXFIL_CONN_ASYM_MIN_BYTES and bytes_sent >= 5 * max(bytes_recv, 1):
                    out.append(_hit(event, "EXFIL_HIGH_RATIO_EXT_UPLOAD", 0.82, ("TA0010",), f"Asymmetric high-upload external flow ({bytes_sent}B out / {bytes_recv}B in) to {event.dst_ip}:{event.dst_port}"))
        if event.dst_port in _SUSPICIOUS_C2_PORTS and d_cls in {"int", "ext"}:
            c2_score = 0.86 if d_cls == "ext" else 0.82
            out.append(_hit(event, "C2_SUSPICIOUS_PORT", c2_score, ("TA0011",), f"Flow to high-risk C2/reverse-shell port {event.dst_ip}:{event.dst_port}"))
        return out

    if src == "zeek_dce_rpc":
        ep = str(event.extra.get("endpoint", "")).lower()
        op = str(event.extra.get("operation", "")).lower()
        if "drsuapi" in ep or "drsgetncchanges" in op:
            return [_hit(event, "CRED_DCSYNC_REPLICATION", 0.93, ("TA0006",), f"Zeek DCE-RPC DCSync operation: {ep}/{op}")]
        if (
            ("svcctl" in ep and any(tok in op for tok in ("createservice", "startservice", "changeserviceconfig")))
            or ("atsvc" in ep or "itaskschedulerservice" in ep) and any(tok in op for tok in ("registertask", "jobadd"))
        ):
            return [_hit(event, "LATERAL_DCERPC_REMOTE_EXEC", 0.84, ("TA0008", "TA0002"), f"Zeek DCE-RPC remote service/task operation: {ep}/{op}")]
        return []

    if src in {"zeek_smb_files", "zeek_smb_mapping"}:
        tgt_low = event.target_path.lower()
        if any(sh in tgt_low for sh in ("\\admin$", "\\c$")) and any(
            tgt_low.endswith(ext) for ext in (".exe", ".dll", ".ps1", ".bat", ".vbs", ".msi")
        ):
            return [_hit(event, "LATERAL_SMB_ADMIN_SHARE", 0.88, ("TA0008",), f"Executable/script transferred over administrative SMB share: {event.target_path[:120]}")]
        return []

    if src == "zeek_dns" or et == "Sysmon:22":
        if event.domain and _is_suspicious_dns_tunnel(event.domain):
            return [_hit(event, "C2_DNS_TUNNEL_SUSPICIOUS", 0.80, ("TA0011",), f"High-entropy long subdomain DNS query: {event.domain[:100]}")]
        return []

    return None


def _eval_syslog_rules(event: NormalizedEvent) -> list[CandidateHit] | None:
    if event.source_type != "syslog":
        return None
    if event.action.lower() == "sshd":
        if event.extra.get("auth_outcome") == "accepted" and ip_class(event.src_ip) == "ext":
            return [_hit(event, "INIT_EXT_SSH_LOGIN", 0.82, ("TA0001",), f"Accepted SSH login from external IP {event.src_ip} for {event.user}")]
        return []
    if "entered promiscuous mode" in (event.summary or "").lower():
        return [_hit(event, "COLLECT_NET_SNIFF_PROMISC", 0.88, ("TA0009",), f"Network interface entered promiscuous sniffing mode: {event.summary[:100]}")]
    return None


def _eval_process_creation_rules(event: NormalizedEvent) -> list[CandidateHit]:
    hits: list[CandidateHit] = []
    if event.event_type not in {"eCAR:PROCESS:CREATE", "Sysmon:1", "WinSec:4688"}:
        return hits
    pimg_low = event.parent_image.lower()
    img_low = event.image_path.lower()
    pimg_base = path_basename(event.parent_image)
    img_base = path_basename(event.image_path)

    if pimg_base == "wsmprovhost.exe" and img_base in {"powershell.exe", "pwsh.exe", "cmd.exe"}:
        is_benign_winrm_wrapper = False
        if event.command_line:
            dec_w = decode_ps_encoded_command(event.command_line) or ""
            dec_low = dec_w.lower()
            if dec_low and not _PS_SUSPICIOUS_DECODED_RE.search(dec_w) and (
                ("$exec_wrapper_str" in dec_low and "chcp.com 65001" in dec_low)
                or ("powercfg" in dec_low and "[console]::inputencoding" in dec_low)
            ):
                is_benign_winrm_wrapper = True
        if not is_benign_winrm_wrapper:
            hits.append(_hit(event, "LATERAL_WMI_WINRM_CHILD", 0.88, ("TA0008", "TA0002"), f"Remote WinRM host (wsmprovhost.exe) spawned shell: {event.image_path}"))
    elif pimg_base == "wmiprvse.exe" and (
        img_base in {"powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "mshta.exe", "regsvr32.exe"}
        or any(tok in img_low for tok in ("\\temp\\", "\\public\\", "\\appdata\\", "\\programdata\\"))
    ):
        hits.append(_hit(event, "LATERAL_WMI_CHILD", 0.86, ("TA0008", "TA0002"), f"WMI provider host (wmiprvse.exe) spawned shell/payload: {event.image_path}"))
    elif pimg_base == "mmc.exe" and img_base in {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "mshta.exe"}:
        hits.append(_hit(event, "LATERAL_DCOM_CHILD", 0.84, ("TA0008", "TA0002"), f"DCOM host (mmc.exe) spawned shell/script: {event.image_path}"))
    elif pimg_base == "scrcons.exe" and img_base in {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "mshta.exe"}:
        hits.append(_hit(event, "PERSIST_WMI_CONSUMER_CHILD", 0.85, ("TA0003", "TA0002"), f"WMI active script consumer (scrcons.exe) spawned shell/script: {event.image_path}"))

    if (
        (pimg_base in _UAC_BYPASS_BINS and img_base in {"powershell.exe", "pwsh.exe", "cmd.exe"})
        or (img_base in _UAC_BYPASS_BINS and pimg_base in {"powershell.exe", "pwsh.exe", "cmd.exe"})
    ):
        hits.append(_hit(event, "PRIVESC_UAC_BYPASS", 0.90, ("TA0004",), f"UAC bypass execution chain ({pimg_base} -> {img_base})"))

    pcmd_low = str(event.extra.get("ParentCommandLine") or event.extra.get("parent_command_line") or "").lower()
    p_web_blob = f"{pimg_low} {pcmd_low}".replace("\\", "/")
    if any(
        w in p_web_blob
        for w in (
            "/w3wp.exe",
            "w3wp.exe",
            "iisexpress",
            "/httpd",
            "httpd.exe",
            "/nginx",
            "nginx.exe",
            "/apache",
            "tomcat",
            "catalina",
            "jetty",
            "jboss",
            "wildfly",
            "weblogic",
            "php-fpm",
            "gunicorn",
            "uwsgi",
        )
    ) and any(
        sh in img_low
        for sh in ("cmd.exe", "powershell.exe", "pwsh.exe", "/sh", "/bash", "/dash", "whoami", "net.exe", "/wget", "/nc", "python")
    ):
        hits.append(_hit(event, "EXEC_WEBSHELL_CHILD", 0.93, ("TA0002", "TA0001"), f"Web/app server spawned shell/command process: {event.image_path}"))

    if any(op in pimg_low for op in _OFFICE_PARENTS) and any(
        img_low.endswith(ch) or f"\\{ch}" in img_low for ch in _SCRIPT_CHILDREN
    ):
        hits.append(_hit(event, "EXEC_OFFICE_MACRO_CHILD", 0.91, ("TA0002", "TA0001"), f"Office application spawned scripting/shell child: {event.image_path}"))

    if _SUSPICIOUS_LINUX_EXEC_PATH_RE.match(event.image_path) and not event.image_path.lower().startswith("/tmp/go-build"):
        hits.append(_hit(event, "EXEC_TEMP_SHM_BINARY", 0.88, ("TA0002", "TA0005"), f"Execution of binary from temporary/memory path: {event.image_path}"))

    orig_raw = str(event.extra.get("OriginalFileName") or event.extra.get("original_file_name") or "").strip()
    orig_fn = path_basename(orig_raw)
    if orig_fn in _MASQ_SENSITIVE_ORIG_NAMES and is_masqueraded_orig_name(orig_raw, img_base):
        hits.append(_hit(event, "EVASION_MASQUERADE_ORIG_FILENAME", 0.86, ("TA0005", "TA0002"), f"Renamed system binary executed ({img_base} with OriginalFileName={orig_fn})"))

    return hits


def _eval_command_rules(event: NormalizedEvent, cmd_text: str) -> list[CandidateHit]:
    hits: list[CandidateHit] = []
    if event.event_type == "WinPS:4104":
        if event.extra.get("script_block_continuation"):
            return hits
        script_text = str(event.extra.get("ScriptBlockText") or cmd_text)
        if any(pat.search(script_text) for pat in _PS4104_PATTERNS):
            ps_tactics = (
                ("TA0002", "TA0005")
                if _PS_EVASION_RE.search(script_text)
                and not is_benign_ops_ps_wrapper(event, script_text.lower())
                else ("TA0002",)
            )
            hits.append(_hit(event, "EXEC_PS4104_MALICIOUS_SCRIPT", 0.93, ps_tactics, f"Suspicious PowerShell 4104 script block: {script_text[:100]}"))

    cmd_low = cmd_text.lower()
    has_http = "http://" in cmd_low or "https://" in cmd_low

    if ("curl" in cmd_low or "scp" in cmd_low or "rsync" in cmd_low or "rclone" in cmd_low) and (
        (_CURL_UPLOAD_RE.search(cmd_text) and (has_external_url_or_ip(cmd_text) or bool(_SENSITIVE_EXFIL_FILE_RE.search(cmd_text))))
        or _SCP_UPLOAD_RE.search(cmd_text)
        or _RCLONE_EXFIL_RE.search(cmd_text)
    ):
        hits.append(_hit(event, "EXFIL_CMD_UPLOAD", 0.89, ("TA0010",), f"Command-line file upload/exfiltration: {cmd_text[:110]}"))

    if any(tok in cmd_low for tok in _TUNNEL_FAST_TOKENS) and _TUNNEL_PROXY_RE.search(cmd_text):
        hits.append(_hit(event, "C2_TUNNEL_PROXY_TOOL", 0.87, ("TA0011",), f"C2 tunneling or proxy utility invoked: {cmd_text[:110]}"))

    if has_http and (
        (_WEBDAV_MOUNT_CMD_RE.search(cmd_text) and has_external_url_or_ip(cmd_text))
        or is_external_ps_post_exfil(cmd_text)
    ):
        hits.append(_hit(event, "EXFIL_WEBDAV_OR_PS_UPLOAD", 0.85, ("TA0010",), f"WebDAV share mount or PowerShell HTTP POST upload to external endpoint: {cmd_text[:110]}"))

    if "systemctl" in cmd_low:
        m_sys_en = _SYSTEMCTL_ENABLE_RE.search(cmd_text)
        if m_sys_en and m_sys_en.group(1).lower() not in _STANDARD_LINUX_SERVICES and not m_sys_en.group(1).lower().startswith("systemd-"):
            hits.append(_hit(event, "PERSIST_MECHANISM", 0.83, ("TA0003",), f"Custom Linux systemd service enabled/started: {m_sys_en.group(1)}"))

    if has_http and ("curl" in cmd_low or "wget" in cmd_low):
        is_linux_elevated = (
            (event.source_type == "syslog" and event.action.lower() == "sudo")
            or (
                event.source_type in {"bash_history", "auditd", "ecar"}
                and not event.image_path.lower().startswith("c:")
                and (
                    "sudo " in cmd_low
                    or event.user.strip().lower() in {"root", "0"}
                )
            )
        )
        if (
            is_linux_elevated
            and _LINUX_REMOTE_FETCH_CMD_RE.search(cmd_text)
            and not _CURL_UPLOAD_RE.search(cmd_text)
            and has_external_url_or_ip(cmd_text)
            and _LINUX_FETCH_PAYLOAD_RE.search(cmd_text)
            and not any(tok in cmd_low for tok in _LINUX_PKG_REPO_MARKERS)
        ):
            hits.append(
                _hit(
                    event,
                    "EXEC_LINUX_SUDO_REMOTE_FETCH",
                    0.85,
                    ("TA0011", "TA0002"),
                    f"Elevated Linux remote payload fetch: {cmd_text[:110]}",
                )
            )
        if (
            "chmod" in cmd_low
            and _LINUX_FETCH_CHMOD_RE.search(cmd_text)
            and has_external_url_or_ip(cmd_text)
            and not any(tok in cmd_low for tok in _LINUX_PKG_REPO_MARKERS)
        ):
            hits.append(
                _hit(
                    event,
                    "EXEC_LINUX_FETCH_CHMOD",
                    0.87,
                    ("TA0002", "TA0011"),
                    f"Remote payload downloaded and marked executable via chmod: {cmd_text[:110]}",
                )
            )

    if (
        ("ssh" in cmd_low or "scp" in cmd_low)
        and not any(h.rule_id == "EXFIL_CMD_UPLOAD" for h in hits)
        and _LATERAL_SSH_RE.search(cmd_text)
        and not has_external_ip(cmd_text)
    ):
        hits.append(_hit(event, "LATERAL_SSH_MOVEMENT", 0.83, ("TA0008",), f"Internal SSH key/password or SCP lateral transfer: {cmd_text[:110]}"))

    cmd_pad = f" {cmd_low} "
    if any(tok in cmd_pad for tok in ("powershell", "pwsh", " -enc", " /enc", " -ec ", " /ec ", " -e ", " /e ")):
        decoded = decode_ps_encoded_command(cmd_text)
        if decoded and _PS_SUSPICIOUS_DECODED_RE.search(decoded):
            enc_tactics = (
                ("TA0002", "TA0005")
                if _PS_EVASION_RE.search(decoded) and not is_benign_ops_ps_wrapper(event, decoded.lower())
                else ("TA0002",)
            )
            hits.append(_hit(event, "EXEC_PS_ENCODED", 0.94, enc_tactics, f"Decoded suspicious PowerShell EncodedCommand: {decoded[:100]}"))

    for rule in UNIVERSAL_RULES:
        if rule.fast_tokens and not any(tok in cmd_low for tok in rule.fast_tokens):
            continue
        if rule.exclude_patterns and any(p.search(cmd_text) for p in rule.exclude_patterns):
            continue
        if any(p.search(cmd_text) for p in rule.patterns):
            rule_score = rule.score
            rule_tactics = rule.tactics
            if rule.rule_id == "CRED_SHADOW_ACCESS":
                is_priv = event.user.strip().lower() in _PRIV_LINUX_USERS or "sudo" in cmd_low or event.action.lower() == "sudo"
                rule_score = 0.88 if is_priv else 0.80
            elif rule.rule_id == "EXEC_PS_CRADLE" and _PS_EVASION_RE.search(cmd_text):
                dec_cradle = decode_ps_encoded_command(cmd_text) or ""
                if not is_benign_ops_ps_wrapper(event, dec_cradle.lower()):
                    rule_tactics = ("TA0002", "TA0005")
            hits.append(_hit(event, rule.rule_id, rule_score, rule_tactics, rule.reason))
    return hits


def _eval_named_pipe_rules(event: NormalizedEvent) -> list[CandidateHit]:
    pipe_low = str(event.extra.get("PipeName") or event.extra.get("pipe_name") or event.target_path or "").strip().lower()
    if not pipe_low:
        return []
    img_base = path_basename(event.image_path)
    if any(sig in pipe_low for sig in ("msagent_", "msse-", "postex_", "mojo.5688.8052.183894939787088877")):
        return [_hit(event, "C2_SUSPICIOUS_NAMED_PIPE", 0.84, ("TA0011", "TA0005"), f"Suspicious C2 named pipe: {pipe_low[:100]}")]
    if img_base != "system" and any(sig in pipe_low for sig in ("psexesvc", "remcom_communicat", "csexecsvc", "paexec")):
        pipe_score = 0.86 if any(sig in pipe_low for sig in ("psexesvc", "paexec", "csexecsvc")) else 0.82
        return [_hit(event, "LATERAL_NAMED_PIPE", pipe_score, ("TA0008",), f"Lateral remote-execution named pipe: {pipe_low[:100]}")]
    return []


def _extract_ids_mitre_tactics(event: NormalizedEvent) -> list[str]:
    tactics: list[str] = []

    def _collect(val: object) -> None:
        if isinstance(val, dict):
            for key in ("tactic", "id"):
                if key in val:
                    _collect(val[key])
            return
        if isinstance(val, (list, tuple, set)):
            for item in val:
                _collect(item)
            return
        if isinstance(val, str):
            s_val = val.strip()
            if not s_val:
                return
            mapped = _MITRE_TACTIC_NAME_TO_ID.get(s_val.lower())
            if mapped and mapped not in tactics:
                tactics.append(mapped)
            for tok in re.findall(r"TA\d{4}", s_val.upper()):
                if tok not in tactics:
                    tactics.append(tok)

    _collect(event.extra.get("mitre_tactics"))
    _collect(event.extra.get("mitre"))
    return tactics


def evaluate_universal_rules(event: NormalizedEvent) -> list[CandidateHit]:
    if event.event_type in {"Sysmon:17", "Sysmon:18"}:
        return _eval_named_pipe_rules(event)

    pipe_hits = _eval_named_pipe_rules(event) if event.extra.get("pipe_name") else []

    for evaluator in (
        _eval_process_access_and_thread,
        _eval_windows_telemetry,
        _eval_registry_rules,
        _eval_file_and_module_rules,
        _eval_network_and_web_rules,
        _eval_syslog_rules,
    ):
        res = evaluator(event)
        if res is not None:
            return pipe_hits + res if pipe_hits else res

    ids_hits: list[CandidateHit] = []
    if event.source_type == "ids_alert":
        sev_low = str(event.extra.get("severity") or "").strip().lower()
        prio = safe_int(event.extra.get("priority"))
        rlevel = safe_int(event.extra.get("rule_level"))
        is_high = rlevel >= 10 or prio in {1, 2} or sev_low in {"high", "critical"}
        if is_high:
            tactics = _extract_ids_mitre_tactics(event)
            if not tactics:
                sum_low = (event.summary or "").lower()
                if any(k in sum_low for k in ("c2", "beacon", "trojan", "cobalt", "sliver", "meterpreter")):
                    tactics = ["TA0011"]
                elif any(k in sum_low for k in ("scan", "recon", "probe")):
                    tactics = ["TA0043"]
                elif any(k in sum_low for k in ("exploit", "sqli", "rce", "webshell")):
                    tactics = ["TA0001"]
                else:
                    tactics = ["TA0002"]
            score = 0.86 if (rlevel >= 12 or prio == 1 or sev_low == "critical") else 0.82
            ids_hits.append(_hit(event, "IDS_HIGH_SEVERITY_ALERT", score, tuple(tactics[:2]), f"High-severity IDS/EDR alert: {event.summary[:120]}"))
        if not event.command_line and event.event_type not in _CMD_EVENT_TYPES:
            return pipe_hits + ids_hits

    if event.source_type != "ids_alert" and event.event_type not in _CMD_EVENT_TYPES and event.source_type != "syslog":
        return pipe_hits

    hits = pipe_hits + ids_hits + _eval_process_creation_rules(event)
    cmd_text = (
        event.command_line
        or (str(event.extra.get("ScriptBlockText") or "") if event.event_type == "WinPS:4104" else "")
        or event.summary
    )
    if cmd_text:
        seen_rids = {h.rule_id for h in hits}
        for ch in _eval_command_rules(event, cmd_text):
            if ch.rule_id not in seen_rids:
                seen_rids.add(ch.rule_id)
                hits.append(ch)
    return hits
