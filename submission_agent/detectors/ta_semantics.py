from __future__ import annotations

import re
from collections import defaultdict

from submission_agent.schema import (
    LATERAL_PORTS,
    CandidateHit,
    NormalizedEvent,
    decode_ps_encoded_command,
    ip_class,
    is_benign_infra_domain,
    path_basename,
    safe_int,
)
from submission_agent.validation import VALID_ATTACK_V19_TACTICS

EXFIL_CONN_LARGE_BYTES = 5_000_000
EXFIL_CONN_ASYM_MIN_BYTES = 1_000_000
EXFIL_HTTP_POST_MIN_BYTES = 500_000

PRIV_GROUP_TOKENS = (
    "domain admins",
    "enterprise admins",
    "administrators",
    "schema admins",
    "backup operators",
    "account operators",
    "remote desktop users",
)
KERB_INFRA_SPN_PREFIXES = (
    "host/",
    "ldap/",
    "cifs/",
    "dns/",
    "gc/",
    "time/",
    "wsman/",
    "restrictedkrbhost/",
)
DCSYNC_GUIDS = (
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
    "89e95b76-444d-4c62-991a-0facbeda640c",
)
LSASS_SAFE_PROCS = (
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
LSASS_CRED_MASKS = frozenset({0x0010, 0x0040, 0x1010, 0x1410, 0x1438, 0x1F0FFF, 0x1FFFFF})

_CURL_UPLOAD_FLAG_RE = re.compile(
    r"(?i:\bcurl(?:\.exe)?\b).*(?:\s-T\s|\s--upload-file[\s=]|\s--data-binary[\s=]@|\s-d\s+@|\s-F\s+[^\s]+=@)"
)
_RCLONE_EXFIL_FLAG_RE = re.compile(r"\brclone(?:\.exe)?\b.*\b(?:copy|sync|move)\b", re.IGNORECASE)
_SCP_EXT_IP_RE = re.compile(r"\b(?:scp|rsync)\b.*\b(\d{1,3}(?:\.\d{1,3}){3}):", re.IGNORECASE)
_PS_WEB_CMDLET_RE = re.compile(r"\b(?:invoke-restmethod|invoke-webrequest|irm|iwr)\b", re.IGNORECASE)
_PS_METHOD_POST_RE = re.compile(r"-method\s+[\"']?(?:post|put)[\"']?\b", re.IGNORECASE)
_PS_UPLOAD_BODY_RE = re.compile(r"-(?:infile|body)\b", re.IGNORECASE)
_PS_WEBCLIENT_UPLOAD_RE = re.compile(r"\.(?:uploadfile|uploadstring|uploaddata)\s*\(", re.IGNORECASE)
_AUDITPOL_DISABLE_RE = re.compile(
    r"\bauditpol(?:\.exe)?\s+(?:/clear\b|/remove\b|/set\b.*:(?:disable|none)\b)",
    re.IGNORECASE,
)
_IPV4_IN_TEXT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HTTP_HOST_RE = re.compile(r"https?://([a-z0-9.-]+)", re.IGNORECASE)
_IP_CN_RE = re.compile(r"CN=(?:\d{1,3}\.){3}\d{1,3}\b", re.IGNORECASE)
_MULTI_BACKSLASH_RE = re.compile(r"(?<=.)\\{2,}")
_MULTI_SLASH_RE = re.compile(r"(?<=.)/{2,}")
_ARCH_VER_SUFFIX_RE = re.compile(r"(?:[-_]?(?:x?64|x86|amd64|arm64|win32|win64|32|64)|[0-9]+(?:\.[0-9]+)*)$")
_DEFENDER_DISABLE_ZERO_RE = re.compile(r"=\s*(?:0x0+|0)\s*$")
_WEB_EXPLOIT_URI_RE = re.compile(
    r"(?:\.(?:jsp|jspx|asp|aspx|php|cgi|ashx)\?(?:cmd|exec|diag|c|q|action)=|"
    r"cmd\.exe|/bin/(?:ba)?sh|\$\{jndi:|\.\./\.\./|union\s+select|webshell|shell\.php|cmd\.jsp)",
    re.IGNORECASE,
)
_SCANNER_UA_RE = re.compile(
    r"(?:nikto/|sqlmap/|gobuster/|dirbuster|ffuf/|nuclei\b|wpscan|masscan/|nmap scripting engine|zgrab/|hydra\b)",
    re.IGNORECASE,
)
_TUNNEL_TOOL_RE = re.compile(
    r"\b(?:frpc|frps|chisel|ligolo|ngrok|cloudflared|gost)\b",
    re.IGNORECASE,
)

_PERSIST_EVENT_TYPES = frozenset(
    {"WinSec:4698", "WinSys:7045", "WinSec:4697", "Sysmon:19", "Sysmon:20", "Sysmon:21", "WinWMI:5861"}
)
_PERSIST_CMD_TOKENS = (
    "schtasks",
    "sc create",
    "new-service",
    "register-scheduledtask",
    "crontab",
    "authorized_keys",
    "systemctl enable",
    "ld.so.preload",
    "/etc/systemd/system/",
    "/etc/cron",
)
_LOLBIN_PROXY_BASES = frozenset(
    {
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "installutil.exe",
        "cmstp.exe",
        "regasm.exe",
        "regsvcs.exe",
        "odbcconf.exe",
    }
)
_LOLBIN_PROXY_CMDS = ("mshta ", "rundll32 ", "regsvr32 ", "certutil ", "bitsadmin ", "installutil ", "cmstp ")
_EXEC_EVENT_TYPES = frozenset(
    {
        "eCAR:PROCESS:CREATE",
        "Sysmon:1",
        "WinSec:4688",
        "WinPS:4104",
        "bash_history",
        "auditd:SYSCALL",
        "auditd:EXECVE",
    }
)
_EXEC_INTERPRETER_BASES = frozenset(
    {
        "sh",
        "bash",
        "dash",
        "zsh",
        "ash",
        "ksh",
        "csh",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
        "python",
        "python2",
        "python3",
        "python.exe",
        "perl",
        "ruby",
        "php",
        "expect",
    }
)
_EXEC_SCRIPT_OR_DROP_TOKENS = (
    "powershell",
    "pwsh",
    "cmd.exe",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "python",
    "/tmp/",
    "/dev/shm/",
    "/var/tmp/",
    "\\temp\\",
    "\\public\\",
    "-enc",
    "| iex",
    "|iex",
    "frombase64string",
    "downloadstring",
    "pty.spawn",
)
_CRED_CMD_TOKENS = (
    "lsass",
    "ntds",
    "/etc/shadow",
    "mimikatz",
    "sekurlsa",
    "rubeus",
    "secretsdump",
    "reg save hklm",
    "id_rsa",
    "id_ed25519",
    ".aws/credentials",
)
_DISCOVERY_CMD_TOKENS = (
    "whoami",
    "nltest",
    "dsquery",
    "sharphound",
    "bloodhound",
    "adfind",
    "seatbelt",
    "winpeas",
    "linpeas",
    "net group",
    "net localgroup",
    "net user",
    "net view",
    "systeminfo",
    "netstat",
    "ipconfig",
    "ifconfig",
    "hostname",
    "tasklist",
    "arp -a",
    "route print",
    "quser",
    "qwinsta",
    "uname -a",
    "ps aux",
    "/etc/passwd",
    "get-aduser",
    "get-adcomputer",
    "get-adgroup",
    "ss -",
    "ip addr",
    "ldapsearch",
    "find / -perm",
    "sudo -l",
)
_LATERAL_CMD_TOKENS = (
    "invoke-command",
    "enter-pssession",
    "psexec",
    "wmiexec",
    "smbexec",
    "atexec",
    "evil-winrm",
    "winrs",
    "wmic /node:",
    "net use \\\\",
    "impacket",
    "crackmapexec",
    "invoke-cimmethod",
)
_COLLECT_CMD_TOKENS = (
    "tar ",
    "zip ",
    "7z ",
    "7za ",
    "rar ",
    "makecab",
    "compress-archive",
    "mysqldump",
    "pg_dump",
    "ntdsutil",
    "robocopy",
    "sqlite3 ",
)
_IMPACT_CMD_TOKENS = (
    "delete shadows",
    "delete catalog",
    "recoveryenabled no",
    "dd if=/dev/zero",
    "mkfs.",
    "ransom",
    "encrypt ",
)
_IMPAIR_CMD_TOKENS = (
    "wevtutil cl",
    "wevtutil clear-log",
    "wevtutil sl",
    "wevtutil set-log",
    "wevtutil.exe cl",
    "wevtutil.exe clear-log",
    "clear-eventlog",
    "remove-eventlog",
    "iptables -f",
    "ufw disable",
    "nft flush",
    "auditctl -d",
    "setenforce 0",
    "set-mppreference",
    "add-mppreference",
    "set-netfirewallprofile",
    "disable-netfirewallrule",
    "fltmc unload",
    "fltmc.exe unload",
    "truncate -s 0 /var/log",
)
_SECURITY_SVC_TOKENS = (
    "auditd",
    "rsyslog",
    "syslog",
    "ufw",
    "firewalld",
    "iptables",
    "nftables",
    "defender",
    "windefend",
    "falcon",
    "crowdstrike",
    "wazuh",
    "ossec",
    "apparmor",
    "selinux",
    "sysmon",
    "edr",
    "clamav",
)
_PS_OBFUSCATION_PAYLOAD_TOKENS = (
    "http://",
    "https://",
    "downloadstring",
    "downloadfile",
    "downloaddata",
    "invoke-expression",
    "iex ",
    "iex(",
    "| iex",
    "|iex",
    "invoke-webrequest",
    "net.webclient",
    "frombase64string",
    "start-bitstransfer",
    "gzipstream",
    "deflatestream",
    "amsi",
    "etweventwrite",
    "scriptblocklogging",
    "virtualalloc",
    "reflection.assembly",
    "reflectivepe",
    "writeprocessmemory",
    "createthread",
    "tcpclient",
    "mimikatz",
    "sekurlsa",
    "lsass",
    "schtasks",
    "bypass",
    "hidden",
)
_PS_EVASION_DIRECT_TOKENS = (
    "frombase64string",
    "gzipstream",
    "deflatestream",
    "amsi",
    "etweventwrite",
    "scriptblocklogging",
    "virtualalloc",
    "reflection.assembly",
    "reflectivepe",
    "writeprocessmemory",
    "createthread",
)
_PS_HIDDEN_FLAGS = ("-windowstyle hidden", "-w hidden", "-win hidden", "-window hidden", "/w hidden")
_PS4104_OBF_TOKENS = (
    "frombase64string",
    "virtualalloc",
    "amsi",
    "etweventwrite",
    "scriptblocklogging",
    "downloadstring",
    "downloaddata",
    "invoke-expression",
    "reflection.assembly",
    "reflectivepe",
    "gzipstream",
    "deflatestream",
    "[byte[]]",
    "-w hidden",
    "-windowstyle hidden",
)
_MASQ_BENIGN_STEM_PAIRS = frozenset(
    {
        ("net", "net1"),
        ("net1", "net"),
        ("powershell", "pwsh"),
        ("pwsh", "powershell"),
        ("7z", "7za"),
        ("7za", "7z"),
        ("7z", "7zg"),
        ("7zg", "7z"),
    }
)
_WIN_STD_DLL_SUBDIRS = (
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "c:\\windows\\winsxs\\",
    "c:\\windows\\assembly\\",
    "c:\\windows\\microsoft.net\\",
    "c:\\windows\\servicing\\",
    "c:\\windows\\installer\\",
    "c:\\windows\\softwaredistribution\\",
    "c:\\windows\\fonts\\",
    "c:\\windows\\systemapps\\",
    "c:\\windows\\ime\\",
    "c:\\windows\\speech\\",
    "c:\\windows\\immersivecontrolpanel\\",
)
_WEBDAV_MOUNT_RE = re.compile(r"\bnet(?:\.exe)?\s+use\s+[a-z]:\s+https?://", re.IGNORECASE)
_TOOL_CLEANUP_RE = re.compile(
    r"(?:\brm\s+-[rf]+\s+[^\n]*(?:/tmp/|/dev/shm/|/var/tmp/)\S+\.(?:exe|dll|elf|so|dmp|zip|7z|rar|tar|gz|tgz|sh|py|ps1|bin)\b|"
    r"\bdel\s+/[fq]+\s+[^\n]*(?:\\temp\\|\\public\\|\\programdata\\)\S+\.(?:exe|dll|elf|ps1|bat|cmd|zip|7z|rar|tar|gz|tgz|sh|dmp)\b)",
    re.IGNORECASE,
)


def parse_access_mask(raw: str) -> int | None:
    text = (raw or "").strip().lower()
    if not text:
        return None
    try:
        return int(text, 16) if text.startswith("0x") else int(text, 0)
    except ValueError:
        return None


def is_kerberoast_candidate_spn(svc: str, user: str = "") -> bool:
    s = (svc or "").strip().lower()
    if not s or s.endswith("$") or s == "krbtgt" or s.startswith("krbtgt/"):
        return False
    if any(s.startswith(pfx) for pfx in KERB_INFRA_SPN_PREFIXES):
        return False
    u = (user or "").strip().lower()
    return not u.endswith("$")


def has_external_ip(text: str) -> bool:
    return any(ip_class(m.group(0)) == "ext" for m in _IPV4_IN_TEXT_RE.finditer(text))


def has_external_url_or_ip(text: str) -> bool:
    if has_external_ip(text):
        return True
    for m in _HTTP_HOST_RE.finditer(text):
        host = m.group(1).lower().rstrip(".")
        if not host or host == "localhost" or host.endswith((".local", ".internal", ".lan")):
            continue
        if _IPV4_IN_TEXT_RE.fullmatch(host):
            if ip_class(host) == "ext":
                return True
            continue
        if "." in host:
            return True
    return False


def is_external_ps_post_exfil(raw_cmd: str) -> bool:
    if not raw_cmd:
        return False
    if not (_HTTP_HOST_RE.search(raw_cmd) and has_external_url_or_ip(raw_cmd)):
        return False
    if _PS_WEBCLIENT_UPLOAD_RE.search(raw_cmd):
        return True
    return bool(
        _PS_WEB_CMDLET_RE.search(raw_cmd)
        and _PS_METHOD_POST_RE.search(raw_cmd)
        and _PS_UPLOAD_BODY_RE.search(raw_cmd)
    )


def is_defender_5007_impair(ev: NormalizedEvent) -> bool:
    new_val = str(ev.extra.get("New Value") or ev.target_path or "").strip().lower()
    if not new_val:
        return False
    if "exclusions" in new_val:
        return True
    return any(
        tok in new_val
        for tok in (
            "disablerealtimemonitoring",
            "disablebehaviormonitoring",
            "disableioavprotection",
            "disablescriptscanning",
            "disableantispyware",
        )
    ) and not bool(_DEFENDER_DISABLE_ZERO_RE.search(new_val))


def is_same_appdata_bundle(image_path: str, dll_path: str) -> bool:
    if not image_path or not dll_path:
        return False
    img = _MULTI_SLASH_RE.sub("/", image_path.replace("\\", "/").lower())
    dll = _MULTI_SLASH_RE.sub("/", dll_path.replace("\\", "/").lower())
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


def _strip_arch_ver_suffix(stem: str) -> str:
    cur = stem
    while True:
        nxt = _ARCH_VER_SUFFIX_RE.sub("", cur)
        if not nxt or nxt == cur or len(nxt) < 2:
            break
        cur = nxt
    return cur


def is_masqueraded_orig_name(orig_raw: str, img_base: str) -> bool:
    orig_base = path_basename(orig_raw)
    if not orig_base or not img_base:
        return False
    if "?" in orig_base or orig_base in {"-", "n/a", "null", "none"}:
        return False
    if orig_base.endswith(".mui") or img_base.endswith(".mui"):
        return False
    orig_stem = orig_base[:-4] if orig_base.endswith(".exe") else orig_base
    img_stem = img_base[:-4] if img_base.endswith(".exe") else img_base
    if not orig_stem or not img_stem or orig_stem == img_stem:
        return False
    if (orig_stem, img_stem) in _MASQ_BENIGN_STEM_PAIRS:
        return False
    return _strip_arch_ver_suffix(orig_stem) != _strip_arch_ver_suffix(img_stem)


def is_benign_ops_ps_wrapper(ev: NormalizedEvent, decoded_low: str) -> bool:
    if path_basename(ev.parent_image) != "wsmprovhost.exe":
        return False
    if not decoded_low:
        return False
    has_ops_sig = (
        ("$exec_wrapper_str" in decoded_low and "chcp.com 65001" in decoded_low)
        or ("powercfg" in decoded_low and "[console]::inputencoding" in decoded_low)
    )
    if not has_ops_sig:
        return False
    return not any(
        bad in decoded_low
        for bad in ("downloadstring", "downloadfile", "http://", "https://", "amsi", "virtualalloc", "mimikatz", "lsass")
    )


def _has_non_ops_obfuscated_ps(ev: NormalizedEvent, cmd_low: str) -> bool:
    if ev.event_type == "WinPS:4104":
        if ev.extra.get("script_block_continuation"):
            return False
        script_low = str(ev.extra.get("ScriptBlockText") or ev.command_line or "").lower()
        if is_benign_ops_ps_wrapper(ev, script_low):
            return False
        return any(tok in script_low for tok in _PS4104_OBF_TOKENS)
    cmd_pad = f" {cmd_low} "
    if not any(tok in cmd_pad for tok in ("powershell", "pwsh", " -enc", " /enc", " -ec ", " /ec ", " -e ", " /e ")):
        return False
    decoded = decode_ps_encoded_command(ev.command_line or "") or ""
    decoded_low = decoded.lower()
    if is_benign_ops_ps_wrapper(ev, decoded_low):
        return False
    if any(flag in cmd_low for flag in _PS_HIDDEN_FLAGS):
        return True
    has_enc = any(tok in cmd_pad for tok in (" -enc", " /enc", "-encodedcommand", " -ec ", " /ec ", " -e ", " /e "))
    if has_enc and decoded_low and any(tok in decoded_low for tok in _PS_OBFUSCATION_PAYLOAD_TOKENS):
        return True
    return any(tok in cmd_low for tok in _PS_EVASION_DIRECT_TOKENS)


def hit_primary_and_secondary(hit: CandidateHit) -> tuple[str, tuple[str, ...]]:
    prim = hit.primary_tactic or (hit.tactics[0] if hit.tactics else "")
    secs = hit.secondary_tactics or (hit.tactics[1:] if len(hit.tactics) > 1 else ())
    return prim, secs


_BROWSER_OR_PKG_PROCS = frozenset(
    {
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "iexplore.exe",
        "safari",
        "microsoftedgeupdate.exe",
        "googleupdate.exe",
        "apt",
        "apt-get",
        "yum",
        "dnf",
        "pip",
        "pip3",
        "npm",
    }
)
_REMOTE_THREAD_SAFE_PROCS = frozenset(
    {
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "dllhost.exe",
        "searchindexer.exe",
        "taskhostw.exe",
        "wmiprvse.exe",
        "dwm.exe",
        "msmpeng.exe",
        "microsoftedgeupdate.exe",
        "googleupdate.exe",
    }
)


def _classify_event_tactics(
    ev: NormalizedEvent,
    *,
    is_multi_host: bool,
    rule_hits: list[CandidateHit] | None = None,
    has_novel_image: bool = False,
) -> list[str]:
    tactics: list[str] = []
    et = ev.event_type
    src = ev.source_type
    cmd_low = (ev.command_line or "").lower()
    tgt_low = _MULTI_BACKSLASH_RE.sub(r"\\", (ev.target_path or "").replace("/", "\\").lower())
    ua_low = str(ev.extra.get("user_agent") or "").lower()
    img_base = path_basename(ev.image_path)
    pimg_base = path_basename(ev.parent_image)
    has_rule_hit = bool(rule_hits)

    if (
        (src in {"web_access", "zeek_http"} and _SCANNER_UA_RE.search(ua_low))
        or (
            src == "zeek_conn"
            and ip_class(ev.src_ip) == "ext"
            and str(ev.extra.get("conn_state") or "").upper() in {"S0", "REJ", "RSTO", "RSTOS0"}
            and has_rule_hit
        )
    ):
        tactics.append("TA0043")

    if (
        (has_rule_hit and any(h.primary_tactic == "TA0002" or "TA0002" in h.tactics for h in rule_hits or ()))
        or (
            et in _EXEC_EVENT_TYPES
            and (
                has_novel_image
                or any(tok in cmd_low for tok in _EXEC_SCRIPT_OR_DROP_TOKENS)
                or img_base in _LOLBIN_PROXY_BASES
                or img_base in _EXEC_INTERPRETER_BASES
                or decode_ps_encoded_command(ev.command_line or "") != ""
            )
        )
    ):
        tactics.append("TA0002")

    if (
        (src in {"web_access", "zeek_http"} and ip_class(ev.src_ip) == "ext" and ev.url and _WEB_EXPLOIT_URI_RE.search(ev.url))
        or (src == "zeek_smtp" and ip_class(ev.src_ip) == "ext")
        or (
            src == "zeek_files"
            and str(ev.extra.get("source") or "").strip().lower() == "smtp"
            and ip_class(ev.src_ip) == "ext"
            and has_rule_hit
        )
        or (
            et == "WinSec:4624"
            and str(ev.extra.get("LogonType") or "").strip() in {"10", "3"}
            and ip_class(ev.src_ip) == "ext"
        )
        or (
            src == "syslog"
            and ev.action.lower() == "sshd"
            and ev.extra.get("auth_outcome") == "accepted"
            and ip_class(ev.src_ip) == "ext"
        )
    ):
        tactics.append("TA0001")

    is_eventlog_reg = "\\services\\eventlog" in tgt_low
    if (
        et in _PERSIST_EVENT_TYPES
        or (
            (et.startswith("eCAR:REGISTRY:") or et in {"Sysmon:12", "Sysmon:13", "Sysmon:14"})
            and not is_eventlog_reg
            and any(tok in tgt_low for tok in ("\\currentversion\\run", "\\services\\", "image file execution"))
        )
        or (
            et in {"eCAR:FILE:WRITE", "eCAR:FILE:CREATE", "eCAR:FILE:MODIFY", "Sysmon:11"}
            and any(
                tok in tgt_low
                for tok in ("\\.bashrc", "\\.bash_profile", "\\.profile", "\\etc\\cron", "\\etc\\systemd\\system\\", "authorized_keys", "\\start menu\\programs\\startup\\")
            )
        )
        or (
            pimg_base == "scrcons.exe"
            and img_base in {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "mshta.exe"}
        )
        or any(tok in cmd_low for tok in _PERSIST_CMD_TOKENS)
    ):
        tactics.append("TA0003")

    ldap_attr = str(ev.extra.get("AttributeLDAPDisplayName") or "").strip().lower()
    ldap_obj = f"{ev.target_path} {ev.extra.get('ObjectDN', '')} {ev.summary}".lower()
    grp_text = f"{ev.target_path} {ev.extra.get('target_user', '')} {ev.summary}".lower()
    if (
        (src == "syslog" and ev.action.lower() in {"sudo", "su"})
        or "sudo " in cmd_low
        or "chmod +s" in cmd_low
        or "chmod u+s" in cmd_low
        or "/etc/sudoers" in cmd_low
        or ("sc config " in cmd_low and "binpath=" in cmd_low)
        or ("sc.exe config " in cmd_low and "binpath=" in cmd_low)
        or (
            et == "WinSec:5136"
            and (
                ldap_attr in {"msds-allowedtoactonbehalfofotheridentity", "gpcfilesyspath", "gplink"}
                or (ldap_attr == "ntsecuritydescriptor" and "adminsdholder" in ldap_obj)
            )
        )
        or (et in {"WinSec:4728", "WinSec:4732", "WinSec:4756"} and any(tok in grp_text for tok in PRIV_GROUP_TOKENS))
        or img_base in {"fodhelper.exe", "eventvwr.exe", "computerdefaults.exe", "sdclt.exe", "slui.exe"}
        or any(tok in cmd_low for tok in ("getsystem", "token::elevate", "sedebugprivilege", "seimpersonateprivilege", "ms-settings\\shell\\open\\command"))
    ):
        tactics.append("TA0004")

    img_low = _MULTI_BACKSLASH_RE.sub(r"\\", (ev.image_path or "").replace("/", "\\").lower())
    is_writable_or_staging_dll = any(
        tok in tgt_low
        for tok in (
            "\\users\\",
            "\\appdata\\",
            "\\temp\\",
            "\\tmp\\",
            "\\downloads\\",
            "\\public\\",
            "\\programdata\\",
            "\\dev\\shm\\",
            "\\var\\tmp\\",
        )
    )
    is_non_std_win_dll = (
        tgt_low.startswith("c:\\windows\\")
        and tgt_low.endswith(".dll")
        and not tgt_low.startswith(_WIN_STD_DLL_SUBDIRS)
    )
    is_unsigned_dll = str(ev.extra.get("Signed") or "").strip().lower() == "false"
    is_gac_or_defender = any(
        tok in tgt_low
        for tok in ("\\windows defender\\", "\\microsoft.net\\", "\\assembly\\", "\\winsxs\\", "\\windowsapps\\")
    )
    is_sideload_mod = (
        et in {"eCAR:MODULE:LOAD", "Sysmon:7"}
        and bool(tgt_low)
        and tgt_low != img_low
        and not tgt_low.startswith(("c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\program files"))
        and not is_gac_or_defender
        and not is_same_appdata_bundle(ev.image_path, ev.target_path)
        and (is_writable_or_staging_dll or is_non_std_win_dll or is_unsigned_dll)
    )
    is_artifact_del = (
        (et == "eCAR:FILE:DELETE" and any(tok in tgt_low for tok in ("bash_history", "\\var\\log\\", ".evtx")))
        or bool(_TOOL_CLEANUP_RE.search(ev.command_line or ""))
    )
    orig_fn = str(ev.extra.get("OriginalFileName") or ev.extra.get("original_file_name") or "").strip()
    is_masq = et in {"Sysmon:1", "eCAR:PROCESS:CREATE"} and is_masqueraded_orig_name(orig_fn, img_base)
    is_remote_thread = et in {"Sysmon:8", "eCAR:THREAD:REMOTE_CREATE"} and (
        has_rule_hit or img_base not in _REMOTE_THREAD_SAFE_PROCS
    )
    is_lolbin_proxy = img_base in _LOLBIN_PROXY_BASES or any(tok in cmd_low for tok in _LOLBIN_PROXY_CMDS)
    is_obf_ps = _has_non_ops_obfuscated_ps(ev, cmd_low)
    if (
        is_remote_thread
        or is_sideload_mod
        or is_artifact_del
        or is_masq
        or is_lolbin_proxy
        or is_obf_ps
        or any(
            tok in cmd_low
            for tok in (
                "history -c",
                "unset histfile",
                "shred",
                "amsi",
                "etweventwrite",
                "virtualalloc",
                "reflectivepe",
            )
        )
    ):
        tactics.append("TA0005")

    enc_4768 = str(ev.extra.get("TicketEncryptionType") or "").lower()
    pre_4768 = str(ev.extra.get("PreAuthType") or "").strip()
    svc_4769 = str(ev.target_path or ev.extra.get("ServiceName") or "").lower()
    is_kerb_cred = (
        (et == "WinSec:4768" and pre_4768 == "0" and enc_4768 in {"0x17", "23"} and not ev.user.strip().endswith("$"))
        or (et == "WinSec:4769" and enc_4768 in {"0x17", "23"} and is_kerberoast_candidate_spn(svc_4769, ev.user))
        or (
            et == "WinSec:4662"
            and any(g in str(ev.extra.get("Properties") or "").lower() for g in DCSYNC_GUIDS)
            and not ev.user.strip().endswith("$")
        )
    )
    lsass_mask = parse_access_mask(
        str(ev.extra.get("GrantedAccess") or ev.extra.get("granted_access") or ev.extra.get("access_mask") or "")
    )
    is_lsass_cred = (
        et in {"Sysmon:10", "eCAR:PROCESS:OPEN"}
        and tgt_low.endswith("lsass.exe")
        and lsass_mask is not None
        and ((lsass_mask & 0x0010) != 0 or lsass_mask in LSASS_CRED_MASKS)
        and not any(safe in img_low for safe in LSASS_SAFE_PROCS)
    )
    is_cred_file = et in {"eCAR:FILE:READ", "eCAR:FILE:OPEN"} and any(
        tok in tgt_low.replace("\\", "/") for tok in ("/etc/shadow", "/.ssh/id_rsa", "/.ssh/id_ed25519", "/.aws/credentials")
    )
    if (
        is_kerb_cred
        or is_lsass_cred
        or is_cred_file
        or (src == "zeek_dce_rpc" and ("drsuapi" in str(ev.extra.get("endpoint") or "").lower() or "drsgetncchanges" in str(ev.extra.get("operation") or "").lower()))
        or any(tok in cmd_low for tok in _CRED_CMD_TOKENS)
    ):
        tactics.append("TA0006")

    if any(tok in cmd_low for tok in _DISCOVERY_CMD_TOKENS):
        tactics.append("TA0007")

    pipe_low = str(ev.extra.get("PipeName") or ev.extra.get("pipe_name") or ev.target_path or "").strip().lower()
    is_lateral_pipe = (et in {"Sysmon:17", "Sysmon:18"} or bool(ev.extra.get("pipe_name"))) and any(
        sig in pipe_low for sig in ("psexesvc", "paexec", "remcom_communicat", "csexecsvc")
    )
    is_non_ops_wsmprov = pimg_base == "wsmprovhost.exe" and not is_benign_ops_ps_wrapper(
        ev, (decode_ps_encoded_command(ev.command_line or "") or "").lower()
    )
    is_remote_exec_parent = pimg_base in {"wmiprvse.exe", "psexesvc.exe", "winrshost.exe"}
    share_name = str(ev.extra.get("ShareName") or "").replace("/", "\\").lower()
    share_blob = f"{tgt_low} {share_name}"
    is_admin_share = any(sh in share_blob for sh in ("\\admin$", "\\c$", "\\ipc$"))
    dce_ep = str(ev.extra.get("endpoint") or "").lower()
    dce_op = str(ev.extra.get("operation") or "").lower()
    is_dcerpc_lateral = src == "zeek_dce_rpc" and (
        ("svcctl" in dce_ep and any(tok in dce_op for tok in ("createservice", "startservice", "changeserviceconfig")))
        or (("atsvc" in dce_ep or "itaskschedulerservice" in dce_ep) and any(tok in dce_op for tok in ("registertask", "jobadd")))
        or ("winreg" in dce_ep and any(tok in dce_op for tok in ("createkey", "setvalue", "deletekey", "deletevalue")))
    )
    if (
        is_non_ops_wsmprov
        or is_remote_exec_parent
        or is_lateral_pipe
        or is_dcerpc_lateral
        or (et == "WinTS:1149" and ip_class(ev.src_ip) == "int")
        or (et in {"WinSec:5140", "WinSec:5145"} and is_admin_share)
        or (src in {"zeek_smb_files", "zeek_smb_mapping"} and (is_admin_share or has_rule_hit))
        or (
            is_multi_host
            and (
                (et in {"eCAR:FLOW:CONNECT", "Sysmon:3"} and ip_class(ev.dst_ip) == "int" and ev.dst_port in LATERAL_PORTS)
                or (src == "zeek_conn" and ip_class(ev.src_ip) == "int" and ip_class(ev.dst_ip) == "int" and ev.dst_port in LATERAL_PORTS and has_rule_hit)
                or (et == "WinSec:4624" and str(ev.extra.get("LogonType") or "") in {"3", "10"} and ip_class(ev.src_ip) == "int" and has_rule_hit)
                or (et == "eCAR:USER_SESSION:LOGIN" and ip_class(ev.src_ip) == "int" and has_rule_hit)
                or (src == "syslog" and ev.action.lower() == "sshd" and ip_class(ev.src_ip) == "int" and has_rule_hit)
            )
        )
        or any(tok in cmd_low for tok in _LATERAL_CMD_TOKENS)
    ):
        tactics.append("TA0008")

    if any(tok in cmd_low for tok in _COLLECT_CMD_TOKENS):
        tactics.append("TA0009")

    orig_b = safe_int(ev.extra.get("orig_bytes")) or safe_int(ev.extra.get("orig_ip_bytes"))
    resp_b = safe_int(ev.extra.get("resp_bytes")) or safe_int(ev.extra.get("resp_ip_bytes"))
    bytes_sent = safe_int(ev.extra.get("bytes_sent"))
    bytes_recv = safe_int(ev.extra.get("bytes_received"))
    is_infra_dom = bool(ev.domain and is_benign_infra_domain(ev.domain))
    is_big_ext_upload = not is_infra_dom and (
        (src == "zeek_conn" and ip_class(ev.dst_ip) == "ext" and (orig_b >= EXFIL_CONN_LARGE_BYTES or (orig_b >= EXFIL_CONN_ASYM_MIN_BYTES and orig_b >= 5 * max(resp_b, 1))))
        or (src == "zeek_http" and ev.action.upper() in {"POST", "PUT"} and ip_class(ev.dst_ip) == "ext" and safe_int(ev.extra.get("request_body_len")) >= EXFIL_HTTP_POST_MIN_BYTES)
        or (
            et in {"eCAR:FLOW:CONNECT", "Sysmon:3"}
            and ip_class(ev.dst_ip) == "ext"
            and (bytes_sent >= EXFIL_CONN_LARGE_BYTES or (bytes_sent >= EXFIL_CONN_ASYM_MIN_BYTES and bytes_sent >= 5 * max(bytes_recv, 1)))
        )
    )
    raw_cmd = ev.command_line or ""
    is_scp_ext = bool((m_scp := _SCP_EXT_IP_RE.search(raw_cmd)) is not None and ip_class(m_scp.group(1)) == "ext")
    is_ext_webdav = bool(_WEBDAV_MOUNT_RE.search(raw_cmd) and has_external_url_or_ip(raw_cmd))
    if (
        is_big_ext_upload
        or bool(_CURL_UPLOAD_FLAG_RE.search(raw_cmd))
        or bool(_RCLONE_EXFIL_FLAG_RE.search(raw_cmd))
        or is_external_ps_post_exfil(raw_cmd)
        or is_ext_webdav
        or is_scp_ext
    ):
        tactics.append("TA0010")

    is_c2_pipe = (et in {"Sysmon:17", "Sysmon:18"} or bool(ev.extra.get("pipe_name"))) and any(
        sig in pipe_low for sig in ("msagent_", "msse-", "postex_", "mojo.5688.8052")
    )
    subj = str(ev.extra.get("certificate.subject") or "").strip()
    iss = str(ev.extra.get("certificate.issuer") or "").strip()
    is_self_signed_ip_x509 = src == "zeek_x509" and bool(subj and iss and subj == iss and _IP_CN_RE.search(subj))
    is_ext_c2_flow = (
        (et in {"eCAR:FLOW:CONNECT", "Sysmon:3"} or src in {"zeek_conn", "zeek_http", "zeek_ssl"})
        and ip_class(ev.dst_ip) == "ext"
        and not is_infra_dom
        and not is_big_ext_upload
        and img_base not in _BROWSER_OR_PKG_PROCS
    )
    if (
        is_self_signed_ip_x509
        or is_c2_pipe
        or is_ext_c2_flow
        or bool(_TUNNEL_TOOL_RE.search(cmd_low))
        or (et == "WinBits:59" and has_external_url_or_ip(f"{ev.url} {ev.target_path} {ev.command_line}"))
        or (has_rule_hit and any(h.primary_tactic == "TA0011" or "TA0011" in h.tactics for h in rule_hits or ()))
    ):
        tactics.append("TA0011")

    if any(tok in cmd_low for tok in _IMPACT_CMD_TOKENS):
        tactics.append("TA0040")

    cmd_sp = " ".join(cmd_low.split())
    is_sec_svc_stop = (
        (
            "systemctl stop" in cmd_sp
            or "systemctl disable" in cmd_sp
            or "systemctl mask" in cmd_sp
            or "sc stop" in cmd_sp
            or "sc.exe stop" in cmd_sp
            or "sc delete" in cmd_sp
            or "sc.exe delete" in cmd_sp
            or "net stop" in cmd_sp
            or "net.exe stop" in cmd_sp
            or (("sc config" in cmd_sp or "sc.exe config" in cmd_sp) and ("disabled" in cmd_sp or "demand" in cmd_sp))
        )
        and any(sec_tok in cmd_sp for sec_tok in _SECURITY_SVC_TOKENS)
    )
    is_fw_tamper = "netsh" in cmd_sp and "advfirewall" in cmd_sp and any(tok in cmd_sp for tok in ("state off", "add rule", "delete rule", "set rule"))
    is_sysmon_stopped = et == "Sysmon:4" and str(ev.extra.get("State") or "").strip().lower() == "stopped"
    is_defender_impair = et == "WinDef:5001" or (et == "WinDef:5007" and is_defender_5007_impair(ev))
    reg_details = str(ev.extra.get("Details") or ev.extra.get("registry_value") or ev.extra.get("value") or "").strip().lower()
    is_reg_impair = (
        (et.startswith("eCAR:REGISTRY:") or et in {"Sysmon:12", "Sysmon:13", "Sysmon:14"})
        and (
            is_eventlog_reg
            or "\\windows defender\\exclusions\\" in tgt_low
            or (
                (
                    "\\windows defender\\real-time protection\\disablerealtimemonitoring" in tgt_low
                    or "\\policies\\microsoft\\windows defender\\disableantispyware" in tgt_low
                )
                and ("0x00000001" in reg_details or reg_details == "1")
            )
        )
    )
    if (
        et in {"WinSec:1102", "WinSec:4719"}
        or is_sysmon_stopped
        or is_defender_impair
        or is_reg_impair
        or is_sec_svc_stop
        or is_fw_tamper
        or bool(_AUDITPOL_DISABLE_RE.search(cmd_sp))
        or any(tok in cmd_sp for tok in _IMPAIR_CMD_TOKENS)
    ):
        tactics.append("TA0112")

    return tactics


def build_semantic_ta_pool(
    confirmed_ids: list[str],
    *,
    events_by_id: dict[str, NormalizedEvent],
    rule_hits_by_id: dict[str, list[CandidateHit]],
    novel_image_ids: set[str] | None = None,
) -> dict[str, list[str]]:
    grounded_ids = [pid for pid in dict.fromkeys(confirmed_ids) if pid in events_by_id]
    pool: dict[str, list[str]] = defaultdict(list)
    seen: dict[str, set[str]] = defaultdict(set)

    def _add(ta: str, pid: str) -> None:
        if ta in VALID_ATTACK_V19_TACTICS and pid not in seen[ta]:
            seen[ta].add(pid)
            pool[ta].append(pid)

    for pid in grounded_ids:
        for hit in rule_hits_by_id.get(pid, ()):
            prim, secs = hit_primary_and_secondary(hit)
            if prim:
                _add(prim, pid)
            for s_ta in secs:
                _add(s_ta, pid)

    endpoint_hosts = {
        ev.host.lower()
        for pid in grounded_ids
        if (ev := events_by_id[pid]).host and not ev.source_type.startswith("zeek_")
    }
    is_multi_host = len(endpoint_hosts) >= 2

    for pid in grounded_ids:
        ev = events_by_id[pid]
        for ta in _classify_event_tactics(
            ev,
            is_multi_host=is_multi_host,
            rule_hits=rule_hits_by_id.get(pid),
            has_novel_image=novel_image_ids is not None and pid in novel_image_ids,
        ):
            _add(ta, pid)

    # A confirmed execution can still support the tactic when no stronger signal exists.
    if not pool.get("TA0002"):
        for pid in grounded_ids:
            if events_by_id[pid].event_type in _EXEC_EVENT_TYPES:
                _add("TA0002", pid)

    return pool
