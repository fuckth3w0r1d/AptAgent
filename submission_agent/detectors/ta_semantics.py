from __future__ import annotations

import re
from collections import defaultdict

from submission_agent.schema import (
    LATERAL_PORTS,
    CandidateHit,
    NormalizedEvent,
    decode_ps_encoded_command,
    ip_class,
    path_basename,
    safe_int,
)
from submission_agent.validation import VALID_ATTACK_V19_TACTICS

_CURL_UPLOAD_FLAG_RE = re.compile(
    r"(?i:\bcurl(?:\.exe)?\b).*(?:\s-T\s|\s--upload-file[\s=]|\s--data-binary[\s=]@|\s-d\s+@|\s-F\s+[^\s]+=@)"
)
_RCLONE_EXFIL_FLAG_RE = re.compile(r"\brclone(?:\.exe)?\b.*\b(?:copy|sync|move)\b", re.IGNORECASE)
_SCP_EXT_IP_RE = re.compile(r"\bscp\b.*\b(\d{1,3}(?:\.\d{1,3}){3}):", re.IGNORECASE)
_PS_POST_EXFIL_RE = re.compile(r"(?:invoke-restmethod|invoke-webrequest).*-method\s+post", re.IGNORECASE)
_BROWSER_BASES = frozenset({"chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "safari"})

_EXEC_EVENT_TYPES = frozenset(
    {
        "eCAR:PROCESS:CREATE",
        "Sysmon:1",
        "WinSec:4688",
        "WinPS:4104",
        "bash_history",
        "auditd:SYSCALL",
        "auditd:EXECVE",
        "WinApp:1040",
        "WinApp:1042",
    }
)
_SCANNER_UA_TOKENS = (
    "nikto",
    "sqlmap",
    "gobuster",
    "dirbuster",
    "ffuf",
    "nuclei",
    "wpscan",
    "masscan",
    "nmap",
    "zgrab",
    "hydra",
)
_PERSIST_EVENT_TYPES = frozenset(
    {"WinSec:4698", "WinSys:7045", "WinSec:4697", "Sysmon:19", "Sysmon:20", "Sysmon:21", "WinWMI:5861"}
)
_PERSIST_CMD_TOKENS = (
    "schtasks",
    "sc create",
    "new-service",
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
_CRED_CMD_TOKENS = ("lsass", "ntds", "/etc/shadow", "mimikatz", "sekurlsa", "reg save hklm", "id_rsa", ".aws/credentials")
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
    "dir /s",
    "find /",
    "find .",
    "tree ",
    "get-aduser",
    "get-adcomputer",
    "get-adgroup",
    "ss -",
    "ip addr",
)
_LATERAL_CMD_TOKENS = ("invoke-command", "enter-pssession", "psexec", "wmiexec", "winrs", "wmic /node:", "net use \\\\")
_COLLECT_CMD_TOKENS = (
    "tar ",
    "zip ",
    "7z ",
    "7za ",
    "rar ",
    "makecab",
    "xcopy ",
    "compress-archive",
    "mysqldump",
    "pg_dump",
    "ntdsutil",
    "robocopy",
    "sqlite3 ",
)
_IMPACT_CMD_TOKENS = ("delete shadows", "delete catalog", "recoveryenabled no", "dd if=/dev/zero", "mkfs.", "ransom", "encrypt ")
_IMPAIR_CMD_TOKENS = (
    "wevtutil cl",
    "wevtutil clear-log",
    "iptables -f",
    "ufw disable",
    "auditctl -d",
    "setenforce 0",
    "set-mppreference",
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
    "invoke-webrequest",
    "net.webclient",
    "frombase64string",
    "start-bitstransfer",
    "amsi",
    "virtualalloc",
    "reflection.assembly",
    "tcpclient",
    "mimikatz",
    "sekurlsa",
    "lsass",
    "schtasks",
    "bypass",
    "hidden",
)
_PS_HIDDEN_FLAGS = ("-windowstyle hidden", "-w hidden", "-win hidden", "-window hidden")
_PS4104_OBF_TOKENS = (
    "frombase64string",
    "virtualalloc",
    "amsi",
    "downloadstring",
    "downloaddata",
    "invoke-expression",
    "reflection.assembly",
    "[byte[]]",
    "-w hidden",
    "-windowstyle hidden",
)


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
        return any(tok in script_low for tok in _PS4104_OBF_TOKENS)
    if not any(tok in cmd_low for tok in ("powershell", "pwsh", " -enc", " /enc", " -ec ", " /ec ")):
        return False
    decoded = decode_ps_encoded_command(ev.command_line or "") or ""
    decoded_low = decoded.lower()
    if is_benign_ops_ps_wrapper(ev, decoded_low):
        return False
    if any(flag in cmd_low for flag in _PS_HIDDEN_FLAGS):
        return True
    has_enc = any(tok in cmd_low for tok in (" -enc", " /enc", "-encodedcommand", " -ec ", " /ec "))
    return bool(has_enc and decoded_low and any(tok in decoded_low for tok in _PS_OBFUSCATION_PAYLOAD_TOKENS))


def hit_primary_and_secondary(hit: CandidateHit) -> tuple[str, tuple[str, ...]]:
    prim = hit.primary_tactic or (hit.tactics[0] if hit.tactics else "")
    secs = hit.secondary_tactics or (hit.tactics[1:] if len(hit.tactics) > 1 else ())
    return prim, secs


def _classify_event_tactics(ev: NormalizedEvent, *, is_multi_host: bool) -> list[str]:
    tactics: list[str] = []
    et = ev.event_type
    src = ev.source_type
    cmd_low = (ev.command_line or "").lower()
    tgt_low = (ev.target_path or "").replace("/", "\\").lower()
    ua_low = str(ev.extra.get("user_agent") or "").lower()
    img_base = path_basename(ev.image_path)

    if (
        (src in {"web_access", "zeek_http"} and any(tok in ua_low for tok in _SCANNER_UA_TOKENS))
        or (
            src == "zeek_conn"
            and ip_class(ev.src_ip) == "ext"
            and str(ev.extra.get("conn_state") or "").upper() in {"S0", "REJ", "RSTO", "RSTOS0"}
        )
    ):
        tactics.append("TA0043")

    if et in _EXEC_EVENT_TYPES:
        tactics.append("TA0002")

    if (
        (src in {"web_access", "zeek_http"} and ip_class(ev.src_ip) == "ext")
        or (src == "zeek_smtp" and ip_class(ev.src_ip) == "ext")
        or (
            src == "zeek_files"
            and str(ev.extra.get("source") or "").strip().lower() == "smtp"
            and ip_class(ev.src_ip) == "ext"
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

    if (
        et in _PERSIST_EVENT_TYPES
        or (
            (et.startswith("eCAR:REGISTRY:") or et in {"Sysmon:12", "Sysmon:13", "Sysmon:14"})
            and any(tok in tgt_low for tok in ("\\currentversion\\run", "\\services\\", "image file execution"))
        )
        or (
            et in {"eCAR:FILE:WRITE", "eCAR:FILE:CREATE", "eCAR:FILE:MODIFY", "Sysmon:11"}
            and any(
                tok in tgt_low
                for tok in ("\\.bashrc", "\\.bash_profile", "\\.profile", "\\etc\\cron", "\\etc\\systemd\\system\\", "authorized_keys")
            )
        )
        or any(tok in cmd_low for tok in _PERSIST_CMD_TOKENS)
    ):
        tactics.append("TA0003")

    if (
        (src == "syslog" and ev.action.lower() in {"sudo", "su"})
        or "sudo " in cmd_low
        or "chmod +s" in cmd_low
        or "chmod u+s" in cmd_low
        or "/etc/sudoers" in cmd_low
        or et in {"WinSec:4728", "WinSec:4732", "WinSec:4756"}
        or img_base in {"fodhelper.exe", "eventvwr.exe", "computerdefaults.exe", "sdclt.exe", "slui.exe"}
        or any(tok in cmd_low for tok in ("getsystem", "token::elevate", "sedebugprivilege", "seimpersonateprivilege", "ms-settings\\shell\\open\\command"))
    ):
        tactics.append("TA0004")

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
            "\\windows\\adfs\\",
            "/tmp/",
            "/dev/shm/",
            "/var/tmp/",
        )
    )
    is_unsigned_dll = str(ev.extra.get("Signed") or "").strip().lower() == "false"
    is_gac_or_defender = any(
        tok in tgt_low
        for tok in ("\\windows defender\\", "\\microsoft.net\\", "\\assembly\\", "\\winsxs\\", "\\windowsapps\\")
    )
    is_sideload_mod = (
        et in {"eCAR:MODULE:LOAD", "Sysmon:7"}
        and bool(tgt_low)
        and not tgt_low.startswith(("c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\program files"))
        and not is_gac_or_defender
        and (is_writable_or_staging_dll or is_unsigned_dll)
    )
    is_artifact_del = et == "eCAR:FILE:DELETE" and any(tok in tgt_low for tok in ("bash_history", "\\var\\log\\", ".evtx"))
    orig_fn = str(ev.extra.get("OriginalFileName") or "").strip().lower()
    is_masq = bool(orig_fn and img_base and orig_fn != img_base)
    is_remote_thread = et in {"Sysmon:8", "eCAR:THREAD:REMOTE_CREATE"}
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

    if (
        et in {"WinSec:4768", "WinSec:4769", "WinSec:4662"}
        or src == "zeek_dce_rpc"
        or (et in {"Sysmon:10", "eCAR:PROCESS:OPEN"} and tgt_low.endswith("lsass.exe"))
        or any(tok in cmd_low for tok in _CRED_CMD_TOKENS)
    ):
        tactics.append("TA0006")

    if any(tok in cmd_low for tok in _DISCOVERY_CMD_TOKENS):
        tactics.append("TA0007")

    if (
        ((et in {"eCAR:FLOW:CONNECT", "Sysmon:3"}) and ip_class(ev.dst_ip) == "int" and ev.dst_port in LATERAL_PORTS)
        or (
            is_multi_host
            and (
                et in {"WinSec:4624", "WinSec:5140", "WinSec:5145", "eCAR:USER_SESSION:LOGIN"}
                or (src == "syslog" and ev.action.lower() == "sshd")
            )
            and ip_class(ev.src_ip) == "int"
        )
        or src in {"zeek_smb_files", "zeek_smb_mapping"}
        or (is_multi_host and src == "zeek_dce_rpc")
        or any(tok in cmd_low for tok in _LATERAL_CMD_TOKENS)
    ):
        tactics.append("TA0008")

    if any(tok in cmd_low for tok in _COLLECT_CMD_TOKENS):
        tactics.append("TA0009")

    is_big_ext_upload = src == "zeek_conn" and ip_class(ev.dst_ip) == "ext" and safe_int(ev.extra.get("orig_bytes")) >= 2_000_000
    raw_cmd = ev.command_line or ""
    is_scp_ext = bool((m_scp := _SCP_EXT_IP_RE.search(raw_cmd)) is not None and ip_class(m_scp.group(1)) == "ext")
    if (
        is_big_ext_upload
        or bool(_CURL_UPLOAD_FLAG_RE.search(raw_cmd))
        or bool(_RCLONE_EXFIL_FLAG_RE.search(raw_cmd))
        or bool(_PS_POST_EXFIL_RE.search(raw_cmd))
        or is_scp_ext
    ):
        tactics.append("TA0010")

    is_routine_pkg_ext = img_base in {
        "msiexec.exe",
        "trustedinstaller.exe",
        "wuauclt.exe",
        "apt",
        "apt-get",
        "yum",
        "dnf",
        "pip",
        "pip3",
        "npm",
        "cargo",
        "git",
        "dpkg",
    }
    is_non_browser_ext = (
        (et in {"eCAR:FLOW:CONNECT", "Sysmon:3"} and img_base not in _BROWSER_BASES and not is_routine_pkg_ext)
        or (src.startswith("zeek_") and src not in {"zeek_smtp", "zeek_dns"})
        or et == "WinBits:59"
    )
    pipe_low = str(ev.extra.get("PipeName") or ev.target_path or "").strip().lower()
    is_c2_pipe = et in {"Sysmon:17", "Sysmon:18"} and any(
        sig in pipe_low for sig in ("msagent_", "msse-", "postex_", "status_", "mojo.5688.8052")
    )
    if (is_non_browser_ext and ip_class(ev.dst_ip) == "ext" and not is_big_ext_upload) or src == "zeek_x509" or is_c2_pipe:
        tactics.append("TA0011")

    if any(tok in cmd_low for tok in _IMPACT_CMD_TOKENS):
        tactics.append("TA0040")

    is_sec_svc_stop = (
        ("systemctl stop" in cmd_low or "systemctl disable" in cmd_low or "sc stop" in cmd_low or "sc config" in cmd_low)
        and any(sec_tok in cmd_low for sec_tok in _SECURITY_SVC_TOKENS)
    )
    if et == "WinSec:1102" or is_sec_svc_stop or any(tok in cmd_low for tok in _IMPAIR_CMD_TOKENS):
        tactics.append("TA0112")

    return tactics


def build_semantic_ta_pool(
    confirmed_ids: list[str],
    *,
    events_by_id: dict[str, NormalizedEvent],
    rule_hits_by_id: dict[str, list[CandidateHit]],
) -> dict[str, list[str]]:
    pool: dict[str, list[str]] = defaultdict(list)
    seen: dict[str, set[str]] = defaultdict(set)

    def _add(ta: str, pid: str) -> None:
        if ta in VALID_ATTACK_V19_TACTICS and pid not in seen[ta]:
            seen[ta].add(pid)
            pool[ta].append(pid)

    for pid in confirmed_ids:
        for hit in rule_hits_by_id.get(pid, ()):
            prim, secs = hit_primary_and_secondary(hit)
            if prim:
                _add(prim, pid)
            for s_ta in secs:
                _add(s_ta, pid)

    endpoint_hosts = {
        ev.host.lower()
        for pid in confirmed_ids
        if (ev := events_by_id.get(pid)) is not None and ev.host and not ev.source_type.startswith("zeek_")
    }
    is_multi_host = len(endpoint_hosts) >= 2

    for pid in confirmed_ids:
        ev = events_by_id.get(pid)
        if ev is None:
            continue
        for ta in _classify_event_tactics(ev, is_multi_host=is_multi_host):
            _add(ta, pid)

    return pool
