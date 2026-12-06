from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from submission_agent.schema import (
    LATERAL_PORTS,
    NormalizedEvent,
    ip_class,
    is_benign_infra_domain,
    is_strict_benign_infra_domain,
    safe_int,
    short_user,
)

_GUID_RE = re.compile(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_USERS_SEG_RE = re.compile(r"(?<=/users/)([^/]+)(?=/)")
_LNX_HOME_RE = re.compile(r"(?<=/home/)([^/]+)(?=/)")
_LINUX_ROOT_MULTI_SLASH_RE = re.compile(
    r"(?<![a-z0-9:/])/{2,}(?=(?:etc|usr|tmp|var|home|opt|bin|sbin|dev|lib|lib64|proc|root|run|srv|sys|mnt|media)/)"
)
_UNC_HOST_RE = re.compile(r"(?<![a-z0-9:/])//([a-z0-9_.-]+)/")
_TRIPLE_SLASH_RE = re.compile(r"(?<![a-z0-9:/])/{3,}")
_DRIVE_MULTI_SLASH_RE = re.compile(r"(?<![a-z0-9])([a-z]:)/{2,}")
_INNER_MULTI_SLASH_RE = re.compile(r"(?<=[a-z0-9_.\-)$~\]}%?])/{2,}")
_ROUTINE_INT_CONN_PORTS = frozenset({"53", "80", "88", "123", "137", "138", "389", "443", "636"})
_SPN_HOST_RE = re.compile(r"^([a-z0-9_.-]+)/([a-z0-9_.-]+)(?::\d+)?$")
_LOCAL_DOMAIN_RE = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:local|internal|lan|home\.arpa)\b")
_HEX_PREFIX_RE = re.compile(r"\b0x[0-9a-f]{2,}\b")
_LONG_HEX_RE = re.compile(r"(?<![a-z0-9])[0-9a-f]{8,}(?![a-z0-9])")
_PROFILE_DIR_RE = re.compile(r"/[a-z0-9]{6,16}\.default(?:-release)?(?=/)")
_CACHE_DAT_RE = re.compile(r"(?<=roamcache/)[^/]+\.dat\b")
_LONG_URL_SEG_RE = re.compile(r"/[a-z0-9%_+-]{28,}(?=/|$)")
_DOC_RND_RE = re.compile(
    r"([a-z0-9_-]+)[-_][a-z0-9]{3,10}\.(pdf|docx?|xlsx?|pptx?|txt|csv|log|tmp|webp|jpe?g|png|gif|ico|css|woff2?)\b"
)
_OFFICE_DOC_TAIL_RE = re.compile(r"/[^/]+\.(pdf|docx?|xlsx?|pptx?|txt|csv)$")
_NUM_RE = re.compile(r"\d+")
_SPACE_RE = re.compile(r"\s+")
_IP_CN_RE = re.compile(r"CN=(?:\d{1,3}\.){3}\d{1,3}\b", re.IGNORECASE)
_PRIV_USER_NAMES = frozenset({"root", "0", "system", "nt authority\\system"})
_SENSITIVE_CRED_MARKERS = (
    "/etc/shadow",
    "/etc/gshadow",
    "/.ssh/id_rsa",
    "/.aws/credentials",
    "/.kube/config",
    "ntds.dit",
    "hklm/sam",
    "hklm/security",
)
_REG_VAL_LOLBIN_RE = re.compile(
    r"\b(?:powershell|pwsh|cmd(?:\.exe)?|mshta|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin|wmic|msiexec|regasm|regsvcs|installutil|bash|sh)\b",
    re.IGNORECASE,
)
_REG_VAL_SCRIPT_RE = re.compile(
    r"(?:\.(?:ps1|vbs|vbe|js|jse|wsf|hta|bat|cmd|py)\b|-enc(?:odedcommand)?\b|frombase64string|downloadstring|https?://)",
    re.IGNORECASE,
)
_REG_VAL_EXEC_RE = re.compile(r"\.(?:exe|dll|scr|com|cpl|sys)\b", re.IGNORECASE)
_REG_VAL_TEMP_PATH_RE = re.compile(
    r"(?:\\temp\\|\\tmp\\|\\users\\public\\|\\appdata\\|\\programdata\\|\\downloads\\|/tmp/|/dev/shm/)",
    re.IGNORECASE,
)
_REG_VAL_STD_EXEC_RE = re.compile(
    r"^\s*\"?(?:c:\\windows\\(?:system32|syswow64)\\|c:\\program files(?: \(x86\))?\\)",
    re.IGNORECASE,
)
_REG_VAL_DWORD_RE = re.compile(
    r"(?:dword\s*\(\s*0x0*([0-9a-f]+)\s*\)|^\s*(?:0x0*([0-9a-f]+)|(\d+))\s*$)",
    re.IGNORECASE,
)

_SYSTEM_USERS = frozenset(
    {
        "",
        "system",
        "root",
        "administrator",
        "admin",
        "local service",
        "network service",
        "anonymous logon",
        "nobody",
        "www-data",
        "sshd",
        "daemon",
        "nt authority\\system",
        "nt authority\\local service",
        "nt authority\\network service",
    }
)

_PRESERVED_WIN_USERS = frozenset({"public", "default", "default user", "all users", "administrator"})
_PROTECTED_PATH_TOKENS = frozenset(
    {
        "sys",
        "dev",
        "app",
        "bin",
        "usr",
        "var",
        "etc",
        "opt",
        "tmp",
        "run",
        "lib",
        "proc",
        "srv",
        "home",
        "log",
        "logs",
        "data",
        "temp",
        "test",
        "web",
        "net",
        "com",
        "org",
        "exe",
        "dll",
        "users",
        "windows",
        "program",
        "system32",
    }
)

DROP_BACKGROUND_EVENT_TYPES = frozenset(
    {
        "eCAR:USER_SESSION:LOGOUT",
        "WinSec:4634",
        "WinSec:4647",
        "WinSec:4672",
        "WinSec:4770",
        "WinSec:4776",
        "WinSec:4800",
        "WinSec:4801",
        "WinSec:5156",
        "zeek:dhcp",
        "zeek:ocsp",
        "web:comment",
    }
)

_SKIP_NOVELTY_EVENT_TYPES = DROP_BACKGROUND_EVENT_TYPES | frozenset(
    {
        "eCAR:PROCESS:TERMINATE",
        "Sysmon:5",
        "WinSec:4689",
    }
)

_COMMON_PORTS = frozenset(
    {
        "22",
        "25",
        "53",
        "80",
        "123",
        "135",
        "139",
        "389",
        "443",
        "445",
        "587",
        "636",
        "3389",
        "5985",
        "5986",
        "8080",
        "8443",
    }
)


def _replace_ipv4(match: re.Match[str]) -> str:
    cls = ip_class(match.group(0))
    if cls == "int":
        return "<int_ip>"
    if cls == "ext":
        return "<ext_ip>"
    if cls == "local":
        return "<loc_ip>"
    return match.group(0)


def compile_host_pattern(hosts: Iterable[str]) -> re.Pattern[str] | None:
    uniq: set[str] = set()
    for raw in hosts:
        h = (raw or "").strip().lower()
        if not h:
            continue
        if "." in h and not h.replace(".", "").isdigit():
            h = h.split(".", 1)[0]
        if len(h) >= 4 and h != "localhost" and h not in _PROTECTED_PATH_TOKENS:
            uniq.add(h)
    if not uniq:
        return None
    ordered = sorted(uniq, key=len, reverse=True)
    return re.compile(rf"(?<![a-z0-9_-])(?:{'|'.join(re.escape(h) for h in ordered)})(?![a-z0-9_-])")


def discover_scenario_host_pattern(data_dir: Path) -> re.Pattern[str] | None:
    if not data_dir.is_dir():
        return None
    try:
        names = [entry.name for entry in data_dir.iterdir() if entry.is_dir()]
    except OSError:
        return None
    return compile_host_pattern(names)


@lru_cache(maxsize=512)
def _host_token_re(h_low: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![a-z0-9_-]){re.escape(h_low)}(?![a-z0-9_-])")


@lru_cache(maxsize=512)
def _user_token_re(su: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![a-z0-9_]){re.escape(su)}(?![a-z0-9_])")


def _win_user_sub(match: re.Match[str]) -> str:
    val = match.group(1)
    return val if val in _PRESERVED_WIN_USERS else "<u>"


def _normalize_core(
    s: str,
    eff_host: str,
    eff_user: str,
    max_len: int,
    host_pattern: re.Pattern[str] | None,
) -> str:
    if "//" in s:
        s = _LINUX_ROOT_MULTI_SLASH_RE.sub("/", s)
        if "///" in s:
            s = _TRIPLE_SLASH_RE.sub("//", s)
        if "://" in s:
            s = _DRIVE_MULTI_SLASH_RE.sub(r"\1/", s)
        if "//" in s:
            s = _INNER_MULTI_SLASH_RE.sub("/", s)
        if "//" in s:
            s = _UNC_HOST_RE.sub("//<h>/", s)
    if "." in s and (".local" in s or ".internal" in s or ".lan" in s or ".home.arpa" in s):
        s = _LOCAL_DOMAIN_RE.sub("<h>", s)
    if host_pattern is not None:
        s = host_pattern.sub("<h>", s)
    if eff_host and eff_host in s:
        s = _host_token_re(eff_host).sub("<h>", s)
    if eff_user and eff_user in s:
        s = _user_token_re(eff_user).sub("<u>", s)
    if "/users/" in s:
        s = _USERS_SEG_RE.sub(_win_user_sub, s)
    if "/home/" in s:
        s = _LNX_HOME_RE.sub("<u>", s)
    if ".default" in s:
        s = _PROFILE_DIR_RE.sub("/<prof>.default", s)
    if "roamcache/" in s:
        s = _CACHE_DAT_RE.sub("<cache>.dat", s)
    if "-" in s and len(s) >= 36:
        s = _GUID_RE.sub("<guid>", s)
    if s.count(".") >= 3:
        s = _IPV4_RE.sub(_replace_ipv4, s)
    if "0x" in s:
        s = _HEX_PREFIX_RE.sub("<hex>", s)
    if len(s) >= 8:
        s = _LONG_HEX_RE.sub("<hex>", s)
    if "." in s and ("-" in s or "_" in s):
        s = _DOC_RND_RE.sub(r"\1.<rnd>.\2", s)
    s = _NUM_RE.sub("#", s)
    if not s.isascii() or "  " in s or "\t" in s or "\n" in s or "\r" in s:
        s = _SPACE_RE.sub(" ", s)
    s = s.strip()
    return s[:max_len]


@lru_cache(maxsize=32768)
def _normalize_core_cached(
    s: str,
    eff_host: str,
    eff_user: str,
    max_len: int,
    host_pattern: re.Pattern[str] | None,
) -> str:
    return _normalize_core(s, eff_host, eff_user, max_len, host_pattern)


def normalize_text(
    text: str,
    *,
    host: str = "",
    user: str = "",
    max_len: int = 220,
    host_pattern: re.Pattern[str] | None = None,
) -> str:
    if not text:
        return ""
    s = text.strip().lower().replace("\\", "/")
    if not s:
        return ""
    eff_host = ""
    if host and len(host) >= 3:
        h_low = host.lower()
        if h_low in s and (host_pattern is None or not host_pattern.fullmatch(h_low)):
            eff_host = h_low
    eff_user = ""
    if user:
        su = short_user(user)
        if (
            su
            and len(su) >= 3
            and su in s
            and su not in _SYSTEM_USERS
            and su not in _PRESERVED_WIN_USERS
            and su not in _PROTECTED_PATH_TOKENS
        ):
            eff_user = su
    if len(s) <= 256:
        return _normalize_core_cached(s, eff_host, eff_user, max_len, host_pattern)
    return _normalize_core(s, eff_host, eff_user, max_len, host_pattern)


def build_image_key(
    event: NormalizedEvent,
    *,
    host_pattern: re.Pattern[str] | None = None,
) -> str | None:
    if event.event_type not in {"eCAR:PROCESS:CREATE", "Sysmon:1", "WinSec:4688", "auditd:SYSCALL", "auditd:EXECVE"}:
        return None
    if not event.image_path:
        return None
    norm_img = normalize_text(
        event.image_path,
        host=event.host,
        user=event.user,
        max_len=140,
        host_pattern=host_pattern,
    )
    if not norm_img:
        return None
    return f"img|{norm_img}"


@lru_cache(maxsize=4096)
def _port_bucket(port: str) -> str:
    p = (port or "").strip()
    if not p:
        return ""
    if p in _COMMON_PORTS:
        return p
    try:
        num = int(p)
    except ValueError:
        return p
    if num < 1024:
        return str(num)
    if num >= 49152:
        return "eph"
    return f"hi:{num}"


def _is_privileged_user(event: NormalizedEvent) -> bool:
    raw_u = (event.user or "").strip().lower()
    su = short_user(raw_u)
    if raw_u in _PRIV_USER_NAMES or su in _PRIV_USER_NAMES:
        return True
    if event.source_type == "syslog" and event.action.lower() == "sudo":
        return True
    cmd_low = (event.command_line or "").lower()
    return bool(cmd_low and ("sudo " in cmd_low or cmd_low.startswith("sudo\t")))


def _cred_priv_suffix(event: NormalizedEvent) -> str:
    blob = f"{event.command_line} {event.target_path} {event.summary}".replace("\\", "/").lower()
    if any(tok in blob for tok in _SENSITIVE_CRED_MARKERS):
        return "|priv" if _is_privileged_user(event) else ""
    return ""


def _reg_value_feature_tag(
    raw_val: str,
    target_path: str,
    *,
    host: str = "",
    user: str = "",
    host_pattern: re.Pattern[str] | None = None,
) -> str:
    val = (raw_val or "").strip()
    is_excl = "exclusions" in (target_path or "").replace("/", "\\").lower()
    if not val:
        return "excl:empty" if is_excl else "empty"
    m_dw = _REG_VAL_DWORD_RE.search(val)
    if m_dw:
        hex_a, hex_b, dec_c = m_dw.groups()
        try:
            num = int(hex_a or hex_b, 16) if (hex_a or hex_b) else int(dec_c, 10)
        except ValueError:
            num = -1
        tag = f"num:{num}" if num in {0, 1, 2, 3, 4} else "num:other"
        return f"excl+{tag}" if is_excl else tag
    tags: list[str] = []
    if _REG_VAL_LOLBIN_RE.search(val):
        tags.append("lolbin")
    if _REG_VAL_SCRIPT_RE.search(val):
        tags.append("script")
    if _REG_VAL_EXEC_RE.search(val):
        tags.append("exec_std" if _REG_VAL_STD_EXEC_RE.search(val) else "exec_other")
    if _REG_VAL_TEMP_PATH_RE.search(val):
        tags.append("temp")
    if is_excl:
        norm_v = normalize_text(val, host=host, user=user, max_len=60, host_pattern=host_pattern)
        tags.append(f"excl:{norm_v}" if norm_v else "excl")
    if tags:
        return "+".join(tags)
    return "str"


@lru_cache(maxsize=16384)
def _norm_domain(domain: str) -> str:
    d = (domain or "").strip().lower().rstrip(".")
    if not d:
        return ""
    if _IPV4_RE.fullmatch(d):
        return f"<{ip_class(d)}_ip>"
    if d.endswith((".local", ".internal", ".lan", ".home.arpa")):
        return "<local_dom>"
    parts = d.split(".")
    if len(parts) >= 3:
        tail = ".".join(parts[-2:])
        if len(parts[0]) >= 12:
            return f"<sub_long>.{tail}"
        return ".".join(parts[-3:])
    return d


def _norm_url_path(
    raw_url: str,
    *,
    host: str = "",
    user: str = "",
    host_pattern: re.Pattern[str] | None = None,
) -> str:
    if not raw_url:
        return ""
    parsed = urlsplit(
        raw_url
        if "://" in raw_url
        else (f"http://x{raw_url}" if raw_url.startswith("/") else f"http://{raw_url}")
    )
    path = parsed.path or "/"
    q_flag = "?q" if parsed.query else ""
    norm_p = normalize_text(path, host=host, user=user, max_len=140, host_pattern=host_pattern)
    norm_p = _LONG_URL_SEG_RE.sub("/<b64_seg>", norm_p)
    return f"{norm_p[:120]}{q_flag}"


def _norm_ua(ua: str) -> str:
    low = (ua or "").strip().lower()
    if not low:
        return ""
    if "mozilla/" in low and ("chrome/" in low or "firefox/" in low or "safari/" in low or "edg/" in low):
        return "browser"
    return normalize_text(low, max_len=60)


@lru_cache(maxsize=8192)
def _clean_entity_domain(raw: str) -> str:
    dom = (raw or "").strip().lower().rstrip(".")
    if not dom:
        return ""
    if dom.count(":") == 1:
        h_part, p_part = dom.rsplit(":", 1)
        if p_part.isdigit():
            dom = h_part
    return dom


def build_entity_key(event: NormalizedEvent) -> str | None:
    src = event.source_type
    if src == "zeek_x509":
        subj = str(event.extra.get("certificate.subject") or "").strip().lower()
        iss = str(event.extra.get("certificate.issuer") or "").strip().lower()
        if subj:
            return f"ent:cert|{subj[:120]}|{iss[:80]}"
        return None
    if src == "zeek_dns" or event.event_type == "Sysmon:22":
        dom = _clean_entity_domain(event.domain)
        if (
            dom
            and "." in dom
            and ip_class(dom) == "other"
            and not dom.endswith((".local", ".internal", ".lan", ".home.arpa", ".in-addr.arpa", ".ip6.arpa"))
            and not is_strict_benign_infra_domain(dom)
        ):
            return f"ent:dns|{dom}"
        return None
    if src in {"zeek_ssl", "zeek_conn", "zeek_http"} or event.event_type in {"eCAR:FLOW:CONNECT", "Sysmon:3"}:
        if src == "zeek_http":
            u_low = (event.url or "").lower()
            if u_low.endswith(".crl") or "/ocsp" in u_low or "/crl/" in u_low:
                return None
        if event.dst_ip and ip_class(event.dst_ip) == "ext":
            orig_b = (
                safe_int(event.extra.get("orig_bytes"))
                or safe_int(event.extra.get("orig_ip_bytes"))
                or safe_int(event.extra.get("bytes_sent"))
                or safe_int(event.extra.get("request_body_len"))
            )
            is_high_upload = orig_b >= 500_000
            if event.domain:
                dom = _clean_entity_domain(event.domain)
                if dom and ip_class(dom) == "other" and not dom.endswith((".local", ".internal", ".lan")):
                    if is_strict_benign_infra_domain(dom):
                        return None
                    if is_benign_infra_domain(dom) and not is_high_upload:
                        return None
                    return f"ent:dom|{dom}"
            return f"ent:ip|{event.dst_ip}"
        if src in {"zeek_http", "zeek_conn"} and event.src_ip and ip_class(event.src_ip) == "ext":
            return f"ent:src_ip|{event.src_ip}"
    if src == "web_access" and event.src_ip and ip_class(event.src_ip) == "ext":
        return f"ent:web_src|{event.src_ip}"
    if src == "zeek_smtp" and event.src_ip and ip_class(event.src_ip) == "ext":
        mf = str(event.extra.get("mailfrom") or "").strip().lower()
        return f"ent:smtp|{event.src_ip}|{mf[:80]}"
    if src == "syslog" and event.src_ip and ip_class(event.src_ip) == "ext":
        return f"ent:syslog_src|{event.src_ip}"
    if event.event_type in {"WinSec:4624", "WinSec:4625"} and event.src_ip and ip_class(event.src_ip) == "ext":
        return f"ent:auth_src|{event.src_ip}"
    return None


def build_template_key(
    event: NormalizedEvent,
    *,
    host_pattern: re.Pattern[str] | None = None,
) -> str | None:
    et = event.event_type
    if et in _SKIP_NOVELTY_EVENT_TYPES:
        return None

    src = event.source_type
    h = event.host
    u = event.user
    hp = host_pattern

    def _nt(val: str, max_len: int, *, use_hp: bool = False) -> str:
        return normalize_text(val, host=h, user=u, max_len=max_len, host_pattern=hp if use_hp else None)

    priv_sfx = _cred_priv_suffix(event)

    if src == "ecar":
        if et == "eCAR:PROCESS:CREATE":
            return f"ecar:pc|{_nt(event.image_path, 120)}|{_nt(event.parent_image, 100)}|{_nt(event.command_line, 180, use_hp=True)}{priv_sfx}"
        if et == "eCAR:MODULE:LOAD":
            img_low = event.image_path.replace("\\", "/").lower()
            tgt_low = event.target_path.replace("\\", "/").lower()
            if tgt_low.startswith("c:/windows/system32/") and (
                img_low.startswith("c:/windows/system32/")
                or img_low.startswith("c:/program files")
            ):
                return None
            return f"ecar:ml|{_nt(event.image_path, 120)}|{_nt(event.target_path, 140)}"
        if et.startswith("eCAR:FILE:"):
            return f"ecar:f:{event.action.lower()}|{_nt(event.image_path, 100)}|{_nt(event.target_path, 150)}{priv_sfx}"
        if et == "eCAR:FLOW:CONNECT":
            dcls = ip_class(event.dst_ip)
            dp = _port_bucket(event.dst_port)
            return f"ecar:fl|{_nt(event.image_path, 100)}|{_nt(event.command_line, 120, use_hp=True)}|{dcls}:{dp}"
        if et.startswith("eCAR:REGISTRY:"):
            raw_rv = str(event.extra.get("Details") or event.extra.get("registry_value") or event.extra.get("value") or "").strip()
            rv_sfx = (
                f"|{_reg_value_feature_tag(raw_rv, event.target_path, host=h, user=u, host_pattern=hp)}"
                if raw_rv
                else ""
            )
            return f"ecar:rg:{event.action.lower()}|{_nt(event.image_path, 100)}|{_nt(event.target_path, 150)}{rv_sfx}"
        if et == "eCAR:USER_SESSION:LOGIN":
            scls = ip_class(event.src_ip)
            lt = str(event.extra.get("logon_type", ""))
            out = str(event.extra.get("outcome", "")).lower()
            return f"ecar:login|{scls}|{lt}|{out}"
        acc = str(event.extra.get("granted_access") or event.extra.get("access_mask") or "").lower()
        return f"ecar:{et.lower()}|{_nt(event.image_path, 100)}|{_nt(event.target_path, 120)}|{acc}{priv_sfx}"

    if src == "sysmon":
        eid = event.action
        img = _nt(event.image_path, 120)
        if eid == "1":
            return f"sys:1|{img}|{_nt(event.parent_image, 100)}|{_nt(event.command_line, 180, use_hp=True)}{priv_sfx}"
        if eid == "3":
            dcls = ip_class(event.dst_ip)
            dp = event.dst_port
            if dcls == "ext" and event.domain and is_benign_infra_domain(event.domain):
                bytes_sent = safe_int(event.extra.get("bytes_sent"))
                if bytes_sent >= 500_000 and not is_strict_benign_infra_domain(event.domain):
                    return f"sys:3|{img}|cloud:{_port_bucket(dp)}|big"
                return f"sys:3|{img}|infra:{_port_bucket(dp)}"
            if dcls == "int" and dp in LATERAL_PORTS:
                return f"sys:3|{img}|int:{dp}:lat"
            return f"sys:3|{img}|{dcls}:{_port_bucket(dp)}"
        if eid == "4":
            st = str(event.extra.get("State") or "").strip().lower()
            return f"sys:4|{st}"
        if eid == "13":
            raw_det = str(event.extra.get("Details") or event.extra.get("registry_value") or event.extra.get("value") or "")
            val_tag = _reg_value_feature_tag(raw_det, event.target_path, host=h, user=u, host_pattern=hp)
            return f"sys:13|{img}|{_nt(event.target_path, 150)}|{val_tag}"
        if eid in {"7", "8", "11", "12", "14"}:
            return f"sys:{eid}|{img}|{_nt(event.target_path, 150)}"
        if eid == "10":
            acc = str(event.extra.get("GrantedAccess", "")).lower()
            return f"sys:10|{img}|{_nt(event.target_path, 120)}|{acc}"
        if eid == "16":
            cfg = _nt(str(event.extra.get("Configuration") or event.target_path or ""), 120)
            return f"sys:16|{cfg}"
        if eid in {"17", "18"}:
            pipe = _nt(str(event.extra.get("PipeName") or event.target_path or ""), 120)
            return f"sys:{eid}|{img}|{pipe}"
        if eid == "22":
            return f"sys:22|{img}|{_norm_domain(event.domain)}"
        return f"sys:{eid}|{img}|{_nt(event.target_path, 120)}"

    if src in {"win_security", "win_xml"}:
        eid = event.action
        et_prefix = et.split(":", 1)[0] if ":" in et else et
        chan_pfx = "sec" if et_prefix == "WinSec" else (et_prefix.lower() or "win")
        if chan_pfx == "sec":
            if eid == "4688":
                return f"sec:4688|{_nt(event.image_path, 120)}|{_nt(event.parent_image, 100)}|{_nt(event.command_line, 180, use_hp=True)}{priv_sfx}"
            if eid in {"4624", "4625", "4648"}:
                scls = ip_class(event.src_ip)
                lt = str(event.extra.get("LogonType", ""))
                su = short_user(event.user)
                utag = "sys" if su in _SYSTEM_USERS else ("svc" if su.endswith("$") else "usr")
                return f"sec:{eid}|{scls}|{lt}|{utag}|{_nt(event.image_path, 100)}"
            if eid in {"4768", "4769", "4771"}:
                enc = str(event.extra.get("TicketEncryptionType", "")).lower()
                pre = str(event.extra.get("PreAuthType", "")).lower()
                raw_svc = (event.target_path or str(event.extra.get("ServiceName", ""))).strip().lower()
                m_spn = _SPN_HOST_RE.match(raw_svc)
                svc = f"{m_spn.group(1)}/<h>" if m_spn else _nt(raw_svc, 100, use_hp=True)
                return f"sec:{eid}|{enc}|{pre}|{svc}"
            if eid in {"4946", "4947", "4948", "4950"}:
                fw_key = _nt(str(event.extra.get("RuleName") or event.extra.get("SettingType") or event.target_path or ""), 120, use_hp=True)
                fw_val = _nt(str(event.extra.get("SettingValue") or event.extra.get("ApplicationPath") or ""), 80, use_hp=True)
                return f"sec:{eid}|{fw_key}|{fw_val}"
            if eid == "5136":
                attr = str(event.extra.get("AttributeLDAPDisplayName") or "").strip().lower()
                obj_dn = _nt(str(event.extra.get("ObjectDN") or event.target_path or ""), 120, use_hp=True)
                return f"sec:5136|{attr}|{obj_dn}"
        elif chan_pfx == "windef":
            if eid == "5007":
                nv = _nt(str(event.extra.get("New Value") or event.target_path or ""), 160, use_hp=True)
                return f"windef:5007|{nv}"
            if eid in {"1116", "1117"}:
                threat = _nt(str(event.extra.get("ThreatName") or ""), 80)
                return f"windef:{eid}|{threat}|{_nt(event.target_path, 120)}"
        return f"{chan_pfx}:{eid}|{_nt(event.target_path or event.command_line or event.url, 160, use_hp=True)}"

    if src.startswith("zeek_"):
        stream = src[5:]
        if stream == "conn":
            dcls = ip_class(event.dst_ip)
            scls = ip_class(event.src_ip)
            orig_b = safe_int(event.extra.get("orig_bytes")) or safe_int(event.extra.get("orig_ip_bytes"))
            dp = event.dst_port
            if dcls == "ext":
                if event.domain and is_benign_infra_domain(event.domain):
                    if orig_b >= 500_000 and not is_strict_benign_infra_domain(event.domain):
                        return f"zeek:conn|{scls}|cloud:{_port_bucket(dp)}|big"
                    return f"zeek:conn|{scls}|infra:{_port_bucket(dp)}"
                size_b = "big" if orig_b >= 500_000 else "std"
                return f"zeek:conn|{scls}|{dcls}:{_port_bucket(dp)}|{size_b}"
            if dcls == "int" and dp in LATERAL_PORTS:
                if orig_b >= 1_000_000:
                    return f"zeek:conn|{scls}|int:{dp}|lat:big"
                return f"zeek:conn|{scls}|int:{dp}|lat"
            if dcls == "int" and dp and dp not in _ROUTINE_INT_CONN_PORTS and orig_b >= 1_000_000:
                return f"zeek:conn|{scls}|int:{_port_bucket(dp)}|big"
            return None
        if stream == "dns":
            return f"zeek:dns|{_norm_domain(event.domain)}|{str(event.extra.get('qtype_name', '')).lower()}"
        if stream == "http":
            ua = _norm_ua(str(event.extra.get("user_agent", "")))
            up = _norm_url_path(event.url, host=h, user=u)
            return f"zeek:http|{event.action.lower()}|{ip_class(event.src_ip)}|{ip_class(event.dst_ip)}|{up}|{ua}"
        if stream == "ssl":
            sni = _norm_domain(event.domain) if event.domain else "NO_SNI"
            return f"zeek:ssl|{ip_class(event.dst_ip)}:{_port_bucket(event.dst_port)}|{sni}"
        if stream == "x509":
            subj = str(event.extra.get("certificate.subject", "")).strip()
            iss = str(event.extra.get("certificate.issuer", "")).strip()
            self_signed = bool(subj and iss and subj == iss)
            cn_is_ip = bool(_IP_CN_RE.search(subj))
            if self_signed and cn_is_ip:
                return f"zeek:x509|self_signed_ip|{subj.lower()[:60]}"
            tag = "self" if self_signed else "ca"
            return f"zeek:x509|{tag}|{_nt(subj, 100)}"
        if stream == "smtp":
            mf = str(event.extra.get("mailfrom", "")).strip().lower()
            dom = mf.split("@", 1)[-1] if "@" in mf else mf
            return f"zeek:smtp|{ip_class(event.src_ip)}|{dom[:80]}"
        if stream == "files":
            fsrc = str(event.extra.get("source", "")).lower()
            mime = str(event.extra.get("mime_type", "")).lower()
            scls = ip_class(event.src_ip)
            dcls = ip_class(event.dst_ip)
            fn = _nt(event.target_path, 100)
            if fsrc == "smb" and scls == "int" and dcls == "int":
                fn = _OFFICE_DOC_TAIL_RE.sub(r"/<doc>.\1", fn)
            return f"zeek:files|{fsrc}|{mime}|{scls}|{dcls}|{fn}"
        return f"zeek:{stream}|{event.action.lower()}|{ip_class(event.dst_ip)}:{_port_bucket(event.dst_port)}|{_nt(event.target_path or event.domain, 100)}"

    if src == "web_access":
        ua = _norm_ua(str(event.extra.get("user_agent", "")))
        up = _norm_url_path(event.url, host=h, user=u)
        return f"web|{event.event_type.lower()}|{ip_class(event.src_ip)}|{event.action}|{up}|{ua}"

    if src == "syslog":
        prog = event.action.lower()
        return f"syslog|{prog}|{_nt(event.summary, 160, use_hp=True)}{priv_sfx}"

    if src == "auditd":
        return f"auditd|{event.action.lower()}|{_nt(event.image_path, 100)}|{_nt(event.command_line or event.target_path, 140, use_hp=True)}{priv_sfx}"

    if src == "bash_history":
        return f"bash|{_nt(event.command_line, 180, use_hp=True)}{priv_sfx}"

    return f"other|{src}|{_nt(event.summary, 140, use_hp=True)}{priv_sfx}"


@lru_cache(maxsize=65536)
def hash_template(template_key: str) -> str:
    return hashlib.blake2b(template_key.encode("utf-8"), digest_size=8).hexdigest()
