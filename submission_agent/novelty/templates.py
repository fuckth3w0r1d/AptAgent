from __future__ import annotations

import hashlib
import ipaddress
import re
from urllib.parse import urlsplit

from submission_agent.schema import NormalizedEvent

_GUID_RE = re.compile(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_USERS_SEG_RE = re.compile(r"(?<=/users/)([^/]+)(?=/)")
_LNX_HOME_RE = re.compile(r"(?<=/home/)([^/]+)(?=/)")
_UNC_HOST_RE = re.compile(r"^//([^/]+)/")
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

_SKIP_NOVELTY_EVENT_TYPES = frozenset(
    {
        "eCAR:PROCESS:TERMINATE",
        "eCAR:USER_SESSION:LOGOUT",
        "Sysmon:5",
        "WinSec:4689",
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


_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fc00::/7"),
)


def ip_class(ip: str) -> str:
    text = (ip or "").strip()
    if not text or text == "-":
        return "none"
    if text.lower().startswith("::ffff:"):
        text = text[7:]
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return "other"
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return "local"
    if any(addr in net for net in _PRIVATE_NETWORKS):
        return "int"
    return "ext"


def _replace_ipv4(match: re.Match[str]) -> str:
    cls = ip_class(match.group(0))
    if cls == "int":
        return "<int_ip>"
    if cls == "ext":
        return "<ext_ip>"
    if cls == "local":
        return "<loc_ip>"
    return match.group(0)


def _short_user(user: str) -> str:
    low = (user or "").strip().lower()
    if "\\" in low:
        low = low.rsplit("\\", 1)[-1]
    if "@" in low:
        low = low.split("@", 1)[0]
    return low


def normalize_text(
    text: str,
    *,
    host: str = "",
    user: str = "",
    max_len: int = 220,
) -> str:
    if not text:
        return ""
    s = text.strip().lower().replace("\\", "/")
    if host and len(host) >= 3:
        h_low = host.lower()
        s = re.sub(rf"(?<![a-z0-9_-]){re.escape(h_low)}(?![a-z0-9_-])", "<h>", s)
    su = _short_user(user)
    if (
        su
        and len(su) >= 3
        and su not in _SYSTEM_USERS
        and su not in _PRESERVED_WIN_USERS
        and su not in _PROTECTED_PATH_TOKENS
    ):
        s = re.sub(rf"(?<![a-z0-9_]){re.escape(su)}(?![a-z0-9_])", "<u>", s)

    def _win_u(m: re.Match[str]) -> str:
        val = m.group(1)
        return val if val in _PRESERVED_WIN_USERS else "<u>"

    s = _USERS_SEG_RE.sub(_win_u, s)
    s = _LNX_HOME_RE.sub("<u>", s)
    s = _UNC_HOST_RE.sub("//<h>/", s)
    s = _LOCAL_DOMAIN_RE.sub("<h>", s)
    s = _PROFILE_DIR_RE.sub("/<prof>.default", s)
    s = _CACHE_DAT_RE.sub("<cache>.dat", s)
    s = _GUID_RE.sub("<guid>", s)
    s = _IPV4_RE.sub(_replace_ipv4, s)
    s = _HEX_PREFIX_RE.sub("<hex>", s)
    s = _LONG_HEX_RE.sub("<hex>", s)
    s = _DOC_RND_RE.sub(r"\1.<rnd>.\2", s)
    s = _NUM_RE.sub("#", s)
    s = _SPACE_RE.sub(" ", s).strip()
    return s[:max_len]


def build_image_key(event: NormalizedEvent) -> str | None:
    if event.event_type not in {"eCAR:PROCESS:CREATE", "Sysmon:1", "WinSec:4688"}:
        return None
    if not event.image_path:
        return None
    norm_img = normalize_text(event.image_path, host=event.host, user=event.user, max_len=140)
    if not norm_img:
        return None
    return f"img|{norm_img}"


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


def _norm_url_path(raw_url: str, *, host: str = "", user: str = "") -> str:
    if not raw_url:
        return ""
    parsed = urlsplit(
        raw_url
        if "://" in raw_url
        else (f"http://x{raw_url}" if raw_url.startswith("/") else f"http://{raw_url}")
    )
    path = parsed.path or "/"
    q_flag = "?q" if parsed.query else ""
    norm_p = normalize_text(path, host=host, user=user, max_len=140)
    norm_p = _LONG_URL_SEG_RE.sub("/<b64_seg>", norm_p)
    return f"{norm_p[:120]}{q_flag}"


def _norm_ua(ua: str) -> str:
    low = (ua or "").strip().lower()
    if not low:
        return ""
    if "mozilla/" in low and ("chrome/" in low or "firefox/" in low or "safari/" in low or "edg/" in low):
        return "browser"
    return normalize_text(low, max_len=60)


def build_template_key(event: NormalizedEvent) -> str | None:
    et = event.event_type
    if et in _SKIP_NOVELTY_EVENT_TYPES:
        return None

    src = event.source_type
    h = event.host
    u = event.user

    if src == "ecar":
        if et == "eCAR:PROCESS:CREATE":
            img = normalize_text(event.image_path, host=h, user=u, max_len=120)
            pimg = normalize_text(event.parent_image, host=h, user=u, max_len=100)
            cmd = normalize_text(event.command_line, host=h, user=u, max_len=180)
            return f"ecar:pc|{img}|{pimg}|{cmd}"
        if et == "eCAR:MODULE:LOAD":
            img_low = event.image_path.replace("\\", "/").lower()
            tgt_low = event.target_path.replace("\\", "/").lower()
            if tgt_low.startswith("c:/windows/system32/") and (
                img_low.startswith("c:/windows/system32/")
                or img_low.startswith("c:/program files")
            ):
                return None
            img = normalize_text(event.image_path, host=h, user=u, max_len=120)
            tgt = normalize_text(event.target_path, host=h, user=u, max_len=140)
            return f"ecar:ml|{img}|{tgt}"
        if et.startswith("eCAR:FILE:"):
            img = normalize_text(event.image_path, host=h, user=u, max_len=100)
            tgt = normalize_text(event.target_path, host=h, user=u, max_len=150)
            return f"ecar:f:{event.action.lower()}|{img}|{tgt}"
        if et == "eCAR:FLOW:CONNECT":
            img = normalize_text(event.image_path, host=h, user=u, max_len=100)
            cmd = normalize_text(event.command_line, host=h, user=u, max_len=120)
            dcls = ip_class(event.dst_ip)
            dp = _port_bucket(event.dst_port)
            return f"ecar:fl|{img}|{cmd}|{dcls}:{dp}"
        if et.startswith("eCAR:REGISTRY:"):
            img = normalize_text(event.image_path, host=h, user=u, max_len=100)
            tgt = normalize_text(event.target_path, host=h, user=u, max_len=150)
            return f"ecar:rg:{event.action.lower()}|{img}|{tgt}"
        if et == "eCAR:USER_SESSION:LOGIN":
            scls = ip_class(event.src_ip)
            lt = str(event.extra.get("logon_type", ""))
            out = str(event.extra.get("outcome", "")).lower()
            return f"ecar:login|{scls}|{lt}|{out}"
        img = normalize_text(event.image_path, host=h, user=u, max_len=100)
        tgt = normalize_text(event.target_path, host=h, user=u, max_len=120)
        acc = str(event.extra.get("granted_access") or event.extra.get("access_mask") or "").lower()
        return f"ecar:{et.lower()}|{img}|{tgt}|{acc}"

    if src == "sysmon":
        eid = event.action
        img = normalize_text(event.image_path, host=h, user=u, max_len=120)
        if eid == "1":
            pimg = normalize_text(event.parent_image, host=h, user=u, max_len=100)
            cmd = normalize_text(event.command_line, host=h, user=u, max_len=180)
            return f"sys:1|{img}|{pimg}|{cmd}"
        if eid == "3":
            return f"sys:3|{img}|{ip_class(event.dst_ip)}:{_port_bucket(event.dst_port)}"
        if eid in {"7", "8", "11", "12", "13", "14"}:
            tgt = normalize_text(event.target_path, host=h, user=u, max_len=150)
            return f"sys:{eid}|{img}|{tgt}"
        if eid == "10":
            tgt = normalize_text(event.target_path, host=h, user=u, max_len=120)
            acc = str(event.extra.get("GrantedAccess", "")).lower()
            return f"sys:10|{img}|{tgt}|{acc}"
        if eid == "22":
            return f"sys:22|{img}|{_norm_domain(event.domain)}"
        return f"sys:{eid}|{img}|{normalize_text(event.target_path, host=h, user=u, max_len=120)}"

    if src in {"win_security", "win_xml"}:
        eid = event.action
        if eid == "4688":
            img = normalize_text(event.image_path, host=h, user=u, max_len=120)
            pimg = normalize_text(event.parent_image, host=h, user=u, max_len=100)
            cmd = normalize_text(event.command_line, host=h, user=u, max_len=180)
            return f"sec:4688|{img}|{pimg}|{cmd}"
        if eid in {"4624", "4625", "4648"}:
            scls = ip_class(event.src_ip)
            lt = str(event.extra.get("LogonType", ""))
            img = normalize_text(event.image_path, host=h, user=u, max_len=100)
            return f"sec:{eid}|{scls}|{lt}|{img}"
        if eid in {"4768", "4769", "4771"}:
            enc = str(event.extra.get("TicketEncryptionType", "")).lower()
            pre = str(event.extra.get("PreAuthType", "")).lower()
            raw_svc = (event.target_path or str(event.extra.get("ServiceName", ""))).strip().lower()
            m_spn = _SPN_HOST_RE.match(raw_svc)
            if m_spn:
                svc = f"{m_spn.group(1)}/<h>"
            else:
                svc = normalize_text(raw_svc, host=h, user=u, max_len=100)
            return f"sec:{eid}|{enc}|{pre}|{svc}"
        tgt = normalize_text(event.target_path or event.command_line, host=h, user=u, max_len=160)
        return f"sec:{eid}|{tgt}"

    if src.startswith("zeek_"):
        stream = src[5:]
        if stream == "conn":
            dcls = ip_class(event.dst_ip)
            orig_b = int(event.extra.get("orig_bytes") or 0)
            dp = event.dst_port
            if dcls == "ext" and (orig_b >= 500_000 or dp not in {"80", "443", "53", "123", "25", "587"}):
                size_b = "big" if orig_b >= 500_000 else "std"
                return f"zeek:conn|{ip_class(event.src_ip)}|{dcls}:{_port_bucket(dp)}|{size_b}"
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
            cn_is_ip = bool(re.search(r"CN=(?:\d{1,3}\.){3}\d{1,3}\b", subj, re.IGNORECASE))
            if self_signed and cn_is_ip:
                return "zeek:x509|self_signed_ip"
            tag = "self" if self_signed else "ca"
            return f"zeek:x509|{tag}|{normalize_text(subj, host=h, user=u, max_len=100)}"
        if stream == "smtp":
            mf = str(event.extra.get("mailfrom", "")).strip().lower()
            dom = mf.split("@", 1)[-1] if "@" in mf else mf
            return f"zeek:smtp|{ip_class(event.src_ip)}|{dom[:80]}"
        if stream == "files":
            fsrc = str(event.extra.get("source", "")).lower()
            mime = str(event.extra.get("mime_type", "")).lower()
            scls = ip_class(event.src_ip)
            dcls = ip_class(event.dst_ip)
            fn = normalize_text(event.target_path, host=h, user=u, max_len=100)
            if fsrc == "smb" and scls == "int" and dcls == "int":
                fn = _OFFICE_DOC_TAIL_RE.sub(r"/<doc>.\1", fn)
            return f"zeek:files|{fsrc}|{mime}|{scls}|{dcls}|{fn}"
        return f"zeek:{stream}|{event.action.lower()}|{ip_class(event.dst_ip)}:{_port_bucket(event.dst_port)}|{normalize_text(event.target_path or event.domain, host=h, user=u, max_len=100)}"

    if src == "web_access":
        ua = _norm_ua(str(event.extra.get("user_agent", "")))
        up = _norm_url_path(event.url, host=h, user=u)
        return f"web|{event.event_type.lower()}|{ip_class(event.src_ip)}|{event.action}|{up}|{ua}"

    if src == "syslog":
        prog = event.action.lower()
        msg = normalize_text(event.summary, host=h, user=u, max_len=160)
        return f"syslog|{prog}|{msg}"

    if src == "bash_history":
        return f"bash|{normalize_text(event.command_line, host=h, user=u, max_len=180)}"

    return f"other|{src}|{normalize_text(event.summary, host=h, user=u, max_len=140)}"


def hash_template(template_key: str) -> str:
    return hashlib.blake2b(template_key.encode("utf-8"), digest_size=8).hexdigest()
