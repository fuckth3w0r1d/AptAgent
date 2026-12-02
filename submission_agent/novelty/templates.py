from __future__ import annotations

import hashlib
import ipaddress
import re
from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator
from functools import lru_cache
from urllib.parse import urlsplit

from submission_agent.schema import NormalizedEvent

TEMPLATE_VERSION = 2
MEDIUM_UPLOAD_BYTES = 500_000
EXFIL_UPLOAD_BYTES = 5_000_000
_INTERNAL_V4 = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")))
_INTERNAL_V6 = ipaddress.ip_network("fc00::/7")

_GUID_RE = re.compile(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_USERS_SEG_RE = re.compile(r"(?<=/users/)([^/]+)(?=/)")
_LNX_HOME_RE = re.compile(r"(?<=/home/)([^/]+)(?=/)")
_UNC_HOST_RE = re.compile(r"(?<![:/])//[^/\s]+/")
_LOCAL_DOMAIN_RE = re.compile(r"(?<![\w./-])(?:[a-z0-9-]+\.)+(?:local|internal)(?![\w.-])")
_HOST_ARG_RE = re.compile(r"(\b(?:host(?:name)?|computername|server|target)(?:[=:]|\s+)[\"']?)([\w.-]+)")
_USER_ARG_RE = re.compile(r"((?:\b(?:user(?:name)?|principal|account)|(?<!\S)-u)(?:[=:]|\s+)[\"']?)([\w.@/-]+)")
_HEX_PREFIX_RE = re.compile(r"\b0x[0-9a-f]{2,}\b")
_LONG_HEX_RE = re.compile(r"(?<![a-z0-9])[0-9a-f]{8,}(?![a-z0-9])")
_PROFILE_DIR_RE = re.compile(r"/[a-z0-9]{6,16}\.default(?:-release)?(?=/)")
_CACHE_DAT_RE = re.compile(r"(?<=roamcache/)[^/]+\.dat\b")
_LONG_URL_SEG_RE = re.compile(r"/[a-z0-9%_+-]{28,}(?=/|$)")
_DOC_RND_RE = re.compile(
    r"([a-z0-9_-]+)[-_][a-z0-9]{3,10}\.(pdf|docx?|xlsx?|pptx?|txt|csv|log|tmp|webp|jpe?g|png|gif|ico|css|woff2?)\b"
)
_OFFICE_DOC_TAIL_RE = re.compile(r"/[^/]+\.(pdf|docx?|xlsx?|pptx?|txt|csv)$")
_NUM_RE = re.compile(r"(?<![a-z0-9])\d+")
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
        "sysstat",
        "nt authority\\system",
        "nt authority\\local service",
        "nt authority\\network service",
    }
)

_PRESERVED_WIN_USERS = frozenset({"public", "default", "default user", "all users", "administrator"})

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


@lru_cache(maxsize=16_384)
def _address_class(text: str) -> str:
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return "other"
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return _address_class(str(addr.ipv4_mapped))
    if addr.is_loopback or addr.is_link_local:
        return "int"
    if addr.is_multicast or addr.is_unspecified:
        return "local"
    if isinstance(addr, ipaddress.IPv4Address):
        return "int" if any(addr in net for net in _INTERNAL_V4) else "ext"
    return "int" if addr in _INTERNAL_V6 else "ext"


def ip_class(ip: str, managed_assets: Collection[str] = ()) -> str:
    """Classify a peer in the scene, including explicitly observed asset addresses."""
    text = (ip or "").strip().lower()
    if not text or text == "-":
        return "none"
    if text.startswith("::ffff:") and "." in text:
        text = text[7:]
    if text in managed_assets:
        return "int"
    return _address_class(text)


def zeek_byte_count(value: object) -> int:
    try:
        return max(0, int(value))
    except (ValueError, TypeError, OverflowError):
        return 0


def event_family(event: NormalizedEvent) -> str:
    src = event.source_type
    if src.startswith("zeek_"):
        return "zeek"
    if event.event_type.startswith("WinPS:"):
        return "winps"
    if src == "win_security" or event.event_type.startswith("WinSec:"):
        return "winsec"
    if src == "web_access":
        return "web"
    if src == "bash_history":
        return "bash"
    return src


def endpoint_address(event: NormalizedEvent) -> str:
    """The local socket address, only when endpoint telemetry identifies its side."""
    if event.event_type == "eCAR:FLOW:CONNECT":
        direction = str(event.extra.get("direction", "")).upper()
        if direction == "OUTBOUND":
            return event.src_ip
        if direction == "INBOUND":
            return event.dst_ip
    elif event.event_type == "Sysmon:3":
        initiated = str(event.extra.get("Initiated", "")).lower()
        if initiated == "true":
            return event.src_ip
        if initiated == "false":
            return event.dst_ip
    elif event.source_type == "zeek_dhcp":
        return str(event.extra.get("assigned_addr") or "")
    return ""


def contextual_events(
    events: Iterable[NormalizedEvent], managed_assets: set[str], *, inventory_known: bool = False,
) -> Iterator[NormalizedEvent]:
    """Resolve exact actor IDs and observed endpoint addresses independent of file order."""
    actor_images: dict[tuple[str, str], str] = {}
    pid_images: dict[tuple[str, str], list[tuple[float | None, str]]] = defaultdict(list)
    pending_modules: list[NormalizedEvent] = []
    pending_network: list[NormalizedEvent] = []
    for ev in events:
        if not inventory_known:
            local_ip = endpoint_address(ev)
            if local_ip and ip_class(local_ip) in {"int", "ext"}:
                managed_assets.add(local_ip)
        if ev.event_type == "eCAR:PROCESS:CREATE" and ev.image_path:
            if ev.object_id:
                actor_images[(ev.host, ev.object_id)] = ev.image_path
            if ev.pid:
                pid_images[(ev.host, ev.pid)].append((ev.timestamp, ev.image_path))
        if ev.event_type == "eCAR:MODULE:LOAD" and not ev.image_path and (ev.actor_id or ev.pid):
            ev.image_path = actor_images.get((ev.host, ev.actor_id), "")
            if not ev.image_path:
                pending_modules.append(ev)
                continue
        if not inventory_known and any(ip and ip_class(ip, managed_assets) == "ext" for ip in (ev.src_ip, ev.dst_ip)):
            pending_network.append(ev)
        else:
            yield ev
    for ev in pending_modules:
        ev.image_path = actor_images.get((ev.host, ev.actor_id), "")
        if not ev.image_path and not ev.actor_id and ev.pid:
            candidates = pid_images.get((ev.host, ev.pid), ())
            if ev.timestamp is not None:
                live = ((ts, image) for ts, image in candidates if ts is not None and ts <= ev.timestamp)
                ev.image_path = max(live, default=(0.0, ""))[1]
            elif len(candidates) == 1:
                ev.image_path = candidates[0][1]
        yield ev
    yield from pending_network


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
    managed_assets: Collection[str] = (),
) -> str:
    if not text:
        return ""
    s = text.strip().lower().replace("\\", "/")
    if host:
        host_name = host.lower()
        s = _HOST_ARG_RE.sub(
            lambda m: m[1] + ("<h>" if m[2].split(".", 1)[0] == host_name.split(".", 1)[0] else m[2]), s
        )
    su = _short_user(user)
    if su and su not in _SYSTEM_USERS and su not in _PRESERVED_WIN_USERS:
        s = _USER_ARG_RE.sub(
            lambda m: m[1] + ("<u>" if _short_user(m[2].rsplit("/", 1)[-1]) == su else m[2]), s
        )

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
    def _replace_ipv4(match: re.Match[str]) -> str:
        addr = match[0]
        kind = ip_class(addr, managed_assets)
        return f"<{kind}_ip>" if kind in {"ext", "int", "local"} else addr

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


def share_document_group(event: NormalizedEvent) -> str:
    """Local repetition key for file-server I/O that has no identified process."""
    if (event.event_type not in {"eCAR:FILE:READ", "eCAR:FILE:WRITE", "eCAR:FILE:CREATE"}
            or event.actor_id or event.image_path or event.pid not in {"", "4"}
            or not event.target_path.startswith(("\\\\", "//"))):
        return ""
    path = event.target_path.replace("\\", "/").lower()
    group, matched = _OFFICE_DOC_TAIL_RE.subn(r"/<doc>.\1", path)
    return f"{event.host}|{event.event_type}|{group}" if matched else ""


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


def _norm_domain(domain: str, managed_assets: Collection[str] = ()) -> str:
    d = (domain or "").strip().lower().rstrip(".")
    if not d:
        return ""
    if _IPV4_RE.fullmatch(d):
        return f"<{ip_class(d, managed_assets)}_ip>"
    if d.endswith(".local") or d.endswith(".example.local"):
        return "<local_dom>"
    parts = d.split(".")
    if len(parts) >= 3:
        tail = ".".join(parts[-2:])
        if len(parts[0]) >= 12:
            return f"<sub_long>.{tail}"
        return ".".join(parts[-3:])
    return d


def _norm_url_path(raw_url: str, *, host: str = "", user: str = "", managed_assets: Collection[str] = ()) -> str:
    if not raw_url:
        return ""
    parsed = urlsplit(
        raw_url
        if "://" in raw_url
        else (f"http://x{raw_url}" if raw_url.startswith("/") else f"http://{raw_url}")
    )
    path = parsed.path or "/"
    q_flag = "?q" if parsed.query else ""
    norm_p = normalize_text(path, host=host, user=user, max_len=140, managed_assets=managed_assets)
    norm_p = _LONG_URL_SEG_RE.sub("/<b64_seg>", norm_p)
    return f"{norm_p[:120]}{q_flag}"


def _norm_ua(ua: str) -> str:
    low = (ua or "").strip().lower()
    if not low:
        return ""
    if "mozilla/" in low and ("chrome/" in low or "firefox/" in low or "safari/" in low or "edg/" in low):
        return "browser"
    return normalize_text(low, max_len=60)


def build_template_key(event: NormalizedEvent, *, managed_assets: Collection[str] = ()) -> str | None:
    et = event.event_type
    if et in _SKIP_NOVELTY_EVENT_TYPES:
        return None

    src = event.source_type
    h = event.host
    u = event.user

    if src == "ecar":
        if et == "eCAR:PROCESS:CREATE":
            img = normalize_text(event.image_path, host=h, user=u, managed_assets=managed_assets, max_len=120)
            pimg = normalize_text(event.parent_image, host=h, user=u, managed_assets=managed_assets, max_len=100)
            cmd = normalize_text(event.command_line, host=h, user=u, managed_assets=managed_assets, max_len=180)
            return f"ecar:pc|{img}|{pimg}|{cmd}"
        if et == "eCAR:MODULE:LOAD":
            img_low = event.image_path.replace("\\", "/").lower()
            tgt_low = event.target_path.replace("\\", "/").lower()
            if tgt_low.startswith("c:/windows/system32/") and (
                img_low.startswith("c:/windows/system32/")
                or img_low.startswith("c:/program files")
            ):
                return None
            img = normalize_text(event.image_path, host=h, user=u, managed_assets=managed_assets, max_len=120)
            tgt = normalize_text(event.target_path, host=h, user=u, managed_assets=managed_assets, max_len=140)
            return f"ecar:ml|{img}|{tgt}"
        if et.startswith("eCAR:FILE:"):
            img = normalize_text(event.image_path, host=h, user=u, managed_assets=managed_assets, max_len=100)
            tgt = normalize_text(event.target_path, host=h, user=u, managed_assets=managed_assets, max_len=150)
            return f"ecar:f:{event.action.lower()}|{img}|{tgt}"
        if et == "eCAR:FLOW:CONNECT":
            img = normalize_text(event.image_path, host=h, user=u, managed_assets=managed_assets, max_len=100)
            cmd = normalize_text(event.command_line, host=h, user=u, managed_assets=managed_assets, max_len=120)
            dcls = ip_class(event.dst_ip, managed_assets)
            dp = _port_bucket(event.dst_port)
            return f"ecar:fl|{img}|{cmd}|{dcls}:{dp}"
        if et.startswith("eCAR:REGISTRY:"):
            img = normalize_text(event.image_path, host=h, user=u, managed_assets=managed_assets, max_len=100)
            tgt = normalize_text(event.target_path, host=h, user=u, managed_assets=managed_assets, max_len=150)
            return f"ecar:rg:{event.action.lower()}|{img}|{tgt}"
        if et == "eCAR:USER_SESSION:LOGIN":
            scls = ip_class(event.src_ip, managed_assets)
            lt = str(event.extra.get("logon_type", ""))
            out = str(event.extra.get("outcome", "")).lower()
            return f"ecar:login|{scls}|{lt}|{out}"
        img = normalize_text(event.image_path, host=h, user=u, managed_assets=managed_assets, max_len=100)
        tgt = normalize_text(event.target_path, host=h, user=u, managed_assets=managed_assets, max_len=120)
        acc = str(event.extra.get("granted_access") or event.extra.get("access_mask") or "").lower()
        return f"ecar:{et.lower()}|{img}|{tgt}|{acc}"

    if src == "sysmon":
        eid = event.action
        img = normalize_text(event.image_path, host=h, user=u, managed_assets=managed_assets, max_len=120)
        if eid == "1":
            pimg = normalize_text(event.parent_image, host=h, user=u, managed_assets=managed_assets, max_len=100)
            cmd = normalize_text(event.command_line, host=h, user=u, managed_assets=managed_assets, max_len=180)
            return f"sys:1|{img}|{pimg}|{cmd}"
        if eid == "3":
            return f"sys:3|{img}|{ip_class(event.dst_ip, managed_assets)}:{_port_bucket(event.dst_port)}"
        if eid in {"7", "8", "11", "12", "13", "14"}:
            tgt = normalize_text(event.target_path, host=h, user=u, managed_assets=managed_assets, max_len=150)
            return f"sys:{eid}|{img}|{tgt}"
        if eid == "10":
            tgt = normalize_text(event.target_path, host=h, user=u, managed_assets=managed_assets, max_len=120)
            acc = str(event.extra.get("GrantedAccess", "")).lower()
            return f"sys:10|{img}|{tgt}|{acc}"
        if eid == "22":
            return f"sys:22|{img}|{_norm_domain(event.domain, managed_assets)}"
        return f"sys:{eid}|{img}|{normalize_text(event.target_path, host=h, user=u, managed_assets=managed_assets, max_len=120)}"

    if src == "win_xml" and not et.startswith("WinSec:"):
        detail = event.command_line or event.target_path or event.summary
        return f"{et.lower()}|{normalize_text(detail, host=h, user=u, max_len=160, managed_assets=managed_assets)}"

    if src in {"win_security", "win_xml"}:
        eid = event.action
        if eid == "4688":
            img = normalize_text(event.image_path, host=h, user=u, managed_assets=managed_assets, max_len=120)
            pimg = normalize_text(event.parent_image, host=h, user=u, managed_assets=managed_assets, max_len=100)
            cmd = normalize_text(event.command_line, host=h, user=u, managed_assets=managed_assets, max_len=180)
            return f"sec:4688|{img}|{pimg}|{cmd}"
        if eid in {"4624", "4625", "4648"}:
            scls = ip_class(event.src_ip, managed_assets)
            lt = str(event.extra.get("LogonType", ""))
            img = normalize_text(event.image_path, host=h, user=u, managed_assets=managed_assets, max_len=100)
            return f"sec:{eid}|{scls}|{lt}|{img}"
        if eid in {"4768", "4769", "4771"}:
            enc = str(event.extra.get("TicketEncryptionType", "")).lower()
            pre = str(event.extra.get("PreAuthType", "")).lower()
            svc = normalize_text(
                event.target_path or str(event.extra.get("ServiceName", "")),
                host=h,
                user=u,
                managed_assets=managed_assets,
                max_len=100,
            )
            return f"sec:{eid}|{enc}|{pre}|{svc}"
        tgt = normalize_text(event.target_path or event.command_line, host=h, user=u, managed_assets=managed_assets, max_len=160)
        return f"sec:{eid}|{tgt}"

    if src.startswith("zeek_"):
        stream = src[5:]
        if stream == "conn":
            dcls = ip_class(event.dst_ip, managed_assets)
            if dcls != "ext":
                return None
            sent = zeek_byte_count(event.extra.get("orig_bytes"))
            size = "large" if sent >= EXFIL_UPLOAD_BYTES else "medium" if sent >= MEDIUM_UPLOAD_BYTES else "small"
            return f"zeek:conn|{ip_class(event.src_ip, managed_assets)}|{dcls}:{_port_bucket(event.dst_port)}|{size}"
        if stream == "dns":
            return f"zeek:dns|{_norm_domain(event.domain, managed_assets)}|{str(event.extra.get('qtype_name', '')).lower()}"
        if stream == "http":
            ua = _norm_ua(str(event.extra.get("user_agent", "")))
            up = _norm_url_path(event.url, host=h, user=u, managed_assets=managed_assets)
            return f"zeek:http|{event.action.lower()}|{ip_class(event.src_ip, managed_assets)}|{ip_class(event.dst_ip, managed_assets)}|{up}|{ua}"
        if stream == "ssl":
            sni = _norm_domain(event.domain, managed_assets) if event.domain else "NO_SNI"
            return f"zeek:ssl|{ip_class(event.dst_ip, managed_assets)}:{_port_bucket(event.dst_port)}|{sni}"
        if stream == "x509":
            subj = str(event.extra.get("certificate.subject", "")).strip()
            iss = str(event.extra.get("certificate.issuer", "")).strip()
            self_signed = bool(subj and iss and subj == iss)
            cn_is_ip = bool(re.search(r"CN=(?:\d{1,3}\.){3}\d{1,3}\b", subj, re.IGNORECASE))
            if self_signed and cn_is_ip:
                return "zeek:x509|self_signed_ip"
            tag = "self" if self_signed else "ca"
            return f"zeek:x509|{tag}|{normalize_text(subj, host=h, user=u, managed_assets=managed_assets, max_len=100)}"
        if stream == "smtp":
            mf = str(event.extra.get("mailfrom", "")).strip().lower()
            dom = mf.split("@", 1)[-1] if "@" in mf else mf
            return f"zeek:smtp|{ip_class(event.src_ip, managed_assets)}|{dom[:80]}"
        if stream == "files":
            fsrc = str(event.extra.get("source", "")).lower()
            mime = str(event.extra.get("mime_type", "")).lower()
            scls = ip_class(event.src_ip, managed_assets)
            dcls = ip_class(event.dst_ip, managed_assets)
            fn = normalize_text(event.target_path, host=h, user=u, managed_assets=managed_assets, max_len=100)
            if fsrc == "smb" and scls == "int" and dcls == "int":
                fn = _OFFICE_DOC_TAIL_RE.sub(r"/<doc>.\1", fn)
            return f"zeek:files|{fsrc}|{mime}|{scls}|{dcls}|{fn}"
        return f"zeek:{stream}|{event.action.lower()}|{ip_class(event.dst_ip, managed_assets)}:{_port_bucket(event.dst_port)}|{normalize_text(event.target_path or event.domain, host=h, user=u, managed_assets=managed_assets, max_len=100)}"

    if src == "web_access":
        ua = _norm_ua(str(event.extra.get("user_agent", "")))
        up = _norm_url_path(event.url, host=h, user=u, managed_assets=managed_assets)
        return f"web|{event.event_type.lower()}|{ip_class(event.src_ip, managed_assets)}|{event.action}|{up}|{ua}"

    if src == "syslog":
        prog = event.action.lower()
        msg = normalize_text(event.summary, host=h, user=u, managed_assets=managed_assets, max_len=160)
        return f"syslog|{prog}|{msg}"

    if src == "bash_history":
        return f"bash|{normalize_text(event.command_line, host=h, user=u, managed_assets=managed_assets, max_len=180)}"

    return f"other|{src}|{normalize_text(event.summary, host=h, user=u, managed_assets=managed_assets, max_len=140)}"


def hash_template(template_key: str) -> str:
    return hashlib.blake2b(template_key.encode("utf-8"), digest_size=8).hexdigest()
