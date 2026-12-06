from __future__ import annotations

import base64
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fc00::/7"),
)


@lru_cache(maxsize=8192)
def ip_class(ip: str) -> str:
    text = ip.strip() if isinstance(ip, str) else str(ip or "").strip()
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


LATERAL_PORTS = frozenset({"22", "135", "139", "445", "3389", "5985", "5986"})
STRICT_BENIGN_INFRA_DOMAIN_SUFFIXES: tuple[str, ...] = (
    ".local",
    ".internal",
    ".lan",
    ".home.arpa",
    ".in-addr.arpa",
    ".ip6.arpa",
    ".microsoft.com",
    ".windows.com",
    ".windowsupdate.com",
    ".msftncsi.com",
    ".google.com",
    ".gstatic.com",
    ".akamai.net",
    ".akamaiedge.net",
    ".akadns.net",
    ".akamaitechnologies.com",
    ".digicert.com",
    ".sectigo.com",
    ".letsencrypt.org",
    ".verisign.com",
    ".globalsign.com",
    ".entrust.net",
    ".apple.com",
    ".mozilla.com",
    ".mozilla.org",
    ".ubuntu.com",
    ".debian.org",
    ".redhat.com",
)
MULTI_TENANT_CLOUD_DOMAIN_SUFFIXES: tuple[str, ...] = (
    ".office365.com",
    ".live.com",
    ".googleapis.com",
    ".amazonaws.com",
    ".cloudfront.net",
    ".cloudflare.com",
    ".azure.com",
    ".azureedge.net",
)
BENIGN_INFRA_DOMAIN_SUFFIXES: tuple[str, ...] = tuple(
    dict.fromkeys(STRICT_BENIGN_INFRA_DOMAIN_SUFFIXES + MULTI_TENANT_CLOUD_DOMAIN_SUFFIXES)
)
TERM_EVENT_TYPES = frozenset({"eCAR:PROCESS:TERMINATE", "Sysmon:5", "WinSec:4689"})
SKELETON_EVENT_TYPES = frozenset(
    {
        "eCAR:PROCESS:CREATE",
        "eCAR:PROCESS:TERMINATE",
        "eCAR:USER_SESSION:LOGIN",
        "Sysmon:1",
        "Sysmon:5",
        "WinSec:4688",
        "WinSec:4689",
        "WinSec:4624",
    }
)
_CLUSTER_TOKEN_RE = re.compile(r"C0*(\d+)", re.IGNORECASE)
_ALIAS_TOKEN_RE = re.compile(r"^\s*\[?\s*E0*(\d+)\s*\]?\s*$", re.IGNORECASE)


def safe_int(value: object, default: int = 0) -> int:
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


def norm_path(path: str) -> str:
    return (path or "").strip().replace("\\", "/").lower()


def path_basename(path: str) -> str:
    if not path:
        return ""
    return path.replace("\\", "/").rsplit("/", 1)[-1].lower()


def normalize_cluster_id(raw: Any) -> str:
    s = str(raw or "").strip().upper()
    if not s:
        return ""
    m = _CLUSTER_TOKEN_RE.search(s)
    return f"C{int(m.group(1)):03d}" if m else s


def normalize_alias_token(raw: Any) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    m = _ALIAS_TOKEN_RE.fullmatch(s)
    return f"E{int(m.group(1))}" if m else s.upper()


def short_user(user: str) -> str:
    low = (user or "").strip().lower()
    if "\\" in low:
        low = low.rsplit("\\", 1)[-1]
    if "@" in low:
        low = low.split("@", 1)[0]
    return low


def _normalize_infra_domain(domain: str) -> str:
    raw = (domain or "").strip().lower()
    if not raw or raw.startswith("["):
        return ""
    if raw.count(":") == 1:
        host_part, port_part = raw.rsplit(":", 1)
        if port_part.isdigit():
            raw = host_part
    elif ":" in raw:
        return ""
    d = raw.rstrip(".")
    if not d or "." not in d:
        return ""
    if ip_class(d) != "other":
        return ""
    return d


def is_strict_benign_infra_domain(domain: str) -> bool:
    d = _normalize_infra_domain(domain)
    if not d:
        return False
    return any(d == sfx[1:] or d.endswith(sfx) for sfx in STRICT_BENIGN_INFRA_DOMAIN_SUFFIXES)


def is_multi_tenant_cloud_domain(domain: str) -> bool:
    d = _normalize_infra_domain(domain)
    if not d:
        return False
    return any(d == sfx[1:] or d.endswith(sfx) for sfx in MULTI_TENANT_CLOUD_DOMAIN_SUFFIXES)


def is_benign_infra_domain(domain: str) -> bool:
    d = _normalize_infra_domain(domain)
    if not d:
        return False
    return any(d == sfx[1:] or d.endswith(sfx) for sfx in BENIGN_INFRA_DOMAIN_SUFFIXES)


def normalize_logon_id(raw: str) -> str:
    text = str(raw or "").strip().lower()
    if not text or text in {"-", "n/a", "null", "none"}:
        return ""
    try:
        if text.startswith("0x"):
            val = int(text, 16)
        elif text.isdigit():
            val = int(text, 10)
        else:
            return text
    except ValueError:
        return text
    if val < 0:
        return text
    return hex(val)

_PS_ENCODED_CMD_RE = re.compile(
    r"(?:powershell|pwsh)(?:\.exe)?\b.*?(?:^|\s)[-/](?:ec|e(?:n(?:c(?:o(?:d(?:e(?:dcommand)?)?)?)?)?)?)\s+['\"]?([A-Za-z0-9+/=]{16,})['\"]?",
    re.IGNORECASE,
)
_PS_FLAG_ENCODED_RE = re.compile(
    r"(?:^|\s)[-/](?:enc(?:o(?:d(?:e(?:dcommand)?)?)?)?|ec|en)\s+['\"]?([A-Za-z0-9+/=]{16,})['\"]?",
    re.IGNORECASE,
)


def decode_ps_encoded_command(text: str) -> str:
    if not text:
        return ""
    m = _PS_ENCODED_CMD_RE.search(text) or _PS_FLAG_ENCODED_RE.search(text)
    if not m:
        return ""
    padded = m.group(1).strip()
    rem = len(padded) % 4
    if rem:
        padded += "=" * (4 - rem)
    try:
        raw = base64.b64decode(padded, validate=False)
    except Exception:
        return ""
    for enc in ("utf-16-le", "utf-8"):
        try:
            decoded = raw.decode(enc).strip()
            if decoded and sum(c.isprintable() or c.isspace() for c in decoded) / len(decoded) > 0.8:
                return " ".join(decoded.split())
        except UnicodeDecodeError:
            continue
    return ""


@dataclass(frozen=True, slots=True)
class IndexedRef:
    physical_id: str
    filepath: str
    linenumber: int


@dataclass(slots=True)
class NormalizedEvent:
    physical_id: str
    filepath: str
    linenumber: int
    source_type: str
    timestamp: float | None = None
    host: str = ""
    event_type: str = ""
    action: str = ""
    user: str = ""
    pid: str = ""
    ppid: str = ""
    object_id: str = ""
    actor_id: str = ""
    logon_id: str = ""
    session_id: str = ""
    image_path: str = ""
    parent_image: str = ""
    command_line: str = ""
    target_path: str = ""
    src_ip: str = ""
    src_port: str = ""
    dst_ip: str = ""
    dst_port: str = ""
    domain: str = ""
    url: str = ""
    uid: str = ""
    summary: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def ts_iso(self) -> str:
        if self.timestamp is None:
            return "-"
        try:
            return datetime.fromtimestamp(self.timestamp, tz=UTC).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        except (OverflowError, OSError, ValueError):
            return "-"

    def searchable_text(self) -> str:
        parts = [
            self.event_type,
            self.action,
            self.user,
            self.image_path,
            self.parent_image,
            self.command_line,
            self.target_path,
            self.domain,
            self.url,
            self.summary,
        ]
        return " ".join(p for p in parts if p).lower()

    def to_prompt_line(self, max_len: int = 400, *, alias: str | None = None) -> str:
        evt = self.event_type or self.source_type or "-"
        short_host = (self.host or "-").split(".", 1)[0]
        fields = [
            alias if alias is not None else f"id={self.physical_id}",
            evt,
            short_host,
            self.ts_iso(),
        ]
        evt_low = evt.lower()
        if self.source_type and not evt_low.startswith(
            ("ecar", "sysmon", "winsec", "winps", "winsys", "winapp", "winwmi", "winbits", "wints", "zeek:", "syslog", "auditd", "suricata", "wazuh", "web:", "web_access", "bash_history", "text")
        ):
            fields.append(f"src={self.source_type}")

        has_net_or_url = bool(self.dst_ip or self.domain or self.url)
        if self.command_line:
            decoded_ps = decode_ps_encoded_command(self.command_line)
            if decoded_ps:
                cmd_cap = max(120, max_len - 220)
                cmd_text = self.command_line if len(self.command_line) <= cmd_cap else self.command_line[: cmd_cap - 3] + "..."
                fields.append(f"cmd={cmd_text}")
                fields.append(f"decoded={decoded_ps[:200]}")
            else:
                cmd_cap = max(180, max_len - 150) if has_net_or_url else max(220, max_len - 90)
                cmd_text = self.command_line if len(self.command_line) <= cmd_cap else self.command_line[: cmd_cap - 3] + "..."
                fields.append(f"cmd={cmd_text}")

        if self.dst_ip or self.domain:
            if self.domain and self.dst_ip and self.domain != self.dst_ip:
                dst = f"{self.domain}({self.dst_ip})"
            else:
                dst = self.domain or self.dst_ip
            if self.dst_port:
                dst = f"{dst}:{self.dst_port}"
            fields.append(f"dst={dst}")

        if self.url:
            fields.append(f"url={self.url}")

        if self.src_ip and (
            self.source_type.startswith("zeek_")
            or self.source_type in {"web_access", "syslog", "win_security", "win_xml"}
            or self.event_type == "eCAR:USER_SESSION:LOGIN"
        ):
            fields.append(f"src_ip={self.src_ip}")

        orig_b = self.extra.get("orig_bytes")
        resp_b = self.extra.get("resp_bytes")
        if orig_b is None and resp_b is None:
            orig_b = self.extra.get("orig_ip_bytes")
            resp_b = self.extra.get("resp_ip_bytes")
        if orig_b is None and resp_b is None:
            orig_b = self.extra.get("bytes_sent")
            resp_b = self.extra.get("bytes_received")
        if orig_b is not None or resp_b is not None:
            if self.source_type == "web_access" and orig_b is None:
                rb_s = str(resp_b).strip()
                if rb_s and rb_s != "-":
                    fields.append(f"bytes={rb_s}")
            else:
                ob_s = "0" if orig_b in (None, "", "-") else str(orig_b)
                rb_s = "0" if resp_b in (None, "", "-") else str(resp_b)
                if ob_s != "0" or rb_s != "0":
                    fields.append(f"bytes={ob_s}/{rb_s}")
        req_len = self.extra.get("request_body_len")
        resp_len = self.extra.get("response_body_len")
        if (isinstance(req_len, (int, float)) and req_len > 0) or (isinstance(resp_len, (int, float)) and resp_len > 0):
            fields.append(f"body={int(req_len or 0)}/{int(resp_len or 0)}")
        dur = self.extra.get("duration")
        if isinstance(dur, (int, float)) and dur > 0:
            fields.append(f"dur={dur:.1f}s")
        hist = self.extra.get("history")
        if hist:
            fields.append(f"hist={hist}")

        if self.target_path:
            fields.append(f"target={self.target_path}")
        if self.user:
            fields.append(f"user={self.user}")

        orig_fn = str(self.extra.get("OriginalFileName") or self.extra.get("original_file_name") or "").strip()
        if orig_fn:
            img_base = path_basename(self.image_path)
            orig_base = path_basename(orig_fn)
            if img_base and orig_base != img_base:
                fields.append(f"orig={orig_fn}")
        signed = self.extra.get("Signed")
        sig_status = str(self.extra.get("SignatureStatus") or self.extra.get("signature_status") or "").strip()
        if signed is not None and (str(signed).strip().lower() == "false" or (sig_status and sig_status.lower() != "valid")):
            fields.append(f"signed={signed}/{sig_status}" if sig_status else f"signed={signed}")
        elif signed is None and sig_status and sig_status.lower() not in {"valid", "signed", "trusted"}:
            fields.append(f"sig={sig_status}")
        pipe_name = str(self.extra.get("PipeName") or self.extra.get("pipe_name") or "").strip()
        if pipe_name and pipe_name.lower() not in (self.target_path or "").lower():
            fields.append(f"pipe={pipe_name[:80]}")

        if self.image_path:
            fields.append(f"img={self.image_path}")
        if self.parent_image:
            fields.append(f"pimg={self.parent_image}")

        contents = str(self.extra.get("Contents") or "").strip()
        if contents:
            fields.append(f"contents={contents[:80]}")
        san_dns = self.extra.get("san.dns")
        if san_dns:
            san_str = ",".join(str(x) for x in san_dns[:3]) if isinstance(san_dns, list) else str(san_dns)
            if san_str:
                fields.append(f"san={san_str[:60]}")
        if self.source_type == "zeek_x509":
            subj = str(self.extra.get("certificate.subject") or "").strip()
            iss = str(self.extra.get("certificate.issuer") or "").strip()
            if subj and iss and subj == iss:
                fields.append("cert=self_signed")
        fail_val = str(
            self.extra.get("failure_reason")
            or self.extra.get("FailureCode")
            or self.extra.get("error")
            or ""
        ).strip()
        outcome_val = str(self.extra.get("outcome") or "").strip()
        if fail_val:
            fields.append(f"fail={fail_val[:40]}")
        elif outcome_val and outcome_val.lower() not in {"success", "succeeded", "ok"}:
            fields.append(f"outcome={outcome_val[:30]}")
        status_code = self.extra.get("status_code")
        if status_code not in (None, "", "-") and self.source_type in {"web_access", "zeek_http"}:
            fields.append(f"status={status_code}")

        if self.pid:
            fields.append(f"pid={self.pid}" + (f"/ppid={self.ppid}" if self.ppid else ""))
        if self.summary and not self.command_line:
            fields.append(f"msg={self.summary}")
        line = " | ".join(fields)
        if len(line) > max_len:
            return line[: max_len - 3] + "..."
        return line


@dataclass(slots=True)
class CandidateHit:
    physical_id: str
    detector: str
    rule_id: str
    score: float
    tactics: tuple[str, ...] = ()
    reason: str = ""
    tags: tuple[str, ...] = ()

    @property
    def primary_tactic(self) -> str:
        return self.tactics[0] if self.tactics else ""

    @property
    def secondary_tactics(self) -> tuple[str, ...]:
        return self.tactics[1:] if len(self.tactics) > 1 else ()


@dataclass(slots=True)
class ScenarioPrediction:
    ta_physical_ids: dict[str, list[str]] = field(default_factory=dict)
    physical_id_set: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_submission_dict(self) -> dict[str, Any]:
        return {
            "ta_physical_ids": self.ta_physical_ids,
            "physical_id_set": self.physical_id_set,
        }
