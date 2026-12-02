from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

_PS_ENCODED_CMD_RE = re.compile(
    r"powershell(?:\.exe)?\b.*?-e(?:c|nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]{16,})",
    re.IGNORECASE,
)


def decode_ps_encoded_command(text: str) -> str:
    if not text or "powershell" not in text.lower():
        return ""
    m = _PS_ENCODED_CMD_RE.search(text)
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

    def action_bucket(self) -> str:
        et = self.event_type.lower()
        target_name = (
            self.target_path.replace("\\", "/").rsplit("/", 1)[-1].lower()
            if self.target_path
            else ""
        )
        short_user = (
            self.user.replace("\\", "/").rsplit("/", 1)[-1].lower()
            if self.user
            else ""
        )
        if "process:create" in et or et in {"sysmon:1", "winsec:4688"}:
            return "PROC_CREATE"
        if "process:terminate" in et or et in {"sysmon:5", "winsec:4689"}:
            return "PROC_TERM"
        if "process:open" in et or et == "sysmon:10":
            return f"PROC_OPEN:{target_name}"
        if "thread:remote_create" in et or et == "sysmon:8":
            return f"REMOTE_THREAD:{target_name}"
        if "module:load" in et or et == "sysmon:7":
            return f"MOD_LOAD:{target_name}"
        if "file:" in et or et in {"sysmon:11", "sysmon:23", "sysmon:26"}:
            return f"FILE:{target_name}"
        if "flow:" in et or et == "sysmon:3":
            return f"FLOW:{self.dst_ip}:{self.dst_port}"
        if et == "sysmon:22":
            return f"DNS:{self.domain.lower()}"
        if "user_session:login" in et or et == "winsec:4624":
            return f"LOGIN:{short_user}"
        if self.source_type == "syslog":
            low_sum = self.summary.lower()
            if "session opened" in low_sum or "accepted " in low_sum or "new session " in low_sum:
                return f"LOGIN:{short_user}"
        if et == "winsec:4625":
            return f"LOGIN_FAIL:{short_user}"
        if et in {"winsec:4768", "winsec:4769", "winsec:4771"}:
            return f"KERBEROS:{target_name or short_user}"
        if "user_session:logout" in et or et in {"winsec:4634", "winsec:4647"}:
            return f"LOGOUT:{short_user}"
        if "registry:" in et or et in {"sysmon:12", "sysmon:13", "sysmon:14"}:
            return f"REG:{target_name}"
        if self.source_type.startswith("zeek_"):
            return f"ZEEK:{self.uid or self.dst_ip}"
        return f"{self.event_type or self.source_type}:{target_name or self.dst_ip}"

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
            ("ecar", "sysmon", "winsec", "winps", "winsys", "zeek:", "syslog", "web:", "web_access", "bash_history", "text")
        ):
            fields.append(f"src={self.source_type}")

        has_net_or_url = bool(self.dst_ip or self.domain or self.url)
        if self.command_line:
            decoded_ps = decode_ps_encoded_command(self.command_line)
            if decoded_ps:
                cmd_cap = max(120, max_len - 220)
                cmd_text = self.command_line if len(self.command_line) <= cmd_cap else self.command_line[: cmd_cap - 3] + "..."
                fields.append(f"cmd={cmd_text}")
                fields.append(f"decoded={decoded_ps[:120]}")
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

        orig_fn = str(self.extra.get("OriginalFileName") or "").strip()
        if orig_fn:
            img_base = self.image_path.replace("\\", "/").rsplit("/", 1)[-1].lower()
            if img_base and orig_fn.lower() != img_base:
                fields.append(f"orig={orig_fn}")
        signed = self.extra.get("Signed")
        sig_status = str(self.extra.get("SignatureStatus") or "").strip()
        if signed is not None and (str(signed).strip().lower() == "false" or (sig_status and sig_status.lower() != "valid")):
            fields.append(f"signed={signed}/{sig_status}" if sig_status else f"signed={signed}")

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


@dataclass(slots=True)
class AttackChain:
    chain_id: str
    host: str
    start_ts: float | None
    end_ts: float | None
    score: float
    seed_ids: list[str] = field(default_factory=list)
    member_ids: list[str] = field(default_factory=list)
    tactic_candidates: dict[str, list[tuple[str, float]]] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)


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
