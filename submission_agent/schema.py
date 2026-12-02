from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True, slots=True)
class IndexedRef:
    physical_id: str
    filepath: str
    linenumber: int


@dataclass(slots=True)
class ScanCoverage:
    """Coverage of a single pass over one scenario's logical record index."""

    indexed_records: int = 0
    parsed_events: int = 0
    skipped_records: int = 0
    truncated_by_deadline: bool = False

    def as_dict(self) -> dict[str, int | bool]:
        return {
            "indexed_records": self.indexed_records,
            "parsed_events": self.parsed_events,
            "skipped_records": self.skipped_records,
            "truncated_by_deadline": self.truncated_by_deadline,
        }


def _excerpt(value: str, limit: int) -> str:
    """Keep both ends of paths and commands, with a bounded single-line representation."""
    if len(value) > limit:
        head = (limit - 3) // 2
        value = value[:head] + "..." + value[-(limit - 3 - head):]
    return " ".join(value.split())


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

    def to_compact_line(self, max_len: int = 340, *, alias: str | None = None) -> str:
        """Render one review row, reserving the front for attribution and direction."""
        fields = [
            alias if alias is not None else f"id={self.physical_id}",
            self.ts_iso(),
            f"host={_excerpt(self.host, 40) or '-'}",
            _excerpt(self.event_type or self.source_type, 48),
        ]

        def add(label: str, value: str, limit: int = 48) -> None:
            if value:
                fields.append(f"{label}={_excerpt(value, limit)}")

        add("pid", self.pid)
        add("guid" if self.source_type == "sysmon" else "oid", self.object_id)
        if self.actor_id and self.actor_id != self.object_id:
            add("actor", self.actor_id)
        add("logon", self.logon_id)
        add("session", self.session_id)
        if self.uid not in (self.logon_id, self.object_id):
            add("uid", self.uid)
        direction = str(self.extra.get("direction") or "")
        if not direction and "Initiated" in self.extra:
            direction = {"true": "OUTBOUND", "false": "INBOUND"}.get(
                str(self.extra["Initiated"]).lower(), ""
            )
        if self.src_ip or self.dst_ip:
            source = f"{self.src_ip}:{self.src_port}" if self.src_port else self.src_ip
            dest = f"{self.dst_ip}:{self.dst_port}" if self.dst_port else self.dst_ip
            fields.append(f"{_excerpt(source, 54) or '?'}->{_excerpt(dest, 54) or '?'}")
        add("dir", direction, 12)
        add("target", self.target_path, 64)
        add("domain", self.domain, 48)
        add("user", self.user, 32)
        add("img", self.image_path, 60)
        add("ppid", self.ppid)
        add("pimg", self.parent_image, 52)
        add("url", self.url, 60)
        if self.command_line:
            add("cmd", self.command_line, 150)
        else:
            add("msg", self.summary, 110)
        line = " ".join(fields)
        if len(line) <= max_len:
            return line
        if max_len <= 3:
            return line[:max(0, max_len)]
        return line[:max_len - 3] + "..."

    def to_prompt_line(self, max_len: int = 360, *, alias: str | None = None) -> str:
        fields = [
            alias if alias is not None else f"id={self.physical_id}",
            f"ts={self.ts_iso()}",
            f"host={self.host or '-'}",
            f"src={self.source_type}",
            f"evt={self.event_type or '-'}",
        ]
        if self.user:
            fields.append(f"user={self.user}")
        if self.pid:
            fields.append(f"pid={self.pid}" + (f"/ppid={self.ppid}" if self.ppid else ""))
        if self.image_path:
            fields.append(f"img={self.image_path}")
        if self.parent_image:
            fields.append(f"pimg={self.parent_image}")
        if self.command_line:
            fields.append(f"cmd={self.command_line}")
        if self.target_path:
            fields.append(f"target={self.target_path}")
        if self.dst_ip or self.domain:
            dst = self.domain or self.dst_ip
            if self.dst_port:
                dst = f"{dst}:{self.dst_port}"
            fields.append(f"dst={dst}")
        if self.src_ip and self.source_type in {"web_access", "syslog", "win_security", "zeek_conn", "zeek_http", "zeek_smtp"}:
            fields.append(f"src_ip={self.src_ip}")
        if self.url:
            fields.append(f"url={self.url}")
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
