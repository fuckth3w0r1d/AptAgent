from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
import tempfile
import time
from collections import defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from submission_agent.parsers.common import normalize_host
from submission_agent.schema import NormalizedEvent

SCHEMA_VERSION = 6

_SQL_FORBIDDEN_RE = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|PRAGMA|VACUUM|REINDEX|TRIGGER)\b",
    re.IGNORECASE,
)


@lru_cache(maxsize=512)
def _compile_sqlite_regex(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


def _sqlite_regexp(pattern: str | None, value: Any) -> int:
    if not pattern or value is None:
        return 0
    try:
        return 1 if _compile_sqlite_regex(pattern).search(str(value)) else 0
    except re.error:
        return 0


_LATERAL_PORTS = ("22", "135", "445", "3389", "5985", "5986")
_REMOTE_EXEC_IMAGES = (
    "wsmprovhost.exe",
    "wmiprvse.exe",
    "psexesvc.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "bash",
    "sh",
    "dash",
    "sshd",
)
_UBIQUITOUS_BASELINE_IMAGES = frozenset(
    {
        "bash",
        "sh",
        "dash",
        "zsh",
        "login",
        "sshd",
        "systemd",
        "init",
        "cron",
        "crond",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "svchost.exe",
        "explorer.exe",
        "services.exe",
        "lsass.exe",
        "conhost.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "java",
        "java.exe",
        "python",
        "python3",
        "python.exe",
        "perl",
        "ruby",
        "node",
        "node.exe",
        "wmiprvse.exe",
        "wsmprovhost.exe",
        "taskhostw.exe",
        "dllhost.exe",
    }
)


def _estimate_periodicity(timestamps: list[float]) -> float | None:
    if len(timestamps) < 4:
        return None
    ordered = sorted(timestamps)
    gaps = [ordered[i] - ordered[i - 1] for i in range(1, len(ordered)) if (ordered[i] - ordered[i - 1]) >= 10.0]
    if len(gaps) < 3:
        return None
    mean_gap = sum(gaps) / len(gaps)
    if mean_gap <= 0:
        return None
    variance = sum((g - mean_gap) ** 2 for g in gaps) / len(gaps)
    if (variance**0.5) / mean_gap <= 0.25:
        return round(mean_gap, 1)
    return None


_SUSPICIOUS_IMAGE_DIRS = (
    "\\users\\",
    "\\temp\\",
    "\\tmp\\",
    "\\programdata\\",
    "\\appdata\\",
    "\\public\\",
    "\\downloads\\",
    "/tmp/",
    "/dev/shm/",
    "/var/tmp/",
    "/usr/local/",
    "/opt/",
    "/home/",
    "/root/",
    "/var/www/",
)
_STANDARD_UNIX_BIN_PREFIXES = ("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/")
_HIGH_VALUE_SECURITY_EVENT_TYPES = (
    "Sysmon:7",
    "Sysmon:8",
    "Sysmon:10",
    "Sysmon:11",
    "Sysmon:12",
    "Sysmon:13",
    "Sysmon:14",
    "Sysmon:17",
    "Sysmon:18",
    "Sysmon:19",
    "Sysmon:20",
    "Sysmon:21",
    "WinSec:1102",
    "WinSec:4625",
    "WinSec:4648",
    "WinSec:4662",
    "WinSec:4697",
    "WinSec:4698",
    "WinSec:4720",
    "WinSec:4728",
    "WinSec:4732",
    "WinSec:4756",
    "WinSec:4769",
    "WinSys:7045",
    "WinPS:4104",
    "auditd:EXECVE",
    "zeek:smtp",
    "zeek:pe",
    "zeek:smb_files",
    "zeek:dce_rpc",
    "zeek:kerberos",
)
_TRIVIAL_BASH_COMMANDS = frozenset({"ls", "ll", "la", "cd", "pwd", "clear", "exit", "history", "logout"})


def _fmt_overview_ts(ts: float | None) -> str:
    if ts is None:
        return "none"
    try:
        return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return str(ts)


_COMMON_USER_APPS = frozenset(
    {
        "onedrive.exe",
        "teams.exe",
        "slack.exe",
        "zoom.exe",
        "chromesetup.exe",
        "vs_installer.exe",
        "dotnet-sdk-installer.exe",
        "code.exe",
        "cargo.exe",
        "rustc.exe",
        "kubectl",
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
    }
)


def _rank_rare_image(host: str, image_path: str, count: int) -> tuple[int, int, str, str]:
    low = image_path.lower()
    base = low.replace("\\", "/").rsplit("/", 1)[-1]
    if base in _COMMON_USER_APPS:
        tier = 2
    elif any(marker in low for marker in _SUSPICIOUS_IMAGE_DIRS):
        tier = 0
    elif (
        low.startswith(_STANDARD_UNIX_BIN_PREFIXES)
        or "\\windows\\system32\\" in low
        or "\\windows\\syswow64\\" in low
    ):
        tier = 2
    else:
        tier = 1
    return (tier, count, host, image_path)


def _is_private_ipv4(ip_str: str) -> bool:
    if not ip_str:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return isinstance(ip, ipaddress.IPv4Address) and ip.is_private and not ip.is_loopback


def _extract_store_columns(evt: NormalizedEvent) -> tuple[str, str, str]:
    extra = evt.extra or {}
    logon_type = str(extra.get("LogonType") or extra.get("logon_type") or "")
    granted_access = str(
        extra.get("GrantedAccess")
        or extra.get("granted_access")
        or extra.get("access_mask")
        or ""
    )
    detail_parts: list[str] = []
    for key in (
        "Details",
        "registry_value",
        "value",
        "LogonProcessName",
        "AuthenticationPackageName",
        "TicketEncryptionType",
        "PreAuthType",
        "ServiceName",
        "ServiceFileName",
        "StartFunction",
        "StartModule",
        "CallTrace",
        "user_agent",
        "status_code",
        "rcode_name",
        "auth_outcome",
        "mailfrom",
        "subject",
        "TaskContent",
        "ScriptBlockText",
        "PrivilegeList",
    ):
        val = extra.get(key)
        if val not in (None, "", "-"):
            detail_parts.append(f"{key}={val}")
    details = " | ".join(detail_parts)[:1000]
    return logon_type, granted_access, details


_DDL = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    physical_id TEXT PRIMARY KEY,
    filepath TEXT NOT NULL,
    linenumber INTEGER NOT NULL,
    source_type TEXT NOT NULL,
    ts REAL,
    host TEXT NOT NULL,
    event_type TEXT NOT NULL,
    action TEXT NOT NULL,
    user TEXT NOT NULL,
    pid TEXT NOT NULL,
    ppid TEXT NOT NULL,
    image_path TEXT NOT NULL,
    parent_image TEXT NOT NULL,
    command_line TEXT NOT NULL,
    target_path TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    dst_port TEXT NOT NULL,
    domain TEXT NOT NULL,
    url TEXT NOT NULL,
    uid TEXT NOT NULL,
    logon_type TEXT NOT NULL,
    granted_access TEXT NOT NULL,
    details TEXT NOT NULL,
    summary TEXT NOT NULL,
    extra_json TEXT NOT NULL
);
"""

_INDEXES = (
    "CREATE INDEX IF NOT EXISTS idx_events_host_pid ON events(host, pid, ts);",
    "CREATE INDEX IF NOT EXISTS idx_events_host_ppid ON events(host, ppid, ts);",
    "CREATE INDEX IF NOT EXISTS idx_events_host_ts ON events(host, ts);",
    "CREATE INDEX IF NOT EXISTS idx_events_host_user_ts ON events(host, user, ts);",
    "CREATE INDEX IF NOT EXISTS idx_events_uid ON events(uid);",
    "CREATE INDEX IF NOT EXISTS idx_events_net ON events(dst_ip, dst_port, ts);",
    "CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip, ts);",
    "CREATE INDEX IF NOT EXISTS idx_events_image ON events(image_path);",
    "CREATE INDEX IF NOT EXISTS idx_events_target ON events(target_path);",
    "CREATE INDEX IF NOT EXISTS idx_events_event_type ON events(event_type);",
    "CREATE INDEX IF NOT EXISTS idx_events_source_type ON events(source_type);",
    "CREATE INDEX IF NOT EXISTS idx_events_domain ON events(domain);",
)

_INSERT_SQL = """
INSERT OR REPLACE INTO events (
    physical_id, filepath, linenumber, source_type, ts, host, event_type,
    action, user, pid, ppid, image_path, parent_image, command_line,
    target_path, src_ip, src_port, dst_ip, dst_port, domain, url, uid,
    logon_type, granted_access, details, summary, extra_json
) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
"""


def compute_source_fingerprint(index_path: Path) -> str:
    stat = index_path.stat()
    return f"{stat.st_size}:{stat.st_mtime_ns}"


class ForensicStore:
    def __init__(self, db_path: Path, *, temporary: bool = False) -> None:
        self.db_path = db_path
        self._temporary = temporary
        self.conn = sqlite3.connect(str(db_path))
        self.conn.row_factory = sqlite3.Row
        self.conn.create_function("REGEXP", 2, _sqlite_regexp)
        self.conn.execute("PRAGMA temp_store = MEMORY;")
        self.conn.execute("PRAGMA cache_size = -32000;")

    @classmethod
    def prepare_db(
        cls,
        *,
        scenario_name: str,
        events_factory,
        cache_path: Path | None = None,
        source_fingerprint: str = "",
    ) -> tuple[Path, bool, bool]:
        if cache_path is not None and cls._is_valid_cache(
            cache_path,
            scenario_name,
            source_fingerprint=source_fingerprint,
        ):
            return cache_path, False, True

        if cache_path is not None:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = cache_path.with_suffix(".sqlite.tmp")
            if tmp_path.exists():
                tmp_path.unlink()
            store = cls(tmp_path, temporary=False)
            try:
                store._populate(
                    scenario_name,
                    events_factory(),
                    source_fingerprint=source_fingerprint,
                )
                store.conn.close()
                tmp_path.replace(cache_path)
            except Exception:
                store.conn.close()
                if tmp_path.exists():
                    tmp_path.unlink()
                raise
            return cache_path, False, False

        with tempfile.NamedTemporaryFile(
            prefix=f"aptagent_{scenario_name}_",
            suffix=".sqlite",
            delete=False,
        ) as fd:
            db_path = Path(fd.name)
        store = cls(db_path, temporary=True)
        try:
            store._populate(
                scenario_name,
                events_factory(),
                source_fingerprint=source_fingerprint,
            )
            store.conn.close()
        except Exception:
            store.close()
            raise
        return db_path, True, False

    @classmethod
    def open_or_build(
        cls,
        *,
        scenario_name: str,
        events_factory,
        cache_path: Path | None = None,
        source_fingerprint: str = "",
        on_event=None,
    ) -> tuple[ForensicStore, bool]:
        if cache_path is not None and cls._is_valid_cache(
            cache_path,
            scenario_name,
            source_fingerprint=source_fingerprint,
        ):
            store = cls(cache_path, temporary=False)
            if on_event is not None:
                for event in store.iter_all_events():
                    on_event(event)
            return store, True

        if cache_path is not None:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = cache_path.with_suffix(".sqlite.tmp")
            if tmp_path.exists():
                tmp_path.unlink()
            store = cls(tmp_path, temporary=False)
            try:
                store._populate(
                    scenario_name,
                    events_factory(),
                    source_fingerprint=source_fingerprint,
                    on_event=on_event,
                )
                store.conn.close()
                tmp_path.replace(cache_path)
            except Exception:
                store.conn.close()
                if tmp_path.exists():
                    tmp_path.unlink()
                raise
            return cls(cache_path, temporary=False), False

        with tempfile.NamedTemporaryFile(
            prefix=f"aptagent_{scenario_name}_",
            suffix=".sqlite",
            delete=False,
        ) as fd:
            db_path = Path(fd.name)
        store = cls(db_path, temporary=True)
        try:
            store._populate(
                scenario_name,
                events_factory(),
                source_fingerprint=source_fingerprint,
                on_event=on_event,
            )
        except Exception:
            store.close()
            raise
        return store, False

    @staticmethod
    def _is_valid_cache(path: Path, scenario_name: str, *, source_fingerprint: str = "") -> bool:
        if not path.is_file() or path.stat().st_size == 0:
            return False
        try:
            conn = sqlite3.connect(str(path))
            try:
                rows = dict(conn.execute("SELECT key, value FROM meta").fetchall())
                if (
                    rows.get("schema_version") != str(SCHEMA_VERSION)
                    or rows.get("scenario_name") != scenario_name
                    or rows.get("ready") != "1"
                ):
                    return False
                return not (
                    source_fingerprint and rows.get("source_fingerprint", "") != source_fingerprint
                )
            finally:
                conn.close()
        except sqlite3.Error:
            return False

    def _populate(
        self,
        scenario_name: str,
        events: Iterable[NormalizedEvent],
        *,
        source_fingerprint: str = "",
        on_event=None,
    ) -> None:
        self.conn.execute("PRAGMA synchronous = OFF;")
        self.conn.execute("PRAGMA journal_mode = MEMORY;")
        self.conn.executescript(_DDL)

        batch: list[tuple[Any, ...]] = []
        total = 0
        host_ips: dict[str, set[str]] = defaultdict(set)
        for evt in events:
            total += 1
            if on_event is not None:
                on_event(evt)
            logon_type, granted_access, details = _extract_store_columns(evt)
            _collect_host_ip(evt, host_ips)
            batch.append(
                (
                    evt.physical_id,
                    evt.filepath,
                    evt.linenumber,
                    evt.source_type,
                    evt.timestamp,
                    evt.host,
                    evt.event_type,
                    evt.action,
                    evt.user,
                    evt.pid,
                    evt.ppid,
                    evt.image_path,
                    evt.parent_image,
                    evt.command_line,
                    evt.target_path,
                    evt.src_ip,
                    evt.src_port,
                    evt.dst_ip,
                    evt.dst_port,
                    evt.domain,
                    evt.url,
                    evt.uid,
                    logon_type,
                    granted_access,
                    details,
                    evt.summary,
                    json.dumps(evt.extra, ensure_ascii=False) if evt.extra else "{}",
                )
            )
            if len(batch) >= 5000:
                self.conn.executemany(_INSERT_SQL, batch)
                batch.clear()
        if batch:
            self.conn.executemany(_INSERT_SQL, batch)
            batch.clear()

        for stmt in _INDEXES:
            self.conn.execute(stmt)

        host_to_ips = {h: sorted(ips) for h, ips in sorted(host_ips.items()) if ips}
        ip_to_host: dict[str, str] = {}
        for h, ips in host_to_ips.items():
            for ip in ips:
                ip_to_host.setdefault(ip, h)

        self.conn.executemany(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
            [
                ("schema_version", str(SCHEMA_VERSION)),
                ("scenario_name", scenario_name),
                ("source_fingerprint", source_fingerprint),
                ("total_events", str(total)),
                (
                    "host_ip_map",
                    json.dumps(
                        {"host_to_ips": host_to_ips, "ip_to_host": ip_to_host},
                        ensure_ascii=False,
                    ),
                ),
                ("ready", "1"),
            ],
        )
        self.conn.commit()

    def close(self) -> None:
        try:
            self.conn.close()
        finally:
            if self._temporary and self.db_path.exists():
                self.db_path.unlink(missing_ok=True)

    def __enter__(self) -> ForensicStore:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Basic reads & hydration
    # ------------------------------------------------------------------

    def total_events(self) -> int:
        row = self.conn.execute("SELECT value FROM meta WHERE key = 'total_events'").fetchone()
        if row is not None:
            return int(row["value"])
        return int(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    def iter_all_events(self, batch_size: int = 4000) -> Iterable[NormalizedEvent]:
        cursor = self.conn.execute("SELECT * FROM events")
        while True:
            rows = cursor.fetchmany(batch_size)
            if not rows:
                break
            for row in rows:
                yield _row_to_event(row)

    def get_events_by_ids(self, physical_ids: Iterable[str]) -> dict[str, NormalizedEvent]:
        ids = list(dict.fromkeys(pid for pid in physical_ids if pid))
        if not ids:
            return {}
        result: dict[str, NormalizedEvent] = {}
        # Chunk to stay well under SQLite parameter limit
        for idx in range(0, len(ids), 500):
            chunk = ids[idx : idx + 500]
            placeholders = ",".join("?" * len(chunk))
            rows = self.conn.execute(
                f"SELECT * FROM events WHERE physical_id IN ({placeholders})",
                chunk,
            ).fetchall()
            for row in rows:
                evt = _row_to_event(row)
                result[evt.physical_id] = evt
        return result

    # ------------------------------------------------------------------
    # Forensic queries (used by correlator and investigative LLM tools)
    # ------------------------------------------------------------------

    def get_host_ip_map(self) -> dict[str, Any]:
        row = self.conn.execute("SELECT value FROM meta WHERE key = 'host_ip_map'").fetchone()
        if row is not None:
            try:
                data = json.loads(row["value"])
                if isinstance(data, dict):
                    return data
            except json.JSONDecodeError:
                pass
        return {"host_to_ips": {}, "ip_to_host": {}}

    def get_scenario_overview(self) -> dict[str, Any]:
        hosts = [
            {"host": r["host"], "count": r["cnt"]}
            for r in self.conn.execute(
                "SELECT host, COUNT(*) AS cnt FROM events GROUP BY host ORDER BY cnt DESC LIMIT 20"
            ).fetchall()
        ]
        sources = [
            {"source_type": r["source_type"], "count": r["cnt"]}
            for r in self.conn.execute(
                "SELECT source_type, COUNT(*) AS cnt FROM events GROUP BY source_type ORDER BY cnt DESC"
            ).fetchall()
        ]
        ts_row = self.conn.execute(
            "SELECT MIN(ts) AS min_ts, MAX(ts) AS max_ts FROM events WHERE ts IS NOT NULL"
        ).fetchone()
        raw_rare_images = [
            {"host": r["host"], "image_path": r["image_path"], "count": r["cnt"]}
            for r in self.conn.execute(
                """
                SELECT host, image_path, COUNT(*) AS cnt
                FROM events
                WHERE image_path != '' AND (event_type LIKE '%PROCESS:CREATE%' OR event_type IN ('Sysmon:1', 'WinSec:4688'))
                GROUP BY host, image_path
                HAVING cnt <= 4
                ORDER BY cnt ASC
                LIMIT 160
                """
            ).fetchall()
        ]
        raw_rare_images.sort(
            key=lambda item: _rank_rare_image(item["host"], item["image_path"], item["count"])
        )
        rare_images: list[dict[str, Any]] = []
        per_host_img: dict[str, int] = defaultdict(int)
        for item in raw_rare_images:
            h = item["host"]
            if per_host_img[h] >= 3:
                continue
            per_host_img[h] += 1
            rare_images.append(item)
            if len(rare_images) >= 16:
                break

        hv_ph = ",".join("?" * len(_HIGH_VALUE_SECURITY_EVENT_TYPES))
        security_counts = [
            {"event_type": str(r["event_type"]), "count": int(r["cnt"])}
            for r in self.conn.execute(
                f"SELECT event_type, COUNT(*) AS cnt FROM events WHERE event_type IN ({hv_ph}) GROUP BY event_type ORDER BY cnt ASC",
                _HIGH_VALUE_SECURITY_EVENT_TYPES,
            ).fetchall()
        ]

        raw_ext_ips = [
            {"dst_ip": str(r["dst_ip"]), "dst_port": str(r["dst_port"]), "count": int(r["cnt"])}
            for r in self.conn.execute(
                """
                SELECT dst_ip, dst_port, COUNT(*) AS cnt
                FROM events
                WHERE dst_ip != ''
                  AND dst_ip NOT LIKE '10.%'
                  AND dst_ip NOT LIKE '192.168.%'
                  AND dst_ip NOT LIKE '127.%'
                  AND dst_ip NOT LIKE '172.16.%'
                  AND dst_ip NOT LIKE 'fe80:%'
                  AND dst_ip NOT LIKE '::%'
                  AND dst_ip NOT LIKE '224.%'
                  AND dst_ip NOT LIKE '239.%'
                  AND dst_ip NOT LIKE '255.%'
                GROUP BY dst_ip, dst_port
                HAVING cnt <= 5
                ORDER BY cnt ASC
                LIMIT 40
                """
            ).fetchall()
        ]
        raw_ext_ips.sort(
            key=lambda item: (
                0 if item["dst_port"] not in {"443", "80", "53"} else 1,
                item["count"],
                item["dst_ip"],
            )
        )
        rare_ext_ips = raw_ext_ips[:15]

        rare_domains = [
            {"domain": r["domain"], "count": r["cnt"]}
            for r in self.conn.execute(
                """
                SELECT domain, COUNT(*) AS cnt
                FROM events
                WHERE domain != '' AND domain LIKE '%.%'
                  AND LOWER(domain) NOT LIKE '%.local'
                  AND LOWER(domain) NOT LIKE '%.internal'
                  AND LOWER(domain) NOT LIKE '%.corp'
                  AND LOWER(domain) NOT LIKE '%.arpa'
                  AND LOWER(domain) NOT LIKE '%microsoft.com'
                  AND LOWER(domain) NOT LIKE '%windowsupdate.com'
                  AND LOWER(domain) NOT LIKE '%googleapis.com'
                  AND LOWER(domain) NOT LIKE '%digicert.com'
                  AND LOWER(domain) NOT LIKE '%cloudflare.com'
                  AND LOWER(domain) NOT LIKE '%amazonaws.com'
                  AND LOWER(domain) NOT LIKE '%amplitude.com'
                  AND LOWER(domain) NOT LIKE '%typekit.net'
                GROUP BY domain
                HAVING cnt <= 4
                ORDER BY cnt ASC
                LIMIT 10
                """
            ).fetchall()
        ]
        rare_dropped = [
            {"host": r["host"], "target_path": r["target_path"], "count": r["cnt"]}
            for r in self.conn.execute(
                """
                SELECT host, target_path, COUNT(*) AS cnt
                FROM events
                WHERE target_path != ''
                  AND event_type IN ('eCAR:FILE:CREATE', 'eCAR:FILE:WRITE', 'Sysmon:11')
                  AND (
                    LOWER(target_path) LIKE '%.exe' OR LOWER(target_path) LIKE '%.dll'
                    OR LOWER(target_path) LIKE '%.ps1' OR LOWER(target_path) LIKE '%.vbs'
                    OR LOWER(target_path) LIKE '%.bat' OR LOWER(target_path) LIKE '%.sh'
                    OR LOWER(target_path) LIKE '%.php' OR LOWER(target_path) LIKE '%.jsp'
                    OR LOWER(target_path) LIKE '%.aspx' OR LOWER(target_path) LIKE '%.jar'
                    OR LOWER(target_path) LIKE '%.py'
                  )
                GROUP BY host, target_path
                HAVING cnt <= 3
                ORDER BY cnt ASC
                LIMIT 10
                """
            ).fetchall()
        ]
        web_highlights = [
            {
                "host": str(r["host"]),
                "src_ip": str(r["src_ip"]),
                "action": str(r["action"]),
                "url": str(r["url"]),
                "count": int(r["cnt"]),
            }
            for r in self.conn.execute(
                """
                SELECT host, src_ip, action, url, COUNT(*) AS cnt
                FROM events
                WHERE source_type IN ('web_access', 'zeek_http')
                  AND url != ''
                  AND (
                    UPPER(action) IN ('POST', 'PUT', 'DELETE')
                    OR LOWER(url) LIKE '%.php%' OR LOWER(url) LIKE '%.jsp%'
                    OR LOWER(url) LIKE '%.asp%' OR LOWER(url) LIKE '%.sh%'
                    OR LOWER(url) LIKE '%.exe%' OR LOWER(url) LIKE '%.ps1%'
                    OR LOWER(url) LIKE '%cmd=%' OR LOWER(url) LIKE '%..%'
                    OR LOWER(details) LIKE '%status_code=5%'
                    OR LOWER(details) LIKE '%status_code=401%'
                    OR LOWER(details) LIKE '%status_code=403%'
                  )
                GROUP BY host, src_ip, action, url
                ORDER BY
                  CASE WHEN src_ip != '' AND src_ip NOT LIKE '10.%' AND src_ip NOT LIKE '192.168.%' AND src_ip NOT LIKE '127.%' THEN 0 ELSE 1 END ASC,
                  cnt ASC
                LIMIT 8
                """
            ).fetchall()
        ]
        smtp_highlights = [
            {"src_ip": str(r["src_ip"]), "dst_ip": str(r["dst_ip"]), "summary": str(r["summary"])[:160]}
            for r in self.conn.execute(
                "SELECT src_ip, dst_ip, summary FROM events WHERE source_type = 'zeek_smtp' ORDER BY ts ASC LIMIT 6"
            ).fetchall()
        ]
        ext_logins = [
            {"host": r["host"], "user": r["user"], "src_ip": r["src_ip"], "event_type": r["event_type"], "count": r["cnt"]}
            for r in self.conn.execute(
                """
                SELECT host, user, src_ip, event_type, COUNT(*) AS cnt
                FROM events
                WHERE event_type IN ('WinSec:4624', 'syslog:sshd', 'eCAR:USER_SESSION:LOGIN')
                  AND src_ip != ''
                  AND src_ip NOT LIKE '10.%'
                  AND src_ip NOT LIKE '192.168.%'
                  AND src_ip NOT LIKE '127.%'
                  AND src_ip NOT LIKE '::%'
                  AND src_ip NOT LIKE 'fe80:%'
                  AND user != ''
                GROUP BY host, user, src_ip, event_type
                ORDER BY cnt ASC
                LIMIT 8
                """
            ).fetchall()
        ]
        host_ip_map = self.get_host_ip_map()
        return {
            "total_events": self.total_events(),
            "min_ts": ts_row["min_ts"] if ts_row else None,
            "max_ts": ts_row["max_ts"] if ts_row else None,
            "hosts": hosts,
            "host_to_ips": host_ip_map.get("host_to_ips", {}),
            "sources": sources,
            "security_event_counts": security_counts,
            "rare_process_images": rare_images,
            "rare_external_destinations": rare_ext_ips,
            "rare_external_domains": rare_domains,
            "rare_dropped_files": rare_dropped,
            "web_highlights": web_highlights,
            "smtp_highlights": smtp_highlights,
            "external_logins": ext_logins,
        }

    def get_scenario_overview_text(self) -> str:
        ov = self.get_scenario_overview()
        span = f"{_fmt_overview_ts(ov.get('min_ts'))}..{_fmt_overview_ts(ov.get('max_ts'))}"
        lines = [f"total_events={ov['total_events']} | time_range={span}"]
        host_to_ips = ov.get("host_to_ips", {})
        if ov["hosts"]:
            host_parts: list[str] = []
            for h in ov["hosts"][:12]:
                ips = host_to_ips.get(h["host"], [])
                ip_tag = f"[{','.join(ips[:2])}]" if ips else ""
                host_parts.append(f"{h['host']}{ip_tag}({h['count']})")
            lines.append("hosts: " + ", ".join(host_parts))
        if ov["sources"]:
            lines.append("sources: " + ", ".join(f"{s['source_type']}({s['count']})" for s in ov["sources"][:14]))
        if ov.get("security_event_counts"):
            sec_str = ", ".join(
                f"{s['event_type']}({s['count']})" for s in ov["security_event_counts"][:16]
            )
            lines.append(f"security_signals: {sec_str}")
        if ov["rare_process_images"]:
            lines.append("notable_rare_images (<=4, non-OS prioritized):")
            for r in ov["rare_process_images"][:12]:
                lines.append(f"  - {r['host']}: {r['image_path']} (x{r['count']})")
        if ov["rare_dropped_files"]:
            lines.append("rare_dropped_files (<=3):")
            for f in ov["rare_dropped_files"][:8]:
                lines.append(f"  - {f['host']}: {f['target_path']} (x{f['count']})")
        if ov["rare_external_destinations"]:
            lines.append("rare_external_ips (<=5):")
            for d in ov["rare_external_destinations"][:10]:
                lines.append(f"  - {d['dst_ip']}:{d['dst_port']} (x{d['count']})")
        if ov["rare_external_domains"]:
            lines.append("rare_external_domains (<=4):")
            for dm in ov["rare_external_domains"][:8]:
                lines.append(f"  - {dm['domain']} (x{dm['count']})")
        if ov.get("web_highlights"):
            lines.append("notable_web_requests:")
            for w in ov["web_highlights"][:6]:
                lines.append(f"  - {w['host']} src={w['src_ip']} {w['action']} {w['url'][:100]} (x{w['count']})")
        if ov.get("smtp_highlights"):
            lines.append("smtp_highlights:")
            for m in ov["smtp_highlights"][:5]:
                lines.append(f"  - {m['src_ip']}->{m['dst_ip']} {m['summary']}")
        if ov["external_logins"]:
            lines.append("external_logins:")
            for lg in ov["external_logins"][:6]:
                lines.append(f"  - {lg['host']} {lg['event_type']} user={lg['user']} src={lg['src_ip']} (x{lg['count']})")
        return "\n".join(lines)

    def query_modality(
        self,
        modality: str,
        *,
        host: str = "",
        limit: int = 25,
    ) -> list[NormalizedEvent]:
        mod = (modality or "").strip().lower()
        lim = max(5, min(40, int(limit)))
        host_norm = normalize_host(host) if host else ""
        host_sql = " AND host = ?" if host_norm else ""
        host_params: list[Any] = [host_norm] if host_norm else []

        if mod == "web":
            rows = self.conn.execute(
                f"""
                SELECT * FROM events
                WHERE source_type IN ('web_access', 'zeek_http')
                  AND (
                    UPPER(action) IN ('POST', 'PUT', 'DELETE')
                    OR LOWER(url) LIKE '%.php%' OR LOWER(url) LIKE '%.jsp%'
                    OR LOWER(url) LIKE '%.asp%' OR LOWER(url) LIKE '%.sh%'
                    OR LOWER(url) LIKE '%.exe%' OR LOWER(url) LIKE '%.ps1%'
                    OR LOWER(url) LIKE '%cmd=%' OR LOWER(url) LIKE '%..%'
                    OR LOWER(details) LIKE '%status_code=5%'
                    OR LOWER(details) LIKE '%status_code=401%'
                    OR LOWER(details) LIKE '%status_code=403%'
                    OR (src_ip != '' AND src_ip NOT LIKE '10.%' AND src_ip NOT LIKE '192.168.%' AND src_ip NOT LIKE '127.%')
                  ){host_sql}
                ORDER BY ts ASC
                LIMIT ?
                """,
                [*host_params, lim],
            ).fetchall()
            if not rows:
                rows = self.conn.execute(
                    f"SELECT * FROM events WHERE source_type IN ('web_access', 'zeek_http'){host_sql} ORDER BY ts ASC LIMIT ?",
                    [*host_params, lim],
                ).fetchall()
            return [_row_to_event(r) for r in rows]

        if mod == "smtp":
            rows = self.conn.execute(
                f"SELECT * FROM events WHERE source_type = 'zeek_smtp'{host_sql} ORDER BY ts ASC LIMIT ?",
                [*host_params, lim],
            ).fetchall()
            return [_row_to_event(r) for r in rows]

        if mod == "security":
            sec_types = (
                "Sysmon:8",
                "Sysmon:10",
                "Sysmon:17",
                "Sysmon:18",
                "Sysmon:19",
                "Sysmon:20",
                "Sysmon:21",
                "WinSec:1102",
                "WinSec:4648",
                "WinSec:4662",
                "WinSec:4697",
                "WinSec:4698",
                "WinSec:4720",
                "WinSec:4728",
                "WinSec:4732",
                "WinSec:4756",
                "WinSec:4769",
                "WinSys:7045",
                "WinPS:4104",
                "auditd:EXECVE",
            )
            ph = ",".join("?" * len(sec_types))
            rows = self.conn.execute(
                f"""
                SELECT * FROM events
                WHERE event_type IN ({ph})
                  AND NOT (event_type IN ('WinSec:4648', 'WinSec:4769') AND (user LIKE '%$' OR UPPER(user) = 'SYSTEM')){host_sql}
                ORDER BY ts ASC
                LIMIT ?
                """,
                [*sec_types, *host_params, lim],
            ).fetchall()
            return [_row_to_event(r) for r in rows]

        if mod == "persistence":
            rows = self.conn.execute(
                f"""
                SELECT * FROM events
                WHERE (
                  event_type IN ('Sysmon:12', 'Sysmon:13', 'Sysmon:14', 'Sysmon:19', 'Sysmon:20', 'Sysmon:21', 'WinSec:4697', 'WinSec:4698', 'WinSys:7045')
                  OR (event_type LIKE '%REGISTRY:%' AND (
                    LOWER(target_path) LIKE '%\\run%' OR LOWER(target_path) LIKE '%\\services\\%'
                    OR LOWER(target_path) LIKE '%winlogon%' OR LOWER(target_path) LIKE '%image file execution%'
                    OR LOWER(target_path) LIKE '%security providers%' OR LOWER(target_path) LIKE '%defender%'
                  ))
                  OR LOWER(command_line) LIKE '%schtasks%'
                  OR LOWER(command_line) LIKE '%crontab%'
                  OR LOWER(command_line) LIKE '%/etc/systemd/system/%'
                  OR LOWER(command_line) LIKE '%authorized_keys%'
                  OR LOWER(command_line) LIKE '%ld.so.preload%'
                ){host_sql}
                ORDER BY ts ASC
                LIMIT ?
                """,
                [*host_params, lim],
            ).fetchall()
            return [_row_to_event(r) for r in rows]

        if mod == "auth":
            rows = self.conn.execute(
                f"""
                SELECT * FROM events
                WHERE (
                  event_type IN ('WinSec:4625', 'WinSec:4648', 'syslog:sshd')
                  OR (event_type = 'WinSec:4624' AND logon_type IN ('2', '3', '9', '10'))
                  OR event_type = 'eCAR:USER_SESSION:LOGIN'
                )
                  AND user != ''
                  AND UPPER(user) NOT IN ('SYSTEM', 'ANONYMOUS LOGON', 'LOCAL SERVICE', 'NETWORK SERVICE')
                  AND user NOT LIKE '%$'{host_sql}
                ORDER BY
                  CASE WHEN src_ip != '' AND src_ip NOT LIKE '10.%' AND src_ip NOT LIKE '192.168.%' AND src_ip NOT LIKE '127.%' THEN 0
                       WHEN event_type IN ('WinSec:4648', 'WinSec:4625') OR logon_type IN ('9', '10') THEN 1
                       ELSE 2 END ASC,
                  ts ASC
                LIMIT ?
                """,
                [*host_params, lim],
            ).fetchall()
            return [_row_to_event(r) for r in rows]

        if mod == "network":
            net_host_sql = ""
            net_host_params: list[Any] = []
            if host_norm:
                host_ips = self.get_host_ip_map().get("host_to_ips", {}).get(host_norm, [])
                if host_ips:
                    ip_ph = ",".join("?" * len(host_ips))
                    net_host_sql = (
                        f" AND (host = ? OR (source_type LIKE 'zeek_%' "
                        f"AND (src_ip IN ({ip_ph}) OR dst_ip IN ({ip_ph}))))"
                    )
                    net_host_params = [host_norm, *host_ips, *host_ips]
                else:
                    net_host_sql = " AND host = ?"
                    net_host_params = [host_norm]
            rows = self.conn.execute(
                f"""
                SELECT * FROM events
                WHERE (
                  source_type IN ('zeek_x509', 'zeek_pe', 'zeek_smb_files', 'zeek_smb_mapping', 'zeek_dce_rpc', 'zeek_kerberos', 'zeek_ntlm')
                  OR (
                    dst_ip != ''
                    AND dst_ip NOT LIKE '10.%'
                    AND dst_ip NOT LIKE '192.168.%'
                    AND dst_ip NOT LIKE '127.%'
                    AND dst_ip NOT LIKE '172.16.%'
                    AND dst_ip NOT LIKE 'fe80:%'
                    AND dst_ip NOT LIKE '::%'
                    AND dst_ip NOT LIKE '224.%'
                    AND dst_ip NOT LIKE '239.%'
                    AND dst_ip NOT LIKE '255.%'
                    AND (
                      dst_port NOT IN ('443', '80', '53')
                      OR source_type IN ('zeek_files', 'zeek_http')
                      OR dst_ip IN (
                        SELECT dst_ip FROM events
                        WHERE dst_ip != ''
                          AND dst_ip NOT LIKE '10.%'
                          AND dst_ip NOT LIKE '192.168.%'
                          AND dst_ip NOT LIKE '127.%'
                          AND dst_ip NOT LIKE '172.16.%'
                        GROUP BY dst_ip
                        HAVING COUNT(*) <= 8
                      )
                    )
                  )
                ){net_host_sql}
                ORDER BY
                  CASE WHEN source_type IN ('zeek_x509', 'zeek_pe', 'zeek_smb_files', 'zeek_dce_rpc', 'zeek_kerberos', 'zeek_ntlm') THEN 0
                       WHEN dst_port NOT IN ('443', '80', '53') THEN 1
                       ELSE 2 END ASC,
                  ts ASC
                LIMIT ?
                """,
                [*net_host_params, lim],
            ).fetchall()
            return [_row_to_event(r) for r in rows]

        if mod == "bash":
            rows = self.conn.execute(
                f"""
                SELECT * FROM events
                WHERE (
                  source_type = 'bash_history'
                  OR (source_type = 'syslog' AND (
                    LOWER(summary) LIKE '%sudo%' OR LOWER(summary) LIKE '%command=%'
                    OR LOWER(summary) LIKE '%useradd%' OR LOWER(summary) LIKE '%usermod%'
                    OR LOWER(summary) LIKE '%passwd%'
                  ))
                ){host_sql}
                ORDER BY ts ASC
                LIMIT ?
                """,
                [*host_params, lim * 2],
            ).fetchall()
            filtered: list[NormalizedEvent] = []
            for r in rows:
                evt = _row_to_event(r)
                first_tok = (evt.command_line or "").strip().split(None, 1)[0].lower() if evt.command_line else ""
                if evt.source_type == "bash_history" and first_tok in _TRIVIAL_BASH_COMMANDS:
                    continue
                filtered.append(evt)
                if len(filtered) >= lim:
                    break
            return filtered

        return []

    def query_pid_lifecycle(
        self,
        host: str,
        pid: str,
        *,
        anchor_ts: float | None = None,
        window_seconds: float = 900.0,
        limit: int = 50,
    ) -> list[NormalizedEvent]:
        host_norm = normalize_host(host)
        pid_str = str(pid).strip()
        if not host_norm or not pid_str or pid_str in {"0", "1", "4"}:
            return []
        total = self.count_host_pid(host_norm, pid_str)
        if total == 0:
            return []
        if total <= 45:
            return self.query_by_host_pid(host_norm, pid_str, limit=min(limit, 50))
        if anchor_ts is None:
            return self.query_by_host_pid(host_norm, pid_str, limit=min(limit, 30))
        rows = self.conn.execute(
            """
            SELECT * FROM events
            WHERE host = ? AND pid = ?
              AND (ts IS NULL OR ts BETWEEN ? AND ? OR event_type LIKE '%PROCESS:CREATE%' OR event_type LIKE '%PROCESS:TERMINATE%' OR event_type IN ('Sysmon:1', 'Sysmon:5', 'WinSec:4688', 'WinSec:4689'))
            ORDER BY ts ASC
            LIMIT ?
            """,
            (host_norm, pid_str, anchor_ts - 60.0, anchor_ts + window_seconds, limit),
        ).fetchall()
        return [_row_to_event(r) for r in rows]

    def query_host_time_range(self, host: str) -> tuple[int, float | None, float | None]:
        row = self.conn.execute(
            "SELECT COUNT(*) AS cnt, MIN(ts) AS min_ts, MAX(ts) AS max_ts FROM events WHERE host = ?",
            (normalize_host(host),),
        ).fetchone()
        if row is None:
            return 0, None, None
        return int(row["cnt"]), row["min_ts"], row["max_ts"]

    def query_entity_baseline(
        self,
        *,
        host: str = "",
        image_path: str = "",
        target_path: str = "",
        dst_ip: str = "",
        domain: str = "",
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if image_path:
            clauses.append("LOWER(image_path) = ?")
            params.append(image_path.strip().lower())
            clauses.append("(event_type LIKE '%PROCESS:CREATE%' OR event_type IN ('Sysmon:1', 'WinSec:4688'))")
        elif target_path:
            clauses.append("LOWER(target_path) = ?")
            params.append(target_path.strip().lower())
        elif dst_ip:
            clauses.append("dst_ip = ?")
            params.append(dst_ip.strip())
        elif domain:
            clauses.append("LOWER(domain) = ?")
            params.append(domain.strip().lower())
        else:
            return {"error": "provide at least one of image_path, target_path, dst_ip, or domain"}

        if host:
            clauses.append("host = ?")
            params.append(normalize_host(host))

        where_sql = " AND ".join(clauses)
        agg = self.conn.execute(
            f"SELECT COUNT(*) AS cnt, COUNT(DISTINCT host) AS host_cnt, MIN(ts) AS min_ts, MAX(ts) AS max_ts FROM events WHERE {where_sql}",
            params,
        ).fetchone()
        sample_hosts = [
            str(r[0])
            for r in self.conn.execute(
                f"SELECT DISTINCT host FROM events WHERE {where_sql} AND host != '' LIMIT 10",
                params,
            ).fetchall()
        ]
        ts_rows = [
            float(r[0])
            for r in self.conn.execute(
                f"SELECT ts FROM events WHERE {where_sql} AND ts IS NOT NULL ORDER BY ts ASC LIMIT 60",
                params,
            ).fetchall()
        ]
        periodic_sec = _estimate_periodicity(ts_rows)
        result: dict[str, Any] = {
            "count": int(agg["cnt"]) if agg else 0,
            "distinct_hosts": int(agg["host_cnt"]) if agg else 0,
            "hosts": sample_hosts,
            "min_ts": agg["min_ts"] if agg else None,
            "max_ts": agg["max_ts"] if agg else None,
            "periodic_interval_seconds": periodic_sec,
        }
        if dst_ip:
            dns_cnt = int(
                self.conn.execute(
                    "SELECT COUNT(*) FROM events WHERE (source_type IN ('zeek_ssl', 'zeek_http') AND dst_ip = ? AND domain != '') OR (source_type = 'zeek_dns' AND extra_json LIKE ?)",
                    (dst_ip.strip(), f"%{dst_ip.strip()}%"),
                ).fetchone()[0]
            )
            result["has_dns_or_sni"] = dns_cnt > 0
        return result

    def compute_events_baseline(self, events: Iterable[NormalizedEvent]) -> dict[str, str]:
        evt_list = list(events)
        if not evt_list:
            return {}

        images = sorted(
            {
                e.image_path
                for e in evt_list
                if e.image_path
                and ("process:create" in e.event_type.lower() or e.event_type in {"Sysmon:1", "WinSec:4688"})
            }
        )
        targets = sorted(
            {
                e.target_path
                for e in evt_list
                if e.target_path and e.target_path.lower().endswith((".dll", ".exe", ".sys", ".ps1", ".sh"))
            }
        )
        ext_ips = sorted(
            {
                e.dst_ip
                for e in evt_list
                if e.dst_ip and not _is_private_ipv4(e.dst_ip) and not e.dst_ip.startswith(("127.", "::", "fe80:"))
            }
        )

        img_stats: dict[str, tuple[int, int]] = {}
        if images:
            ph = ",".join("?" * len(images))
            for r in self.conn.execute(
                f"SELECT image_path, COUNT(*) AS cnt, COUNT(DISTINCT host) AS hcnt FROM events WHERE image_path IN ({ph}) AND (event_type LIKE '%PROCESS:CREATE%' OR event_type IN ('Sysmon:1', 'WinSec:4688')) GROUP BY image_path",
                images,
            ).fetchall():
                img_stats[str(r["image_path"])] = (int(r["cnt"]), int(r["hcnt"]))

        tgt_stats: dict[str, tuple[int, int]] = {}
        if targets:
            ph = ",".join("?" * len(targets))
            for r in self.conn.execute(
                f"SELECT target_path, COUNT(*) AS cnt, COUNT(DISTINCT host) AS hcnt FROM events WHERE target_path IN ({ph}) GROUP BY target_path",
                targets,
            ).fetchall():
                tgt_stats[str(r["target_path"])] = (int(r["cnt"]), int(r["hcnt"]))

        ip_stats: dict[str, tuple[int, int]] = {}
        if ext_ips:
            ph = ",".join("?" * len(ext_ips))
            for r in self.conn.execute(
                f"""
                SELECT dst_ip,
                       COUNT(*) AS cnt,
                       COALESCE(
                         NULLIF(COUNT(DISTINCT CASE WHEN source_type NOT LIKE 'zeek_%' THEN host END), 0),
                         COUNT(DISTINCT CASE WHEN src_ip != '' THEN src_ip ELSE host END)
                       ) AS hcnt
                FROM events
                WHERE dst_ip IN ({ph})
                GROUP BY dst_ip
                """,
                ext_ips,
            ).fetchall():
                ip_stats[str(r["dst_ip"])] = (int(r["cnt"]), int(r["hcnt"]))

        notes: dict[str, str] = {}
        for evt in evt_list:
            et_low = evt.event_type.lower()
            if "terminate" in et_low or et_low in {"sysmon:5", "winsec:4689"}:
                continue
            parts: list[str] = []
            img_base = evt.image_path.replace("\\", "/").rsplit("/", 1)[-1].lower() if evt.image_path else ""
            if (
                evt.image_path in img_stats
                and img_base not in _UBIQUITOUS_BASELINE_IMAGES
                and ("process:create" in et_low or et_low in {"sysmon:1", "winsec:4688"})
            ):
                cnt, hcnt = img_stats[evt.image_path]
                parts.append(f"img={cnt}_total({hcnt}{'host' if hcnt == 1 else 'hosts'})")
            if evt.target_path in tgt_stats:
                cnt, hcnt = tgt_stats[evt.target_path]
                parts.append(f"tgt={cnt}_total({hcnt}{'host' if hcnt == 1 else 'hosts'})")
            if evt.dst_ip in ip_stats:
                cnt, hcnt = ip_stats[evt.dst_ip]
                parts.append(f"dst={cnt}_total({hcnt}{'host' if hcnt == 1 else 'hosts'})")
            if parts:
                notes[evt.physical_id] = ",".join(parts[:2])
        return notes

    def query_lateral_links(
        self,
        host: str,
        *,
        after_ts: float | None = None,
        before_ts: float | None = None,
        user: str = "",
        limit: int = 16,
    ) -> list[NormalizedEvent]:
        host_norm = normalize_host(host)
        if not host_norm:
            return []
        ip_map = self.get_host_ip_map()
        host_to_ips: dict[str, list[str]] = ip_map.get("host_to_ips", {})
        ip_to_host: dict[str, str] = ip_map.get("ip_to_host", {})
        host_ips = set(host_to_ips.get(host_norm, []))
        peer_ips = sorted(ip for ip, owner in ip_to_host.items() if owner != host_norm)

        results: list[NormalizedEvent] = []
        seen: set[str] = set()

        def _append_rows(rows: list[sqlite3.Row]) -> None:
            for r in rows:
                evt = _row_to_event(r)
                if evt.physical_id not in seen:
                    seen.add(evt.physical_id)
                    results.append(evt)

        extra_clauses: list[str] = []
        extra_params: list[Any] = []
        if after_ts is not None:
            extra_clauses.append("(ts IS NULL OR ts >= ?)")
            extra_params.append(after_ts)
        if before_ts is not None:
            extra_clauses.append("(ts IS NULL OR ts <= ?)")
            extra_params.append(before_ts)
        if user:
            extra_clauses.append("LOWER(user) LIKE ?")
            extra_params.append(f"%{user.replace(chr(92), '/').rsplit('/', 1)[-1].lower()}%")
        extra_sql = (" AND " + " AND ".join(extra_clauses)) if extra_clauses else ""

        non_machine_sql = " AND user != '' AND UPPER(user) NOT IN ('SYSTEM', 'ANONYMOUS LOGON', 'LOCAL SERVICE', 'NETWORK SERVICE') AND user NOT LIKE '%$'"
        port_ph = ",".join("?" * len(_LATERAL_PORTS))
        if peer_ips:
            peer_ph = ",".join("?" * len(peer_ips))
            for r in self.conn.execute(
                f"SELECT * FROM events WHERE host = ? AND event_type IN ('eCAR:FLOW:CONNECT', 'Sysmon:3') AND dst_ip IN ({peer_ph}) AND dst_port IN ({port_ph}) AND NOT (pid IN ('0', '1', '4') AND dst_port IN ('445', '139', '135')){extra_sql} ORDER BY ts ASC LIMIT ?",
                [host_norm, *peer_ips, *_LATERAL_PORTS, *extra_params, limit],
            ).fetchall():
                evt = _row_to_event(r)
                if (
                    evt.event_type == "eCAR:FLOW:CONNECT"
                    and str(evt.extra.get("direction") or "").upper() == "INBOUND"
                ):
                    continue
                if evt.physical_id not in seen:
                    seen.add(evt.physical_id)
                    results.append(evt)
            _append_rows(
                self.conn.execute(
                    f"SELECT * FROM events WHERE host = ? AND ((event_type = 'WinSec:4624' AND logon_type IN ('3', '10')) OR event_type = 'syslog:sshd') AND src_ip IN ({peer_ph}){non_machine_sql}{extra_sql} ORDER BY ts ASC LIMIT ?",
                    [host_norm, *peer_ips, *extra_params, limit],
                ).fetchall()
            )

        _append_rows(
            self.conn.execute(
                f"SELECT * FROM events WHERE host = ? AND event_type = 'WinSec:4648'{non_machine_sql}{extra_sql} ORDER BY ts ASC LIMIT ?",
                [host_norm, *extra_params, limit],
            ).fetchall()
        )

        if host_ips:
            src_ph = ",".join("?" * len(host_ips))
            _append_rows(
                self.conn.execute(
                    f"SELECT * FROM events WHERE host != ? AND ((event_type = 'WinSec:4624' AND logon_type IN ('3', '10')) OR event_type = 'syslog:sshd') AND src_ip IN ({src_ph}){non_machine_sql}{extra_sql} ORDER BY ts ASC LIMIT ?",
                    [host_norm, *sorted(host_ips), *extra_params, limit],
                ).fetchall()
            )

        results.sort(key=lambda e: (e.timestamp if e.timestamp is not None else -1.0, e.physical_id))
        return results[:limit]

    def query_inbound_pivot_target(
        self,
        src_host: str,
        dst_host: str,
        connect_ts: float,
        *,
        window_seconds: float = 15.0,
    ) -> list[NormalizedEvent]:
        src_norm = normalize_host(src_host)
        dst_norm = normalize_host(dst_host)
        if not src_norm or not dst_norm or src_norm == dst_norm:
            return []

        ip_map = self.get_host_ip_map()
        src_ips = list(ip_map.get("host_to_ips", {}).get(src_norm, []))
        min_ts = connect_ts - 2.0
        max_ts = connect_ts + max(5.0, window_seconds)

        login_rows: list[sqlite3.Row] = []
        if src_ips:
            ph = ",".join("?" * len(src_ips))
            login_rows = self.conn.execute(
                f"SELECT * FROM events WHERE host = ? AND ts BETWEEN ? AND ? AND src_ip IN ({ph}) AND ((event_type = 'WinSec:4624' AND logon_type IN ('3', '10')) OR event_type = 'eCAR:USER_SESSION:LOGIN' OR event_type = 'syslog:sshd') ORDER BY ts ASC LIMIT 10",
                [dst_norm, min_ts, max_ts, *src_ips],
            ).fetchall()

        results: list[NormalizedEvent] = []
        seen: set[str] = set()
        users: set[str] = set()
        logon_ids: set[str] = set()
        earliest_login_ts: float | None = None

        for r in login_rows:
            evt = _row_to_event(r)
            if evt.physical_id not in seen:
                seen.add(evt.physical_id)
                results.append(evt)
            if evt.timestamp is not None and (earliest_login_ts is None or evt.timestamp < earliest_login_ts):
                earliest_login_ts = evt.timestamp
            if evt.user and evt.user.lower() not in {"system", "anonymous logon", "-"}:
                users.add(evt.user.replace("\\", "/").rsplit("/", 1)[-1].lower())
            lid = str(evt.extra.get("TargetLogonId") or evt.extra.get("logon_id") or "")
            if lid and lid not in {"0x0", "0x3e7"}:
                logon_ids.add(lid)

        if not results:
            return []

        anchor = earliest_login_ts if earliest_login_ts is not None else connect_ts
        proc_rows = self.conn.execute(
            "SELECT * FROM events WHERE host = ? AND ts BETWEEN ? AND ? AND (event_type LIKE '%PROCESS:CREATE%' OR event_type IN ('Sysmon:1', 'WinSec:4688')) ORDER BY ts ASC LIMIT 40",
            (dst_norm, anchor - 1.0, anchor + 30.0),
        ).fetchall()
        for r in proc_rows:
            evt = _row_to_event(r)
            if evt.physical_id in seen:
                continue
            img_base = evt.image_path.replace("\\", "/").rsplit("/", 1)[-1].lower()
            pimg_base = evt.parent_image.replace("\\", "/").rsplit("/", 1)[-1].lower()
            short_user = evt.user.replace("\\", "/").rsplit("/", 1)[-1].lower() if evt.user else ""
            evt_lid = str(evt.extra.get("SubjectLogonId") or evt.extra.get("logon_id") or evt.uid or "")
            matched_session = bool(evt_lid and evt_lid in logon_ids) or bool(short_user and short_user in users)
            matched_remote_host = (
                img_base in _REMOTE_EXEC_IMAGES
                or pimg_base in {"wsmprovhost.exe", "wmiprvse.exe", "services.exe", "sshd", "psexesvc.exe"}
            )
            if matched_session and matched_remote_host:
                seen.add(evt.physical_id)
                results.append(evt)

        return results

    def query_outbound_pivot_source(
        self,
        src_host: str,
        dst_host: str,
        login_ts: float,
        *,
        window_seconds: float = 20.0,
    ) -> list[NormalizedEvent]:
        src_norm = normalize_host(src_host)
        dst_norm = normalize_host(dst_host)
        if not src_norm or not dst_norm or src_norm == dst_norm:
            return []

        ip_map = self.get_host_ip_map()
        dst_ips = list(ip_map.get("host_to_ips", {}).get(dst_norm, []))
        min_ts = login_ts - max(5.0, window_seconds)
        max_ts = login_ts + 3.0
        results: list[NormalizedEvent] = []
        seen: set[str] = set()

        if dst_ips:
            ph = ",".join("?" * len(dst_ips))
            port_ph = ",".join("?" * len(_LATERAL_PORTS))
            rows = self.conn.execute(
                f"SELECT * FROM events WHERE host = ? AND ts BETWEEN ? AND ? AND event_type IN ('eCAR:FLOW:CONNECT', 'Sysmon:3') AND dst_ip IN ({ph}) AND dst_port IN ({port_ph}) ORDER BY ts ASC LIMIT 10",
                [src_norm, min_ts, max_ts, *dst_ips, *_LATERAL_PORTS],
            ).fetchall()
            for r in rows:
                evt = _row_to_event(r)
                if (
                    evt.event_type == "eCAR:FLOW:CONNECT"
                    and str(evt.extra.get("direction") or "").upper() == "INBOUND"
                ):
                    continue
                if evt.physical_id not in seen:
                    seen.add(evt.physical_id)
                    results.append(evt)

        cred_rows = self.conn.execute(
            "SELECT * FROM events WHERE host = ? AND ts BETWEEN ? AND ? AND event_type = 'WinSec:4648' AND LOWER(domain) LIKE ? ORDER BY ts ASC LIMIT 6",
            (src_norm, min_ts, max_ts, f"%{dst_norm}%"),
        ).fetchall()
        for r in cred_rows:
            evt = _row_to_event(r)
            if evt.physical_id not in seen:
                seen.add(evt.physical_id)
                results.append(evt)

        return results

    def query_by_host_logon_id(
        self,
        host: str,
        logon_id: str,
        *,
        before_ts: float | None = None,
        limit: int = 8,
    ) -> list[NormalizedEvent]:
        if not host or not logon_id or logon_id in {"0x0", "0x3e7"}:
            return []
        clauses = [
            "host = ?",
            "uid = ?",
            "(event_type = 'WinSec:4624' OR event_type LIKE '%USER_SESSION:LOGIN%')",
        ]
        params: list[Any] = [normalize_host(host), logon_id]
        if before_ts is not None:
            clauses.append("(ts IS NULL OR ts <= ?)")
            params.append(before_ts + 3.0)
        params.append(limit)
        rows = self.conn.execute(
            f"SELECT * FROM events WHERE {' AND '.join(clauses)} ORDER BY ts ASC LIMIT ?",
            params,
        ).fetchall()
        return [_row_to_event(r) for r in rows]

    def query_by_host_uid(
        self,
        host: str,
        uid: str,
        *,
        limit: int = 12,
    ) -> list[NormalizedEvent]:
        if not host or not uid:
            return []
        rows = self.conn.execute(
            "SELECT * FROM events WHERE host = ? AND uid = ? ORDER BY ts ASC LIMIT ?",
            (normalize_host(host), uid, limit),
        ).fetchall()
        return [_row_to_event(r) for r in rows]

    def query_host_network_match(
        self,
        host: str,
        remote_ip: str,
        center_ts: float,
        *,
        window_seconds: float = 20.0,
        limit: int = 12,
    ) -> list[NormalizedEvent]:
        host_norm = normalize_host(host)
        if not host_norm or not remote_ip:
            return []
        rows = self.conn.execute(
            "SELECT * FROM events WHERE host = ? AND ts BETWEEN ? AND ? AND (dst_ip = ? OR src_ip = ?) ORDER BY ts ASC LIMIT ?",
            (
                host_norm,
                center_ts - window_seconds,
                center_ts + window_seconds,
                remote_ip,
                remote_ip,
                limit,
            ),
        ).fetchall()
        return [_row_to_event(r) for r in rows]

    def query_file_activity(
        self,
        host: str,
        path_substr: str,
        *,
        after_ts: float | None = None,
        limit: int = 30,
    ) -> list[NormalizedEvent]:
        if not host or not path_substr or not path_substr.strip():
            return []
        like = f"%{path_substr.strip().lower()}%"
        clauses = ["host = ?", "(LOWER(target_path) LIKE ? OR LOWER(image_path) LIKE ? OR LOWER(command_line) LIKE ?)"]
        params: list[Any] = [host.lower(), like, like, like]
        if after_ts is not None:
            clauses.append("(ts IS NULL OR ts >= ?)")
            params.append(after_ts)
        params.append(limit)
        rows = self.conn.execute(
            f"SELECT * FROM events WHERE {' AND '.join(clauses)} ORDER BY ts ASC LIMIT ?",
            params,
        ).fetchall()
        return [_row_to_event(r) for r in rows]
    def query_by_host_pid(
        self,
        host: str,
        pid: str,
        *,
        limit: int = 60,
    ) -> list[NormalizedEvent]:
        if not host or not pid:
            return []
        rows = self.conn.execute(
            "SELECT * FROM events WHERE host = ? AND pid = ? ORDER BY ts ASC LIMIT ?",
            (host.lower(), str(pid), limit),
        ).fetchall()
        return [_row_to_event(r) for r in rows]

    def query_children(
        self,
        host: str,
        ppid: str,
        *,
        after_ts: float | None = None,
        before_ts: float | None = None,
        limit: int = 50,
    ) -> list[NormalizedEvent]:
        if not host or not ppid:
            return []
        clauses = ["host = ?", "ppid = ?"]
        params: list[Any] = [host.lower(), str(ppid)]
        if after_ts is not None:
            clauses.append("(ts IS NULL OR ts >= ?)")
            params.append(after_ts)
        if before_ts is not None:
            clauses.append("(ts IS NULL OR ts <= ?)")
            params.append(before_ts)
        params.append(limit)
        rows = self.conn.execute(
            f"SELECT * FROM events WHERE {' AND '.join(clauses)} ORDER BY ts ASC LIMIT ?",
            params,
        ).fetchall()
        return [_row_to_event(r) for r in rows]

    def query_process_tree(
        self,
        host: str,
        seed_pid: str,
        *,
        anchor_ts: float | None = None,
        max_depth: int = 3,
        max_pids: int = 20,
        max_events: int = 80,
    ) -> list[NormalizedEvent]:
        """Traverse ancestors (1-2 hops) and descendants (up to ``max_depth``) of a PID."""
        host_norm = host.lower()
        seed = str(seed_pid)
        if not host_norm or not seed or seed in {"0", "1", "4"}:
            return []

        visited_pids: list[str] = [seed]
        seen: set[str] = {seed}

        # Guard against long-lived PID reuse by scoping around anchor_ts (±14h for long sessions)
        min_ts = (anchor_ts - 3600.0) if anchor_ts is not None else None
        max_ts = (anchor_ts + 54000.0) if anchor_ts is not None else None

        # 1. Climb 1 hop to immediate parent if parent is not a generic OS root daemon
        seed_events = self.query_by_host_pid(host_norm, seed, limit=25)
        for evt in seed_events:
            if (
                evt.ppid
                and evt.ppid not in seen
                and evt.ppid not in {"0", "1", "4"}
                and not _is_generic_root_parent(evt.parent_image)
                and self.count_host_pid(host_norm, evt.ppid) <= 50
            ):
                seen.add(evt.ppid)
                visited_pids.append(evt.ppid)
                break

        # 2. BFS downward along ppid -> pid
        frontier = [seed]
        for _ in range(max_depth):
            next_frontier: list[str] = []
            for cur_pid in frontier:
                children = self.query_children(
                    host_norm,
                    cur_pid,
                    after_ts=min_ts,
                    before_ts=max_ts,
                    limit=30,
                )
                for child in children:
                    if child.pid and child.pid not in seen and child.pid not in {"0", "1", "4"}:
                        seen.add(child.pid)
                        visited_pids.append(child.pid)
                        next_frontier.append(child.pid)
                        if len(visited_pids) >= max_pids:
                            break
                if len(visited_pids) >= max_pids:
                    break
            frontier = next_frontier
            if not frontier or len(visited_pids) >= max_pids:
                break

        # 3. Collect lifecycle events for all PIDs in the tree
        collected: list[NormalizedEvent] = []
        seen_ids: set[str] = set()
        for pid in visited_pids:
            # Skip ultra-noisy system PIDs
            if pid != seed and self.count_host_pid(host_norm, pid) > 60:
                continue
            for evt in self.query_by_host_pid(host_norm, pid, limit=30):
                if evt.physical_id in seen_ids:
                    continue
                if min_ts is not None and evt.timestamp is not None and evt.timestamp < min_ts:
                    continue
                if max_ts is not None and evt.timestamp is not None and evt.timestamp > max_ts:
                    continue
                seen_ids.add(evt.physical_id)
                collected.append(evt)
                if len(collected) >= max_events:
                    break
            if len(collected) >= max_events:
                break

        collected.sort(key=lambda e: (e.timestamp if e.timestamp is not None else -1.0, e.physical_id))
        return collected

    def count_host_pid(self, host: str, pid: str) -> int:
        row = self.conn.execute(
            "SELECT COUNT(*) FROM events WHERE host = ? AND pid = ?",
            (host.lower(), str(pid)),
        ).fetchone()
        return int(row[0]) if row else 0

    def query_cross_source_siblings(
        self,
        seed: NormalizedEvent,
        *,
        window_seconds: float = 5.0,
        limit: int = 10,
    ) -> list[NormalizedEvent]:
        """Find cross-source mirror records for a confirmed event via PID, UID, or 4-tuple flow."""
        results: list[NormalizedEvent] = []
        seen: set[str] = {seed.physical_id}

        if seed.uid and seed.source_type.startswith("zeek_"):
            rows = self.conn.execute(
                "SELECT * FROM events WHERE uid = ? ORDER BY ts ASC LIMIT ?",
                (seed.uid, limit + 2),
            ).fetchall()
            for r in rows:
                evt = _row_to_event(r)
                if evt.physical_id not in seen:
                    seen.add(evt.physical_id)
                    results.append(evt)

        if (
            seed.host
            and seed.pid
            and seed.pid not in {"0", "1", "4"}
            and seed.timestamp is not None
            and self.count_host_pid(seed.host, seed.pid) <= 60
        ):
            rows = self.conn.execute(
                """
                SELECT * FROM events
                WHERE host = ? AND pid = ? AND ts BETWEEN ? AND ?
                ORDER BY ABS(ts - ?) ASC
                LIMIT ?
                """,
                (
                    seed.host.lower(),
                    seed.pid,
                    seed.timestamp - window_seconds,
                    seed.timestamp + window_seconds,
                    seed.timestamp,
                    limit + 2,
                ),
            ).fetchall()
            for r in rows:
                evt = _row_to_event(r)
                if evt.physical_id not in seen:
                    seen.add(evt.physical_id)
                    results.append(evt)

        if seed.dst_ip and seed.timestamp is not None:
            clauses = ["dst_ip = ?", "ts BETWEEN ? AND ?"]
            params: list[Any] = [
                seed.dst_ip,
                seed.timestamp - max(window_seconds, 10.0),
                seed.timestamp + max(window_seconds, 10.0),
            ]
            if seed.dst_port:
                clauses.append("dst_port = ?")
                params.append(seed.dst_port)
            params.append(limit + 4)
            rows = self.conn.execute(
                f"SELECT * FROM events WHERE {' AND '.join(clauses)} ORDER BY ts ASC LIMIT ?",
                params,
            ).fetchall()
            zeek_uids: set[str] = set()
            linked_fuids: set[str] = set()
            for r in rows:
                evt = _row_to_event(r)
                if evt.physical_id not in seen:
                    seen.add(evt.physical_id)
                    results.append(evt)
                if evt.uid and evt.source_type.startswith("zeek_"):
                    zeek_uids.add(evt.uid)
                _collect_zeek_fuids(evt, linked_fuids)
            for zuid in zeek_uids:
                zrows = self.conn.execute(
                    "SELECT * FROM events WHERE uid = ? ORDER BY ts ASC LIMIT ?",
                    (zuid, limit),
                ).fetchall()
                for zr in zrows:
                    zevt = _row_to_event(zr)
                    if zevt.physical_id not in seen:
                        seen.add(zevt.physical_id)
                        results.append(zevt)
                    _collect_zeek_fuids(zevt, linked_fuids)
            for fuid in linked_fuids:
                frows = self.conn.execute(
                    "SELECT * FROM events WHERE uid = ? ORDER BY ts ASC LIMIT ?",
                    (fuid, limit),
                ).fetchall()
                for fr in frows:
                    fevt = _row_to_event(fr)
                    if fevt.physical_id not in seen:
                        seen.add(fevt.physical_id)
                        results.append(fevt)

        # D. Expand cert_chain_fuids / fuid directly from a Zeek seed
        direct_fuids: set[str] = set()
        _collect_zeek_fuids(seed, direct_fuids)
        for fuid in direct_fuids:
            for fr in self.conn.execute(
                "SELECT * FROM events WHERE uid = ? ORDER BY ts ASC LIMIT ?",
                (fuid, limit),
            ).fetchall():
                fevt = _row_to_event(fr)
                if fevt.physical_id not in seen:
                    seen.add(fevt.physical_id)
                    results.append(fevt)

        return results[:limit]

    def query_host_timeline(
        self,
        host: str,
        center_ts: float,
        *,
        window_seconds: float = 120.0,
        user: str = "",
        event_type_prefix: str = "",
        limit: int = 50,
    ) -> list[NormalizedEvent]:
        clauses = ["host = ?", "ts BETWEEN ? AND ?"]
        params: list[Any] = [host.lower(), center_ts - window_seconds, center_ts + window_seconds]
        if user:
            clauses.append("LOWER(user) LIKE ?")
            params.append(f"%{user.lower()}%")
        if event_type_prefix:
            clauses.append("LOWER(event_type) LIKE ?")
            params.append(f"{event_type_prefix.lower()}%")
        params.append(limit)
        rows = self.conn.execute(
            f"SELECT * FROM events WHERE {' AND '.join(clauses)} ORDER BY ts ASC LIMIT ?",
            params,
        ).fetchall()
        return [_row_to_event(r) for r in rows]

    def query_network_flow(
        self,
        *,
        ip: str = "",
        uid: str = "",
        port: str = "",
        center_ts: float | None = None,
        window_seconds: float = 60.0,
        limit: int = 40,
    ) -> list[NormalizedEvent]:
        base_clauses: list[str] = []
        base_params: list[Any] = []
        if uid:
            base_clauses.append("uid = ?")
            base_params.append(uid)
        if ip:
            base_clauses.append("(src_ip = ? OR dst_ip = ?)")
            base_params.extend([ip, ip])
        if port:
            base_clauses.append("(src_port = ? OR dst_port = ?)")
            base_params.extend([str(port), str(port)])

        clauses = list(base_clauses)
        params = list(base_params)
        if center_ts is not None:
            clauses.append("ts BETWEEN ? AND ?")
            params.extend([center_ts - window_seconds, center_ts + window_seconds])
        if not clauses:
            return []

        rows = self.conn.execute(
            f"SELECT * FROM events WHERE {' AND '.join(clauses)} ORDER BY ts ASC LIMIT ?",
            [*params, limit],
        ).fetchall()
        if not rows and center_ts is not None and (ip or uid):
            rows = self.conn.execute(
                f"SELECT * FROM events WHERE {' AND '.join(base_clauses)} ORDER BY ts ASC LIMIT ?",
                [*base_params, limit],
            ).fetchall()

        results: list[NormalizedEvent] = []
        seen: set[str] = set()
        linked_uids: set[str] = set()
        for r in rows:
            evt = _row_to_event(r)
            if evt.physical_id not in seen:
                seen.add(evt.physical_id)
                results.append(evt)
            if evt.uid and evt.source_type.startswith("zeek_"):
                linked_uids.add(evt.uid)
            _collect_zeek_fuids(evt, linked_uids)

        expanded_uids: set[str] = set()
        while linked_uids and len(results) < limit:
            batch_uids = [u for u in linked_uids if u not in expanded_uids]
            if not batch_uids:
                break
            expanded_uids.update(batch_uids)
            for luid in batch_uids:
                zrows = self.conn.execute(
                    "SELECT * FROM events WHERE uid = ? ORDER BY ts ASC LIMIT ?",
                    (luid, limit),
                ).fetchall()
                for zr in zrows:
                    zevt = _row_to_event(zr)
                    if zevt.physical_id not in seen:
                        seen.add(zevt.physical_id)
                        results.append(zevt)
                        if len(results) >= limit:
                            break
                    _collect_zeek_fuids(zevt, linked_uids)
                if len(results) >= limit:
                    break

        results.sort(key=lambda e: (e.timestamp if e.timestamp is not None else -1.0, e.physical_id))
        return results[:limit]

    def run_readonly_sql(
        self,
        query: str,
        *,
        limit: int = 30,
        timeout_seconds: float = 3.0,
    ) -> tuple[list[str], list[tuple[Any, ...]], bool]:
        sql = (query or "").strip()
        if sql.endswith(";"):
            sql = sql[:-1].strip()
        if not sql:
            raise ValueError("empty SQL query")
        if ";" in sql or "--" in sql or "/*" in sql:
            raise ValueError("only a single uncommented SELECT/WITH statement is allowed")
        head = sql.split(None, 1)[0].upper()
        if head not in {"SELECT", "WITH"}:
            raise ValueError("only SELECT or WITH queries are permitted")
        if _SQL_FORBIDDEN_RE.search(sql):
            raise ValueError("mutating or administrative SQL keywords are forbidden")

        max_rows = max(1, min(60, int(limit)))
        deadline = time.monotonic() + max(0.5, float(timeout_seconds))

        def _check_timeout() -> int:
            return 1 if time.monotonic() > deadline else 0

        self.conn.execute("PRAGMA query_only = ON;")
        self.conn.set_progress_handler(_check_timeout, 10000)
        try:
            cursor = self.conn.execute(sql)
            cols = [desc[0] for desc in (cursor.description or ())]
            fetched = cursor.fetchmany(max_rows + 1)
            truncated = len(fetched) > max_rows
            rows = [tuple(r) for r in fetched[:max_rows]]
            return cols, rows, truncated
        finally:
            self.conn.set_progress_handler(None, 0)
            self.conn.execute("PRAGMA query_only = OFF;")

    def run_sigma_sql(
        self,
        sql_query: str,
        *,
        limit: int = 300,
        timeout_seconds: float = 8.0,
    ) -> list[tuple[str, str, str, str]]:
        stripped = sql_query.strip().rstrip(";")
        if not stripped.upper().startswith("SELECT * FROM EVENTS WHERE "):
            raise ValueError(f"unsupported sigma SQL shape: {stripped[:80]}")
        where_clause = stripped[len("SELECT * FROM events WHERE ") :]
        projected = (
            f"SELECT physical_id, host, pid, command_line FROM events "
            f"WHERE {where_clause} LIMIT {max(1, int(limit))}"
        )
        deadline = time.monotonic() + max(0.5, float(timeout_seconds))

        def _check_timeout() -> int:
            return 1 if time.monotonic() > deadline else 0

        self.conn.execute("PRAGMA query_only = ON;")
        self.conn.set_progress_handler(_check_timeout, 10000)
        try:
            rows = self.conn.execute(projected).fetchall()
            return [(str(r[0]), str(r[1]), str(r[2]), str(r[3])) for r in rows]
        finally:
            self.conn.set_progress_handler(None, 0)
            self.conn.execute("PRAGMA query_only = OFF;")

    def search_events(
        self,
        query: str,
        *,
        host: str = "",
        source_type: str = "",
        limit: int = 30,
    ) -> list[NormalizedEvent]:
        if not query or not query.strip():
            return []
        like = f"%{query.strip().lower()}%"
        clauses = [
            "(LOWER(command_line) LIKE ? OR LOWER(image_path) LIKE ? OR LOWER(target_path) LIKE ? "
            "OR LOWER(domain) LIKE ? OR LOWER(url) LIKE ? OR LOWER(summary) LIKE ? OR LOWER(user) LIKE ?)"
        ]
        params: list[Any] = [like, like, like, like, like, like, like]
        if host:
            clauses.append("host = ?")
            params.append(host.lower())
        if source_type:
            clauses.append("source_type = ?")
            params.append(source_type.lower())
        params.append(limit)
        rows = self.conn.execute(
            f"SELECT * FROM events WHERE {' AND '.join(clauses)} ORDER BY ts ASC LIMIT ?",
            params,
        ).fetchall()
        return [_row_to_event(r) for r in rows]


def _collect_host_ip(evt: NormalizedEvent, out: dict[str, set[str]]) -> None:
    if evt.source_type == "zeek_dhcp":
        hname = normalize_host(str(evt.extra.get("host_name") or evt.domain))
        if hname and _is_private_ipv4(evt.src_ip):
            out[hname].add(evt.src_ip)
        return
    if evt.event_type == "eCAR:FLOW:CONNECT" and evt.host:
        direction = str(evt.extra.get("direction") or "").upper()
        if direction == "INBOUND":
            if _is_private_ipv4(evt.dst_ip):
                out[evt.host].add(evt.dst_ip)
        elif _is_private_ipv4(evt.src_ip):
            out[evt.host].add(evt.src_ip)
        return
    if evt.event_type == "Sysmon:3" and str(evt.extra.get("Initiated", "")).lower() == "true":
        hname = normalize_host(str(evt.extra.get("SourceHostname") or evt.host))
        if hname and _is_private_ipv4(evt.src_ip):
            out[hname].add(evt.src_ip)
        return
    if evt.event_type == "WinSec:4624":
        ws = normalize_host(str(evt.extra.get("WorkstationName") or ""))
        if ws and ws not in {"-", "localhost"} and _is_private_ipv4(evt.src_ip):
            out[ws].add(evt.src_ip)
        if evt.host and _is_private_ipv4(evt.dst_ip):
            out[evt.host].add(evt.dst_ip)


def _collect_zeek_fuids(evt: NormalizedEvent, out: set[str]) -> None:
    if not evt.extra:
        return
    fuid = evt.extra.get("fuid")
    if isinstance(fuid, str) and fuid:
        out.add(fuid)
    chain = evt.extra.get("cert_chain_fuids")
    if isinstance(chain, list):
        for item in chain:
            if isinstance(item, str) and item:
                out.add(item)


def _is_generic_root_parent(parent_image: str) -> bool:
    if not parent_image:
        return False
    low = parent_image.replace("\\", "/").lower()
    name = low.rsplit("/", 1)[-1]
    return name in {
        "explorer.exe",
        "services.exe",
        "svchost.exe",
        "wininit.exe",
        "winlogon.exe",
        "systemd",
        "init",
        "cron",
        "sshd",
    }


def _row_to_event(row: sqlite3.Row) -> NormalizedEvent:
    extra_raw = row["extra_json"]
    try:
        extra = json.loads(extra_raw) if extra_raw and extra_raw != "{}" else {}
    except json.JSONDecodeError:
        extra = {}
    return NormalizedEvent(
        physical_id=row["physical_id"],
        filepath=row["filepath"],
        linenumber=row["linenumber"],
        source_type=row["source_type"],
        timestamp=row["ts"],
        host=row["host"],
        event_type=row["event_type"],
        action=row["action"],
        user=row["user"],
        pid=row["pid"],
        ppid=row["ppid"],
        image_path=row["image_path"],
        parent_image=row["parent_image"],
        command_line=row["command_line"],
        target_path=row["target_path"],
        src_ip=row["src_ip"],
        src_port=row["src_port"],
        dst_ip=row["dst_ip"],
        dst_port=row["dst_port"],
        domain=row["domain"],
        url=row["url"],
        uid=row["uid"],
        summary=row["summary"],
        extra=extra,
    )
