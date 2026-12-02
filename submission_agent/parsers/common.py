"""Common normalization helpers for timestamps, hostnames, and filepaths."""

from __future__ import annotations

import html
import math
import re
from datetime import UTC, datetime
from pathlib import Path

_ISO_FRAC_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$")
_CLF_TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"
_RFC3164_TIME_FMT = "%Y %b %d %H:%M:%S"


def classify_filepath(filepath: str | Path) -> str:
    """Choose the logical record format used for both indexing and normalization."""
    path = Path(filepath)
    name = path.name.lower()
    if name.endswith(".bash_history"):
        return "bash_history"
    if name.endswith(".xml"):
        return "windows_xml"
    if path.suffix.lower() in {".json", ".jsonl", ".ndjson"}:
        return "json"
    if name == "audit.log" or name.startswith("audit.log."):
        return "auditd"
    if any(token in name for token in ("web_access", "access.log", "access_log", "squid", "proxy")):
        return "web_access"
    if name in {"secure", "messages", "syslog"} or "syslog" in name or name.endswith(".log"):
        return "syslog"
    return "text"


def parse_event_timestamp(value: object, *, detect_milliseconds: bool = False) -> float | None:
    """Return finite epoch seconds from numeric, numeric-string, or ISO timestamps."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return None
    try:
        seconds = float(value)
    except ValueError:
        return parse_iso_timestamp(value) if isinstance(value, str) else None
    except OverflowError:
        return None
    if not math.isfinite(seconds):
        return None
    if detect_milliseconds and abs(seconds) > 1e11:
        return seconds / 1000.0
    return seconds


def normalize_ip(value: str | None) -> str:
    text = clean_str(value)
    if not text:
        return ""
    if text.lower().startswith("::ffff:"):
        return text[7:]
    return text


def parse_rfc3164_timestamp(value: str | None, *, default_year: int = 2024) -> float | None:
    if not value:
        return None
    normalized = " ".join(value.strip().split())
    try:
        dt = datetime.strptime(f"{default_year} {normalized}", _RFC3164_TIME_FMT).replace(tzinfo=UTC)
        return dt.timestamp()
    except ValueError:
        return None


def normalize_host(raw_host: str | None, fallback_filepath: str = "") -> str:
    """Normalize host name to lowercase short host (stripping domain suffix)."""
    candidate = (raw_host or "").strip()
    if not candidate and fallback_filepath:
        parts = Path(fallback_filepath).parts
        if len(parts) >= 2 and parts[0] == "data":
            candidate = parts[1]
        elif parts:
            candidate = parts[0]
    candidate = candidate.strip().lower()
    if "." in candidate and not candidate.replace(".", "").isdigit():
        candidate = candidate.split(".", 1)[0]
    return candidate


def parse_iso_timestamp(value: str | None) -> float | None:
    """Parse ISO-8601/RFC3339 timestamps including 7-digit Windows FILETIME fractions."""
    if not value:
        return None
    text = value.strip()
    match = _ISO_FRAC_RE.match(text)
    if not match:
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt.timestamp()
        except ValueError:
            return None
    base, frac, tz = match.groups()
    base = base.replace(" ", "T")
    if frac:
        # Python accepts up to 6 microsecond digits
        frac = frac[:6].ljust(6, "0")
        base = f"{base}.{frac}"
    if not tz or tz == "Z":
        iso = f"{base}+00:00"
    elif len(tz) == 5 and ":" not in tz:
        iso = f"{base}{tz[:3]}:{tz[3:]}"
    else:
        iso = f"{base}{tz}"
    try:
        return datetime.fromisoformat(iso).timestamp()
    except ValueError:
        return None


def parse_clf_timestamp(value: str | None) -> float | None:
    """Parse Apache/Nginx Common Log Format timestamp like ``29/Dec/2023:15:12:53 +0000``."""
    if not value:
        return None
    try:
        return datetime.strptime(value.strip(), _CLF_TIME_FMT).timestamp()
    except ValueError:
        return None


def unescape_xml_text(value: str) -> str:
    if "&" in value:
        return html.unescape(value)
    return value


def clean_str(value: object) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if text in {"-", "N/A", "null", "None"}:
        return ""
    return text
