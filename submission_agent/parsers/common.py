from __future__ import annotations

import html
import re
from datetime import UTC, datetime
from pathlib import Path

_ISO_FRAC_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$")
_CLF_TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"
_RFC3164_TIME_FMT = "%Y %b %d %H:%M:%S"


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


def _short_host_name(value: str) -> str:
    cand = (value or "").strip().lower()
    if "." in cand and not cand.replace(".", "").isdigit():
        cand = cand.split(".", 1)[0]
    return cand


def extract_dir_host(filepath: str) -> str:
    if not filepath:
        return ""
    parts = [p for p in Path(filepath.replace("\\", "/")).parts if p not in {"", "."}]
    if not parts:
        return ""
    if parts[0].lower() == "data":
        parts = parts[1:]
    if len(parts) < 2:
        return ""
    return _short_host_name(parts[0])


_GENERIC_NON_HOST_DIRS = frozenset({"logs", "log", "data", "events", "zeek", "collect", "raw"})


def normalize_host(raw_host: str | None, fallback_filepath: str = "") -> str:
    dir_host = extract_dir_host(fallback_filepath)
    if dir_host:
        if dir_host in _GENERIC_NON_HOST_DIRS:
            rec_host = _short_host_name(raw_host or "")
            if rec_host and rec_host not in {"localhost", "-", "unknown"}:
                return rec_host
        return dir_host
    return _short_host_name(raw_host or "")


def extract_host_alias(raw_host: str | None, canonical_host: str) -> str:
    alias = _short_host_name(raw_host or "")
    if not alias or alias == canonical_host or alias in {"localhost", "-", "unknown"}:
        return ""
    return alias


def parse_iso_timestamp(value: str | None) -> float | None:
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
