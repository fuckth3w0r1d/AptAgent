"""Benign enterprise background noise suppression filters."""

from __future__ import annotations

import re

from submission_agent.schema import NormalizedEvent

_BENIGN_CMD_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bdebian-sa1\b", re.IGNORECASE),
    re.compile(r"\b/usr/lib/sysstat/", re.IGNORECASE),
    re.compile(r"\bapt-get\s+(?:update|check)\b", re.IGNORECASE),
    re.compile(r"\bjournalctl\b.*--no-pager", re.IGNORECASE),
)


class BenignFilter:
    """Filters obviously routine administrative/system telemetry noise.

    Extend this class (or load external YAML/JSON allowlists) carefully:
    never suppress events just by hostname/username alone, since attackers
    frequently hijack legitimate accounts and hosts.
    """

    def __init__(self, extra_patterns: list[str] | None = None) -> None:
        compiled = list(_BENIGN_CMD_PATTERNS)
        for pat in extra_patterns or []:
            compiled.append(re.compile(pat, re.IGNORECASE))
        self._cmd_patterns = tuple(compiled)

    def is_obviously_benign(self, event: NormalizedEvent) -> bool:
        cmd = event.command_line
        return bool(cmd and any(pat.search(cmd) for pat in self._cmd_patterns))
