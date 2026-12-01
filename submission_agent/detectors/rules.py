"""Declarative, general-purpose ATT&CK behavioral rule detector.

Rules here target universal, high-signal adversary tradecraft across Windows,
Linux, and network logs—never hardcoded scenario names, hostnames, or usernames.
Team members can add new rules directly to ``DEFAULT_RULES`` or build dedicated
rule packs as separate detectors.
"""

from __future__ import annotations

import base64
import re
from collections import defaultdict
from dataclasses import dataclass

from submission_agent.detectors.base import BaseDetector, DetectionContext, DetectorRegistry
from submission_agent.detectors.filters import BenignFilter
from submission_agent.schema import CandidateHit, NormalizedEvent

_QUOTED_ARG_RE = re.compile(r"'[^']*'|\"[^\"]*\"")
_NUMBER_RE = re.compile(r"\b(?:0x[0-9a-f]+|\d+)\b", re.IGNORECASE)
_SPACE_RE = re.compile(r"\s+")


def _normalize_cmd_template(cmd: str) -> str:
    low = cmd.strip().lower()
    if not low:
        return ""
    norm = _QUOTED_ARG_RE.sub("<str>", low)
    norm = _NUMBER_RE.sub("<num>", norm)
    return _SPACE_RE.sub(" ", norm)[:180]

_PS_ENCODED_RE = re.compile(
    r"powershell(?:\.exe)?\b.*?-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]{16,})",
    re.IGNORECASE,
)
_PS_SUSPICIOUS_DECODED_RE = re.compile(
    r"(?:downloadstring|downloadfile|invoke-expression|\biex\b|invoke-webrequest|\biwr\b|"
    r"net\.webclient|frombase64string|start-bitstransfer|amsi|mimikatz|sekurlsa|"
    r"tcpclient|system\.net\.sockets|virtualalloc|reflection\.assembly|https?://|"
    r"schtasks|certutil|rundll32|regsvr32|mshta|add-mppreference|set-mppreference|"
    r"new-object\s+net\.|hidden|bypass|whoami|nltest|dsquery|lsass)",
    re.IGNORECASE,
)


def _decode_ps_base64(b64_token: str) -> str:
    padded = b64_token.strip()
    rem = len(padded) % 4
    if rem:
        padded += "=" * (4 - rem)
    try:
        raw = base64.b64decode(padded, validate=False)
    except Exception:
        return ""
    for enc in ("utf-16-le", "utf-8"):
        try:
            text = raw.decode(enc)
            if text and sum(c.isprintable() or c.isspace() for c in text) / len(text) > 0.8:
                return text
        except UnicodeDecodeError:
            continue
    return ""


@dataclass(frozen=True, slots=True)
class DetectionRule:
    rule_id: str
    description: str
    score: float
    tactics: tuple[str, ...]
    patterns: tuple[re.Pattern[str], ...]
    match_all: bool = False
    exclude_patterns: tuple[re.Pattern[str], ...] = ()
    sources: tuple[str, ...] = ()  # empty => all sources
    fields: tuple[str, ...] = ("command_line", "summary")
    tags: tuple[str, ...] = ()


def _rx(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, re.IGNORECASE) for p in patterns)


DEFAULT_RULES: tuple[DetectionRule, ...] = (
    # --- TA0002 Execution & TA0005 Defense Evasion (In-memory PowerShell download cradle) ---
    DetectionRule(
        rule_id="EXEC_PS_CRADLE",
        description="PowerShell in-memory download cradle or Base64 execution",
        score=0.90,
        tactics=("TA0002", "TA0005"),
        patterns=_rx(
            r"powershell(?:\.exe)?\b.*(?:frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b\s*\()",
        ),
        tags=("windows", "powershell"),
    ),
    DetectionRule(
        rule_id="EXEC_PS_BYPASS_HIDDEN",
        description="PowerShell hidden window with execution policy bypass",
        score=0.62,
        tactics=("TA0002", "TA0005"),
        patterns=_rx(
            r"powershell(?:\.exe)?\b",
            r"(?:-w(?:indowstyle)?\s+hidden|-nop(?:rofile)?).*(?:-ep\s+bypass|-exec(?:utionpolicy)?\s+bypass)|(?:-ep\s+bypass|-exec(?:utionpolicy)?\s+bypass).*(?:-w(?:indowstyle)?\s+hidden|-nop(?:rofile)?)",
        ),
        match_all=True,
        tags=("windows", "powershell"),
    ),
    DetectionRule(
        rule_id="EVASION_DLL_COPY_TO_WINDOWS_DIR",
        description="Command copying or placing DLL/binary into Windows or service directory",
        score=0.88,
        tactics=("TA0005", "TA0002"),
        patterns=_rx(
            r"\b(?:copy|xcopy|robocopy|move)\b.*\.dll\b.*\\windows\\",
        ),
        tags=("windows", "dll_hijack"),
    ),
    # --- LOLBins Execution & Proxy Execution ---
    DetectionRule(
        rule_id="EVASION_LOLBIN_DOWNLOAD_OR_PROXY",
        description="Suspicious LOLBin download or proxy execution (certutil/mshta/bitsadmin/regsvr32)",
        score=0.88,
        tactics=("TA0002", "TA0005", "TA0011"),
        patterns=_rx(
            r"\bcertutil(?:\.exe)?\b.*(?:-urlcache|-decode|-decodehex|-split)",
            r"\bmshta(?:\.exe)?\b.*(?:https?://|javascript:|vbscript:|\.hta\b)",
            r"\bbitsadmin(?:\.exe)?\b.*(?:/transfer|/addfile)",
            r"\bregsvr32(?:\.exe)?\b.*(?:/i:https?://|scrobj\.dll)",
            r"\brundll32(?:\.exe)?\b.*(?:javascript:|comsvcs\.dll|url\.dll|advpack\.dll|\\temp\\|\\public\\)",
            r"\bwmic(?:\.exe)?\b.*process\s+call\s+create",
        ),
        tags=("windows", "lolbin"),
    ),
    # --- TA0006 Credential Access ---
    DetectionRule(
        rule_id="CRED_DUMP_TOOLS_AND_LSASS",
        description="Credential dumping tooling, LSASS memory dump, or SAM/NTDS extraction",
        score=0.95,
        tactics=("TA0006",),
        patterns=_rx(
            r"\bmimikatz\b|\bsekurlsa\b|\bkerberos::|\brubeus\b|\bsecretsdump\b",
            r"comsvcs\.dll.*minidump|procdump.*lsass",
            r"\breg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)\b",
            r"\bntdsutil\b.*(?:ifm|activate\s+instance\s+ntds)",
            r"\bvssadmin(?:\.exe)?\s+create\s+shadow\b",
            r"\b/etc/shadow\b.*(?:cat|grep|awk|cp|scp|curl|nc|base64)|(?:cat|grep|cp|scp)\b.*\b/etc/shadow\b",
        ),
        tags=("credential_access",),
    ),
    DetectionRule(
        rule_id="IMPAIR_DEFENSES_OR_AUDIT_LOGS",
        description="Security log clearing, Defender/AMSI disabling, or audit policy removal",
        score=0.92,
        tactics=("TA0112",),
        patterns=_rx(
            r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b",
            r"set-mppreference\b.*-disable(?:realtimemonitoring|behaviormonitoring|ioavprotection)",
            r"\bauditpol(?:\.exe)?\s+/clear\b",
        ),
        tags=("defense_impairment",),
    ),
    DetectionRule(
        rule_id="STEALTH_HISTORY_OR_LOG_WIPE",
        description="Shell history clearing or local log artifact deletion",
        score=0.88,
        tactics=("TA0005",),
        patterns=_rx(
            r"\b(?:shred|rm\s+-rf?)\b.*(?:\.bash_history|/var/log/(?:auth|secure|syslog|messages))",
            r"\bhistory\s+-c\b|unset\s+histfile",
        ),
        tags=("stealth",),
    ),
    # --- TA0003 Persistence ---
    DetectionRule(
        rule_id="PERSIST_SCHED_REG_SERVICE",
        description="Suspicious scheduled task, registry run key, service, or SSH key persistence",
        score=0.78,
        tactics=("TA0003",),
        patterns=_rx(
            r"\bschtasks(?:\.exe)?\s+/create\b.*(?:/tr\s+.*(?:powershell|cmd|wscript|cscript|mshta|rundll32|\\temp\\|\\public\\|%appdata%))",
            r"\breg(?:\.exe)?\s+add\b.*\\currentversion\\run(?:once)?\b",
            r"\bsc(?:\.exe)?\s+(?:create|config)\b.*binpath=",
            r">>\s*~?/?(?:\.ssh/authorized_keys|/root/\.ssh/authorized_keys)",
        ),
        tags=("persistence",),
    ),
    # --- TA0008 Lateral Movement ---
    DetectionRule(
        rule_id="LATERAL_REMOTE_EXEC",
        description="Remote execution or administrative share staging (PsExec/WinRM/WMI/Impacket)",
        score=0.84,
        tactics=("TA0008", "TA0002"),
        patterns=_rx(
            r"\b(?:psexec|paexec|wmiexec|smbexec|atexec|evil-winrm)(?:\.exe|\.py)?\b",
            r"\bnet(?:\.exe)?\s+use\s+\\\\[^\\\s]+\\(?:admin\$|c\$|ipc\$)\b",
            r"\bwinrs(?:\.exe)?\s+-r:",
            r"\benter-pssession\b|\binvoke-command\s+-computername\b",
        ),
        exclude_patterns=_rx(
            r"-scriptblock\s*\{\s*(?:get-(?:service|process|eventlog|winevent|computerinfo|hotfix|item|childitem|volume|disk|netadapter|netipaddress|wmiobject|ciminstance|counter|date)|test-(?:connection|netconnection))\b[^;|`]*\}",
        ),
        tags=("lateral_movement",),
    ),
    # --- TA0011 Command & Control / Reverse Shell ---
    DetectionRule(
        rule_id="C2_REVERSE_SHELL_OR_BEACON",
        description="Interactive reverse shell or explicit C2 staging command",
        score=0.92,
        tactics=("TA0011", "TA0002"),
        patterns=_rx(
            r"/dev/tcp/\d{1,3}(?:\.\d{1,3}){3}/\d+",
            r"\b(?:nc|ncat|netcat)\b.*(?:\s-e\s|\s-c\s|/bin/(?:ba)?sh)",
            r"\bpython[23]?\s+-c\b.*(?:socket\.socket|pty\.spawn|subprocess)",
            r"\b(?:curl|wget)\b.*\|\s*(?:ba)?sh\b",
        ),
        tags=("c2", "linux"),
    ),
    # --- TA0007 Discovery (high-signal AD / network enumeration tools) ---
    DetectionRule(
        rule_id="DISCOVERY_AD_RECON_TOOLS",
        description="Active Directory or high-signal internal reconnaissance commands",
        score=0.76,
        tactics=("TA0007",),
        patterns=_rx(
            r"\b(?:sharphound|bloodhound|adfind|seatbelt|winpeas|linpeas)\b",
            r"\bnltest(?:\.exe)?\s+/(?:dclist|domain_trusts)\b",
            r"\bnet(?:\.exe)?\s+group\s+[\"']?(?:domain admins|enterprise admins)[\"']?\s+/domain\b",
            r"\bdsquery\s+(?:user|group|computer|subnet)\b",
        ),
        tags=("discovery",),
    ),
)


@DetectorRegistry.register("rules")
class RuleBasedDetector(BaseDetector):
    """Evaluates declarative behavioral rules with scenario-wide template frequency suppression."""

    def __init__(
        self,
        config: dict | None = None,
        rules: tuple[DetectionRule, ...] = DEFAULT_RULES,
    ) -> None:
        super().__init__(config=config)
        self.rules = rules
        self.benign_filter = BenignFilter()
        self._template_pids: dict[tuple[str, str], set[str]] = defaultdict(set)
        self._pending_hits: list[tuple[str, str, CandidateHit]] = []

    def reset(self) -> None:
        self._template_pids.clear()
        self._pending_hits.clear()

    def process_event(
        self,
        event: NormalizedEvent,
        context: DetectionContext,
    ) -> list[CandidateHit]:
        if self.benign_filter.is_obviously_benign(event):
            return []

        cmd_tpl = _normalize_cmd_template(event.command_line)
        if cmd_tpl and event.host:
            pid_marker = event.pid or event.physical_id
            self._template_pids[(event.host, cmd_tpl)].add(pid_marker)

        hits: list[CandidateHit] = []

        cmd_text = event.command_line or event.summary
        if cmd_text and "powershell" in cmd_text.lower():
            m = _PS_ENCODED_RE.search(cmd_text)
            if m:
                decoded = _decode_ps_base64(m.group(1))
                if decoded and _PS_SUSPICIOUS_DECODED_RE.search(decoded):
                    hits.append(
                        CandidateHit(
                            physical_id=event.physical_id,
                            detector=self.name,
                            rule_id="EXEC_PS_ENCODED_MALICIOUS",
                            score=0.92,
                            tactics=("TA0002", "TA0005"),
                            reason=f"Decoded suspicious PowerShell EncodedCommand: {decoded[:100]}",
                            tags=("windows", "powershell", "decoded_b64"),
                        )
                    )

        field_cache: dict[str, str] = {}

        for rule in self.rules:
            if rule.sources and event.source_type not in rule.sources:
                continue

            haystack_parts: list[str] = []
            for fname in rule.fields:
                if fname not in field_cache:
                    field_cache[fname] = str(getattr(event, fname, "") or "")
                if field_cache[fname]:
                    haystack_parts.append(field_cache[fname])
            if not haystack_parts:
                continue
            haystack = " ".join(haystack_parts)

            if rule.exclude_patterns and any(p.search(haystack) for p in rule.exclude_patterns):
                continue

            if rule.match_all:
                matched = all(p.search(haystack) for p in rule.patterns)
            else:
                matched = any(p.search(haystack) for p in rule.patterns)

            if matched:
                hits.append(
                    CandidateHit(
                        physical_id=event.physical_id,
                        detector=self.name,
                        rule_id=rule.rule_id,
                        score=rule.score,
                        tactics=rule.tactics,
                        reason=rule.description,
                        tags=rule.tags,
                    )
                )

        for hit in hits:
            self._pending_hits.append((event.host, cmd_tpl, hit))
        return []

    def finalize(self, context: DetectionContext) -> list[CandidateHit]:
        max_routine = int(self.config.get("max_routine_cmd_repeats", 5))
        kept: list[CandidateHit] = []
        for host, cmd_tpl, hit in self._pending_hits:
            if cmd_tpl and host:
                repeat_pids = len(self._template_pids.get((host, cmd_tpl), ()))
                if repeat_pids >= max_routine:
                    continue
            kept.append(hit)
        return kept
