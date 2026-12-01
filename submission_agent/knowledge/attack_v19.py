from __future__ import annotations

import re
from dataclasses import dataclass

from submission_agent.schema import NormalizedEvent


@dataclass(frozen=True, slots=True)
class AttackV19Hint:
    pattern: re.Pattern[str]
    note: str


_ATTACK_V19_HINTS: tuple[AttackV19Hint, ...] = (
    AttackV19Hint(
        pattern=re.compile(
            r"(?:wevtutil\s+(?:cl|clear-log)|set-mppreference.*disable|auditpol\s+/clear|"
            r"disableantispyware|disablerealtimemonitoring|amsienable|enablefirewall|"
            r"systemctl\s+(?:stop|disable).*(?:auditd|rsyslog|ufw|firewalld)|iptables\s+-f|setenforce\s+0)",
            re.IGNORECASE,
        ),
        note="Active disabling/tampering of AV, EDR, firewall, or audit logging maps to TA0112 (Defense Impairment), NOT TA0005.",
    ),
    AttackV19Hint(
        pattern=re.compile(r"(?:/lina\b|\bshow\s+configuration\b)", re.IGNORECASE),
        note="Network-security appliance daemon/config manipulation (e.g., firewall binary 'lina' or security config inspection/alteration) maps to TA0112 (Defense Impairment); repeated implant/modification of the security binary also maps to TA0003 (Persistence) and TA0006 (Credential Access) when harvesting device secrets/memory.",
    ),
    AttackV19Hint(
        pattern=re.compile(r"(?:crash_dump|core_dump|history\s+-c|unset\s+histfile|\.bash_history)", re.IGNORECASE),
        note="Manipulating crash/core dumps, clearing shell history, or concealing forensic artifacts without disabling active controls maps to TA0005 (Stealth).",
    ),
    AttackV19Hint(
        pattern=re.compile(r"(?:\.dll\b.*(?:sysmon:7|module:load|copy\s)|version\.dll|windowscodecs\.dll)", re.IGNORECASE),
        note="DLL search-order hijacking / sideloading (dropping or loading a non-standard DLL) maps to TA0005 (Stealth) and TA0002 (Execution); do NOT emit TA0003 unless explicit persistence installation is also present.",
    ),
    AttackV19Hint(
        pattern=re.compile(r"(?:lsass\.exe|ticketencryptiontype=0x17|preauthtype=0|mimikatz|sekurlsa|ntds\.dit|/etc/shadow|uselogoncredential)", re.IGNORECASE),
        note="LSASS memory access, Kerberoasting/AS-REP Roasting, SAM/NTDS/shadow extraction, or WDigest downgrade maps to TA0006 (Credential Access).",
    ),
    AttackV19Hint(
        pattern=re.compile(r"(?:currentversion\\run|image file execution options|schtasks.*create|/etc/cron|authorized_keys|winsec:(?:4697|4698|7045)|ld\.so\.preload)", re.IGNORECASE),
        note="Run keys, IFEO hijack, scheduled tasks/cron, service registration, or SSH authorized_keys modification maps to TA0003 (Persistence).",
    ),
    AttackV19Hint(
        pattern=re.compile(r"(?:sysmon:8|createremotethread|chmod\s+(?:u\+s|\+s|4[0-7]{3})|\bsudo\b.*(?:/bin/sh|/bin/bash))", re.IGNORECASE),
        note="Cross-process thread injection, SUID escalation, or privileged sudo shell maps to TA0004 (Privilege Escalation) (and TA0005 for process injection stealth).",
    ),
    AttackV19Hint(
        pattern=re.compile(r"(?:psexec|wmiexec|winrs|invoke-command\s+-computername|winsec:4648|\\\\[^\\]+\\(?:admin\$|c\$))", re.IGNORECASE),
        note="Remote execution tools, administrative shares, or explicit-credential remote connections map to TA0008 (Lateral Movement).",
    ),
    AttackV19Hint(
        pattern=re.compile(r"(?:webshell|shell\.php|cmd\.jsp|\?cmd=|\$\{jndi:|\.\./\.\./|union\s+select)", re.IGNORECASE),
        note="Exploiting a web application maps to TA0001 (Initial Access); interacting with an installed webshell also maps to TA0003 (Persistence) and TA0002 (Execution).",
    ),
    AttackV19Hint(
        pattern=re.compile(r"(?:zeek:x509|zeek:ssl|zeek:conn|flow:connect|chisel|frpc|socat|ssh\s+-[rd])", re.IGNORECASE),
        note="Direct-IP external flows, self-signed IP TLS certificates, reverse tunnels, or C2 channels map to TA0011 (Command and Control).",
    ),
    AttackV19Hint(
        pattern=re.compile(r"(?:vssadmin.*delete\s+shadows|wbadmin.*delete|bcdedit.*recoveryenabled\s+no)", re.IGNORECASE),
        note="Deleting shadow copies or disabling system recovery maps to TA0040 (Impact).",
    ),
)


def retrieve_attack_v19_hints(events: list[NormalizedEvent], *, limit: int = 6) -> list[str]:
    if not events:
        return []
    corpus = "\n".join(evt.searchable_text() for evt in events)
    matched: list[str] = []
    for hint in _ATTACK_V19_HINTS:
        if hint.pattern.search(corpus):
            matched.append(hint.note)
            if len(matched) >= limit:
                break
    return matched
