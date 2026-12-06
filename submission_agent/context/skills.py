from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class DFIRSkill:
    skill_id: str
    title: str
    guidance: str


SKILLS_LIBRARY: dict[str, DFIRSkill] = {
    "win_ad_cred": DFIRSkill(
        skill_id="win_ad_cred",
        title="Windows AD & Credential Theft",
        guidance=(
            "- Check LSASS access (Sysmon:10/eCAR PROCESS:OPEN with read/VM_READ masks), DCSync (WinSec:4662 replication GUIDs or Zeek drsuapi), Kerberoast (4769 RC4 0x17 on non-infra SPN), and AS-REP Roasting (4768 PreAuthType=0).\n"
            "- Trace lateral movement via WinSec:4624/4648/5145, Zeek smb_files/dce_rpc, and WinRM/WMI/SMB sessions; slow multi-hop attacks can span hours across hosts via the same stolen credential or LogonId."
        ),
    ),
    "win_lolbin_ps": DFIRSkill(
        skill_id="win_lolbin_ps",
        title="Windows LOLBin, PowerShell & Persistence",
        guidance=(
            "- Watch native living-off-the-land chains even without -enc: forfiles/mshta/rundll32/regsvr32/makecab/xcopy/wmic/msiexec/PowerShell Operational 4104 script blocks, unsigned/user-path DLL sideloading, and OriginalFileName masquerading.\n"
            "- Verify persistence anchors across 4698 scheduled tasks, 7045/4697 services, Sysmon 12/13/14 Run/IFEO keys, and Sysmon 19-21 / WMI-Activity 5861 permanent subscriptions."
        ),
    ),
    "linux_persist_ssh": DFIRSkill(
        skill_id="linux_persist_ssh",
        title="Linux SSH Lateral, LOTL & Persistence",
        guidance=(
            "- Correlate sshd Accepted logins, sudo/su privilege elevation, bash_history, and auditd SYSCALL/EXECVE/PROCTITLE chains; native find/awk/tar/python/curl chains often have zero static rule hits.\n"
            "- Check Linux persistence (/etc/cron*, /var/spool/cron, /etc/systemd/system/*.service, ~/.ssh/authorized_keys, ~/.bashrc) and defense impairment (stopping auditd/rsyslog/ufw/firewalld, clearing logs/history)."
        ),
    ),
    "web_exploit_exfil": DFIRSkill(
        skill_id="web_exploit_exfil",
        title="Web Exploit, Bare-IP C2 & Exfiltration",
        guidance=(
            "- Connect inbound web exploit requests (Apache/Nginx/IIS/Zeek HTTP returning 200/302/500) to web-server spawned shells or webshell drops, ignoring noisy 404 scanner sweeps.\n"
            "- Distinguish true C2/exfiltration (bare-IP TLS with NO_SNI or self-signed IP cert, rare single-host external IPs/domains, outbound POST/upload of archived data) from common CA-signed vendor/CDN traffic."
        ),
    ),
    "linux_zeek_cross_source": DFIRSkill(
        skill_id="linux_zeek_cross_source",
        title="Linux Host & Zeek Network Cross-Source Correlation",
        guidance=(
            "- This scenario contains both Linux host telemetry and Zeek network logs: whenever a host compromise or attacker IP is identified, proactively check list_clusters(modality=\"zeek_conn\") or search_indicator for external reconnaissance scans, non-standard-port C2, or exfiltration flows involving the victim host IP or attacker external IP within the attack window.\n"
            "- Keep corroborated Zeek network reconnaissance, suspicious non-standard-port outbound C2, and exfiltration clusters alongside endpoint execution clusters so network-phase steps and TA0043/TA0011 are not dropped."
        ),
    ),
    "benign_ops_guard": DFIRSkill(
        skill_id="benign_ops_guard",
        title="Enterprise Benign Operations Guardrail",
        guidance=(
            "- Always verify cadence and baseline before calling attack: strictly periodic scheduled scripts (PERIODIC_BG), read-only AD/service healthchecks (dcdiag/repadmin/Get-Service/systemctl status), signed OS patching (TrustedInstaller/msiexec writing System32), IDE/git/build tools, and CA-signed vendor updaters are benign.\n"
            "- Never dump ambient DLL loads or routine bystander flows from a hijacked busy host process; separate core attack witness events from ambient background."
        ),
    ),
}


def select_skills_for_scenario(
    source_counts: Mapping[str, int],
    rule_ids: Sequence[str] = (),
    *,
    include_benign_guard: bool = True,
    max_skills: int = 3,
) -> list[DFIRSkill]:
    scores: dict[str, int] = {
        "win_ad_cred": 0,
        "win_lolbin_ps": 0,
        "linux_persist_ssh": 0,
        "linux_zeek_cross_source": 0,
        "web_exploit_exfil": 0,
    }
    has_win = sum(source_counts.get(k, 0) for k in ("sysmon", "win_security", "win_xml")) > 0
    has_lnx = sum(source_counts.get(k, 0) for k in ("syslog", "bash_history", "auditd")) > 0
    has_lnx_or_ecar = has_lnx or source_counts.get("ecar", 0) > 0
    has_web = sum(source_counts.get(k, 0) for k in ("web_access", "web_error", "zeek_http")) > 0
    has_zeek_conn = source_counts.get("zeek_conn", 0) > 0
    has_net = sum(v for k, v in source_counts.items() if k.startswith("zeek_")) > 0

    if has_win:
        scores["win_lolbin_ps"] += 2
        scores["win_ad_cred"] += 1
    if has_lnx:
        scores["linux_persist_ssh"] += 2
    if has_lnx_or_ecar and has_zeek_conn:
        scores["linux_zeek_cross_source"] += 3
    if has_web or has_net:
        scores["web_exploit_exfil"] += 1
    if has_web:
        scores["web_exploit_exfil"] += 1

    for rid in rule_ids:
        r = rid.upper()
        if any(k in r for k in ("LSASS", "KERBEROAST", "ASREP", "DCSYNC", "SMB", "WINRM", "PTH", "4662", "4728")):
            scores["win_ad_cred"] += 3
        if any(k in r for k in ("PS_", "PS4104", "LOLBIN", "DLL", "SCHTASK", "SERVICE", "REGISTRY", "WMI", "OFFICE", "MASQ")):
            scores["win_lolbin_ps"] += 3
        if any(k in r for k in ("SSH", "SHADOW", "LINUX", "AUDIT", "IMPAIR", "CRON", "SYSTEMD", "SUDO")):
            scores["linux_persist_ssh"] += 3
        if any(k in r for k in ("WEB", "EXFIL", "C2_", "SMTP", "DNS_TUNNEL")):
            scores["web_exploit_exfil"] += 3

    selected: list[DFIRSkill] = []
    budget = max(1, int(max_skills))
    non_guard_limit = budget - 1 if include_benign_guard and budget >= 2 else budget

    ranked = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
    for sid, sc in ranked:
        if len(selected) >= non_guard_limit:
            break
        if sc > 0:
            selected.append(SKILLS_LIBRARY[sid])

    if include_benign_guard and len(selected) < budget:
        selected.append(SKILLS_LIBRARY["benign_ops_guard"])
    return selected


def render_skills_block(skills: Sequence[DFIRSkill]) -> str:
    if not skills:
        return ""
    parts = ["Active DFIR Playbook Skills (relevant to this scenario's telemetry):"]
    for sk in skills:
        parts.append(f"[{sk.title}]\n{sk.guidance}")
    return "\n".join(parts)
