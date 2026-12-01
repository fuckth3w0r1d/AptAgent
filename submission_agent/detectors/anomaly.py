"""Scenario-wide statistical rarity and behavioral anomaly detector."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from submission_agent.detectors.base import BaseDetector, DetectionContext, DetectorRegistry
from submission_agent.detectors.filters import BenignFilter
from submission_agent.schema import CandidateHit, NormalizedEvent

_NORM_USER_SEG_RE = re.compile(r"(\\users\\)[^\\]+(\\)", re.IGNORECASE)
_USER_EXEC_PATH_RE = re.compile(
    r"(?:\\users\\[^\\]+\\(?:downloads|desktop|documents|appdata\\local\\temp|appdata\\roaming)\\"
    r"|\\programdata\\|\\windows\\temp\\|/tmp/|/dev/shm/|/var/tmp/)",
    re.IGNORECASE,
)
_WINDOWS_SYS_DIR_RE = re.compile(r"^[a-z]:\\windows\\", re.IGNORECASE)
_WINDOWS_STANDARD_DLL_RE = re.compile(
    r"^[a-z]:\\windows\\(?:system32|syswow64|winsxs|assembly|microsoft\.net)\\",
    re.IGNORECASE,
)
_CUSTOM_BIN_PATH_RE = re.compile(r"^/(?:usr/local/bin|opt|tmp|var/tmp|dev/shm)/", re.IGNORECASE)
_CN_IP_RE = re.compile(r"\bCN=([0-9a-fA-F:.]+)\b")

_SUSPICIOUS_SCRIPT_CHILDREN = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "sh",
    "bash",
    "dash",
    "python",
    "python3",
    "perl",
    "curl",
    "wget",
}

_SENSITIVE_PARENTS = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "acrobat.exe",
    "acrord32.exe",
    "w3wp.exe",
    "httpd",
    "nginx",
    "apache2",
    "tomcat",
    "java",
    "sqlservr.exe",
    "mysqld",
    "postgres",
}

_COMMON_BROWSERS_OR_UPDATERS = {
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "firefox",
    "iexplore.exe",
    "teams.exe",
    "onedrive.exe",
    "outlook.exe",
    "svchost.exe",
    "wuauclt.exe",
    "tiworker.exe",
    "apt",
    "apt-get",
    "dnf",
    "yum",
    "systemd-timesyncd",
    "ntpd",
    "chronyd",
}

_ROUTINE_UNIX_UTILS = {
    "ls",
    "cat",
    "grep",
    "egrep",
    "fgrep",
    "ps",
    "id",
    "uptime",
    "free",
    "df",
    "du",
    "top",
    "tail",
    "head",
    "awk",
    "sed",
    "wc",
    "date",
    "env",
    "pwd",
    "echo",
    "sleep",
    "true",
    "false",
    "test",
    "basename",
    "dirname",
    "hostname",
    "uname",
    "which",
    "journalctl",
    "systemctl",
}


def _basename_lower(path_str: str) -> str:
    if not path_str:
        return ""
    return Path(path_str.replace("\\", "/")).name.lower()


_INTERNAL_V4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)


def _is_external_unicast_ip(ip_str: str) -> bool:
    if not ip_str:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return not any(ip in net for net in _INTERNAL_V4_NETS)
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
    )


def _is_process_create(event: NormalizedEvent) -> bool:
    et = event.event_type.lower()
    return "process:create" in et or et in {"sysmon:1", "winsec:4688"}


def _is_module_load(event: NormalizedEvent) -> bool:
    et = event.event_type.lower()
    return "module:load" in et or et == "sysmon:7"


def _is_file_create(event: NormalizedEvent) -> bool:
    et = event.event_type.lower()
    return "file:create" in et or et == "sysmon:11"


@DetectorRegistry.register("anomaly")
class RarityAnomalyDetector(BaseDetector):
    """Two-pass statistical rarity + DNS/SNI-aware network & shell anomaly detector."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        super().__init__(config=config)
        self.benign_filter = BenignFilter()
        self._image_counts: Counter[tuple[str, str]] = Counter()
        self._image_hosts: dict[str, set[str]] = defaultdict(set)
        self._pair_counts: Counter[tuple[str, str, str]] = Counter()
        self._target_counts: Counter[tuple[str, str]] = Counter()
        self._target_hosts: dict[str, set[str]] = defaultdict(set)
        self._ext_ip_counts: Counter[str] = Counter()
        self._ext_ip_hosts: dict[str, set[str]] = defaultdict(set)
        self._ips_with_domain: set[str] = set()

        self._user_path_execs: list[tuple[str, str, str]] = []
        self._rare_module_loads: list[tuple[str, str, str, str]] = []
        self._sys_dll_drops: list[tuple[str, str, str]] = []
        self._sensitive_spawns: list[tuple[str, str, str, str]] = []
        self._rare_ext_flows: list[tuple[str, str, str, str]] = []
        self._self_signed_ip_certs: list[tuple[str, str]] = []
        self._shell_children: list[tuple[str, str, str, str]] = []

    def reset(self) -> None:
        self._image_counts.clear()
        self._image_hosts.clear()
        self._pair_counts.clear()
        self._target_counts.clear()
        self._target_hosts.clear()
        self._ext_ip_counts.clear()
        self._ext_ip_hosts.clear()
        self._ips_with_domain.clear()
        self._user_path_execs.clear()
        self._rare_module_loads.clear()
        self._sys_dll_drops.clear()
        self._sensitive_spawns.clear()
        self._rare_ext_flows.clear()
        self._self_signed_ip_certs.clear()
        self._shell_children.clear()

    def process_event(
        self,
        event: NormalizedEvent,
        context: DetectionContext,
    ) -> list[CandidateHit]:
        if self.benign_filter.is_obviously_benign(event):
            return []

        img_low = event.image_path.lower()
        pimg_low = event.parent_image.lower()
        target_low = event.target_path.lower()

        if event.source_type == "zeek_dns" and event.domain:
            answers = event.extra.get("answers")
            if isinstance(answers, list):
                for ans in answers:
                    if isinstance(ans, str) and ans:
                        self._ips_with_domain.add(ans.strip())

        if event.source_type in {"zeek_ssl", "zeek_http"} and event.domain and event.dst_ip:
            self._ips_with_domain.add(event.dst_ip)

        if event.source_type == "zeek_x509":
            subj = str(event.extra.get("certificate.subject", "") or event.target_path)
            issuer = str(event.extra.get("certificate.issuer", ""))
            if subj and subj == issuer:
                m = _CN_IP_RE.search(subj)
                if m and _is_external_unicast_ip(m.group(1)):
                    self._self_signed_ip_certs.append((event.physical_id, m.group(1)))

        if _is_process_create(event) and img_low:
            self._image_counts[(event.host, img_low)] += 1
            self._image_hosts[_NORM_USER_SEG_RE.sub(r"\1<user>\2", img_low)].add(event.host)

            if _USER_EXEC_PATH_RE.search(event.image_path):
                self._user_path_execs.append((event.physical_id, event.host, img_low))

            parent_base = _basename_lower(pimg_low)
            child_base = _basename_lower(img_low)
            if parent_base and child_base:
                self._pair_counts[(event.host, parent_base, child_base)] += 1
                if parent_base in _SENSITIVE_PARENTS and child_base in _SUSPICIOUS_SCRIPT_CHILDREN:
                    self._sensitive_spawns.append((event.physical_id, event.host, parent_base, child_base))

            if (
                parent_base in {"bash", "sh", "dash", "zsh"}
                and event.ppid
                and child_base not in _ROUTINE_UNIX_UTILS
            ):
                self._shell_children.append((event.physical_id, event.host, event.ppid, img_low))

        if _is_module_load(event) and target_low.endswith(".dll"):
            self._target_counts[(event.host, target_low)] += 1
            self._target_hosts[_NORM_USER_SEG_RE.sub(r"\1<user>\2", target_low)].add(event.host)
            if _USER_EXEC_PATH_RE.search(event.target_path) or (
                _WINDOWS_SYS_DIR_RE.search(event.target_path)
                and not _WINDOWS_STANDARD_DLL_RE.search(event.target_path)
            ):
                self._rare_module_loads.append((event.physical_id, event.host, img_low, target_low))

        if _is_file_create(event) and target_low.endswith((".dll", ".exe", ".sys")):
            self._target_counts[(event.host, target_low)] += 1
            self._target_hosts[_NORM_USER_SEG_RE.sub(r"\1<user>\2", target_low)].add(event.host)
            if _WINDOWS_SYS_DIR_RE.search(event.target_path) and not _WINDOWS_STANDARD_DLL_RE.search(
                event.target_path
            ):
                self._sys_dll_drops.append((event.physical_id, event.host, target_low))

        if event.dst_ip and _is_external_unicast_ip(event.dst_ip):
            self._ext_ip_counts[event.dst_ip] += 1
            if event.host and not event.source_type.startswith("zeek_"):
                self._ext_ip_hosts[event.dst_ip].add(event.host)
            if event.event_type == "eCAR:FLOW:CONNECT":
                proc_base = _basename_lower(img_low)
                if proc_base and proc_base not in _COMMON_BROWSERS_OR_UPDATERS:
                    self._rare_ext_flows.append((event.physical_id, event.host, proc_base, event.dst_ip))

        return []

    def finalize(self, context: DetectionContext) -> list[CandidateHit]:
        max_rare = int(self.config.get("max_rare_count", 4))
        max_hosts = int(self.config.get("max_artifact_hosts", 2))
        hits: list[CandidateHit] = []

        for pid, host, img in self._user_path_execs:
            freq = self._image_counts[(host, img)]
            host_card = len(self._image_hosts[_NORM_USER_SEG_RE.sub(r"\1<user>\2", img)])
            if freq <= max_rare and host_card <= max_hosts:
                hits.append(
                    CandidateHit(
                        physical_id=pid,
                        detector=self.name,
                        rule_id="ANOMALY_RARE_USER_PATH_EXEC",
                        score=0.86 if freq <= 2 else 0.76,
                        tactics=("TA0002",),
                        reason=f"Rare executable launched from user/staging path: {img} (count={freq}, hosts={host_card})",
                        tags=("anomaly", "execution", "rare_binary"),
                    )
                )

        for pid, host, img, dll in self._rare_module_loads:
            freq = self._target_counts[(host, dll)]
            host_card = len(self._target_hosts[_NORM_USER_SEG_RE.sub(r"\1<user>\2", dll)])
            if freq <= max_rare and host_card <= max_hosts:
                hits.append(
                    CandidateHit(
                        physical_id=pid,
                        detector=self.name,
                        rule_id="ANOMALY_RARE_DLL_SIDELOAD",
                        score=0.88 if freq <= 2 else 0.78,
                        tactics=("TA0005", "TA0002"),
                        reason=f"Rare non-standard DLL load: {dll} by {img} (count={freq}, hosts={host_card})",
                        tags=("anomaly", "defense_evasion", "dll_hijack"),
                    )
                )

        for pid, host, target in self._sys_dll_drops:
            freq = self._target_counts[(host, target)]
            host_card = len(self._target_hosts[_NORM_USER_SEG_RE.sub(r"\1<user>\2", target)])
            if freq <= max_rare and host_card <= max_hosts:
                hits.append(
                    CandidateHit(
                        physical_id=pid,
                        detector=self.name,
                        rule_id="ANOMALY_RARE_SYSDIR_BINARY_DROP",
                        score=0.90,
                        tactics=("TA0005", "TA0002"),
                        reason=f"Rare binary/DLL created in non-System32 Windows directory: {target} (count={freq}, hosts={host_card})",
                        tags=("anomaly", "defense_evasion", "file_drop"),
                    )
                )

        for pid, host, parent, child in self._sensitive_spawns:
            freq = self._pair_counts[(host, parent, child)]
            if freq <= max_rare:
                hits.append(
                    CandidateHit(
                        physical_id=pid,
                        detector=self.name,
                        rule_id="ANOMALY_SENSITIVE_PARENT_SPAWN",
                        score=0.82 if freq <= 2 else 0.72,
                        tactics=("TA0002",),
                        reason=f"Rare sensitive parent->child execution: {parent} -> {child} (count={freq})",
                        tags=("anomaly", "process_tree"),
                    )
                )

        for pid, _host, proc_base, dst_ip in self._rare_ext_flows:
            if dst_ip in self._ips_with_domain:
                continue
            freq = self._ext_ip_counts[dst_ip]
            host_card = len(self._ext_ip_hosts[dst_ip])
            if freq <= max_rare + 4 and host_card <= max_hosts:
                hits.append(
                    CandidateHit(
                        physical_id=pid,
                        detector=self.name,
                        rule_id="ANOMALY_DIRECT_IP_EXTERNAL_FLOW",
                        score=0.90 if freq <= 4 else 0.80,
                        tactics=("TA0011",),
                        reason=f"Direct-IP outbound flow (no DNS/SNI) from {proc_base} to {dst_ip} (events={freq}, hosts={host_card})",
                        tags=("anomaly", "c2", "network"),
                    )
                )

        for pid, cert_ip in self._self_signed_ip_certs:
            if self._ext_ip_counts[cert_ip] <= max_rare + 4:
                hits.append(
                    CandidateHit(
                        physical_id=pid,
                        detector=self.name,
                        rule_id="ANOMALY_SELF_SIGNED_IP_CERT",
                        score=0.90,
                        tactics=("TA0011",),
                        reason=f"Self-signed IP X.509 certificate CN={cert_ip}",
                        tags=("anomaly", "c2", "tls"),
                    )
                )

        # Interactive Unix shell sessions executing multiple 1-off / custom rare binaries
        shell_rare_bins: dict[tuple[str, str], set[str]] = defaultdict(set)
        shell_rare_events: list[tuple[str, str, str, str, int]] = []
        for pid, host, ppid, img in self._shell_children:
            freq = self._image_counts[(host, img)]
            host_card = len(self._image_hosts[img])
            if freq <= 2 and host_card == 1:
                shell_rare_bins[(host, ppid)].add(img)
                shell_rare_events.append((pid, host, ppid, img, freq))

        for pid, host, ppid, img, freq in shell_rare_events:
            distinct_in_shell = len(shell_rare_bins[(host, ppid)])
            is_custom = bool(_CUSTOM_BIN_PATH_RE.search(img))
            if distinct_in_shell >= 2 or is_custom:
                score = 0.86 if distinct_in_shell >= 2 else 0.78
                hits.append(
                    CandidateHit(
                        physical_id=pid,
                        detector=self.name,
                        rule_id="ANOMALY_RARE_SHELL_SESSION",
                        score=score,
                        tactics=("TA0002",),
                        reason=f"Rare binary {img} in interactive shell ppid={ppid} (count={freq}, rare_bins_in_shell={distinct_in_shell})",
                        tags=("anomaly", "execution", "linux"),
                    )
                )

        return hits
