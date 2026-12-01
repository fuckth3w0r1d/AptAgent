from __future__ import annotations

import ipaddress
import math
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
_DEV_TEMP_CACHE_RE = re.compile(
    r"^/tmp/(?:go-build|pytest-|pip-|npm-|cargo-)",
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
    "curl.exe",
    "wget",
    "nc",
    "ncat",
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
    "php",
    "php-cgi",
    "php-fpm",
    "php-fpm7.4",
    "php-fpm8.0",
    "php-fpm8.1",
    "php-fpm8.2",
    "php-fpm8.3",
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
    "htop",
    "tail",
    "head",
    "less",
    "more",
    "awk",
    "sed",
    "wc",
    "sort",
    "uniq",
    "diff",
    "date",
    "cal",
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
    "man",
    "tree",
    "dmesg",
    "journalctl",
    "systemctl",
    "service",
    "crontab",
    "tmux",
    "screen",
    "rsync",
    "jq",
    "cargo",
    "rustc",
    "npm",
    "npx",
    "yarn",
    "pnpm",
    "node",
    "pip",
    "pip3",
    "uv",
    "go",
    "javac",
    "mvn",
    "gradle",
    "make",
    "cmake",
    "gcc",
    "g++",
    "clang",
    "redis-cli",
    "psql",
    "mysql",
    "mongosh",
    "sqlite3",
    "docker",
    "kubectl",
    "helm",
    "terraform",
    "ansible",
    "dpkg",
    "rpm",
    "hostnamectl",
    "timedatectl",
    "localectl",
    "users",
    "w",
    "who",
    "last",
    "nmcli",
    "ss",
    "ip",
    "ifconfig",
    "route",
    "arp",
    "ethtool",
    "dig",
    "nslookup",
    "host",
    "whois",
    "ping",
    "traceroute",
    "lscpu",
    "lsblk",
    "lsusb",
    "lspci",
    "blkid",
    "vmstat",
    "iostat",
    "sar",
    "pg_isready",
    "thunderbird",
    "firefox",
}

_INTERNAL_DOMAIN_SUFFIXES = (
    ".local",
    ".internal",
    ".lan",
    ".home",
    ".corp",
    ".arpa",
    ".localhost",
)

_BENIGN_INFRA_DOMAIN_SUFFIXES = (
    "microsoft.com",
    "windowsupdate.com",
    "windows.com",
    "office.com",
    "office365.com",
    "live.com",
    "msedge.net",
    "digicert.com",
    "letsencrypt.org",
    "verisign.com",
    "sectigo.com",
    "globalsign.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "mozilla.org",
    "mozilla.com",
    "cloudflare.com",
    "cloudflare-dns.com",
    "amazonaws.com",
    "cloudfront.net",
    "akamaiedge.net",
    "akamai.net",
    "azure.com",
    "azureedge.net",
    "github.com",
    "githubusercontent.com",
    "ubuntu.com",
    "debian.org",
    "pypi.org",
    "npmjs.org",
)


def _basename_lower(path_str: str) -> str:
    if not path_str:
        return ""
    return Path(path_str.replace("\\", "/")).name.lower()


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_external_domain(domain: str) -> bool:
    d = domain.strip().lower().rstrip(".")
    if not d or "." not in d:
        return False
    if any(d.endswith(sfx) for sfx in _INTERNAL_DOMAIN_SUFFIXES):
        return False
    if d.startswith("_"):
        return False
    return not d.replace(".", "").isdigit()


def _is_benign_infra_domain(domain: str) -> bool:
    d = domain.strip().lower().rstrip(".")
    return any(d == sfx or d.endswith("." + sfx) for sfx in _BENIGN_INFRA_DOMAIN_SUFFIXES)


def _base_domain(domain: str) -> str:
    parts = [p for p in domain.strip().lower().rstrip(".").split(".") if p]
    if len(parts) < 2:
        return domain.lower()
    return ".".join(parts[-2:])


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
        self._ip_to_domains: dict[str, set[str]] = defaultdict(set)
        self._domain_hosts: dict[str, set[str]] = defaultdict(set)

        self._user_path_execs: list[tuple[str, str, str]] = []
        self._rare_module_loads: list[tuple[str, str, str, str]] = []
        self._sys_dll_drops: list[tuple[str, str, str]] = []
        self._sensitive_spawns: list[tuple[str, str, str, str]] = []
        self._rare_ext_flows: list[tuple[str, str, str, str, str]] = []
        self._self_signed_ip_certs: list[tuple[str, str]] = []
        self._shell_children: list[tuple[str, str, str, str]] = []

        self._dns_tunnel_candidates: list[tuple[str, str, str, float]] = []
        self._dns_parent_subdomains: dict[str, dict[str, tuple[str, str, float]]] = defaultdict(dict)
        self._dns_nxdomain_by_src: dict[str, list[tuple[str, str]]] = defaultdict(list)
        self._exfil_candidates: list[tuple[str, str, int, int]] = []
        self._auth_failures: dict[tuple[str, str], list[tuple[float, str]]] = defaultdict(list)
        self._auth_successes: dict[tuple[str, str], list[tuple[float, str]]] = defaultdict(list)

    def reset(self) -> None:
        self._image_counts.clear()
        self._image_hosts.clear()
        self._pair_counts.clear()
        self._target_counts.clear()
        self._target_hosts.clear()
        self._ext_ip_counts.clear()
        self._ext_ip_hosts.clear()
        self._ips_with_domain.clear()
        self._ip_to_domains.clear()
        self._domain_hosts.clear()
        self._user_path_execs.clear()
        self._rare_module_loads.clear()
        self._sys_dll_drops.clear()
        self._sensitive_spawns.clear()
        self._rare_ext_flows.clear()
        self._self_signed_ip_certs.clear()
        self._shell_children.clear()
        self._dns_tunnel_candidates.clear()
        self._dns_parent_subdomains.clear()
        self._dns_nxdomain_by_src.clear()
        self._exfil_candidates.clear()
        self._auth_failures.clear()
        self._auth_successes.clear()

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
            dom = event.domain.strip().lower().rstrip(".")
            src_actor = event.src_ip or event.host
            if _is_external_domain(dom):
                base_dom = _base_domain(dom)
                if src_actor:
                    self._domain_hosts[base_dom].add(src_actor)
                self._inspect_dns_query(event.physical_id, src_actor, dom, base_dom, event.extra)
            answers = event.extra.get("answers")
            if isinstance(answers, list):
                for ans in answers:
                    if isinstance(ans, str) and ans:
                        ip_val = ans.strip()
                        self._ips_with_domain.add(ip_val)
                        self._ip_to_domains[ip_val].add(dom)

        if event.event_type == "Sysmon:22" and event.domain:
            dom = event.domain.strip().lower().rstrip(".")
            if _is_external_domain(dom):
                base_dom = _base_domain(dom)
                if event.host:
                    self._domain_hosts[base_dom].add(event.host)
                self._inspect_dns_query(event.physical_id, event.host, dom, base_dom, event.extra)

        if event.source_type in {"zeek_ssl", "zeek_http"} and event.domain and event.dst_ip:
            dom = event.domain.strip().lower().rstrip(".")
            self._ips_with_domain.add(event.dst_ip)
            self._ip_to_domains[event.dst_ip].add(dom)
            if _is_external_domain(dom) and event.src_ip:
                self._domain_hosts[_base_domain(dom)].add(event.src_ip)

        if event.source_type == "zeek_x509":
            subj = str(event.extra.get("certificate.subject", "") or event.target_path)
            issuer = str(event.extra.get("certificate.issuer", ""))
            if subj and subj == issuer:
                m = _CN_IP_RE.search(subj)
                if m and _is_external_unicast_ip(m.group(1)):
                    self._self_signed_ip_certs.append((event.physical_id, m.group(1)))

        if event.source_type == "zeek_conn" and event.dst_ip and _is_external_unicast_ip(event.dst_ip):
            raw_orig = event.extra.get("orig_bytes")
            raw_resp = event.extra.get("resp_bytes")
            if isinstance(raw_orig, (int, float)) and raw_orig >= 10_000_000:
                resp_val = int(raw_resp) if isinstance(raw_resp, (int, float)) else 0
                if raw_orig > 5 * max(resp_val, 1):
                    self._exfil_candidates.append(
                        (event.physical_id, event.dst_ip, int(raw_orig), resp_val)
                    )

        if event.event_type == "WinSec:4625" and event.host and event.src_ip and event.timestamp is not None:
            self._auth_failures[(event.host, event.src_ip)].append((event.timestamp, event.physical_id))
        elif (
            event.event_type == "WinSec:4624"
            and event.host
            and event.src_ip
            and event.timestamp is not None
            and str(event.extra.get("LogonType", "")) in {"3", "10"}
        ):
            self._auth_successes[(event.host, event.src_ip)].append((event.timestamp, event.physical_id))
        elif event.event_type == "syslog:sshd" and event.host and event.src_ip and event.timestamp is not None:
            outcome = str(event.extra.get("auth_outcome", "")).lower()
            if outcome == "failed":
                self._auth_failures[(event.host, event.src_ip)].append((event.timestamp, event.physical_id))
            elif outcome == "accepted":
                self._auth_successes[(event.host, event.src_ip)].append((event.timestamp, event.physical_id))

        if _is_process_create(event) and img_low:
            self._image_counts[(event.host, img_low)] += 1
            self._image_hosts[_NORM_USER_SEG_RE.sub(r"\1<user>\2", img_low)].add(event.host)

            if _USER_EXEC_PATH_RE.search(event.image_path) and not _DEV_TEMP_CACHE_RE.search(
                event.image_path
            ):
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
            if event.event_type in {"eCAR:FLOW:CONNECT", "Sysmon:3"}:
                proc_base = _basename_lower(img_low)
                if proc_base and proc_base not in _COMMON_BROWSERS_OR_UPDATERS:
                    self._rare_ext_flows.append(
                        (event.physical_id, event.host, proc_base, img_low, event.dst_ip)
                    )

        return []

    def _inspect_dns_query(
        self,
        physical_id: str,
        src_actor: str,
        dom: str,
        base_dom: str,
        extra: dict[str, Any],
    ) -> None:
        if _is_benign_infra_domain(dom):
            return
        labels = dom.split(".")
        sub_labels = labels[:-2] if len(labels) > 2 else []
        leftmost = sub_labels[0] if sub_labels else labels[0]
        ent = _shannon_entropy(leftmost)
        if sub_labels and (
            (len(leftmost) >= 36 and ent >= 3.6) or (len(dom) >= 72 and _shannon_entropy(dom) >= 3.8)
        ):
            self._dns_tunnel_candidates.append((physical_id, src_actor, dom, ent))
        if sub_labels and len(leftmost) >= 18 and ent >= 3.4:
            bucket = self._dns_parent_subdomains[base_dom]
            if len(bucket) < 30 and leftmost not in bucket:
                bucket[leftmost] = (physical_id, src_actor, ent)
        rcode = str(extra.get("rcode_name", "")).upper()
        if rcode == "NXDOMAIN" and len(leftmost) >= 10 and ent >= 3.4 and src_actor:
            self._dns_nxdomain_by_src[src_actor].append((physical_id, dom))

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
                        tags=("anomaly", "stealth", "dll_hijack"),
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
                        tags=("anomaly", "stealth", "file_drop"),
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

        for pid, _host, proc_base, img_low, dst_ip in self._rare_ext_flows:
            freq = self._ext_ip_counts[dst_ip]
            host_card = len(self._ext_ip_hosts[dst_ip])
            if dst_ip not in self._ips_with_domain:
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
                continue

            domains = self._ip_to_domains.get(dst_ip, set())
            if any(_is_benign_infra_domain(d) for d in domains):
                continue
            is_suspicious_proc = (
                proc_base in _SUSPICIOUS_SCRIPT_CHILDREN
                or bool(_USER_EXEC_PATH_RE.search(img_low))
                or bool(_CUSTOM_BIN_PATH_RE.search(img_low))
            )
            if is_suspicious_proc and freq <= max_rare + 6 and host_card <= max_hosts:
                dom_label = next(iter(sorted(domains)), dst_ip)
                dom_hosts = len(self._domain_hosts.get(_base_domain(dom_label), set()))
                if dom_hosts <= max_hosts:
                    hits.append(
                        CandidateHit(
                            physical_id=pid,
                            detector=self.name,
                            rule_id="ANOMALY_SUSPICIOUS_PROC_DOMAIN_C2",
                            score=0.88,
                            tactics=("TA0011",),
                            reason=f"Suspicious process {proc_base} outbound flow to rare external domain {dom_label} ({dst_ip}, hosts={host_card})",
                            tags=("anomaly", "c2", "domain_c2"),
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

        emitted_dns: set[str] = set()
        for pid, src_actor, dom, ent in self._dns_tunnel_candidates[:15]:
            if len(self._domain_hosts.get(_base_domain(dom), set())) <= max_hosts:
                emitted_dns.add(pid)
                hits.append(
                    CandidateHit(
                        physical_id=pid,
                        detector=self.name,
                        rule_id="ANOMALY_DNS_TUNNEL_QUERY",
                        score=0.88,
                        tactics=("TA0011", "TA0010"),
                        reason=f"High-entropy long DNS subdomain query {dom[:80]} (entropy={ent:.2f}, src={src_actor})",
                        tags=("anomaly", "dns_tunnel", "c2"),
                    )
                )

        for base_dom, sub_map in self._dns_parent_subdomains.items():
            if len(sub_map) >= 12 and len(self._domain_hosts.get(base_dom, set())) <= 1:
                for sub, (pid, src_actor, ent) in list(sub_map.items())[:5]:
                    if pid in emitted_dns:
                        continue
                    emitted_dns.add(pid)
                    hits.append(
                        CandidateHit(
                            physical_id=pid,
                            detector=self.name,
                            rule_id="ANOMALY_DNS_TUNNEL_FANOUT",
                            score=0.86,
                            tactics=("TA0011", "TA0010"),
                            reason=f"DNS tunneling subdomain fan-out under {base_dom} (unique_subs={len(sub_map)}, sample={sub[:32]}, ent={ent:.2f}, src={src_actor})",
                            tags=("anomaly", "dns_tunnel", "c2"),
                        )
                    )

        for src_actor, nx_items in self._dns_nxdomain_by_src.items():
            unique_nx = {dom: pid for pid, dom in nx_items}
            if len(unique_nx) >= 8:
                for dom, pid in list(unique_nx.items())[:4]:
                    if pid in emitted_dns:
                        continue
                    emitted_dns.add(pid)
                    hits.append(
                        CandidateHit(
                            physical_id=pid,
                            detector=self.name,
                            rule_id="ANOMALY_DNS_DGA_NXDOMAIN_BURST",
                            score=0.84,
                            tactics=("TA0011",),
                            reason=f"High-entropy NXDOMAIN burst from {src_actor} (unique={len(unique_nx)}, sample={dom[:60]})",
                            tags=("anomaly", "dga", "c2"),
                        )
                    )

        for pid, dst_ip, orig_bytes, resp_bytes in self._exfil_candidates:
            domains = self._ip_to_domains.get(dst_ip, set())
            if any(_is_benign_infra_domain(d) for d in domains):
                continue
            if len(self._ext_ip_hosts[dst_ip]) <= 1 and self._ext_ip_counts[dst_ip] <= 4:
                hits.append(
                    CandidateHit(
                        physical_id=pid,
                        detector=self.name,
                        rule_id="ANOMALY_EXTERNAL_EXFIL_TRANSFER",
                        score=0.86,
                        tactics=("TA0010", "TA0011"),
                        reason=f"Large asymmetric outbound transfer to rare external IP {dst_ip} (orig_bytes={orig_bytes}, resp_bytes={resp_bytes})",
                        tags=("anomaly", "exfiltration", "network"),
                    )
                )

        for (host, src_ip), failures in self._auth_failures.items():
            if len(failures) < 8:
                continue
            successes = self._auth_successes.get((host, src_ip))
            if not successes:
                continue
            failures.sort(key=lambda pair: pair[0])
            successes.sort(key=lambda pair: pair[0])
            first_fail_ts, first_fail_pid = failures[0]
            last_fail_ts = failures[-1][0]
            for succ_ts, succ_pid in successes:
                if first_fail_ts <= succ_ts <= last_fail_ts + 600.0:
                    hits.append(
                        CandidateHit(
                            physical_id=succ_pid,
                            detector=self.name,
                            rule_id="ANOMALY_AUTH_BRUTEFORCE_SUCCESS",
                            score=0.86,
                            tactics=("TA0006", "TA0001"),
                            reason=f"Successful login from {src_ip} on {host} following {len(failures)} failed attempts",
                            tags=("anomaly", "brute_force", "auth"),
                        )
                    )
                    hits.append(
                        CandidateHit(
                            physical_id=first_fail_pid,
                            detector=self.name,
                            rule_id="ANOMALY_AUTH_BRUTEFORCE_ATTEMPT",
                            score=0.78,
                            tactics=("TA0006",),
                            reason=f"Brute-force login burst ({len(failures)} failures) from {src_ip} on {host}",
                            tags=("anomaly", "brute_force", "auth"),
                        )
                    )
                    break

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
