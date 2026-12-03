from __future__ import annotations

import bisect
import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from submission_agent.detectors.universal_rules import (
    BG_SUPPRESSIBLE_RULES,
    evaluate_universal_rules,
    is_kerberoast_candidate_spn,
)
from submission_agent.novelty.baseline import CrossScenarioBaseline, source_family
from submission_agent.novelty.templates import (
    DROP_BACKGROUND_EVENT_TYPES,
    build_image_key,
    build_template_key,
    discover_scenario_host_pattern,
    hash_template,
    ip_class,
    normalize_text,
)
from submission_agent.novelty.templates import (
    short_user as _short_user,
)
from submission_agent.parsers import iter_normalized_events
from submission_agent.schema import CandidateHit, NormalizedEvent, decode_ps_encoded_command

_COMPACT_RETAIN_TYPES = frozenset(
    {
        "eCAR:USER_SESSION:LOGIN",
        "eCAR:THREAD:REMOTE_CREATE",
        "eCAR:PROCESS:OPEN",
        "Sysmon:8",
        "Sysmon:10",
        "Sysmon:12",
        "Sysmon:13",
        "Sysmon:14",
        "Sysmon:19",
        "Sysmon:20",
        "Sysmon:21",
        "Sysmon:22",
        "WinSec:4624",
        "WinSec:4625",
        "WinSec:4648",
        "WinSec:4662",
        "WinSec:4697",
        "WinSec:4698",
        "WinSec:4720",
        "WinSec:4728",
        "WinSec:4732",
        "WinSec:4756",
        "WinSec:4768",
        "WinSec:4769",
        "WinSec:5140",
        "WinSec:5145",
        "WinSec:1102",
        "WinSys:7045",
        "WinPS:4104",
        "bash_history",
    }
)
_BENIGN_SYS_LIB_PREFIXES = (
    "c:/windows/system32/",
    "c:/windows/syswow64/",
    "c:/windows/winsxs/",
    "c:/windows/microsoft.net/",
    "c:/program files/",
    "c:/program files (x86)/",
    "/lib/",
    "/lib64/",
    "/usr/lib/",
    "/usr/lib64/",
)
_CONTAINER_DROP_EXTS = (
    ".exe",
    ".dll",
    ".ps1",
    ".bat",
    ".cmd",
    ".vbs",
    ".js",
    ".hta",
    ".py",
    ".sh",
    ".elf",
    ".so",
    ".jsp",
    ".jspx",
    ".php",
    ".aspx",
    ".ashx",
    ".war",
    ".msi",
)
_HIGH_VALUE_ACTION_TYPES = frozenset(
    {
        "Sysmon:8",
        "Sysmon:10",
        "Sysmon:12",
        "Sysmon:13",
        "Sysmon:14",
        "Sysmon:19",
        "Sysmon:20",
        "Sysmon:21",
        "WinPS:4104",
        "eCAR:THREAD:REMOTE_CREATE",
        "eCAR:PROCESS:OPEN",
    }
)
_REMOTE_EXEC_PARENTS = frozenset({"wsmprovhost.exe", "wmiprvse.exe", "sshd"})
_COMPACT_RETAIN_ZEEK_SOURCES = frozenset(
    {
        "zeek_smtp",
        "zeek_http",
        "zeek_ssl",
        "zeek_x509",
        "zeek_pe",
        "zeek_files",
        "zeek_smb_files",
        "zeek_smb_mapping",
        "zeek_dce_rpc",
    }
)
_BENIGN_EXT_DOMAIN_SUFFIXES = (
    ".local",
    ".internal",
    ".lan",
    ".home.arpa",
    ".in-addr.arpa",
    ".ip6.arpa",
    ".microsoft.com",
    ".windowsupdate.com",
    ".msftncsi.com",
    ".office365.com",
    ".live.com",
    ".googleapis.com",
    ".google.com",
    ".gstatic.com",
    ".amazonaws.com",
    ".cloudfront.net",
    ".akamai.net",
    ".akamaiedge.net",
    ".azure.com",
    ".azureedge.net",
    ".digicert.com",
    ".apple.com",
    ".mozilla.com",
    ".mozilla.org",
    ".ubuntu.com",
    ".debian.org",
    ".github.com",
)
_CMD_TOKEN_RE = re.compile(r"[a-z0-9_.-]+")

_CONTAINER_BASENAMES = frozenset(
    {
        "explorer.exe",
        "services.exe",
        "svchost.exe",
        "wsmprovhost.exe",
        "wininit.exe",
        "winlogon.exe",
        "lsass.exe",
        "csrss.exe",
        "smss.exe",
        "userinit.exe",
        "taskhostw.exe",
        "runtimebroker.exe",
        "dllhost.exe",
        "wmiprvse.exe",
        "searchindexer.exe",
        "msmpeng.exe",
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "onedrive.exe",
        "systemd",
        "init",
        "sshd",
        "login",
        "cron",
        "crond",
        "w3wp.exe",
        "httpd",
        "httpd.exe",
        "nginx",
        "nginx.exe",
        "apache2",
        "dockerd",
        "containerd",
    }
)

_INTERACTIVE_SHELL_BASENAMES = frozenset({"bash", "sh", "zsh", "dash", "fish"})
_WIN_INTERACTIVE_SHELL_BASENAMES = frozenset({"powershell.exe", "pwsh.exe", "cmd.exe"})
_WIN_TERMINAL_PARENTS = frozenset(
    {
        "explorer.exe",
        "windowsterminal.exe",
        "conhost.exe",
        "openconsole.exe",
        "sshd.exe",
        "sshd",
        "code.exe",
    }
)
_NON_INTERACTIVE_CMD_TOKENS = (
    " /c ",
    " /k ",
    " -c ",
    " -command",
    " -enc",
    " -e ",
    " -file",
    " -f ",
    " -windowstyle",
    " -w hidden",
)
_WEB_SERVER_BASENAMES = frozenset({"w3wp.exe", "httpd", "httpd.exe", "nginx", "nginx.exe", "apache2", "tomcat", "java"})
_WEB_SERVER_PREFIXES = ("php-fpm", "httpd", "nginx", "apache", "tomcat", "uwsgi", "gunicorn")
_SYSTEM_LOGON_IDS = frozenset({"", "0x3e7", "0x3e4", "0x3e5", "0x0"})
_LATERAL_PORTS = frozenset({"22", "135", "139", "445", "3389", "5985", "5986"})
_RARE_EXT_IP_MAX_HITS = 20
_GENERIC_CACHE_EXTS = frozenset({".tmp", ".log", ".dat", ".ldb", ".sqlite", ".journal", ".wal", ".cache", ".lock"})
_ALWAYS_RETAIN_SYSLOG_PROGS = frozenset(
    {
        "sshd",
        "login",
        "systemd-logind",
        "sudo",
        "su",
        "usermod",
        "useradd",
        "passwd",
        "chpasswd",
        "groupadd",
        "visudo",
        "ufw",
        "iptables",
        "firewalld",
        "rsyslogd",
        "rsyslog",
        "auditd",
        "polkitd",
    }
)
_CONDITIONAL_SYSLOG_PROGS = frozenset({"systemd", "cron", "crond", "anacron", "nginx", "apache2", "httpd", "dockerd", "kernel"})
_SYSLOG_SIGNAL_TOKENS = (
    "session opened",
    "new session",
    "accepted ",
    "failed ",
    "command=",
    "stopped ",
    "disabled",
    "stopping ",
    "started ",
    "reloaded",
    "authentication failure",
    "promiscuous",
    "denied",
    "sudo",
    "root",
    "sshd",
    "ufw",
    "iptables",
    "rsyslog",
    "auditd",
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_TMP_PATH_RE = re.compile(
    r"(?:/tmp/|/var/tmp/|/dev/shm/|c:/windows/temp/|/appdata/local/temp/)[^\s'\"<>]+",
    re.IGNORECASE,
)
_TARGET_FLAG_RE = re.compile(
    r"(--?(?:target|host|server|endpoint|url)\s+)([^\s'\"<>]+)",
    re.IGNORECASE,
)
_DOMAIN_TOKEN_RE = re.compile(
    r"(?<![/\\.\w-])([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?![/\w-])",
    re.IGNORECASE,
)
_NON_DOMAIN_EXTS = frozenset(
    {
        "exe",
        "dll",
        "jar",
        "py",
        "sh",
        "ps1",
        "bat",
        "cmd",
        "vbs",
        "js",
        "ts",
        "so",
        "bin",
        "elf",
        "msi",
        "sys",
        "ocx",
        "cpl",
        "hta",
        "log",
        "txt",
        "json",
        "xml",
        "yml",
        "yaml",
        "conf",
        "cfg",
        "ini",
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "zip",
        "tar",
        "gz",
        "tgz",
        "7z",
        "rar",
        "tmp",
        "dat",
        "db",
        "sqlite",
        "pid",
        "sock",
        "service",
        "timer",
        "key",
        "pem",
        "crt",
        "cer",
        "pfx",
        "dmp",
        "core",
        "php",
        "jsp",
        "asp",
        "aspx",
        "html",
        "css",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "svg",
        "ico",
        "bak",
        "old",
        "c",
        "h",
        "cpp",
        "go",
        "rs",
        "java",
        "class",
        "o",
        "a",
    }
)
_CARD_SYS_USERS = frozenset(
    {
        "",
        "system",
        "root",
        "local service",
        "network service",
        "anonymous logon",
        "nobody",
        "daemon",
    }
)
_LOW_RULE_MODALITIES = frozenset(
    {
        "zeek_conn",
        "zeek_dns",
        "zeek_http",
        "zeek_ssl",
        "zeek_files",
        "zeek_x509",
        "zeek_smtp",
        "zeek_smb_files",
        "zeek_smb_mapping",
        "zeek_dce_rpc",
        "web_access",
        "bash_history",
        "syslog",
    }
)
_LOW_RULE_EVENT_TYPES = frozenset(
    {
        "WinSec:4769",
        "WinSec:4698",
        "WinSec:1102",
        "WinSec:4662",
        "WinSec:4697",
        "WinSys:7045",
        "WinPS:4104",
        "Sysmon:19",
        "Sysmon:20",
        "Sysmon:21",
    }
)


def _is_web_server_basename(base: str) -> bool:
    if not base:
        return False
    return base in _WEB_SERVER_BASENAMES or base.startswith(_WEB_SERVER_PREFIXES)


def _is_interactive_shell_node(node: ProcessNode) -> bool:
    base = _basename(node.image)
    if base in _INTERACTIVE_SHELL_BASENAMES:
        if any(h.score >= 0.85 for h in node.rule_hits):
            return False
        if _is_web_server_basename(_basename(node.parent_image)):
            return False
        cmd_pad = f" {node.command_line.lower()} "
        return " -c " not in cmd_pad
    if base not in _WIN_INTERACTIVE_SHELL_BASENAMES:
        return False
    if _basename(node.parent_image) not in _WIN_TERMINAL_PARENTS:
        return False
    if any(h.score >= 0.85 for h in node.rule_hits):
        return False
    cmd_pad = f" {node.command_line.lower()} "
    return not any(tok in cmd_pad for tok in _NON_INTERACTIVE_CMD_TOKENS)


def _basename(path: str) -> str:
    if not path:
        return ""
    return path.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _norm_exact_path(path: str) -> str:
    if not path:
        return ""
    return path.strip().replace("\\", "/").lower()


def _norm_ext_domain(domain: str) -> str:
    d = (domain or "").strip().lower().rstrip(".")
    if not d or "." not in d or _IPV4_RE.fullmatch(d):
        return ""
    if any(d.endswith(sfx) for sfx in _BENIGN_EXT_DOMAIN_SUFFIXES):
        return ""
    return d


def _format_duration(start_ts: float | None, end_ts: float | None) -> str:
    if start_ts is None or end_ts is None:
        return ""
    dur = max(0.0, end_ts - start_ts)
    if dur < 1.0:
        return ""
    if dur < 60.0:
        return f"{int(round(dur))}s"
    if dur < 3600.0:
        return f"{int(round(dur / 60.0))}m"
    return f"{dur / 3600.0:.1f}h"


def _replace_domain_token(match: re.Match[str]) -> str:
    tok = match.group(1)
    tld = tok.rsplit(".", 1)[-1].lower()
    if tld.isdigit() or tld in _NON_DOMAIN_EXTS or len(tld) < 2:
        return tok
    return "<target>"


def _normalize_pattern_cmd(text: str, *, host: str = "", user: str = "") -> str:
    if not text:
        return ""
    s = text.strip().replace("\\", "/")
    s = _URL_RE.sub("<target>", s)
    s = _TMP_PATH_RE.sub("<tmpfile>", s)
    s = _TARGET_FLAG_RE.sub(r"\1<target>", s)
    s = _DOMAIN_TOKEN_RE.sub(_replace_domain_token, s)
    s = normalize_text(s, host=host, user=user, max_len=140)
    for tok in ("<ext_ip>", "<int_ip>", "<loc_ip>", "<h>"):
        s = s.replace(tok, "<target>")
    return s


@dataclass(slots=True)
class ProcessNode:
    key: str
    host: str
    ecar_oid: str = ""
    parent_ecar_oid: str = ""
    sysmon_guid: str = ""
    parent_sysmon_guid: str = ""
    pid: str = ""
    ppid: str = ""
    user: str = ""
    logon_id: str = ""
    session_id: str = ""
    image: str = ""
    parent_image: str = ""
    command_line: str = ""
    create_ts: float | None = None
    term_ts: float | None = None
    create_ids: list[str] = field(default_factory=list)
    term_ids: list[str] = field(default_factory=list)
    action_ids: list[str] = field(default_factory=list)
    module_events: list[NormalizedEvent] = field(default_factory=list)
    sysmon7_targets: set[str] = field(default_factory=set)
    flow_events: list[NormalizedEvent] = field(default_factory=list)
    aux_ids: list[str] = field(default_factory=list)
    zeek_uids: set[str] = field(default_factory=set)
    child_keys: list[str] = field(default_factory=list)
    parent_key: str = ""
    is_create_seed: bool = False
    has_novel_image: bool = False
    seed_ids: list[str] = field(default_factory=list)
    max_novelty: float = 0.0
    rule_hits: list[CandidateHit] = field(default_factory=list)

    def has_signal(self) -> bool:
        return bool(self.seed_ids or self.rule_hits)


@dataclass(slots=True)
class EntityCluster:
    cluster_id: str
    hosts: list[str]
    start_ts: float | None
    end_ts: float | None
    score: float
    process_keys: list[str] = field(default_factory=list)
    standalone_event_ids: list[str] = field(default_factory=list)
    ancestor_ids: list[str] = field(default_factory=list)
    login_ids: list[str] = field(default_factory=list)
    zeek_uids: list[str] = field(default_factory=list)
    event_ids: list[str] = field(default_factory=list)
    seed_ids: list[str] = field(default_factory=list)
    rule_hits: list[CandidateHit] = field(default_factory=list)
    max_novelty: float = 0.0
    max_rule_score: float = 0.0
    has_novel_image: bool = False
    signature: str = ""
    repeat_count: int = 1
    card_summary: str = ""
    modalities: list[str] = field(default_factory=list)
    ext_ips: list[str] = field(default_factory=list)
    ext_domains: list[str] = field(default_factory=list)
    has_self_signed_ip_cert: bool = False
    has_bare_ip_tls: bool = False
    search_text: str = ""


class _DisjointSet:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, x: str) -> str:
        if x not in self.parent:
            self.parent[x] = x
            return x
        root = x
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[x] != root:
            nxt = self.parent[x]
            self.parent[x] = root
            x = nxt
        return root

    def union(self, a: str, b: str) -> None:
        ra = self.find(a)
        rb = self.find(b)
        if ra != rb:
            if ra < rb:
                self.parent[rb] = ra
            else:
                self.parent[ra] = rb


class ScenarioEntityGraph:
    def __init__(self, scenario_name: str) -> None:
        self.scenario_name = scenario_name
        self.total_events: int = 0
        self.events: dict[str, NormalizedEvent] = {}
        self.novelty_scores: dict[str, float] = {}
        self.novel_image_ids: set[str] = set()
        self.rule_hits_by_id: dict[str, list[CandidateHit]] = defaultdict(list)
        self.procs: dict[str, ProcessNode] = {}
        self.proc_by_ecar_oid: dict[tuple[str, str], str] = {}
        self.proc_by_sysmon_guid: dict[tuple[str, str], str] = {}
        self.procs_by_host_pid: dict[tuple[str, str], list[str]] = defaultdict(list)
        self.ip_to_host: dict[str, str] = {}
        self.host_to_ips: dict[str, set[str]] = defaultdict(set)
        self.host_aliases: dict[str, str] = {}
        self.ip_host_observations: dict[str, list[tuple[float, str, int]]] = {}
        self._ip_obs_ts: dict[str, list[float]] = {}
        self._multi_host_ips: set[str] = set()
        self.zeek_by_uid: dict[str, list[str]] = defaultdict(list)
        self.zeek_by_fuid: dict[str, list[str]] = defaultdict(list)
        self.zeek_fuid_to_uids: dict[str, set[str]] = defaultdict(set)
        self.zeek_conn_by_tuple: dict[tuple[str, str, str, str], list[tuple[float, str]]] = defaultdict(list)
        self.zeek_dns_by_src_dom: dict[tuple[str, str], list[tuple[float, str]]] = defaultdict(list)
        self.ecar_logins_by_logon: dict[tuple[str, str], list[str]] = defaultdict(list)
        self.ecar_logins_by_session: dict[tuple[str, str], list[str]] = defaultdict(list)
        self.winsec_4624_by_logon: dict[tuple[str, str], list[str]] = defaultdict(list)
        self.syslog_by_session: dict[tuple[str, str], list[str]] = defaultdict(list)
        self.syslog_auth_by_host_user: dict[tuple[str, str], list[str]] = defaultdict(list)
        self.syslog_sudo_by_host: dict[str, list[str]] = defaultdict(list)
        self.logins_by_host_src_ip: dict[tuple[str, str], list[str]] = defaultdict(list)
        self.bash_by_host_user: dict[tuple[str, str], list[str]] = defaultdict(list)
        self.web_by_host: dict[str, list[str]] = defaultdict(list)
        self.ps4104_by_block: dict[tuple[str, str], list[str]] = defaultdict(list)
        self.ext_ip_total_hits: dict[str, int] = defaultdict(int)
        self.ext_dom_total_hits: dict[str, int] = defaultdict(int)
        self.ext_ip_hosts: dict[str, set[str]] = defaultdict(set)
        self.ext_ip_procs: dict[str, set[str]] = defaultdict(set)
        self.ext_dom_hosts: dict[str, set[str]] = defaultdict(set)
        self.ext_dom_procs: dict[str, set[str]] = defaultdict(set)
        self.proc_injection_edges: list[tuple[str, str, str]] = []
        self.file_write_events_by_path: dict[tuple[str, str], list[tuple[float | None, str]]] = defaultdict(list)
        self.source_counts: Counter[str] = Counter()
        self.sensor_hosts: set[str] = set()
        self.endpoint_hosts: set[str] = set()
        self.clusters: list[EntityCluster] = []
        self.cluster_by_id: dict[str, EntityCluster] = {}
        self.cross_cluster_links: list[dict[str, Any]] = []
        self.scenario_min_ts: float | None = None
        self.scenario_max_ts: float | None = None
        self.baseline: CrossScenarioBaseline | None = None
        self.host_pattern: re.Pattern[str] | None = None
        self._lateral_pair_timestamps: dict[tuple[str, str], list[float]] | None = None
        self._pattern_group_notes: dict[str, str] = {}

    def is_sensor_host(self, host: str) -> bool:
        if not host:
            return False
        low = host.strip().lower()
        return low in self.sensor_hosts

    def resolve_host_name(self, raw_host: str) -> str:
        cand = (raw_host or "").strip().lower()
        if not cand or cand in {"-", "localhost", "127.0.0.1", "::1"}:
            return ""
        if "." in cand and not cand.replace(".", "").isdigit():
            cand = cand.split(".", 1)[0]
        return self.host_aliases.get(cand, cand)

    def resolve_ip_host(self, ip: str, ts: float | None = None) -> str:
        if not ip:
            return ""
        if ts is None or ip not in self._multi_host_ips:
            return self.ip_to_host.get(ip, "")
        obs = self.ip_host_observations.get(ip)
        ts_list = self._ip_obs_ts.get(ip)
        if not obs or not ts_list:
            return self.ip_to_host.get(ip, "")
        idx = bisect.bisect_right(ts_list, ts) - 1
        if idx >= 0:
            if idx + 1 < len(obs):
                prev_ts, prev_h, _ = obs[idx]
                next_ts, next_h, _ = obs[idx + 1]
                prev_gap = ts - prev_ts
                next_gap = next_ts - ts
                if prev_h != next_h and (
                    (next_gap <= 30.0 and prev_gap > next_gap * 3.0)
                    or (next_gap < prev_gap and prev_gap > 600.0)
                ):
                    return next_h
            return obs[idx][1]
        return obs[0][1]

    def is_rare_ext_ip(self, ip: str) -> bool:
        if not ip or ip_class(ip) != "ext":
            return False
        hosts = self.ext_ip_hosts.get(ip)
        procs = self.ext_ip_procs.get(ip)
        if hosts or procs:
            h_cnt = len(hosts) if hosts else 0
            p_cnt = len(procs) if procs else 0
            return h_cnt <= 2 and p_cnt <= 2
        return self.ext_ip_total_hits.get(ip, 0) <= _RARE_EXT_IP_MAX_HITS

    def is_rare_ext_domain(self, domain: str) -> str:
        d = _norm_ext_domain(domain)
        if not d:
            return ""
        hosts = self.ext_dom_hosts.get(d)
        procs = self.ext_dom_procs.get(d)
        if hosts or procs:
            h_cnt = len(hosts) if hosts else 0
            p_cnt = len(procs) if procs else 0
            if h_cnt > 2 or p_cnt > 2:
                return ""
            return d
        if self.ext_dom_total_hits.get(d, 0) <= _RARE_EXT_IP_MAX_HITS:
            return d
        return ""

    def _build_ext_entity_stats(self) -> None:
        self.ext_ip_hosts.clear()
        self.ext_ip_procs.clear()
        self.ext_dom_hosts.clear()
        self.ext_dom_procs.clear()
        for ev in self.events.values():
            ep_hosts: set[str] = set()
            if ev.host and not self.is_sensor_host(ev.host):
                ep_hosts.add(ev.host.lower())
            else:
                for cand_ip in (ev.src_ip, ev.dst_ip):
                    if cand_ip and ip_class(cand_ip) == "int":
                        h = self.resolve_ip_host(cand_ip, ev.timestamp)
                        if h and not self.is_sensor_host(h):
                            ep_hosts.add(h.lower())
            pbase = _basename(ev.image_path)
            for ext_ip in (ev.dst_ip, ev.src_ip):
                if ext_ip and ip_class(ext_ip) == "ext":
                    if ep_hosts:
                        self.ext_ip_hosts[ext_ip].update(ep_hosts)
                    if pbase:
                        self.ext_ip_procs[ext_ip].add(pbase)
            if ev.domain:
                dom = _norm_ext_domain(ev.domain)
                if dom:
                    if ep_hosts:
                        self.ext_dom_hosts[dom].update(ep_hosts)
                    if pbase:
                        self.ext_dom_procs[dom].add(pbase)

    def _event_lateral_pair(self, ev: NormalizedEvent) -> tuple[str, str] | None:
        ev_host = self.resolve_host_name(ev.host)
        src_h = self.resolve_ip_host(ev.src_ip, ev.timestamp) if ev.src_ip else ""
        dst_h = ""
        et_low = ev.event_type.lower()
        if ev.dst_ip and ev.dst_port in _LATERAL_PORTS:
            dst_h = self.resolve_ip_host(ev.dst_ip, ev.timestamp)
            if not src_h and ev_host and not self.is_sensor_host(ev_host) and (
                (ev.event_type == "eCAR:FLOW:CONNECT" and str(ev.extra.get("direction", "")).upper() != "INBOUND")
                or (ev.event_type == "Sysmon:3" and str(ev.extra.get("Initiated", "")).strip().lower() != "false")
            ):
                src_h = ev_host
            if not dst_h and ev_host and not self.is_sensor_host(ev_host) and (
                (ev.event_type == "eCAR:FLOW:CONNECT" and str(ev.extra.get("direction", "")).upper() == "INBOUND")
                or (ev.event_type == "Sysmon:3" and str(ev.extra.get("Initiated", "")).strip().lower() == "false")
            ):
                dst_h = ev_host
        elif ev.event_type == "WinSec:4624" and ev_host and not self.is_sensor_host(ev_host):
            if not src_h:
                ws = self.resolve_host_name(str(ev.extra.get("WorkstationName", "")))
                if ws:
                    src_h = ws
            dst_h = ev_host
        elif ev.event_type == "WinSec:4648" and ev_host and not self.is_sensor_host(ev_host):
            target_h = self.resolve_ip_host(ev.dst_ip, ev.timestamp) if ev.dst_ip else ""
            if not target_h:
                raw_target = str(ev.extra.get("TargetServerName") or ev.domain or "").strip().lower()
                if raw_target and raw_target not in {"-", "localhost", "127.0.0.1", "::1"}:
                    target_h = self.resolve_ip_host(raw_target, ev.timestamp) or self.resolve_host_name(raw_target)
            if target_h and target_h != ev_host:
                src_h, dst_h = ev_host, target_h
            elif src_h and src_h != ev_host:
                dst_h = ev_host
        elif (
            ev.src_ip
            and ev_host
            and not self.is_sensor_host(ev_host)
            and (
                "login" in et_low
                or (
                    ev.source_type == "syslog"
                    and ev.action.lower() == "sshd"
                    and (ev.extra.get("auth_outcome") == "accepted" or "accepted " in ev.summary.lower())
                )
            )
        ):
            dst_h = ev_host
        else:
            return None
        if not src_h or not dst_h or src_h == dst_h:
            return None
        if self.is_sensor_host(src_h) or self.is_sensor_host(dst_h):
            return None
        return src_h, dst_h

    def _build_lateral_pair_index(self) -> dict[tuple[str, str], list[float]]:
        pair_records: dict[tuple[str, str], list[float]] = defaultdict(list)
        for ev in self.events.values():
            if ev.timestamp is None:
                continue
            pair = self._event_lateral_pair(ev)
            if pair is not None:
                key = (pair[0], pair[1]) if pair[0] < pair[1] else (pair[1], pair[0])
                pair_records[key].append(ev.timestamp)
        for stamps in pair_records.values():
            stamps.sort()
        self._lateral_pair_timestamps = dict(pair_records)
        return self._lateral_pair_timestamps

    def _sensor_event_endpoint_hosts(self, ev: NormalizedEvent) -> set[str]:
        hosts: set[str] = set()
        for ip in (ev.src_ip, ev.dst_ip):
            if ip:
                h = self.resolve_ip_host(ip, ev.timestamp)
                if h and not self.is_sensor_host(h):
                    hosts.add(h)
        if hosts:
            return hosts
        uids: set[str] = set()
        if ev.uid:
            uids.add(ev.uid)
        if ev.object_id:
            uids.update(self.zeek_fuid_to_uids.get(ev.object_id, ()))
        for uid in uids:
            for zpid in self.zeek_by_uid.get(uid, ()):
                zev = self.events.get(zpid)
                if zev is None:
                    continue
                for ip in (zev.src_ip, zev.dst_ip):
                    if ip:
                        h = self.resolve_ip_host(ip, zev.timestamp)
                        if h and not self.is_sensor_host(h):
                            hosts.add(h)
        return hosts

    def host_cohesion_filter(
        self,
        pids: list[str],
        *,
        strong_score: float = 0.85,
        window_before_s: float = 1800.0,
        window_after_s: float = 60.0,
        max_routine_pair_records: int = 8,
        burst_rate_ratio: float = 3.0,
    ) -> tuple[list[str], set[str]]:
        host_events: dict[str, list[NormalizedEvent]] = defaultdict(list)
        sensor_events: list[NormalizedEvent] = []
        for pid in pids:
            ev = self.events.get(pid)
            if ev is None or not ev.host:
                continue
            if self.is_sensor_host(ev.host):
                sensor_events.append(ev)
            else:
                host_events[ev.host].append(ev)
        if len(host_events) < 2:
            return list(pids), set()

        strength = {
            h: max(
                (hit.score for ev in evs for hit in self.rule_hits_by_id.get(ev.physical_id, ())),
                default=0.0,
            )
            for h, evs in host_events.items()
        }
        ext_by_host = {
            h: (
                {ip for ev in evs for ip in (ev.src_ip, ev.dst_ip) if self.is_rare_ext_ip(ip)}
                | {d for ev in evs if (d := self.is_rare_ext_domain(ev.domain))}
            )
            for h, evs in host_events.items()
        }
        for sev in sensor_events:
            peer_hosts = self._sensor_event_endpoint_hosts(sev) & set(host_events)
            if not peer_hosts:
                continue
            s_hits = self.rule_hits_by_id.get(sev.physical_id)
            if s_hits:
                max_s = max(hit.score for hit in s_hits)
                for ph in peer_hosts:
                    if max_s > strength[ph]:
                        strength[ph] = max_s
            rare_ips = {ip for ip in (sev.src_ip, sev.dst_ip) if self.is_rare_ext_ip(ip)}
            if rare_dom := self.is_rare_ext_domain(sev.domain):
                rare_ips.add(rare_dom)
            if rare_ips:
                for ph in peer_hosts:
                    ext_by_host[ph].update(rare_ips)

        linked = {h for h, s in strength.items() if s >= strong_score}
        pid_set = set(pids)
        for node in self.procs.values():
            if not node.has_novel_image or node.host not in host_events or node.host in linked:
                continue
            proc_rule_max = max((h.score for h in node.rule_hits if h.physical_id in pid_set), default=0.0)
            if proc_rule_max >= 0.78:
                linked.add(node.host)
        for h, evs in host_events.items():
            if h in linked:
                continue
            if strength.get(h, 0.0) < 0.75:
                continue
            sig_families: set[str] = set()
            rule_ids_h: set[str] = set()
            has_novel_h = False
            has_rare_h = False
            for ev in evs:
                hits = self.rule_hits_by_id.get(ev.physical_id, ())
                ev_r = max((hit.score for hit in hits), default=0.0)
                if ev_r >= 0.72:
                    sig_families.add(source_family(ev.source_type))
                    for hit in hits:
                        if hit.score >= 0.72:
                            rule_ids_h.add(hit.rule_id)
                if ev.physical_id in self.novel_image_ids:
                    has_novel_h = True
                if any(self.is_rare_ext_ip(ip) for ip in (ev.src_ip, ev.dst_ip)) or bool(
                    self.is_rare_ext_domain(ev.domain)
                ):
                    has_rare_h = True
                    sig_families.add("network")
            for sev in sensor_events:
                if h not in self._sensor_event_endpoint_hosts(sev):
                    continue
                s_hits = self.rule_hits_by_id.get(sev.physical_id, ())
                s_r = max((hit.score for hit in s_hits), default=0.0)
                if s_r >= 0.72:
                    sig_families.add("network")
                    for hit in s_hits:
                        if hit.score >= 0.72:
                            rule_ids_h.add(hit.rule_id)
                if any(self.is_rare_ext_ip(ip) for ip in (sev.src_ip, sev.dst_ip)) or bool(
                    self.is_rare_ext_domain(sev.domain)
                ):
                    has_rare_h = True
                    sig_families.add("network")
            if len(rule_ids_h) >= 2 or len(sig_families) >= 2 or (has_novel_h and has_rare_h):
                linked.add(h)
        if not linked:
            return list(pids), set()
        windows: dict[str, tuple[float, float]] = {}
        for h, evs in host_events.items():
            ts = [ev.timestamp for ev in evs if ev.timestamp is not None]
            if ts:
                windows[h] = (min(ts) - window_before_s, max(ts) + window_after_s)

        link_pairs: set[tuple[str, str]] = set()
        for lk in self.cross_cluster_links:
            a = self.cluster_by_id.get(str(lk.get("src", "")))
            b = self.cluster_by_id.get(str(lk.get("dst", "")))
            if a is None or b is None:
                continue
            for ha in a.hosts:
                for hb in b.hosts:
                    if ha != hb:
                        link_pairs.add((ha, hb))
                        link_pairs.add((hb, ha))

        candidates = set(host_events)

        cand_word_pats = [
            (eh, re.compile(rf"(?<![a-z0-9_-]){re.escape(eh)}(?![a-z0-9_-])"))
            for eh in candidates
            if len(eh) >= 4
        ]
        for pid in pids:
            ev = self.events.get(pid)
            pair = self._event_lateral_pair(ev) if ev is not None else None
            if pair and pair[0] in candidates and pair[1] in candidates:
                link_pairs.add(pair)
                link_pairs.add((pair[1], pair[0]))
            if (
                ev is not None
                and ev.host in candidates
                and ev.command_line
                and any(
                    h.rule_id in {"LATERAL_REMOTE_EXEC", "LATERAL_WINRM_SESSION", "LATERAL_SMB_ADMIN_SHARE"}
                    for h in self.rule_hits_by_id.get(pid, ())
                )
            ):
                cmd_low = ev.command_line.lower()
                for eh, hpat in cand_word_pats:
                    if eh != ev.host and hpat.search(cmd_low):
                        link_pairs.add((ev.host, eh))
                        link_pairs.add((eh, ev.host))

        pair_index = (
            self._lateral_pair_timestamps
            if self._lateral_pair_timestamps is not None
            else self._build_lateral_pair_index()
        )
        if self.scenario_min_ts is not None and self.scenario_max_ts is not None:
            scenario_span = max(0.0, self.scenario_max_ts - self.scenario_min_ts)
        else:
            all_ts = [ev.timestamp for ev in self.events.values() if ev.timestamp is not None]
            scenario_span = max(0.0, max(all_ts) - min(all_ts)) if len(all_ts) >= 2 else 0.0

        cand_list = sorted(candidates)
        for idx_a in range(len(cand_list)):
            ha = cand_list[idx_a]
            for idx_b in range(idx_a + 1, len(cand_list)):
                hb = cand_list[idx_b]
                if (ha, hb) in link_pairs:
                    continue
                stamps = pair_index.get((ha, hb))
                if not stamps:
                    continue
                intervals = [windows[h] for h in (ha, hb) if h in windows]
                if not intervals:
                    continue
                intervals.sort()
                merged: list[tuple[float, float]] = []
                for lo, hi in intervals:
                    if not merged or lo > merged[-1][1]:
                        merged.append((lo, hi))
                    else:
                        merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
                total_cnt = len(stamps)
                if total_cnt <= 4:
                    wide_intervals = [
                        (windows[h][0] - 5400.0, windows[h][1] + 300.0)
                        for h in (ha, hb)
                        if h in windows
                    ]
                    wide_cnt = sum(
                        bisect.bisect_right(stamps, hi) - bisect.bisect_left(stamps, lo)
                        for lo, hi in wide_intervals
                    )
                    if wide_cnt > 0:
                        link_pairs.add((ha, hb))
                        link_pairs.add((hb, ha))
                        continue
                win_cnt = sum(
                    bisect.bisect_right(stamps, hi) - bisect.bisect_left(stamps, lo)
                    for lo, hi in merged
                )
                if win_cnt == 0:
                    continue
                if total_cnt <= max_routine_pair_records:
                    link_pairs.add((ha, hb))
                    link_pairs.add((hb, ha))
                    continue
                win_span = sum(max(0.0, hi - lo) for lo, hi in merged)
                total_span = max(scenario_span, stamps[-1] - stamps[0])
                bg_span = max(0.0, total_span - win_span)
                bg_cnt = max(0, total_cnt - win_cnt)
                if win_cnt >= 2 and bg_span >= 600.0:
                    if bg_cnt == 0:
                        link_pairs.add((ha, hb))
                        link_pairs.add((hb, ha))
                    else:
                        win_rate = win_cnt / max(win_span, 60.0)
                        bg_rate = bg_cnt / bg_span
                        if win_rate >= burst_rate_ratio * bg_rate:
                            link_pairs.add((ha, hb))
                            link_pairs.add((hb, ha))

        changed = True
        while changed:
            changed = False
            for h in candidates - linked:
                if any((a, h) in link_pairs or (ext_by_host[a] & ext_by_host[h]) for a in linked):
                    linked.add(h)
                    changed = True

        pruned_hosts = candidates - linked
        if not pruned_hosts:
            return list(pids), set()
        kept: list[str] = []
        for pid in pids:
            ev = self.events.get(pid)
            if ev is None or not ev.host:
                kept.append(pid)
                continue
            if self.is_sensor_host(ev.host):
                touched = self._sensor_event_endpoint_hosts(ev)
                if touched & pruned_hosts and not touched & linked:
                    continue
                kept.append(pid)
            elif ev.host in linked:
                kept.append(pid)
        return kept, pruned_hosts

    @classmethod
    def build(
        cls,
        *,
        scenario_name: str,
        index_path: Path,
        data_dir: Path,
        baseline: CrossScenarioBaseline,
        deadline: float | None = None,
    ) -> ScenarioEntityGraph:
        graph = cls(scenario_name)
        ip_votes: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        raw_ip_obs: dict[str, list[tuple[float, str, int]]] = defaultdict(list)
        failed_auth_by_pair: dict[tuple[str, str], list[tuple[float, str]]] = defaultdict(list)
        web_err_by_pair: dict[tuple[str, str], list[tuple[float, str, str]]] = defaultdict(list)
        local_tpl_counts = baseline.per_scenario_counts.get(scenario_name)
        kerb_spn_ips: dict[str, set[str]] = defaultdict(set)
        kerb_user_spn_counts: dict[tuple[str, str], int] = defaultdict(int)
        kerb_user_spns: dict[str, set[str]] = defaultdict(set)
        kerb_spn_total: dict[str, int] = defaultdict(int)

        def _record_ip_vote(ip: str, raw_h: str, weight: int, ts: float | None) -> None:
            if not ip or not raw_h or ip_class(ip) != "int":
                return
            h_clean = raw_h.strip().lower()
            if "." in h_clean and not h_clean.replace(".", "").isdigit():
                h_clean = h_clean.split(".", 1)[0]
            if not h_clean or h_clean in {"-", "localhost"}:
                return
            ip_votes[ip][h_clean] += weight
            if ts is not None:
                obs_list = raw_ip_obs[ip]
                if not obs_list or obs_list[-1][1] != h_clean or abs(ts - obs_list[-1][0]) >= 30.0:
                    obs_list.append((ts, h_clean, weight))

        retained_sysmon: list[NormalizedEvent] = []
        retained_winsec: list[NormalizedEvent] = []
        retained_ecar_ops: list[NormalizedEvent] = []
        retained_ecar_terms: list[NormalizedEvent] = []
        zeek_hosts: set[str] = set()
        endpoint_hosts: set[str] = set()
        host_pat = discover_scenario_host_pattern(data_dir)
        graph.baseline = baseline
        graph.host_pattern = host_pat

        local_img_counts = baseline.per_scenario_image_counts.get(scenario_name)
        if local_tpl_counts is None:
            computed_local_counts: dict[str, int] = defaultdict(int)
            computed_img_counts: dict[str, int] = defaultdict(int)
            pre_deadline = (
                time.monotonic() + min(25.0, max(5.0, (deadline - time.monotonic()) * 0.35))
                if deadline is not None
                else None
            )
            pre_scanned = 0
            for ev in iter_normalized_events(index_path, data_dir):
                pre_scanned += 1
                if pre_deadline is not None and (pre_scanned & 8191) == 0 and time.monotonic() >= pre_deadline:
                    break
                try:
                    tpl = build_template_key(ev, host_pattern=host_pat)
                    if tpl is not None:
                        th = hash_template(tpl)
                        if computed_local_counts[th] < 100:
                            computed_local_counts[th] += 1
                    img_k = build_image_key(ev, host_pattern=host_pat)
                    if img_k is not None:
                        ih = hash_template(img_k)
                        if computed_img_counts[ih] < 100:
                            computed_img_counts[ih] += 1
                except Exception:
                    continue
            local_tpl_counts = dict(computed_local_counts)
            if local_img_counts is None:
                local_img_counts = dict(computed_img_counts)

        for ev in iter_normalized_events(index_path, data_dir):
            graph.total_events += 1
            if deadline is not None and (graph.total_events & 8191) == 0 and time.monotonic() >= deadline:
                break
            try:
                graph.source_counts[ev.source_type] += 1
                fam = source_family(ev.source_type)
                if ev.timestamp is not None:
                    if graph.scenario_min_ts is None or ev.timestamp < graph.scenario_min_ts:
                        graph.scenario_min_ts = ev.timestamp
                    if graph.scenario_max_ts is None or ev.timestamp > graph.scenario_max_ts:
                        graph.scenario_max_ts = ev.timestamp
                if ev.host:
                    if ev.source_type.startswith("zeek_"):
                        zeek_hosts.add(ev.host.lower())
                    else:
                        endpoint_hosts.add(ev.host.lower())
                    h_alias = str(ev.extra.get("host_alias") or "").strip().lower()
                    if h_alias and h_alias != ev.host.lower():
                        graph.host_aliases[h_alias] = ev.host.lower()
                tpl = build_template_key(ev, host_pattern=host_pat)
                tpl_hash = hash_template(tpl) if tpl is not None else ""

                should_suppress_bg_rule = bool(
                    tpl_hash and baseline.should_suppress_rule(scenario_name, tpl_hash, source_family=fam)
                )

                if ev.source_type == "zeek_dhcp":
                    dhcp_ip = str(ev.extra.get("assigned_addr") or ev.src_ip or "").strip()
                    dhcp_host = str(ev.extra.get("host_name") or "").strip()
                    _record_ip_vote(dhcp_ip, dhcp_host, 2, ev.timestamp)

                if ev.event_type == "WinSec:4769":
                    enc = str(ev.extra.get("TicketEncryptionType", "")).lower()
                    svc = str(ev.target_path or ev.extra.get("ServiceName", "")).lower()
                    if enc in {"0x17", "23"} and is_kerberoast_candidate_spn(svc, ev.user):
                        su = _short_user(ev.user)
                        if ev.src_ip:
                            kerb_spn_ips[svc].add(ev.src_ip)
                        kerb_user_spn_counts[(su, svc)] += 1
                        kerb_spn_total[svc] += 1
                        if su:
                            kerb_user_spns[su].add(svc)

                if (
                    ev.timestamp is not None
                    and ev.host
                    and ev.src_ip
                    and ip_class(ev.src_ip) in {"int", "ext"}
                    and (
                        ev.event_type == "WinSec:4625"
                        or (
                            ev.source_type == "syslog"
                            and ev.action.lower() == "sshd"
                            and ev.extra.get("auth_outcome") == "failed"
                        )
                    )
                ):
                    failed_auth_by_pair[(ev.host.lower(), ev.src_ip)].append((ev.timestamp, ev.physical_id))

                if ev.dst_ip and ip_class(ev.dst_ip) == "ext":
                    graph.ext_ip_total_hits[ev.dst_ip] += 1
                if ev.src_ip and ip_class(ev.src_ip) == "ext":
                    graph.ext_ip_total_hits[ev.src_ip] += 1
                if ev.domain:
                    ext_dom = _norm_ext_domain(ev.domain)
                    if ext_dom:
                        graph.ext_dom_total_hits[ext_dom] += 1
                if (
                    ev.source_type in {"web_access", "zeek_http"}
                    and ev.timestamp is not None
                    and ev.src_ip
                    and ip_class(ev.src_ip) == "ext"
                    and str(ev.extra.get("status_code") or ev.action or "").strip() in {"400", "403", "404", "405", "500"}
                ):
                    web_err_by_pair[(ev.host.lower(), ev.src_ip)].append(
                        (ev.timestamp, ev.url.split("?", 1)[0][:120], ev.physical_id)
                    )

                rule_hits = evaluate_universal_rules(ev)
                if rule_hits and should_suppress_bg_rule:
                    rule_hits = [
                        h
                        for h in rule_hits
                        if h.score >= 0.86 or h.rule_id not in BG_SUPPRESSIBLE_RULES
                    ]
                if rule_hits:
                    graph.rule_hits_by_id[ev.physical_id].extend(rule_hits)

                if tpl_hash:
                    nscore = baseline.novelty_score(
                        scenario_name,
                        tpl_hash,
                        local_count=local_tpl_counts.get(tpl_hash, 1),
                        source_family=fam,
                    )
                    if nscore > 0.0:
                        graph.novelty_scores[ev.physical_id] = nscore

                img_k = build_image_key(ev, host_pattern=host_pat)
                if img_k is not None:
                    img_h = hash_template(img_k)
                    img_lcnt = local_img_counts.get(img_h, 1) if local_img_counts is not None else None
                    if baseline.is_novel_image(
                        scenario_name,
                        img_h,
                        source_family=fam,
                        local_count=img_lcnt,
                    ):
                        graph.novel_image_ids.add(ev.physical_id)

                if ev.source_type == "ecar" and ev.event_type == "eCAR:FLOW:CONNECT":
                    direction = str(ev.extra.get("direction", "")).upper()
                    if direction == "INBOUND":
                        _record_ip_vote(ev.dst_ip, ev.host, 3, ev.timestamp)
                    else:
                        _record_ip_vote(ev.src_ip, ev.host, 3, ev.timestamp)
                elif ev.source_type == "sysmon" and ev.action == "3":
                    initiated = str(ev.extra.get("Initiated", "")).strip().lower()
                    if initiated == "false":
                        _record_ip_vote(ev.dst_ip, ev.host, 2, ev.timestamp)
                    else:
                        _record_ip_vote(ev.src_ip, ev.host, 2, ev.timestamp)
                    src_hn = str(ev.extra.get("SourceHostname") or "").strip()
                    if src_hn:
                        _record_ip_vote(ev.src_ip, src_hn, 2, ev.timestamp)
                    dst_hn = str(ev.extra.get("DestinationHostname") or "").strip()
                    if dst_hn:
                        _record_ip_vote(ev.dst_ip, dst_hn, 2, ev.timestamp)
                elif ev.source_type == "win_security" and ev.action == "4624":
                    ws = str(ev.extra.get("WorkstationName", "")).strip()
                    _record_ip_vote(ev.src_ip, ws, 1, ev.timestamp)

                is_hit = bool(rule_hits or ev.physical_id in graph.novelty_scores)
                if not is_hit and ev.event_type in DROP_BACKGROUND_EVENT_TYPES:
                    continue
                if not is_hit and ev.source_type == "syslog":
                    prog = ev.action.lower()
                    low_sum = ev.summary.lower()
                    keep_syslog = (
                        prog in _ALWAYS_RETAIN_SYSLOG_PROGS
                        or (prog in _CONDITIONAL_SYSLOG_PROGS and any(tok in low_sum for tok in _SYSLOG_SIGNAL_TOKENS))
                        or any(tok in low_sum for tok in ("session opened", "new session", "accepted ", "command="))
                    )
                    if not keep_syslog:
                        continue

                graph.events[ev.physical_id] = ev
                if ev.event_type in {"eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "Sysmon:11"} and ev.host and ev.target_path:
                    npath = _norm_exact_path(ev.target_path)
                    if npath and not any(npath.endswith(ext) for ext in _GENERIC_CACHE_EXTS):
                        graph.file_write_events_by_path[(ev.host, npath)].append((ev.timestamp, ev.physical_id))
                if ev.event_type == "WinPS:4104":
                    sb_id = str(ev.extra.get("ScriptBlockId") or "").strip().lower()
                    if sb_id:
                        graph.ps4104_by_block[(ev.host, sb_id)].append(ev.physical_id)

                if ev.source_type == "ecar":
                    if ev.event_type == "eCAR:PROCESS:CREATE":
                        oid = ev.object_id or f"pid:{ev.pid}:{ev.linenumber}"
                        pkey = f"{ev.host}:{oid}"
                        node = ProcessNode(
                            key=pkey,
                            host=ev.host,
                            ecar_oid=oid,
                            parent_ecar_oid=ev.actor_id,
                            pid=ev.pid,
                            ppid=ev.ppid,
                            user=ev.user,
                            logon_id=ev.logon_id,
                            session_id=ev.session_id,
                            image=ev.image_path,
                            parent_image=ev.parent_image,
                            command_line=ev.command_line,
                            create_ts=ev.timestamp,
                            create_ids=[ev.physical_id],
                        )
                        graph.procs[pkey] = node
                        graph.proc_by_ecar_oid[(ev.host, oid)] = pkey
                        if ev.pid:
                            graph.procs_by_host_pid[(ev.host, ev.pid)].append(pkey)
                    elif ev.event_type == "eCAR:PROCESS:TERMINATE":
                        retained_ecar_terms.append(ev)
                    elif ev.event_type == "eCAR:USER_SESSION:LOGIN":
                        if ev.logon_id:
                            graph.ecar_logins_by_logon[(ev.host, ev.logon_id)].append(ev.physical_id)
                        if ev.session_id:
                            graph.ecar_logins_by_session[(ev.host, ev.session_id)].append(ev.physical_id)
                        if ev.src_ip and ip_class(ev.src_ip) in {"int", "ext"}:
                            graph.logins_by_host_src_ip[(ev.host, ev.src_ip)].append(ev.physical_id)
                    else:
                        retained_ecar_ops.append(ev)
                elif ev.source_type == "sysmon":
                    retained_sysmon.append(ev)
                elif ev.source_type in {"win_security", "win_xml"}:
                    retained_winsec.append(ev)
                elif ev.source_type.startswith("zeek_"):
                    graph._index_zeek_event(ev)
                elif ev.source_type == "syslog":
                    graph._index_syslog_event(ev)
                elif ev.source_type == "bash_history":
                    graph.bash_by_host_user[(ev.host, _short_user(ev.user))].append(ev.physical_id)
                elif ev.source_type == "web_access":
                    graph.web_by_host[ev.host].append(ev.physical_id)
            except Exception:
                continue

        graph.endpoint_hosts = endpoint_hosts
        graph.sensor_hosts = zeek_hosts - endpoint_hosts

        for ip, host_counts in ip_votes.items():
            resolved_counts: dict[str, int] = defaultdict(int)
            for raw_h, w in host_counts.items():
                canon_h = graph.resolve_host_name(raw_h)
                if canon_h:
                    resolved_counts[canon_h] += w
            if not resolved_counts:
                continue
            best_host = max(resolved_counts.items(), key=lambda item: item[1])[0]
            graph.ip_to_host[ip] = best_host
            for h_cand, w in resolved_counts.items():
                if h_cand == best_host or w >= 2:
                    graph.host_to_ips[h_cand].add(ip)
            obs_raw = raw_ip_obs.get(ip)
            if obs_raw:
                obs_canon = sorted(
                    ((ts, graph.resolve_host_name(h), w) for ts, h, w in obs_raw if graph.resolve_host_name(h)),
                    key=lambda item: item[0],
                )
                distinct_h = {h for _, h, _ in obs_canon}
                if len(distinct_h) >= 2:
                    graph._multi_host_ips.add(ip)
                    graph.ip_host_observations[ip] = obs_canon
                    graph._ip_obs_ts[ip] = [item[0] for item in obs_canon]

        graph._build_ext_entity_stats()
        graph._refine_kerberoast_hits(
            kerb_spn_ips=kerb_spn_ips,
            kerb_user_spn_counts=kerb_user_spn_counts,
            kerb_user_spns=kerb_user_spns,
            kerb_spn_total=kerb_spn_total,
        )
        graph._detect_bruteforce_bursts(failed_auth_by_pair)
        graph._detect_web_scan_bursts(web_err_by_pair)
        graph._attach_ecar_events(retained_ecar_terms, retained_ecar_ops)
        graph._attach_sysmon_events(retained_sysmon)
        graph._attach_winsec_events(retained_winsec)
        graph._wire_process_tree()
        graph._mark_process_signals()
        graph._build_clusters()
        graph._build_lateral_pair_index()
        graph._compact_post_build()
        return graph

    def _compact_post_build(self) -> None:
        if len(self.events) <= 25_000:
            return
        keep_ids: set[str] = set()
        keep_proc_keys: set[str] = set()
        cluster_windows_by_host: dict[str, list[tuple[float, float]]] = defaultdict(list)
        for c in self.clusters:
            keep_ids.update(c.event_ids)
            keep_proc_keys.update(c.process_keys)
            if c.start_ts is not None and c.end_ts is not None:
                for h in c.hosts:
                    if h and not self.is_sensor_host(h):
                        cluster_windows_by_host[h].append((c.start_ts - 180.0, c.end_ts + 180.0))
        keep_ids.update(self.novelty_scores.keys())
        keep_ids.update(self.rule_hits_by_id.keys())
        keep_ids.update(self.novel_image_ids)

        for pkey, node in self.procs.items():
            if (
                node.has_signal()
                or node.has_novel_image
                or node.flow_events
                or (node.logon_id and node.logon_id not in _SYSTEM_LOGON_IDS and node.zeek_uids)
            ):
                keep_proc_keys.add(pkey)
            elif node.create_ts is not None and node.host in cluster_windows_by_host:
                for lo, hi in cluster_windows_by_host[node.host]:
                    if lo <= node.create_ts <= hi:
                        keep_proc_keys.add(pkey)
                        break

        neighbor_keys: set[str] = set()
        for pkey in list(keep_proc_keys):
            node = self.procs.get(pkey)
            if node is None:
                continue
            if node.parent_key and node.parent_key in self.procs:
                neighbor_keys.add(node.parent_key)
            for ckey in node.child_keys[:8]:
                if ckey in self.procs:
                    neighbor_keys.add(ckey)
        keep_proc_keys.update(neighbor_keys)

        for pkey in keep_proc_keys:
            node = self.procs.get(pkey)
            if node is None:
                continue
            keep_ids.update(node.create_ids)
            keep_ids.update(node.term_ids)
            keep_ids.update(node.aux_ids)

        for pid, ev in self.events.items():
            if pid in keep_ids:
                continue
            if (
                ev.event_type in _COMPACT_RETAIN_TYPES
                or ev.source_type in {"syslog", "web_access", "bash_history"}
                or ev.source_type in _COMPACT_RETAIN_ZEEK_SOURCES
            ):
                keep_ids.add(pid)
                continue
            if ev.event_type in {"Sysmon:11", "eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "eCAR:FILE:READ", "eCAR:FILE:DELETE"}:
                npath = _norm_exact_path(ev.target_path)
                if npath and not any(npath.endswith(ext) for ext in _GENERIC_CACHE_EXTS):
                    keep_ids.add(pid)
                    continue
            if ev.event_type.startswith("eCAR:REGISTRY:"):
                tlow = ev.target_path.lower()
                if any(tok in tlow for tok in ("\\currentversion\\run", "\\services\\", "image file execution")):
                    keep_ids.add(pid)
                    continue
            if (
                ev.dst_port in _LATERAL_PORTS
                and ip_class(ev.dst_ip) == "int"
                and (ev.event_type in {"eCAR:FLOW:CONNECT", "Sysmon:3"} or ev.source_type == "zeek_conn")
            ):
                keep_ids.add(pid)
                continue
            if self.is_rare_ext_ip(ev.dst_ip) or self.is_rare_ext_ip(ev.src_ip):
                keep_ids.add(pid)

        keep_uids: set[str] = set()
        keep_fuids: set[str] = set()
        for pid in list(keep_ids):
            ev = self.events.get(pid)
            if ev is None or not ev.source_type.startswith("zeek_"):
                continue
            if ev.uid:
                keep_uids.add(ev.uid)
            conn_uids = ev.extra.get("conn_uids")
            if isinstance(conn_uids, list):
                for cu in conn_uids:
                    if cu:
                        keep_uids.add(str(cu))
            if ev.object_id:
                keep_fuids.add(ev.object_id)
                keep_uids.update(self.zeek_fuid_to_uids.get(ev.object_id, ()))
            certs = ev.extra.get("cert_chain_fuids")
            if isinstance(certs, list):
                for cf in certs:
                    if cf:
                        keep_fuids.add(str(cf))
        for uid in keep_uids:
            for zpid in self.zeek_by_uid.get(uid, ()):
                keep_ids.add(zpid)
                zev = self.events.get(zpid)
                if zev is not None:
                    if zev.object_id:
                        keep_fuids.add(zev.object_id)
                    certs = zev.extra.get("cert_chain_fuids")
                    if isinstance(certs, list):
                        for cf in certs:
                            if cf:
                                keep_fuids.add(str(cf))
        for fuid in keep_fuids:
            for zpid in self.zeek_by_fuid.get(fuid, ()):
                keep_ids.add(zpid)

        if len(keep_ids) >= len(self.events):
            return

        self.events = {pid: ev for pid, ev in self.events.items() if pid in keep_ids}
        self.zeek_by_uid = defaultdict(
            list,
            {u: kept for u, pids in self.zeek_by_uid.items() if (kept := [p for p in pids if p in keep_ids])},
        )
        self.zeek_by_fuid = defaultdict(
            list,
            {f: kept for f, pids in self.zeek_by_fuid.items() if (kept := [p for p in pids if p in keep_ids])},
        )
        self.zeek_conn_by_tuple.clear()
        self.zeek_dns_by_src_dom.clear()
        self.file_write_events_by_path = defaultdict(
            list,
            {
                k: kept
                for k, rows in self.file_write_events_by_path.items()
                if (kept := [(ts, p) for ts, p in rows if p in keep_ids])
            },
        )
        retained_procs: dict[str, ProcessNode] = {}
        for pkey, node in self.procs.items():
            node.create_ids = [p for p in node.create_ids if p in keep_ids]
            node.term_ids = [p for p in node.term_ids if p in keep_ids]
            if node.action_ids:
                node.action_ids = [p for p in node.action_ids if p in keep_ids]
            if node.module_events:
                node.module_events = [m for m in node.module_events if m.physical_id in keep_ids]
            if node.flow_events:
                node.flow_events = [f for f in node.flow_events if f.physical_id in keep_ids]
            if node.aux_ids:
                node.aux_ids = [p for p in node.aux_ids if p in keep_ids]
            if (
                pkey in keep_proc_keys
                or node.create_ids
                or node.term_ids
                or node.action_ids
                or node.module_events
                or node.flow_events
                or node.aux_ids
            ):
                retained_procs[pkey] = node
        self.procs = retained_procs
        self.proc_by_ecar_oid = {k: v for k, v in self.proc_by_ecar_oid.items() if v in retained_procs}
        self.proc_by_sysmon_guid = {k: v for k, v in self.proc_by_sysmon_guid.items() if v in retained_procs}
        self.procs_by_host_pid = defaultdict(
            list,
            {k: kept for k, pks in self.procs_by_host_pid.items() if (kept := [p for p in pks if p in retained_procs])},
        )

    def _detect_web_scan_bursts(
        self,
        web_err_by_pair: dict[tuple[str, str], list[tuple[float, str, str]]],
    ) -> None:
        for (host, src_ip), rows in web_err_by_pair.items():
            if len(rows) < 12:
                continue
            rows.sort(key=lambda item: (item[0], item[2]))
            best_window: list[tuple[float, str, str]] = []
            left = 0
            path_counts: Counter[str] = Counter()
            for right in range(len(rows)):
                path_counts[rows[right][1]] += 1
                while rows[right][0] - rows[left][0] > 120.0:
                    p_old = rows[left][1]
                    path_counts[p_old] -= 1
                    if path_counts[p_old] <= 0:
                        del path_counts[p_old]
                    left += 1
                win_len = right - left + 1
                if win_len >= 12 and len(path_counts) >= 8 and win_len > len(best_window):
                    best_window = rows[left : right + 1]
            if not best_window:
                continue
            picked = [best_window[0], best_window[len(best_window) // 2], best_window[-1]]
            seen_p: set[str] = set()
            for _, _, pid in picked:
                if pid in seen_p or pid not in self.events:
                    continue
                seen_p.add(pid)
                self.rule_hits_by_id[pid].append(
                    CandidateHit(
                        physical_id=pid,
                        detector="universal_rules",
                        rule_id="RECON_WEB_SCAN_BURST",
                        score=0.82,
                        tactics=("TA0043",),
                        reason=f"Web path scanning burst ({len(best_window)} error requests in 120s) on {host} from {src_ip}",
                    )
                )

    def _detect_bruteforce_bursts(
        self,
        failed_auth_by_pair: dict[tuple[str, str], list[tuple[float, str]]],
    ) -> None:
        for (host, src_ip), rows in failed_auth_by_pair.items():
            thresh = 5 if ip_class(src_ip) == "ext" else 8
            if len(rows) < thresh:
                continue
            rows.sort(key=lambda item: (item[0], item[1]))
            best_window: list[tuple[float, str]] = []
            left = 0
            for right in range(len(rows)):
                while rows[right][0] - rows[left][0] > 120.0:
                    left += 1
                win_len = right - left + 1
                if win_len >= thresh and win_len > len(best_window):
                    best_window = rows[left : right + 1]
            if not best_window:
                continue
            picked = [best_window[0], best_window[-1]]
            if len(best_window) >= 3:
                picked.append(best_window[len(best_window) // 2])
            seen_p: set[str] = set()
            for _, pid in picked:
                if pid in seen_p or pid not in self.events:
                    continue
                seen_p.add(pid)
                self.rule_hits_by_id[pid].append(
                    CandidateHit(
                        physical_id=pid,
                        detector="universal_rules",
                        rule_id="CRED_AUTH_BRUTEFORCE",
                        score=0.83,
                        tactics=("TA0006",),
                        reason=f"Authentication brute-force burst ({len(best_window)} failures within 120s) on {host} from {src_ip}",
                    )
                )

    def _refine_kerberoast_hits(
        self,
        *,
        kerb_spn_ips: dict[str, set[str]],
        kerb_user_spn_counts: dict[tuple[str, str], int],
        kerb_user_spns: dict[str, set[str]],
        kerb_spn_total: dict[str, int],
    ) -> None:
        if not kerb_spn_total:
            return
        to_remove: list[str] = []
        for pid, hits in list(self.rule_hits_by_id.items()):
            if not any(h.rule_id == "CRED_KERBEROAST_RC4" for h in hits):
                continue
            ev = self.events.get(pid)
            if ev is None:
                continue
            svc = str(ev.target_path or ev.extra.get("ServiceName", "")).lower()
            if not is_kerberoast_candidate_spn(svc, ev.user):
                to_remove.append(pid)
                continue
            su = _short_user(ev.user)
            distinct_spns = len(kerb_user_spns.get(su, ())) if su else 0
            host_cnt = len(kerb_spn_ips.get(svc, ()))
            pair_cnt = kerb_user_spn_counts.get((su, svc), 1)
            svc_tot = kerb_spn_total.get(svc, 1)

            updated: list[CandidateHit] = []
            for h in hits:
                if h.rule_id != "CRED_KERBEROAST_RC4":
                    updated.append(h)
                    continue
                if distinct_spns >= 3:
                    updated.append(
                        CandidateHit(
                            physical_id=h.physical_id,
                            detector=h.detector,
                            rule_id=h.rule_id,
                            score=0.92,
                            tactics=h.tactics,
                            reason=h.reason,
                            tags=h.tags,
                        )
                    )
                elif host_cnt >= 2 or pair_cnt >= 4 or svc_tot >= 6:
                    continue
                elif svc_tot <= 2 and host_cnt <= 1:
                    updated.append(
                        CandidateHit(
                            physical_id=h.physical_id,
                            detector=h.detector,
                            rule_id=h.rule_id,
                            score=0.90,
                            tactics=h.tactics,
                            reason=h.reason,
                            tags=h.tags,
                        )
                    )
                else:
                    updated.append(h)
            if updated:
                self.rule_hits_by_id[pid] = updated
            else:
                to_remove.append(pid)
        for pid in to_remove:
            self.rule_hits_by_id.pop(pid, None)

    def _index_zeek_event(self, ev: NormalizedEvent) -> None:
        stream = ev.source_type[5:]
        if ev.uid:
            self.zeek_by_uid[ev.uid].append(ev.physical_id)
        conn_uids = ev.extra.get("conn_uids")
        if isinstance(conn_uids, list):
            for cu in conn_uids:
                s_cu = str(cu).strip()
                if s_cu and s_cu != ev.uid:
                    self.zeek_by_uid[s_cu].append(ev.physical_id)
        if ev.object_id:
            self.zeek_by_fuid[ev.object_id].append(ev.physical_id)
            if ev.uid:
                self.zeek_fuid_to_uids[ev.object_id].add(ev.uid)
            if isinstance(conn_uids, list):
                for cu in conn_uids:
                    s_cu = str(cu).strip()
                    if s_cu:
                        self.zeek_fuid_to_uids[ev.object_id].add(s_cu)
        cert_fuids = ev.extra.get("cert_chain_fuids")
        if isinstance(cert_fuids, list) and ev.uid:
            for cf in cert_fuids:
                s_cf = str(cf).strip()
                if s_cf:
                    self.zeek_fuid_to_uids[s_cf].add(ev.uid)
        if stream == "conn" and ev.src_ip and ev.dst_ip and ev.uid:
            self.zeek_conn_by_tuple[(ev.src_ip, ev.src_port, ev.dst_ip, ev.dst_port)].append(
                (ev.timestamp or 0.0, ev.uid)
            )
        elif stream == "dns" and ev.src_ip and ev.domain and ev.uid:
            self.zeek_dns_by_src_dom[(ev.src_ip, ev.domain.lower())].append(
                (ev.timestamp or 0.0, ev.uid)
            )

    def _index_syslog_event(self, ev: NormalizedEvent) -> None:
        prog = ev.action.lower()
        low_sum = ev.summary.lower()
        if ev.session_id:
            self.syslog_by_session[(ev.host, ev.session_id)].append(ev.physical_id)
        is_accepted_auth = (
            ev.extra.get("auth_outcome") == "accepted"
            or "session opened" in low_sum
            or "new session" in low_sum
            or "accepted " in low_sum
        )
        if is_accepted_auth:
            if ev.user:
                self.syslog_auth_by_host_user[(ev.host, _short_user(ev.user))].append(ev.physical_id)
            if ev.src_ip and ip_class(ev.src_ip) in {"int", "ext"}:
                self.logins_by_host_src_ip[(ev.host, ev.src_ip)].append(ev.physical_id)
        if prog == "sudo":
            self.syslog_sudo_by_host[ev.host].append(ev.physical_id)

    def _attach_ecar_events(
        self,
        terms: list[NormalizedEvent],
        ops: list[NormalizedEvent],
    ) -> None:
        for ev in terms:
            pkey = self.proc_by_ecar_oid.get((ev.host, ev.object_id)) if ev.object_id else None
            if pkey is None and ev.pid:
                pkey = self._match_proc_by_pid_time(ev.host, ev.pid, ev.timestamp, is_term=True)
            if pkey is not None:
                node = self.procs[pkey]
                node.term_ids.append(ev.physical_id)
                if ev.timestamp is not None:
                    node.term_ts = ev.timestamp

        for ev in ops:
            pkey = self.proc_by_ecar_oid.get((ev.host, ev.actor_id)) if ev.actor_id else None
            if pkey is None and ev.pid:
                pkey = self._match_proc_by_pid_time(ev.host, ev.pid, ev.timestamp, is_term=False)
            if pkey is None:
                continue
            node = self.procs[pkey]
            if ev.event_type == "eCAR:MODULE:LOAD":
                node.module_events.append(ev)
            elif ev.event_type == "eCAR:FLOW:CONNECT":
                node.flow_events.append(ev)
            else:
                node.action_ids.append(ev.physical_id)
                if ev.event_type == "eCAR:THREAD:REMOTE_CREATE" or (
                    ev.event_type == "eCAR:PROCESS:OPEN"
                    and (ev.physical_id in self.rule_hits_by_id or ev.physical_id in self.novelty_scores)
                ):
                    tgt_oid = str(ev.extra.get("target_process_uuid") or ev.object_id or "").strip()
                    tgt_key = self.proc_by_ecar_oid.get((ev.host, tgt_oid)) if tgt_oid else None
                    if tgt_key is None:
                        tgt_pid = str(ev.extra.get("target_pid") or "").strip()
                        if tgt_pid:
                            tgt_key = self._match_proc_by_pid_time(
                                ev.host,
                                tgt_pid,
                                ev.timestamp,
                                is_create=False,
                                image_hint=ev.target_path,
                            )
                    if tgt_key and tgt_key != pkey:
                        self.proc_injection_edges.append((pkey, tgt_key, ev.event_type))

    def _match_proc_by_pid_time(
        self,
        host: str,
        pid: str,
        ts: float | None,
        *,
        is_create: bool = False,
        is_term: bool = False,
        max_delta: float = 5.0,
        image_hint: str = "",
    ) -> str | None:
        cands = self.procs_by_host_pid.get((host, pid))
        if not cands:
            return None
        if len(cands) == 1 and ts is None:
            return cands[0]
        hint_base = _basename(image_hint)
        best_key: str | None = None
        best_dist = float("inf")
        for pkey in cands:
            node = self.procs[pkey]
            if is_create:
                if node.create_ts is None or ts is None:
                    dist = 0.0
                else:
                    dist = abs(ts - node.create_ts)
                    if dist > max_delta:
                        continue
                if hint_base and node.image and _basename(node.image) != hint_base:
                    dist += 10.0
                if dist < best_dist:
                    best_dist = dist
                    best_key = pkey
            elif is_term:
                if node.term_ts is not None and ts is not None:
                    dist = abs(ts - node.term_ts)
                    if dist <= max_delta and dist < best_dist:
                        best_dist = dist
                        best_key = pkey
                elif (
                    node.create_ts is not None
                    and ts is not None
                    and node.create_ts - 2.0 <= ts <= node.create_ts + 86400.0
                ):
                    dist = abs(ts - node.create_ts) + 100.0
                    if dist < best_dist:
                        best_dist = dist
                        best_key = pkey
            else:
                if node.create_ts is not None and ts is not None:
                    end = node.term_ts + 5.0 if node.term_ts is not None else node.create_ts + 86400.0
                    if node.create_ts - 5.0 <= ts <= end:
                        dist = abs(ts - node.create_ts)
                        if dist < best_dist:
                            best_dist = dist
                            best_key = pkey
        return best_key

    def _attach_sysmon_events(self, sysmon_events: list[NormalizedEvent]) -> None:
        others: list[NormalizedEvent] = []
        for ev in sysmon_events:
            if ev.action != "1":
                others.append(ev)
                continue
            pkey = self._match_proc_by_pid_time(
                ev.host,
                ev.pid,
                ev.timestamp,
                is_create=True,
                max_delta=5.0,
                image_hint=ev.image_path,
            )
            if pkey is not None:
                node = self.procs[pkey]
                node.create_ids.append(ev.physical_id)
                if ev.object_id:
                    node.sysmon_guid = ev.object_id
                    self.proc_by_sysmon_guid[(ev.host, ev.object_id)] = pkey
                if ev.actor_id and not node.parent_sysmon_guid:
                    node.parent_sysmon_guid = ev.actor_id
            else:
                guid = ev.object_id or f"pid:{ev.pid}:{ev.linenumber}"
                pkey = f"{ev.host}:sys:{guid}"
                node = ProcessNode(
                    key=pkey,
                    host=ev.host,
                    sysmon_guid=guid,
                    parent_sysmon_guid=ev.actor_id,
                    pid=ev.pid,
                    ppid=ev.ppid,
                    user=ev.user,
                    logon_id=ev.logon_id,
                    image=ev.image_path,
                    parent_image=ev.parent_image,
                    command_line=ev.command_line,
                    create_ts=ev.timestamp,
                    create_ids=[ev.physical_id],
                )
                self.procs[pkey] = node
                if ev.object_id:
                    self.proc_by_sysmon_guid[(ev.host, ev.object_id)] = pkey
                if ev.pid:
                    self.procs_by_host_pid[(ev.host, ev.pid)].append(pkey)

        for ev in others:
            pkey = self.proc_by_sysmon_guid.get((ev.host, ev.object_id)) if ev.object_id else None
            if pkey is None and ev.pid:
                pkey = self._match_proc_by_pid_time(
                    ev.host,
                    ev.pid,
                    ev.timestamp,
                    is_term=(ev.action == "5"),
                )
            if pkey is None:
                if ev.physical_id in self.novelty_scores or ev.physical_id in self.rule_hits_by_id:
                    guid = ev.object_id or f"anon:{ev.pid}:{ev.linenumber}"
                    pkey = f"{ev.host}:sys:{guid}"
                    if pkey not in self.procs:
                        node = ProcessNode(
                            key=pkey,
                            host=ev.host,
                            sysmon_guid=ev.object_id,
                            pid=ev.pid,
                            user=ev.user,
                            image=ev.image_path,
                            create_ts=ev.timestamp,
                        )
                        self.procs[pkey] = node
                        if ev.object_id:
                            self.proc_by_sysmon_guid[(ev.host, ev.object_id)] = pkey
                        if ev.pid:
                            self.procs_by_host_pid[(ev.host, ev.pid)].append(pkey)
                else:
                    continue
            node = self.procs[pkey]
            if ev.action == "5":
                node.term_ids.append(ev.physical_id)
                if ev.timestamp is not None and node.term_ts is None:
                    node.term_ts = ev.timestamp
            elif ev.action == "7":
                node.module_events.append(ev)
                if ev.target_path:
                    node.sysmon7_targets.add(_norm_exact_path(ev.target_path))
            elif ev.action == "3":
                node.flow_events.append(ev)
            else:
                node.action_ids.append(ev.physical_id)
                if ev.action == "8" or (
                    ev.action == "10"
                    and (ev.physical_id in self.rule_hits_by_id or ev.physical_id in self.novelty_scores)
                ):
                    tguid = str(ev.extra.get("TargetProcessGuid") or ev.extra.get("TargetProcessGUID") or "").strip().lower()
                    tgt_key = self.proc_by_sysmon_guid.get((ev.host, tguid)) if tguid else None
                    if tgt_key is None:
                        tpid = str(ev.extra.get("target_pid") or "").strip()
                        if tpid:
                            tgt_key = self._match_proc_by_pid_time(
                                ev.host,
                                tpid,
                                ev.timestamp,
                                is_create=False,
                                image_hint=ev.target_path,
                            )
                    if tgt_key and tgt_key != pkey:
                        self.proc_injection_edges.append((pkey, tgt_key, ev.event_type))

    def _attach_winsec_events(self, winsec_events: list[NormalizedEvent]) -> None:
        for ev in winsec_events:
            eid = ev.action
            if eid == "4624":
                if ev.logon_id:
                    self.winsec_4624_by_logon[(ev.host, ev.logon_id)].append(ev.physical_id)
                if ev.src_ip and ip_class(ev.src_ip) in {"int", "ext"}:
                    self.logins_by_host_src_ip[(ev.host, ev.src_ip)].append(ev.physical_id)
            elif eid == "4688":
                pkey = self._match_proc_by_pid_time(
                    ev.host,
                    ev.pid,
                    ev.timestamp,
                    is_create=True,
                    max_delta=5.0,
                    image_hint=ev.image_path,
                )
                if pkey is not None:
                    self.procs[pkey].create_ids.append(ev.physical_id)
                else:
                    pkey = f"{ev.host}:sec:{ev.pid}:{ev.linenumber}"
                    node = ProcessNode(
                        key=pkey,
                        host=ev.host,
                        pid=ev.pid,
                        ppid=ev.ppid,
                        user=ev.user,
                        logon_id=ev.logon_id,
                        image=ev.image_path,
                        parent_image=ev.parent_image,
                        command_line=ev.command_line,
                        create_ts=ev.timestamp,
                        create_ids=[ev.physical_id],
                    )
                    self.procs[pkey] = node
                    if ev.pid:
                        self.procs_by_host_pid[(ev.host, ev.pid)].append(pkey)
            elif eid == "4689":
                pkey = self._match_proc_by_pid_time(
                    ev.host,
                    ev.pid,
                    ev.timestamp,
                    is_term=True,
                    max_delta=5.0,
                )
                if pkey is not None:
                    node = self.procs[pkey]
                    node.term_ids.append(ev.physical_id)
                    if ev.timestamp is not None and node.term_ts is None:
                        node.term_ts = ev.timestamp
            elif ev.event_type == "WinPS:4104" and ev.pid:
                pkey = self._match_proc_by_pid_time(
                    ev.host,
                    ev.pid,
                    ev.timestamp,
                    is_create=False,
                    image_hint="powershell.exe",
                )
                if pkey is not None:
                    self.procs[pkey].action_ids.append(ev.physical_id)

    def _wire_process_tree(self) -> None:
        for pkey, node in self.procs.items():
            parent_key = ""
            if node.parent_ecar_oid:
                parent_key = self.proc_by_ecar_oid.get((node.host, node.parent_ecar_oid), "")
            if not parent_key and node.parent_sysmon_guid:
                parent_key = self.proc_by_sysmon_guid.get((node.host, node.parent_sysmon_guid), "")
            if not parent_key and node.ppid and node.create_ts is not None:
                cand_parent = self._match_proc_by_pid_time(
                    node.host,
                    node.ppid,
                    node.create_ts,
                    is_create=False,
                    image_hint=node.parent_image,
                )
                if cand_parent and cand_parent != pkey:
                    pnode = self.procs[cand_parent]
                    pbase = _basename(pnode.image)
                    hint_base = _basename(node.parent_image)
                    if (
                        pnode.create_ts is None
                        or pnode.create_ts <= node.create_ts + 2.0
                    ) and (not hint_base or not pbase or pbase == hint_base):
                        parent_key = cand_parent
            if parent_key and parent_key != pkey:
                node.parent_key = parent_key
                self.procs[parent_key].child_keys.append(pkey)

    def _mark_process_signals(self) -> None:
        for node in self.procs.values():
            for pid in node.create_ids:
                if pid in self.novel_image_ids:
                    node.has_novel_image = True
                ns = self.novelty_scores.get(pid, 0.0)
                rh = self.rule_hits_by_id.get(pid, [])
                if ns > 0.0 or rh:
                    node.is_create_seed = True
                    node.seed_ids.append(pid)
                    node.max_novelty = max(node.max_novelty, ns)
                    node.rule_hits.extend(rh)
            for pid in (
                *node.action_ids,
                *(mev.physical_id for mev in node.module_events),
                *(fev.physical_id for fev in node.flow_events),
            ):
                ns = self.novelty_scores.get(pid, 0.0)
                rh = self.rule_hits_by_id.get(pid, [])
                if ns > 0.0 or rh:
                    node.seed_ids.append(pid)
                    node.max_novelty = max(node.max_novelty, ns)
                    node.rule_hits.extend(rh)

    def _match_zeek_for_flow(self, ev: NormalizedEvent) -> list[str]:
        if not (ev.src_ip and ev.dst_ip):
            return []
        cands = self.zeek_conn_by_tuple.get((ev.src_ip, ev.src_port, ev.dst_ip, ev.dst_port))
        if not cands:
            return []
        ts = ev.timestamp or 0.0
        matched: list[str] = []
        for zts, uid in cands:
            if abs(zts - ts) <= 12.0:
                matched.append(uid)
        return matched

    def _expand_zeek_uid(self, uid: str) -> list[str]:
        ids: list[str] = []
        seen: set[str] = set()
        fuids: set[str] = set()
        for pid in self.zeek_by_uid.get(uid, []):
            if pid not in seen:
                seen.add(pid)
                ids.append(pid)
            ev = self.events.get(pid)
            if ev is not None:
                if ev.object_id:
                    fuids.add(ev.object_id)
                certs = ev.extra.get("cert_chain_fuids")
                if isinstance(certs, list):
                    for cf in certs:
                        if cf:
                            fuids.add(str(cf))
        for fuid in fuids:
            for pid in self.zeek_by_fuid.get(fuid, []):
                if pid not in seen:
                    seen.add(pid)
                    ids.append(pid)
        return ids

    def _build_clusters(self) -> None:
        seed_proc_keys: set[str] = {k for k, n in self.procs.items() if n.has_signal()}
        claimed_event_ids: set[str] = set()

        zeek_uid_to_proc: dict[str, str] = {}
        for pkey, node in self.procs.items():
            is_container = _basename(node.image) in _CONTAINER_BASENAMES
            for fev in node.flow_events:
                for uid in self._match_zeek_for_flow(fev):
                    zeek_uid_to_proc[uid] = pkey
                    node.zeek_uids.add(uid)
            for aid in node.action_ids:
                ev = self.events[aid]
                if ev.event_type == "Sysmon:22" and ev.domain:
                    if is_container and aid not in self.novelty_scores and aid not in self.rule_hits_by_id:
                        continue
                    for hip in self.host_to_ips.get(node.host, ()):
                        for zts, uid in self.zeek_dns_by_src_dom.get((hip, ev.domain.lower()), ()):
                            if ev.timestamp is None or abs(zts - ev.timestamp) <= 12.0:
                                zeek_uid_to_proc[uid] = pkey
                                node.zeek_uids.add(uid)

        seed_zeek_uids: set[str] = set()
        for pid, ev in self.events.items():
            if not ev.source_type.startswith("zeek_"):
                continue
            if pid not in self.novelty_scores and pid not in self.rule_hits_by_id:
                continue
            uids: set[str] = set()
            if ev.uid and ev.uid in self.zeek_by_uid:
                uids.add(ev.uid)
            if ev.object_id and ev.object_id in self.zeek_fuid_to_uids:
                uids.update(self.zeek_fuid_to_uids[ev.object_id])
            for uid in uids:
                seed_zeek_uids.add(uid)
                owner = zeek_uid_to_proc.get(uid)
                if owner is not None:
                    seed_proc_keys.add(owner)
                    node = self.procs[owner]
                    node.max_novelty = max(node.max_novelty, self.novelty_scores.get(pid, 0.0))
                    node.rule_hits.extend(self.rule_hits_by_id.get(pid, []))

        dsu = _DisjointSet()
        for pkey in list(seed_proc_keys):
            dsu.find(f"P:{pkey}")

        queue = list(seed_proc_keys)
        visited_down = set(seed_proc_keys)
        while queue:
            pkey = queue.pop()
            node = self.procs[pkey]
            base = _basename(node.image)
            if base in _CONTAINER_BASENAMES or _is_interactive_shell_node(node):
                continue
            if not node.is_create_seed and not any(h.score >= 0.85 for h in node.rule_hits):
                continue
            for ckey in node.child_keys:
                if ckey not in visited_down:
                    visited_down.add(ckey)
                    seed_proc_keys.add(ckey)
                    queue.append(ckey)
                dsu.union(f"P:{pkey}", f"P:{ckey}")

        for pkey in list(seed_proc_keys):
            node = self.procs[pkey]
            if node.parent_key and node.parent_key in seed_proc_keys:
                pnode = self.procs[node.parent_key]
                pbase = _basename(pnode.image)
                if pbase not in _CONTAINER_BASENAMES and not _is_interactive_shell_node(pnode):
                    dsu.union(f"P:{pkey}", f"P:{node.parent_key}")

        bash_ts_by_host_user: dict[tuple[str, str], tuple[list[float], list[str]]] = {}
        for key, bpids in self.bash_by_host_user.items():
            rows = sorted(
                ((self.events[b].timestamp, b) for b in bpids if self.events[b].timestamp is not None),
                key=lambda item: item[0],
            )
            if rows:
                bash_ts_by_host_user[key] = ([r[0] for r in rows], [r[1] for r in rows])

        sudo_ts_by_host: dict[str, tuple[list[float], list[str]]] = {}
        for h, spids in self.syslog_sudo_by_host.items():
            rows = sorted(
                ((self.events[s].timestamp, s) for s in spids if self.events[s].timestamp is not None),
                key=lambda item: item[0],
            )
            if rows:
                sudo_ts_by_host[h] = ([r[0] for r in rows], [r[1] for r in rows])

        for pkey in list(seed_proc_keys):
            node = self.procs[pkey]
            if node.create_ts is None:
                continue
            cts = node.create_ts
            su = _short_user(node.user)
            if su:
                b_idx = bash_ts_by_host_user.get((node.host, su))
                if b_idx is not None:
                    bts, bpids = b_idx
                    lo = bisect.bisect_left(bts, cts - 5.0)
                    hi = bisect.bisect_right(bts, cts + 5.0)
                    img_base = _basename(node.image) if node.image else ""
                    for i in range(lo, hi):
                        bpid = bpids[i]
                        bev = self.events[bpid]
                        if (
                            bpid in self.novelty_scores
                            or bpid in self.rule_hits_by_id
                            or (img_base and img_base in bev.command_line.lower())
                        ):
                            node.aux_ids.append(bpid)
                            node.rule_hits.extend(self.rule_hits_by_id.get(bpid, []))
                            claimed_event_ids.add(bpid)
            s_idx = sudo_ts_by_host.get(node.host)
            if s_idx is not None:
                sts, spids = s_idx
                lo = bisect.bisect_left(sts, cts - 5.0)
                hi = bisect.bisect_right(sts, cts + 5.0)
                node_cmd_low = node.command_line.lower() if node.command_line else ""
                for i in range(lo, hi):
                    spid = spids[i]
                    sev = self.events[spid]
                    if (
                        (sev.pid and sev.pid == node.pid)
                        or (node_cmd_low and sev.command_line and sev.command_line.lower() in node_cmd_low)
                    ):
                        node.aux_ids.append(spid)
                        node.rule_hits.extend(self.rule_hits_by_id.get(spid, []))
                        claimed_event_ids.add(spid)

        high_signal_shell_groups: dict[str, list[str]] = defaultdict(list)
        for pkey in list(seed_proc_keys):
            node = self.procs[pkey]
            if node.parent_key and node.parent_key in self.procs:
                pnode = self.procs[node.parent_key]
                if _is_interactive_shell_node(pnode) and (
                    node.has_novel_image or bool(node.rule_hits)
                ):
                    high_signal_shell_groups[node.parent_key].append(pkey)
        for children in high_signal_shell_groups.values():
            for i in range(1, len(children)):
                dsu.union(f"P:{children[0]}", f"P:{children[i]}")

        file_prod_by_oid: dict[tuple[str, str], list[tuple[float | None, str, str]]] = defaultdict(list)
        file_prod_by_path: dict[tuple[str, str], list[tuple[float | None, str, str]]] = defaultdict(list)
        file_prods_by_host: dict[str, list[tuple[str, str, float | None, str]]] = defaultdict(list)
        container_file_drops: dict[tuple[str, str], list[tuple[float | None, str]]] = defaultdict(list)

        for pkey, node in self.procs.items():
            is_cont = _basename(node.image) in _CONTAINER_BASENAMES
            is_seed_p = pkey in seed_proc_keys
            if not is_seed_p and not is_cont:
                continue
            for aid in node.action_ids:
                ev = self.events[aid]
                if ev.event_type not in {"eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "Sysmon:11"}:
                    continue
                npath = _norm_exact_path(ev.target_path)
                if not npath or any(npath.endswith(ext) for ext in _GENERIC_CACHE_EXTS):
                    continue
                if is_cont and npath.endswith(_CONTAINER_DROP_EXTS):
                    container_file_drops[(node.host, npath)].append((ev.timestamp, aid))
                if not is_seed_p or is_cont:
                    continue
                if ev.object_id and ev.source_type == "ecar":
                    file_prod_by_oid[(node.host, ev.object_id)].append((ev.timestamp, pkey, aid))
                file_prod_by_path[(node.host, npath)].append((ev.timestamp, pkey, aid))
                fname = _basename(npath)
                if len(npath) >= 12 and len(fname) >= 4:
                    file_prods_by_host[node.host].append((fname, npath, ev.timestamp, pkey))

        def _match_unambiguous_writer(
            entries: list[tuple[float | None, str, str]],
            consume_ts: float | None,
            consumer_pkey: str,
        ) -> str | None:
            valid = [
                (wts, pk)
                for wts, pk, _ in entries
                if pk != consumer_pkey and (wts is None or consume_ts is None or wts <= consume_ts + 2.0)
            ]
            if not valid:
                return None
            distinct_pks = {pk for _, pk in valid}
            if len(distinct_pks) == 1:
                return next(iter(distinct_pks))
            return None

        def _latest_container_drop(
            entries: list[tuple[float | None, str]],
            consume_ts: float | None,
        ) -> str | None:
            valid = [
                (wts if wts is not None else -1.0, aid)
                for wts, aid in entries
                if wts is None or consume_ts is None or wts <= consume_ts + 2.0
            ]
            if not valid:
                return None
            valid.sort(key=lambda item: (item[0], item[1]))
            return valid[-1][1]

        file_prods_by_host_tok: dict[str, dict[str, list[tuple[str, str, float | None, str]]]] = defaultdict(
            lambda: defaultdict(list)
        )
        for h, prods in file_prods_by_host.items():
            if len(prods) > 16:
                tok_map = file_prods_by_host_tok[h]
                for fname, fpath, wts, prod_k in prods:
                    toks = _CMD_TOKEN_RE.findall(fname)
                    key_tok = toks[-1] if toks else fname
                    tok_map[key_tok].append((fname, fpath, wts, prod_k))

        weak_read_procs: set[str] = set()
        file_bridged_seeds: list[str] = []
        for pkey, node in self.procs.items():
            matched_strong: set[str] = set()
            matched_read: set[str] = set()
            img_p = _norm_exact_path(node.image)
            if img_p and (node.host, img_p) in file_prod_by_path:
                prod_k = _match_unambiguous_writer(file_prod_by_path[(node.host, img_p)], node.create_ts, pkey)
                if prod_k:
                    matched_strong.add(prod_k)
            host_prods = file_prods_by_host.get(node.host)
            if host_prods and node.command_line:
                cmd_low = node.command_line.replace("\\", "/").lower()
                path_writers: dict[str, set[str]] = defaultdict(set)
                if len(host_prods) <= 16:
                    for fname, fpath, wts, prod_k in host_prods:
                        if (
                            prod_k != pkey
                            and fname in cmd_low
                            and fpath in cmd_low
                            and (wts is None or node.create_ts is None or wts <= node.create_ts + 2.0)
                        ):
                            path_writers[fpath].add(prod_k)
                else:
                    tok_map = file_prods_by_host_tok[node.host]
                    for tok in set(_CMD_TOKEN_RE.findall(cmd_low)):
                        for fname, fpath, wts, prod_k in tok_map.get(tok, ()):
                            if (
                                prod_k != pkey
                                and fname in cmd_low
                                and fpath in cmd_low
                                and (wts is None or node.create_ts is None or wts <= node.create_ts + 2.0)
                            ):
                                path_writers[fpath].add(prod_k)
                for writers in path_writers.values():
                    if len(writers) == 1:
                        matched_strong.update(writers)
            for mev in node.module_events:
                mp = _norm_exact_path(mev.target_path)
                if mp and (node.host, mp) in file_prod_by_path:
                    prod_k = _match_unambiguous_writer(
                        file_prod_by_path[(node.host, mp)],
                        mev.timestamp if mev.timestamp is not None else node.create_ts,
                        pkey,
                    )
                    if prod_k:
                        matched_strong.add(prod_k)
            for aid in node.action_ids:
                ev = self.events[aid]
                if ev.event_type == "eCAR:FILE:READ":
                    rp = _norm_exact_path(ev.target_path)
                    if rp and any(rp.endswith(ext) for ext in _GENERIC_CACHE_EXTS):
                        continue
                    r_ts = ev.timestamp if ev.timestamp is not None else node.create_ts
                    if ev.object_id and (node.host, ev.object_id) in file_prod_by_oid:
                        prod_k = _match_unambiguous_writer(file_prod_by_oid[(node.host, ev.object_id)], r_ts, pkey)
                        if prod_k:
                            matched_read.add(prod_k)
                    if rp and (node.host, rp) in file_prod_by_path:
                        prod_k = _match_unambiguous_writer(file_prod_by_path[(node.host, rp)], r_ts, pkey)
                        if prod_k:
                            matched_read.add(prod_k)
            matched_strong.discard(pkey)
            matched_read.discard(pkey)
            if matched_strong:
                if pkey not in seed_proc_keys:
                    file_bridged_seeds.append(pkey)
                seed_proc_keys.add(pkey)
                for prod_k in matched_strong | matched_read:
                    dsu.union(f"P:{prod_k}", f"P:{pkey}")
            elif matched_read:
                reader_allowed = (
                    _basename(node.image) not in _CONTAINER_BASENAMES
                    or node.has_novel_image
                    or bool(node.rule_hits)
                )
                if reader_allowed:
                    high_sig_prods = {
                        prod_k
                        for prod_k in matched_read
                        if (
                            self.procs[prod_k].is_create_seed
                            or self.procs[prod_k].has_novel_image
                            or bool(self.procs[prod_k].rule_hits)
                        )
                    }
                    if high_sig_prods:
                        if pkey not in seed_proc_keys:
                            weak_read_procs.add(pkey)
                        seed_proc_keys.add(pkey)
                        for prod_k in high_sig_prods:
                            dsu.union(f"P:{prod_k}", f"P:{pkey}")

        for pkey in list(seed_proc_keys):
            node = self.procs[pkey]
            if not (node.has_novel_image or node.rule_hits or node.is_create_seed):
                continue
            if _basename(node.image) in _CONTAINER_BASENAMES:
                continue
            drop_targets: list[tuple[str, float | None]] = []
            img_p = _norm_exact_path(node.image)
            if img_p and (node.host, img_p) in container_file_drops:
                drop_targets.append((img_p, node.create_ts))
            for mev in node.module_events:
                mp = _norm_exact_path(mev.target_path)
                if mp and (node.host, mp) in container_file_drops:
                    drop_targets.append((mp, mev.timestamp if mev.timestamp is not None else node.create_ts))
            for path_cand, cts in drop_targets:
                drop_aid = _latest_container_drop(container_file_drops[(node.host, path_cand)], cts)
                if drop_aid and drop_aid not in node.aux_ids:
                    node.aux_ids.append(drop_aid)
                    node.rule_hits.extend(self.rule_hits_by_id.get(drop_aid, []))
                    claimed_event_ids.add(drop_aid)

        if file_bridged_seeds:
            fb_queue = list(file_bridged_seeds)
            fb_visited = set(file_bridged_seeds)
            while fb_queue:
                pkey = fb_queue.pop()
                node = self.procs[pkey]
                base = _basename(node.image)
                if base in _CONTAINER_BASENAMES or _is_interactive_shell_node(node):
                    continue
                for ckey in node.child_keys:
                    if ckey not in fb_visited:
                        fb_visited.add(ckey)
                        seed_proc_keys.add(ckey)
                        fb_queue.append(ckey)
                    dsu.union(f"P:{pkey}", f"P:{ckey}")

        seed_procs_by_host_all: dict[str, list[str]] = defaultdict(list)
        seed_procs_ts_by_host: dict[str, tuple[list[float], list[str]]] = {}
        seed_procs_by_host_logon: dict[tuple[str, str], list[str]] = defaultdict(list)
        tmp_seed_rows: dict[str, list[tuple[float, str]]] = defaultdict(list)
        for pkey in seed_proc_keys:
            node = self.procs[pkey]
            seed_procs_by_host_all[node.host].append(pkey)
            if node.create_ts is not None:
                tmp_seed_rows[node.host].append((node.create_ts, pkey))
            if node.logon_id and node.logon_id not in _SYSTEM_LOGON_IDS:
                seed_procs_by_host_logon[(node.host, node.logon_id)].append(pkey)
        for h, rows in tmp_seed_rows.items():
            rows.sort(key=lambda item: item[0])
            seed_procs_ts_by_host[h] = ([r[0] for r in rows], [r[1] for r in rows])

        for pid, ev in self.events.items():
            if ev.event_type != "WinSec:4698":
                continue
            if pid not in self.novelty_scores and pid not in self.rule_hits_by_id:
                continue
            tcontent = str(ev.extra.get("TaskContent", "")).replace("\\", "/").lower()
            linked_k: str | None = None
            for fname, fpath, _, prod_k in file_prods_by_host.get(ev.host, ()):
                if fname in tcontent and fpath in tcontent:
                    linked_k = prod_k
                    break
            if linked_k is None:
                for pkey in seed_procs_by_host_all.get(ev.host, ()):
                    node = self.procs[pkey]
                    if node.image and _norm_exact_path(node.image) in tcontent:
                        linked_k = pkey
                        break
                    if (
                        _basename(node.image) == "schtasks.exe"
                        and node.create_ts is not None
                        and ev.timestamp is not None
                        and abs(ev.timestamp - node.create_ts) <= 15.0
                    ):
                        linked_k = pkey
                        break
            if linked_k is not None:
                self.procs[linked_k].aux_ids.append(pid)
                self.procs[linked_k].rule_hits.extend(self.rule_hits_by_id.get(pid, []))
                claimed_event_ids.add(pid)

        sig_web_ts_by_host: dict[str, tuple[list[float], list[str]]] = {}
        for h, wpids in self.web_by_host.items():
            rows = sorted(
                (
                    (self.events[w].timestamp, w)
                    for w in wpids
                    if (w in self.novelty_scores or w in self.rule_hits_by_id)
                    and self.events[w].timestamp is not None
                ),
                key=lambda item: item[0],
            )
            if rows:
                sig_web_ts_by_host[h] = ([r[0] for r in rows], [r[1] for r in rows])

        zeek_http_ts_by_src_ip: dict[str, tuple[list[float], list[str]]] = {}
        tmp_zhttp: dict[str, list[tuple[float, str]]] = defaultdict(list)
        for zuid in seed_zeek_uids:
            for zpid in self.zeek_by_uid.get(zuid, ()):
                zev = self.events[zpid]
                if zev.source_type == "zeek_http" and zev.src_ip and zev.timestamp is not None:
                    tmp_zhttp[zev.src_ip].append((zev.timestamp, zuid))
        for sip, rows in tmp_zhttp.items():
            rows.sort(key=lambda item: item[0])
            zeek_http_ts_by_src_ip[sip] = ([r[0] for r in rows], [r[1] for r in rows])

        for pkey in list(seed_proc_keys):
            node = self.procs[pkey]
            if _is_web_server_basename(_basename(node.parent_image)) and node.create_ts is not None:
                w_idx = sig_web_ts_by_host.get(node.host)
                if w_idx is None:
                    continue
                wts, wpids = w_idx
                lo = bisect.bisect_left(wts, node.create_ts - 30.0)
                hi = bisect.bisect_right(wts, node.create_ts + 2.0)
                for i in range(lo, hi):
                    wpid = wpids[i]
                    wev = self.events[wpid]
                    node.aux_ids.append(wpid)
                    node.rule_hits.extend(self.rule_hits_by_id.get(wpid, []))
                    claimed_event_ids.add(wpid)
                    z_idx = zeek_http_ts_by_src_ip.get(wev.src_ip)
                    if z_idx is not None and wev.timestamp is not None:
                        zts, zuids = z_idx
                        zlo = bisect.bisect_left(zts, wev.timestamp - 5.0)
                        zhi = bisect.bisect_right(zts, wev.timestamp + 5.0)
                        for zi in range(zlo, zhi):
                            node.zeek_uids.add(zuids[zi])

        logins_ts_by_host_src: dict[tuple[str, str], tuple[list[float], list[str]]] = {}
        logins_ts_by_src: dict[str, tuple[list[float], list[str]]] = {}
        tmp_logins_src: dict[str, list[tuple[float, str]]] = defaultdict(list)
        for (lh, lsip), lpids in self.logins_by_host_src_ip.items():
            rows = sorted(
                ((self.events[lp].timestamp, lp) for lp in lpids if self.events[lp].timestamp is not None),
                key=lambda item: item[0],
            )
            if rows:
                logins_ts_by_host_src[(lh, lsip)] = ([r[0] for r in rows], [r[1] for r in rows])
                for ts_v, _ in rows:
                    tmp_logins_src[lsip].append((ts_v, lh))
        for lsip, rows in tmp_logins_src.items():
            rows.sort(key=lambda item: item[0])
            logins_ts_by_src[lsip] = ([r[0] for r in rows], [r[1] for r in rows])

        lateral_login_ids_by_proc: dict[str, list[str]] = defaultdict(list)
        known_endpoint_hosts = sorted((h for h in self.endpoint_hosts if len(h) >= 4), key=len, reverse=True)
        host_word_patterns: list[tuple[str, re.Pattern[str]]] = [
            (eh, re.compile(rf"(?<![a-z0-9_-]){re.escape(eh)}(?![a-z0-9_-])"))
            for eh in known_endpoint_hosts
        ]
        for pkey in list(seed_proc_keys):
            if pkey in weak_read_procs:
                continue
            node = self.procs[pkey]
            src_ips = set(self.host_to_ips.get(node.host, set()))
            has_lateral_rule = any(
                h.rule_id in {"LATERAL_REMOTE_EXEC", "LATERAL_WINRM_SESSION", "LATERAL_SMB_ADMIN_SHARE"}
                for h in node.rule_hits
            )
            lateral_attempts: list[tuple[str, float, set[str]]] = []
            for fev in node.flow_events:
                if ip_class(fev.dst_ip) != "int" or fev.dst_port not in _LATERAL_PORTS:
                    continue
                attempt_src_ips = src_ips | ({fev.src_ip} if fev.src_ip else set())
                ft = fev.timestamp if fev.timestamp is not None else (node.create_ts or 0.0)
                target_host = self.resolve_ip_host(fev.dst_ip, fev.timestamp)
                if not target_host:
                    cmd_low = node.command_line.lower()
                    for eh, hpat in host_word_patterns:
                        if eh != node.host and hpat.search(cmd_low):
                            target_host = eh
                            break
                if not target_host and attempt_src_ips:
                    for cand_sip in attempt_src_ips:
                        s_idx = logins_ts_by_src.get(cand_sip)
                        if s_idx is None:
                            continue
                        lts, lhosts = s_idx
                        lo = bisect.bisect_left(lts, ft - 5.0)
                        hi = bisect.bisect_right(lts, ft + 30.0)
                        for i in range(lo, hi):
                            if lhosts[i] != node.host:
                                target_host = lhosts[i]
                                break
                        if target_host:
                            break
                if target_host and target_host != node.host:
                    lateral_attempts.append((target_host, ft, attempt_src_ips))
            if not lateral_attempts and has_lateral_rule and node.command_line:
                cmd_low = node.command_line.lower()
                ft = node.create_ts or 0.0
                for eh, hpat in host_word_patterns:
                    if eh != node.host and hpat.search(cmd_low):
                        lateral_attempts.append((eh, ft, src_ips))
                        break

            for target_host, ft, attempt_src_ips in lateral_attempts:
                matched_logon_ids: set[str] = set()
                matched_login_users: set[str] = set()
                matched_logins: list[str] = []
                for sip in attempt_src_ips:
                    l_idx = logins_ts_by_host_src.get((target_host, sip))
                    if l_idx is None:
                        continue
                    lts, lpids = l_idx
                    lo = bisect.bisect_left(lts, ft - 5.0)
                    hi = bisect.bisect_right(lts, ft + 45.0)
                    for i in range(lo, hi):
                        lpid = lpids[i]
                        lev = self.events[lpid]
                        matched_logins.append(lpid)
                        if lev.logon_id and lev.logon_id not in _SYSTEM_LOGON_IDS:
                            matched_logon_ids.add(lev.logon_id)
                        lsu = _short_user(lev.user)
                        if lsu:
                            matched_login_users.add(lsu)
                target_procs: list[str] = []
                seen_tkeys: set[str] = set()
                for mlid in matched_logon_ids:
                    for tkey in seed_procs_by_host_logon.get((target_host, mlid), ()):
                        if tkey not in seen_tkeys:
                            seen_tkeys.add(tkey)
                            target_procs.append(tkey)
                t_idx = seed_procs_ts_by_host.get(target_host)
                if t_idx is not None and (matched_logins or has_lateral_rule):
                    tts, tpkeys = t_idx
                    lo = bisect.bisect_left(tts, ft - 2.0)
                    hi = bisect.bisect_right(tts, ft + 90.0)
                    for i in range(lo, hi):
                        tkey = tpkeys[i]
                        if tkey in seen_tkeys:
                            continue
                        tnode = self.procs[tkey]
                        if (
                            matched_logon_ids
                            and tnode.logon_id
                            and tnode.logon_id not in _SYSTEM_LOGON_IDS
                            and tnode.logon_id not in matched_logon_ids
                        ):
                            continue
                        t_high = tnode.has_novel_image or any(h.score >= 0.85 for h in tnode.rule_hits)
                        win = 90.0 if t_high else 60.0
                        in_win = tnode.create_ts is not None and -2.0 <= (tnode.create_ts - ft) <= win
                        t_su = _short_user(tnode.user)
                        user_compatible = (
                            not matched_login_users
                            or not t_su
                            or t_su in matched_login_users
                            or t_su in {"system", "root", "administrator"}
                        )
                        if (matched_logins and in_win and user_compatible) or (
                            not matched_logins
                            and has_lateral_rule
                            and t_high
                            and tnode.create_ts is not None
                            and -2.0 <= (tnode.create_ts - ft) <= 45.0
                            and _basename(tnode.parent_image) in {"wsmprovhost.exe", "wmiprvse.exe", "sshd", "services.exe"}
                        ):
                            seen_tkeys.add(tkey)
                            target_procs.append(tkey)
                if matched_logins and (target_procs or has_lateral_rule):
                    for lpid in matched_logins:
                        if lpid not in lateral_login_ids_by_proc[pkey]:
                            lateral_login_ids_by_proc[pkey].append(lpid)
                        claimed_event_ids.add(lpid)
                if target_procs:
                    for tkey in target_procs:
                        dsu.union(f"P:{pkey}", f"P:{tkey}")

        ext_ep_flows: dict[tuple[str, str], list[tuple[float | None, str]]] = defaultdict(list)
        ext_ip_flows: dict[str, list[tuple[float | None, str]]] = defaultdict(list)
        ext_ip_procs: dict[str, set[str]] = defaultdict(set)
        for pkey in list(seed_proc_keys):
            if pkey in weak_read_procs:
                continue
            node = self.procs[pkey]
            if _basename(node.image) in _CONTAINER_BASENAMES and not any(h.score >= 0.85 for h in node.rule_hits):
                continue
            for fev in node.flow_events:
                if ip_class(fev.dst_ip) == "ext":
                    ext_ip_procs[fev.dst_ip].add(pkey)
                    ext_ep_flows[(fev.dst_ip, fev.dst_port)].append((fev.timestamp, pkey))
                    ext_ip_flows[fev.dst_ip].append((fev.timestamp, pkey))

        def _is_rare_ext_ip(ip: str) -> bool:
            return len(ext_ip_procs.get(ip, ())) <= 2 and self.is_rare_ext_ip(ip)

        claimed_zeek_uids: set[str] = set()
        for pkey in seed_proc_keys:
            node = self.procs[pkey]
            is_container = _basename(node.image) in _CONTAINER_BASENAMES
            for uid in node.zeek_uids:
                if is_container and uid not in seed_zeek_uids:
                    continue
                claimed_zeek_uids.add(uid)
                for zpid in self._expand_zeek_uid(uid):
                    claimed_event_ids.add(zpid)

        proc_owned_ids: set[str] = set()
        for pkey in seed_proc_keys:
            node = self.procs[pkey]
            proc_owned_ids.update(node.create_ids)
            proc_owned_ids.update(node.term_ids)
            proc_owned_ids.update(node.action_ids)
            proc_owned_ids.update(m.physical_id for m in node.module_events)
            proc_owned_ids.update(f.physical_id for f in node.flow_events)
            proc_owned_ids.update(node.aux_ids)

        pre_anc, pre_log = self._collect_session_ancestors_and_logins(list(seed_proc_keys))
        claimed_event_ids.update(pre_anc)
        claimed_event_ids.update(pre_log)

        unclaimed_zeek_uids = [u for u in sorted(seed_zeek_uids) if u not in claimed_zeek_uids]
        for zuid in unclaimed_zeek_uids:
            znode = f"Z:{zuid}"
            dsu.find(znode)
            matched_proc_dists: dict[str, float] = {}
            for zpid in self._expand_zeek_uid(zuid):
                claimed_event_ids.add(zpid)
                zev = self.events[zpid]
                zts = zev.timestamp
                for cand_ip, cand_port in ((zev.dst_ip, zev.dst_port), (zev.src_ip, zev.src_port)):
                    if ip_class(cand_ip) != "ext" or not _is_rare_ext_ip(cand_ip):
                        continue
                    for fts, pkey in ext_ep_flows.get((cand_ip, cand_port), ()):
                        if zts is None or fts is None:
                            dist = 0.0
                        else:
                            dist = abs(zts - fts)
                            if dist > 12.0:
                                continue
                        prev = matched_proc_dists.get(pkey)
                        if prev is None or dist < prev:
                            matched_proc_dists[pkey] = dist
            for pkey, _ in sorted(matched_proc_dists.items(), key=lambda item: (item[1], item[0]))[:2]:
                dsu.union(znode, f"P:{pkey}")

        for pid, ev in self.events.items():
            if pid in proc_owned_ids or pid in claimed_event_ids:
                continue
            if pid not in self.novelty_scores and pid not in self.rule_hits_by_id:
                continue
            if ev.source_type.startswith("zeek_"):
                continue
            snode = f"E:{pid}"
            dsu.find(snode)
            if ev.event_type == "WinPS:4104":
                sb_id = str(ev.extra.get("ScriptBlockId") or "").strip().lower()
                if sb_id:
                    for sib_pid in self.ps4104_by_block.get((ev.host, sb_id), ()):
                        if sib_pid != pid and sib_pid not in proc_owned_ids:
                            sib_node = f"E:{sib_pid}"
                            dsu.find(sib_node)
                            dsu.union(snode, sib_node)
                            claimed_event_ids.add(sib_pid)
            if ev.event_type in {"WinSec:4769", "WinSec:4768", "WinSec:4648"} and ev.src_ip:
                src_host = self.resolve_ip_host(ev.src_ip, ev.timestamp)
                s_idx = seed_procs_ts_by_host.get(src_host) if src_host else None
                if s_idx is not None and ev.timestamp is not None:
                    sts, spkeys = s_idx
                    lo = bisect.bisect_left(sts, ev.timestamp - 180.0)
                    hi = bisect.bisect_right(sts, ev.timestamp + 180.0)
                    ev_su = _short_user(ev.user)
                    best_k: str | None = None
                    best_d = 180.1
                    for i in range(lo, hi):
                        pkey = spkeys[i]
                        pnode = self.procs[pkey]
                        if _basename(pnode.image) in _CONTAINER_BASENAMES:
                            continue
                        if not (pnode.has_novel_image or any(h.score >= 0.85 for h in pnode.rule_hits)):
                            continue
                        p_su = _short_user(pnode.user)
                        if ev_su and p_su and ev_su != p_su:
                            continue
                        dist = abs(sts[i] - ev.timestamp)
                        if dist < best_d:
                            best_d = dist
                            best_k = pkey
                    if best_k is not None:
                        dsu.union(snode, f"P:{best_k}")
            if ev.source_type == "web_access" and ip_class(ev.src_ip) == "ext" and _is_rare_ext_ip(ev.src_ip):
                web_matches: dict[str, float] = {}
                for fts, pkey in ext_ip_flows.get(ev.src_ip, ()):
                    if ev.timestamp is None or fts is None:
                        dist = 0.0
                    else:
                        dist = abs(ev.timestamp - fts)
                        if dist > 300.0:
                            continue
                    prev = web_matches.get(pkey)
                    if prev is None or dist < prev:
                        web_matches[pkey] = dist
                for pkey, _ in sorted(web_matches.items(), key=lambda item: (item[1], item[0]))[:2]:
                    dsu.union(snode, f"P:{pkey}")

        rare_ip_nodes: dict[str, list[tuple[float, str]]] = defaultdict(list)
        rare_ip_high_rule: set[str] = set()
        rare_ip_web_victims: dict[str, list[tuple[str, float]]] = defaultdict(list)

        def _register_ext_ip_tag(ip: str, ts: float | None, tag: str, has_high: bool) -> None:
            if not ip or not self.is_rare_ext_ip(ip):
                return
            rare_ip_nodes[ip].append((ts if ts is not None else 0.0, tag))
            if has_high:
                rare_ip_high_rule.add(ip)

        for tag in list(dsu.parent):
            if tag.startswith("P:"):
                pkey = tag[2:]
                if pkey in weak_read_procs or pkey not in self.procs:
                    continue
                node = self.procs[pkey]
                if _basename(node.image) in _CONTAINER_BASENAMES and not any(h.score >= 0.85 for h in node.rule_hits):
                    continue
                p_high = any(h.score >= 0.85 for h in node.rule_hits)
                for fev in node.flow_events:
                    _register_ext_ip_tag(fev.dst_ip, fev.timestamp or node.create_ts, tag, p_high)
                for aux_id in node.aux_ids:
                    aev = self.events.get(aux_id)
                    if aev is not None:
                        a_high = p_high or any(h.score >= 0.85 for h in self.rule_hits_by_id.get(aux_id, ()))
                        for cand_ip in (aev.src_ip, aev.dst_ip):
                            _register_ext_ip_tag(cand_ip, aev.timestamp or node.create_ts, tag, a_high)
                for zuid in node.zeek_uids:
                    for zpid in self._expand_zeek_uid(zuid):
                        zev = self.events.get(zpid)
                        if zev is not None:
                            z_high = p_high or any(h.score >= 0.85 for h in self.rule_hits_by_id.get(zpid, ()))
                            for cand_ip in (zev.src_ip, zev.dst_ip):
                                _register_ext_ip_tag(cand_ip, zev.timestamp or node.create_ts, tag, z_high)
                if node.command_line and p_high:
                    for m in _IPV4_RE.finditer(node.command_line):
                        _register_ext_ip_tag(m.group(0), node.create_ts, tag, True)
            elif tag.startswith("Z:"):
                zuid = tag[2:]
                for zpid in self._expand_zeek_uid(zuid):
                    zev = self.events.get(zpid)
                    if zev is None:
                        continue
                    z_high = any(h.score >= 0.85 for h in self.rule_hits_by_id.get(zpid, ()))
                    for cand_ip in (zev.src_ip, zev.dst_ip):
                        _register_ext_ip_tag(cand_ip, zev.timestamp, tag, z_high)
                    if z_high and zev.source_type == "zeek_http" and ip_class(zev.src_ip) == "ext":
                        victim_h = self.resolve_ip_host(zev.dst_ip, zev.timestamp)
                        if victim_h and zev.timestamp is not None:
                            rare_ip_web_victims[zev.src_ip].append((victim_h, zev.timestamp))
            elif tag.startswith("E:"):
                pid = tag[2:]
                ev = self.events.get(pid)
                if ev is None:
                    continue
                e_high = any(h.score >= 0.85 for h in self.rule_hits_by_id.get(pid, ()))
                for cand_ip in (ev.src_ip, ev.dst_ip):
                    _register_ext_ip_tag(cand_ip, ev.timestamp, tag, e_high)
                if e_high and ev.source_type == "web_access" and ip_class(ev.src_ip) == "ext" and ev.host and ev.timestamp is not None:
                    rare_ip_web_victims[ev.src_ip].append((ev.host, ev.timestamp))

        for ip in rare_ip_high_rule:
            for victim_h, wts in rare_ip_web_victims.get(ip, ()):
                v_idx = seed_procs_ts_by_host.get(victim_h)
                if v_idx is None:
                    continue
                vts, vpkeys = v_idx
                lo = bisect.bisect_left(vts, wts - 5.0)
                hi = bisect.bisect_right(vts, wts + 180.0)
                for i in range(lo, hi):
                    pkey = vpkeys[i]
                    if pkey in weak_read_procs:
                        continue
                    node = self.procs[pkey]
                    if _basename(node.image) in _CONTAINER_BASENAMES:
                        continue
                    if not (node.has_novel_image or any(h.score >= 0.78 for h in node.rule_hits)):
                        continue
                    rare_ip_nodes[ip].append((vts[i], f"P:{pkey}"))
            entries = sorted(set(rare_ip_nodes.get(ip, ())), key=lambda item: (item[0], item[1]))
            if 2 <= len(entries) <= 12:
                prev_ts, prev_tag = entries[0]
                for cur_ts, cur_tag in entries[1:]:
                    if abs(cur_ts - prev_ts) <= 300.0:
                        dsu.union(prev_tag, cur_tag)
                    prev_ts, prev_tag = cur_ts, cur_tag

        components: dict[str, list[str]] = defaultdict(list)
        for tag in dsu.parent:
            components[dsu.find(tag)].append(tag)

        raw_clusters: list[EntityCluster] = []
        for idx, (_, tags) in enumerate(sorted(components.items()), start=1):
            pkeys = [t[2:] for t in tags if t.startswith("P:")]
            zuids = [t[2:] for t in tags if t.startswith("Z:")]
            eids = [t[2:] for t in tags if t.startswith("E:")]
            cluster = self._materialize_cluster(
                f"C{idx:03d}",
                pkeys=pkeys,
                extra_zeek_uids=zuids,
                standalone_ids=eids,
                lateral_login_ids_by_proc=lateral_login_ids_by_proc,
            )
            if cluster is not None:
                raw_clusters.append(cluster)

        self.clusters = self._dedupe_and_rank_clusters(raw_clusters)
        self.cluster_by_id = {c.cluster_id: c for c in self.clusters}
        self._build_cross_cluster_links()

    def _collect_process_events(self, node: ProcessNode) -> list[str]:
        ids: list[str] = []
        seen: set[str] = set()

        def _add(pid: str) -> None:
            if pid and pid not in seen:
                seen.add(pid)
                ids.append(pid)

        is_container = _basename(node.image) in _CONTAINER_BASENAMES
        for cid in node.create_ids:
            _add(cid)
        for tid in node.term_ids:
            _add(tid)
        ordinary_actions: list[tuple[float, str]] = []
        seed_timestamps = [
            self.events[sid].timestamp
            for sid in node.seed_ids
            if sid in self.events and self.events[sid].timestamp is not None
        ]
        if not seed_timestamps and node.create_ts is not None:
            seed_timestamps = [node.create_ts]
        for aid in node.action_ids:
            if aid in self.novelty_scores or aid in self.rule_hits_by_id:
                _add(aid)
                continue
            if is_container:
                continue
            aev = self.events.get(aid)
            if aev is None:
                continue
            if aev.event_type in _HIGH_VALUE_ACTION_TYPES or aev.event_type.startswith("eCAR:REGISTRY:"):
                _add(aid)
                continue
            if aev.event_type in {"Sysmon:11", "eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "eCAR:FILE:READ", "eCAR:FILE:MODIFY", "eCAR:FILE:DELETE"}:
                npath = _norm_exact_path(aev.target_path)
                if npath and any(npath.endswith(ext) for ext in _GENERIC_CACHE_EXTS):
                    continue
            if aev.timestamp is not None and seed_timestamps:
                dist = min(abs(aev.timestamp - sts) for sts in seed_timestamps)
            else:
                dist = 1e9
            ordinary_actions.append((dist, aid))
        ordinary_actions.sort(key=lambda item: (item[0], item[1]))
        for _, aid in ordinary_actions[:12]:
            _add(aid)
        for xid in node.aux_ids:
            _add(xid)

        sysmon7_sys_count = sum(
            1
            for mev in node.module_events
            if mev.source_type == "sysmon"
            and (mtgt := _norm_exact_path(mev.target_path))
            and mtgt.startswith(_BENIGN_SYS_LIB_PREFIXES)
        )
        selective_sysmon7 = 0 < sysmon7_sys_count <= 8
        startup_sys_mods: list[tuple[int, float, str]] = []
        for mev in node.module_events:
            if mev.physical_id in self.rule_hits_by_id:
                _add(mev.physical_id)
                continue
            tgt_norm = _norm_exact_path(mev.target_path)
            is_sys_lib = bool(tgt_norm and tgt_norm.startswith(_BENIGN_SYS_LIB_PREFIXES))
            if not is_sys_lib:
                _add(mev.physical_id)
                continue
            if selective_sysmon7 and (mev.source_type == "sysmon" or tgt_norm in node.sysmon7_targets):
                _add(mev.physical_id)
                continue
            near_create = (
                node.create_ts is not None
                and mev.timestamp is not None
                and -1.0 <= (mev.timestamp - node.create_ts) <= 5.0
            )
            if near_create:
                in_sysmon = 0 if (tgt_norm in node.sysmon7_targets or mev.source_type == "sysmon") else 1
                delta = abs((mev.timestamp or 0.0) - (node.create_ts or 0.0))
                startup_sys_mods.append((in_sysmon, delta, mev.physical_id))
        startup_sys_mods.sort(key=lambda item: (item[0], item[1], item[2]))
        for _, _, mpid in startup_sys_mods[:4]:
            _add(mpid)

        include_all_flows = (not is_container) and (
            node.is_create_seed or any(h.score >= 0.85 for h in node.rule_hits)
        )
        for fev in node.flow_events:
            if (
                include_all_flows
                or fev.physical_id in self.novelty_scores
                or fev.physical_id in self.rule_hits_by_id
                or (not is_container and ip_class(fev.dst_ip) == "ext")
            ):
                _add(fev.physical_id)
                for zuid in self._match_zeek_for_flow(fev):
                    for zpid in self._expand_zeek_uid(zuid):
                        _add(zpid)

        expanded_uids = 0
        for zuid in sorted(node.zeek_uids):
            zpids = self._expand_zeek_uid(zuid)
            if is_container and not any(
                zpid in self.novelty_scores or zpid in self.rule_hits_by_id for zpid in zpids
            ):
                continue
            for zpid in zpids:
                _add(zpid)
            expanded_uids += 1
            if expanded_uids >= 40:
                break

        return ids

    def _collect_session_ancestors_and_logins(
        self,
        pkeys: list[str],
    ) -> tuple[list[str], list[str]]:
        pkey_set = set(pkeys)
        ancestor_ids: list[str] = []
        login_ids: list[str] = []
        seen_anc: set[str] = set()
        seen_log: set[str] = set()

        for pkey in pkeys:
            node = self.procs[pkey]
            if node.parent_key and node.parent_key not in pkey_set and node.parent_key in self.procs:
                cur_key = node.parent_key
                cur = self.procs[cur_key]
                cur_base = _basename(cur.image)
                if cur_base in _INTERACTIVE_SHELL_BASENAMES:
                    depth = 0
                    while cur_key and depth < 4:
                        cnode = self.procs[cur_key]
                        cbase = _basename(cnode.image)
                        if cbase in _INTERACTIVE_SHELL_BASENAMES or cbase in {"login", "systemd"}:
                            if cbase == "systemd" and "--user" not in cnode.command_line.lower():
                                break
                            for cid in cnode.create_ids:
                                if cid not in seen_anc:
                                    seen_anc.add(cid)
                                    ancestor_ids.append(cid)
                            for tid in cnode.term_ids:
                                if tid not in seen_anc:
                                    seen_anc.add(tid)
                                    ancestor_ids.append(tid)
                            self._add_login_for_node(cnode, login_ids, seen_log)
                            cur_key = cnode.parent_key
                            depth += 1
                        else:
                            break
                elif cur_base in _REMOTE_EXEC_PARENTS and (
                    (node.logon_id and node.logon_id not in _SYSTEM_LOGON_IDS)
                    or (cur.logon_id and cur.logon_id not in _SYSTEM_LOGON_IDS)
                    or bool(node.session_id or cur.session_id)
                ):
                    for cid in cur.create_ids:
                        if cid not in seen_anc:
                            seen_anc.add(cid)
                            ancestor_ids.append(cid)
                    self._add_login_for_node(cur, login_ids, seen_log)
            if not node.parent_key or node.parent_key not in pkey_set:
                self._add_login_for_node(node, login_ids, seen_log)

        return ancestor_ids, login_ids

    def _add_login_for_node(
        self,
        node: ProcessNode,
        login_ids: list[str],
        seen_log: set[str],
    ) -> None:
        if node.logon_id in _SYSTEM_LOGON_IDS and not node.session_id:
            return
        if node.create_ts is None:
            return
        matched_login_ts: float | None = None
        if node.session_id:
            for lpid in self.ecar_logins_by_session.get((node.host, node.session_id), ()):
                lev = self.events[lpid]
                if lev.timestamp is not None and -10.0 <= (node.create_ts - lev.timestamp) <= 14400.0:
                    if lpid not in seen_log:
                        seen_log.add(lpid)
                        login_ids.append(lpid)
                    matched_login_ts = lev.timestamp
            for spid in self.syslog_by_session.get((node.host, node.session_id), ()):
                if spid not in seen_log:
                    seen_log.add(spid)
                    login_ids.append(spid)
        if node.logon_id and node.logon_id not in _SYSTEM_LOGON_IDS:
            for lpid in self.ecar_logins_by_logon.get((node.host, node.logon_id), ()):
                lev = self.events[lpid]
                if lev.timestamp is not None and -5.0 <= (node.create_ts - lev.timestamp) <= 1800.0:
                    if lpid not in seen_log:
                        seen_log.add(lpid)
                        login_ids.append(lpid)
                    matched_login_ts = lev.timestamp
            for wpid in self.winsec_4624_by_logon.get((node.host, node.logon_id), ()):
                wev = self.events[wpid]
                if wev.timestamp is not None and -5.0 <= (node.create_ts - wev.timestamp) <= 1800.0:
                    if wpid not in seen_log:
                        seen_log.add(wpid)
                        login_ids.append(wpid)
                    if matched_login_ts is None:
                        matched_login_ts = wev.timestamp
        if matched_login_ts is not None and node.user:
            su = _short_user(node.user)
            for spid in self.syslog_auth_by_host_user.get((node.host, su), ()):
                sev = self.events[spid]
                if (
                    sev.timestamp is not None
                    and abs(sev.timestamp - matched_login_ts) <= 10.0
                    and spid not in seen_log
                ):
                    seen_log.add(spid)
                    login_ids.append(spid)

    def _materialize_cluster(
        self,
        cluster_id: str,
        *,
        pkeys: list[str],
        extra_zeek_uids: list[str],
        standalone_ids: list[str],
        lateral_login_ids_by_proc: dict[str, list[str]],
    ) -> EntityCluster | None:
        all_ids: list[str] = []
        seen_ids: set[str] = set()
        seed_ids: list[str] = []
        seen_seeds: set[str] = set()
        rule_hits: list[CandidateHit] = []
        max_nov = 0.0
        max_rule = 0.0
        has_novel_img = False
        zeek_uids: set[str] = set(extra_zeek_uids)

        def _add_ev(pid: str) -> None:
            if pid and pid not in seen_ids and pid in self.events:
                seen_ids.add(pid)
                all_ids.append(pid)

        for pkey in pkeys:
            node = self.procs[pkey]
            if node.has_novel_image:
                has_novel_img = True
            zeek_uids.update(node.zeek_uids)
            for pid in self._collect_process_events(node):
                _add_ev(pid)
            for sid in node.seed_ids:
                if sid not in seen_seeds:
                    seen_seeds.add(sid)
                    seed_ids.append(sid)
            max_nov = max(max_nov, node.max_novelty)
            rule_hits.extend(node.rule_hits)
            for lpid in lateral_login_ids_by_proc.get(pkey, ()):
                _add_ev(lpid)

        for zuid in extra_zeek_uids:
            for zpid in self._expand_zeek_uid(zuid):
                _add_ev(zpid)
                ns = self.novelty_scores.get(zpid, 0.0)
                rh = self.rule_hits_by_id.get(zpid, [])
                if ns > 0.0 or rh:
                    if zpid not in seen_seeds:
                        seen_seeds.add(zpid)
                        seed_ids.append(zpid)
                    max_nov = max(max_nov, ns)
                    rule_hits.extend(rh)

        for eid in standalone_ids:
            _add_ev(eid)
            ns = self.novelty_scores.get(eid, 0.0)
            rh = self.rule_hits_by_id.get(eid, [])
            if ns > 0.0 or rh:
                if eid not in seen_seeds:
                    seen_seeds.add(eid)
                    seed_ids.append(eid)
                max_nov = max(max_nov, ns)
                rule_hits.extend(rh)

        ancestor_ids, login_ids = self._collect_session_ancestors_and_logins(pkeys)
        for aid in ancestor_ids:
            _add_ev(aid)
        for lid in login_ids:
            _add_ev(lid)

        if not all_ids:
            return None

        dedup_hits: dict[tuple[str, str], CandidateHit] = {}
        for h in rule_hits:
            dedup_hits[(h.physical_id, h.rule_id)] = h
            if h.score > max_rule:
                max_rule = h.score
        uniq_hits = list(dedup_hits.values())

        evs = [self.events[pid] for pid in all_ids]
        evs.sort(key=lambda e: (e.timestamp if e.timestamp is not None else 0.0, e.physical_id))
        ordered_ids = [e.physical_id for e in evs]
        ts_vals = [e.timestamp for e in evs if e.timestamp is not None]
        hosts = sorted({e.host for e in evs if e.host and not self.is_sensor_host(e.host)})
        if not hosts:
            hosts = sorted({e.host for e in evs if e.host})
        modalities = sorted({e.source_type for e in evs})

        distinct_procs = len(pkeys)
        distinct_rules = len({h.rule_id for h in uniq_hits})
        has_cross_source = len(modalities) >= 2
        has_ext_flow = any(
            (e.event_type == "eCAR:FLOW:CONNECT" or e.source_type.startswith("zeek_"))
            and ip_class(e.dst_ip) == "ext"
            for e in evs
        )
        has_proc_seed = any(self.procs[k].is_create_seed for k in pkeys)

        score = (
            max_rule * 2.4
            + distinct_rules * 0.55
            + (1.45 if has_novel_img else 0.0)
            + max_nov * 0.85
            + min(distinct_procs, 6) * 0.30
            + min(len(seed_ids), 10) * 0.08
            + (0.35 if has_cross_source else 0.0)
            + (0.20 if has_proc_seed else 0.0)
            + (0.20 if has_ext_flow else 0.0)
            + (0.40 if len(hosts) >= 2 else 0.0)
        )

        sig, card = self._build_cluster_card(
            cluster_id=cluster_id,
            hosts=hosts,
            evs=evs,
            pkeys=pkeys,
            uniq_hits=uniq_hits,
            modalities=modalities,
            login_ids=login_ids,
            has_novel_img=has_novel_img,
            max_novelty=max_nov,
            max_rule_score=max_rule,
        )

        ext_ips, ext_domains, has_self_signed, has_bare_tls, search_text = self._build_cluster_member_index(evs)

        return EntityCluster(
            cluster_id=cluster_id,
            hosts=hosts,
            start_ts=min(ts_vals) if ts_vals else None,
            end_ts=max(ts_vals) if ts_vals else None,
            score=round(score, 4),
            process_keys=pkeys,
            standalone_event_ids=standalone_ids,
            ancestor_ids=ancestor_ids,
            login_ids=login_ids,
            zeek_uids=sorted(zeek_uids),
            event_ids=ordered_ids,
            seed_ids=seed_ids,
            rule_hits=uniq_hits,
            max_novelty=max_nov,
            max_rule_score=max_rule,
            has_novel_image=has_novel_img,
            signature=sig,
            card_summary=card,
            modalities=modalities,
            ext_ips=ext_ips,
            ext_domains=ext_domains,
            has_self_signed_ip_cert=has_self_signed,
            has_bare_ip_tls=has_bare_tls,
            search_text=search_text,
        )

    def _build_cluster_member_index(
        self,
        evs: list[NormalizedEvent],
    ) -> tuple[list[str], list[str], bool, bool, str]:
        ext_ips: set[str] = set()
        ext_domains: set[str] = set()
        has_self_signed = False
        has_bare_tls = False
        vocab: list[str] = []
        seen_vocab: set[str] = set()
        vocab_chars = 0

        def _add_vocab(piece: str) -> None:
            nonlocal vocab_chars
            if not piece or vocab_chars >= 12000:
                return
            low = piece.strip().lower()
            if not low or low in seen_vocab:
                return
            seen_vocab.add(low)
            vocab.append(low)
            vocab_chars += len(low) + 1

        for ev in evs:
            for ip in (ev.src_ip, ev.dst_ip):
                if ip and ip_class(ip) == "ext":
                    ext_ips.add(ip)
                    _add_vocab(ip)
            if ev.domain:
                dom = _norm_ext_domain(ev.domain)
                if dom:
                    ext_domains.add(dom)
                _add_vocab(ev.domain)
            if ev.source_type == "zeek_x509":
                subj = str(ev.extra.get("certificate.subject") or "").strip()
                iss = str(ev.extra.get("certificate.issuer") or "").strip()
                if subj and iss and subj == iss and _IPV4_RE.search(subj):
                    has_self_signed = True
            elif ev.source_type == "zeek_ssl" and ip_class(ev.dst_ip) == "ext" and not ev.domain:
                has_bare_tls = True
            for field_val in (
                ev.event_type,
                ev.user,
                ev.image_path,
                ev.parent_image,
                ev.target_path,
                ev.url,
                ev.command_line[:240] if ev.command_line else "",
            ):
                if field_val:
                    _add_vocab(field_val)
            if not ev.command_line and ev.summary:
                _add_vocab(ev.summary[:180])

        return sorted(ext_ips), sorted(ext_domains), has_self_signed, has_bare_tls, " ".join(vocab)

    def _proc_highlight_key(self, pkey: str) -> tuple[int, float, int, bool, float, str]:
        node = self.procs[pkey]
        max_r = max((h.score for h in node.rule_hits), default=0.0)
        has_sig = 1 if (max_r > 0.0 or node.has_novel_image) else 0
        return (
            -has_sig,
            -max_r,
            -(1 if node.has_novel_image else 0),
            node.create_ts is None,
            node.create_ts if node.create_ts is not None else 0.0,
            pkey,
        )

    def _build_cluster_card(
        self,
        *,
        cluster_id: str,
        hosts: list[str],
        evs: list[NormalizedEvent],
        pkeys: list[str],
        uniq_hits: list[CandidateHit],
        modalities: list[str],
        login_ids: list[str],
        has_novel_img: bool,
        max_novelty: float = 0.0,
        max_rule_score: float = 0.0,
    ) -> tuple[str, str]:
        sig_parts: list[str] = []
        highlights: list[str] = []

        valid_pkeys = [k for k in pkeys if k in self.procs]
        ordered_pkeys = sorted(valid_pkeys, key=self._proc_highlight_key)
        for pkey in ordered_pkeys[:5]:
            node = self.procs[pkey]
            base = _basename(node.image) or "proc"
            pbase = _basename(node.parent_image)
            raw_cmd = node.command_line or node.image or ""
            decoded_ps = decode_ps_encoded_command(raw_cmd)
            cmd = f"{raw_cmd[:60]} [decoded:{decoded_ps[:90]}]" if decoded_ps else raw_cmd[:130]
            prefix = f"{pbase}->{base}" if pbase else base
            highlights.append(f"{prefix}({cmd})")
            sig_parts.append(
                normalize_text(f"{pbase}|{node.image}|{node.command_line}", host=node.host, user=node.user, max_len=120)
            )
            for mev in node.module_events:
                norm_m = _norm_exact_path(mev.target_path)
                if norm_m and not norm_m.startswith("c:/windows/system32/"):
                    highlights.append(f"DLL:{mev.target_path[-70:]}")
                    break
            for aid in node.action_ids[:3]:
                aev = self.events[aid]
                if aev.event_type in {"eCAR:FILE:CREATE", "eCAR:FILE:READ", "Sysmon:11", "Sysmon:10", "Sysmon:8", "Sysmon:22"}:
                    highlights.append(f"{aev.event_type}:{aev.target_path[-70:] or aev.domain}")
            for fev in node.flow_events[:2]:
                if ip_class(fev.dst_ip) == "ext" or fev.dst_port in _LATERAL_PORTS:
                    highlights.append(f"FLOW->{fev.dst_ip}:{fev.dst_port}")

        for ev in evs:
            if (
                ev.source_type in {"web_access", "zeek_http", "zeek_smtp", "zeek_x509", "zeek_dns", "bash_history"}
                or ev.event_type in {"WinSec:4769", "WinSec:4698", "WinSec:1102"}
            ) and (ev.physical_id in self.novelty_scores or ev.physical_id in self.rule_hits_by_id):
                piece = ev.summary[:120]
                if piece not in highlights and len(highlights) < 6:
                    highlights.append(piece)
                if len(sig_parts) < 2:
                    sig_parts.append(normalize_text(ev.summary, host=ev.host, user=ev.user, max_len=100))

        if not highlights:
            highlights.append(evs[0].summary[:140])
        if not sig_parts:
            sig_parts.append(normalize_text(evs[0].summary, host=evs[0].host, user=evs[0].user, max_len=100))

        rule_best: dict[str, tuple[float, list[str]]] = {}
        for h in uniq_hits:
            prev = rule_best.get(h.rule_id)
            if prev is None:
                rule_best[h.rule_id] = (h.score, list(h.tactics))
            else:
                best_sc, prev_tas = prev
                merged_tas = list(prev_tas)
                for ta in h.tactics:
                    if ta not in merged_tas:
                        merged_tas.append(ta)
                rule_best[h.rule_id] = (max(best_sc, h.score), merged_tas)
        ranked_rules = sorted(rule_best.items(), key=lambda item: (-item[1][0], item[0]))[:4]
        rule_tags = [
            f"{rid}({'/'.join(tas[:2])})" if tas else rid
            for rid, (_, tas) in ranked_rules
        ]
        eff_max_rule = max_rule_score or (ranked_rules[0][1][0] if ranked_rules else 0.0)

        non_sys_users: list[str] = []
        sys_users: list[str] = []
        seen_u: set[str] = set()
        for pk in ordered_pkeys[:8]:
            su = _short_user(self.procs[pk].user)
            if su and su not in seen_u:
                seen_u.add(su)
                (sys_users if su in _CARD_SYS_USERS else non_sys_users).append(su)
        for ev in evs[:40]:
            su = _short_user(ev.user)
            if su and su not in seen_u:
                seen_u.add(su)
                (sys_users if su in _CARD_SYS_USERS else non_sys_users).append(su)
        top_users = (non_sys_users + sys_users)[:2]
        user_str = f" u={','.join(top_users)}" if top_users else ""

        ext_ip_entries: dict[str, str] = {}
        int_ip_entries: list[str] = []
        seen_int_ip: set[str] = set()
        for ev in evs[:60]:
            if ev.dst_ip and ip_class(ev.dst_ip) == "ext":
                ext_ip_entries.setdefault(ev.dst_ip, f"{ev.dst_ip}:{ev.dst_port}" if ev.dst_port else ev.dst_ip)
            elif ev.src_ip and ip_class(ev.src_ip) == "ext":
                ext_ip_entries.setdefault(ev.src_ip, ev.src_ip)
            elif (
                ev.src_ip
                and ev.dst_ip
                and ip_class(ev.src_ip) == "int"
                and ip_class(ev.dst_ip) == "int"
                and ev.src_ip != ev.dst_ip
                and (ev.dst_port in _LATERAL_PORTS or ev.event_type in {"WinSec:4624", "WinSec:4648"})
            ):
                pair_s = f"{ev.src_ip}->{ev.dst_ip}"
                if pair_s not in seen_int_ip:
                    seen_int_ip.add(pair_s)
                    int_ip_entries.append(pair_s)
        sorted_ext = sorted(
            ext_ip_entries.items(),
            key=lambda item: (self.ext_ip_total_hits.get(item[0], 0), item[0]),
        )
        ip_tokens = [disp for _, disp in sorted_ext[:2]]
        if len(ip_tokens) < 2 and int_ip_entries:
            ip_tokens.extend(int_ip_entries[: 2 - len(ip_tokens)])
        ip_str = f" ips={','.join(ip_tokens)}" if ip_tokens else ""

        ts_vals = [e.timestamp for e in evs if e.timestamp is not None]
        dur = _format_duration(min(ts_vals), max(ts_vals)) if len(ts_vals) >= 2 else ""
        dur_str = f" dur={dur}" if dur else ""
        score_parts: list[str] = []
        if eff_max_rule > 0.0:
            score_parts.append(f"r={eff_max_rule:.2f}")
        if max_novelty > 0.0:
            score_parts.append(f"nov={max_novelty:.2f}")
        score_str = f" {' '.join(score_parts)}" if score_parts else ""

        rule_str = f" rules={','.join(rule_tags)}" if rule_tags else ""
        img_str = " NEW_BIN" if has_novel_img else ""
        login_str = f" +login({len(login_ids)})" if login_ids else ""
        ts_start = evs[0].ts_iso()
        host_str = ",".join(hosts[:3]) or "-"
        mod_str = ",".join(modalities[:5])
        card = (
            f"[{cluster_id}] ts={ts_start}{dur_str} host={host_str} evts={len(evs)}"
            f"{user_str}{score_str} src={mod_str}{ip_str}{img_str}{login_str}{rule_str} | "
            + " ; ".join(highlights[:5])
        )
        signature = ",".join(sorted(hosts)) + "|" + "||".join(sorted(set(sig_parts))[:4])
        return signature, card[:560]

    def _dedupe_and_rank_clusters(self, clusters: list[EntityCluster]) -> list[EntityCluster]:
        by_sig: dict[str, list[EntityCluster]] = defaultdict(list)
        for c in clusters:
            by_sig[c.signature].append(c)

        ranked: list[EntityCluster] = []
        for group in by_sig.values():
            group.sort(key=lambda c: (-c.score, c.start_ts or 0.0, c.cluster_id))
            rep = group[0]
            group_size = len(group)
            rep.repeat_count = group_size
            was_merged = False
            if 1 < group_size <= 5 and (rep.has_novel_image or rep.max_rule_score >= 0.85):
                combined_ids: list[str] = []
                seen_ids: set[str] = set()
                for member in group:
                    for pid in member.event_ids:
                        if pid not in seen_ids and pid in self.events:
                            seen_ids.add(pid)
                            combined_ids.append(pid)
                if len(combined_ids) <= 120:
                    was_merged = True
                    evs = [self.events[pid] for pid in combined_ids]
                    evs.sort(key=lambda e: (e.timestamp if e.timestamp is not None else 0.0, e.physical_id))
                    rep.event_ids = [e.physical_id for e in evs]
                    rep.seed_ids = list(dict.fromkeys(sid for m in group for sid in m.seed_ids))
                    rep.process_keys = list(dict.fromkeys(pk for m in group for pk in m.process_keys))
                    rep.standalone_event_ids = list(dict.fromkeys(eid for m in group for eid in m.standalone_event_ids))
                    rep.ancestor_ids = list(dict.fromkeys(aid for m in group for aid in m.ancestor_ids))
                    rep.login_ids = list(dict.fromkeys(lid for m in group for lid in m.login_ids))
                    rep.zeek_uids = sorted({u for m in group for u in m.zeek_uids})
                    dedup_h: dict[tuple[str, str], CandidateHit] = {}
                    for m in group:
                        for h in m.rule_hits:
                            dedup_h[(h.physical_id, h.rule_id)] = h
                    rep.rule_hits = list(dedup_h.values())
                    rep.max_novelty = max(m.max_novelty for m in group)
                    rep.max_rule_score = max(m.max_rule_score for m in group)
                    rep.has_novel_image = any(m.has_novel_image for m in group)
                    rep.hosts = sorted({h for m in group for h in m.hosts})
                    rep.modalities = sorted({mod for m in group for mod in m.modalities})
                    ts_vals = [e.timestamp for e in evs if e.timestamp is not None]
                    rep.start_ts = min(ts_vals) if ts_vals else rep.start_ts
                    rep.end_ts = max(ts_vals) if ts_vals else rep.end_ts
                    _, rep.card_summary = self._build_cluster_card(
                        cluster_id=rep.cluster_id,
                        hosts=rep.hosts,
                        evs=evs,
                        pkeys=rep.process_keys,
                        uniq_hits=rep.rule_hits,
                        modalities=rep.modalities,
                        login_ids=rep.login_ids,
                        has_novel_img=rep.has_novel_image,
                        max_novelty=rep.max_novelty,
                        max_rule_score=rep.max_rule_score,
                    )
                    (
                        rep.ext_ips,
                        rep.ext_domains,
                        rep.has_self_signed_ip_cert,
                        rep.has_bare_ip_tls,
                        rep.search_text,
                    ) = self._build_cluster_member_index(evs)
            if rep.repeat_count >= 4 and rep.max_rule_score < 0.80:
                rep.score = round(rep.score * 0.45, 4)
            elif rep.repeat_count >= 2 and rep.max_rule_score < 0.80:
                rep.score = round(rep.score * 0.75, 4)
            ranked.append(rep)
            if not was_merged and group_size > 1:
                for sub in group[1:]:
                    sub.repeat_count = group_size
                    if sub.max_rule_score >= 0.85:
                        sub.score = round(sub.score * 0.92, 4)
                    elif group_size >= 4 and sub.max_rule_score < 0.80:
                        sub.score = round(sub.score * 0.40, 4)
                    else:
                        sub.score = round(sub.score * 0.70, 4)
                    ranked.append(sub)

        ranked.sort(key=lambda c: (-c.score, c.start_ts or 0.0, c.cluster_id))
        for idx, c in enumerate(ranked, start=1):
            old_prefix = f"[{c.cluster_id}]"
            c.cluster_id = f"C{idx:03d}"
            rep_note = f" (x{c.repeat_count})" if c.repeat_count > 1 else ""
            c.card_summary = c.card_summary.replace(old_prefix, f"[{c.cluster_id}]{rep_note}", 1)
        return ranked

    def _build_cross_cluster_links(self) -> None:
        self.cross_cluster_links = []
        if len(self.clusters) < 2:
            return
        clusters_by_host: dict[str, list[EntityCluster]] = defaultdict(list)
        clusters_by_ext_ip: dict[str, list[EntityCluster]] = defaultdict(list)
        clusters_by_ext_dom: dict[str, list[EntityCluster]] = defaultdict(list)
        proc_to_cluster: dict[str, str] = {}
        for c in self.clusters[:400]:
            for h in c.hosts:
                if not self.is_sensor_host(h):
                    clusters_by_host[h].append(c)
            for pkey in c.process_keys:
                proc_to_cluster[pkey] = c.cluster_id
            if c.ext_ips or c.ext_domains or c.search_text:
                cand_ips = c.ext_ips
                cand_doms = c.ext_domains
            else:
                seen_i: set[str] = set()
                seen_d: set[str] = set()
                for pid in c.event_ids:
                    ev = self.events.get(pid)
                    if ev is None:
                        continue
                    for ip in (ev.src_ip, ev.dst_ip):
                        if ip and ip_class(ip) == "ext":
                            seen_i.add(ip)
                    if ev.domain:
                        dom = _norm_ext_domain(ev.domain)
                        if dom:
                            seen_d.add(dom)
                cand_ips = sorted(seen_i)
                cand_doms = sorted(seen_d)
            for ip in cand_ips:
                if self.is_rare_ext_ip(ip):
                    clusters_by_ext_ip[ip].append(c)
            for dom in cand_doms:
                if self.is_rare_ext_domain(dom):
                    clusters_by_ext_dom[dom].append(c)

        seen_edges: set[tuple[str, str, str]] = set()
        for src_pk, tgt_pk, ev_type in self.proc_injection_edges:
            src_cid = proc_to_cluster.get(src_pk)
            tgt_cid = proc_to_cluster.get(tgt_pk)
            if not src_cid or not tgt_cid or src_cid == tgt_cid:
                continue
            key = (src_cid, tgt_cid, f"inj:{ev_type}")
            if key not in seen_edges:
                seen_edges.add(key)
                s_img = _basename(self.procs[src_pk].image) if src_pk in self.procs else "proc"
                t_img = _basename(self.procs[tgt_pk].image) if tgt_pk in self.procs else "proc"
                self.cross_cluster_links.append(
                    {
                        "src": src_cid,
                        "dst": tgt_cid,
                        "type": "process_injection",
                        "indicator": f"{ev_type}:{s_img}->{t_img}",
                    }
                )

        for ip, group in clusters_by_ext_ip.items():
            if 2 <= len(group) <= 6:
                for i in range(len(group)):
                    for j in range(i + 1, len(group)):
                        a, b = group[i].cluster_id, group[j].cluster_id
                        key = (min(a, b), max(a, b), f"ext_ip:{ip}")
                        if key not in seen_edges:
                            seen_edges.add(key)
                            self.cross_cluster_links.append(
                                {"src": a, "dst": b, "type": "shared_rare_ext_ip", "indicator": ip}
                            )

        for dom, group in clusters_by_ext_dom.items():
            if 2 <= len(group) <= 6:
                for i in range(len(group)):
                    for j in range(i + 1, len(group)):
                        a, b = group[i].cluster_id, group[j].cluster_id
                        key = (min(a, b), max(a, b), f"ext_dom:{dom}")
                        if key not in seen_edges:
                            seen_edges.add(key)
                            self.cross_cluster_links.append(
                                {"src": a, "dst": b, "type": "shared_rare_domain", "indicator": dom}
                            )

        for c in self.clusters[:250]:
            for pkey in c.process_keys:
                node = self.procs.get(pkey)
                if node is None:
                    continue
                for fev in node.flow_events:
                    if ip_class(fev.dst_ip) != "int" or fev.dst_port not in _LATERAL_PORTS:
                        continue
                    target_host = self.resolve_ip_host(fev.dst_ip, fev.timestamp)
                    if not target_host or target_host == node.host:
                        continue
                    ft = fev.timestamp or 0.0
                    for tc in clusters_by_host.get(target_host, ()):
                        if tc.cluster_id == c.cluster_id:
                            continue
                        if tc.start_ts is not None and -10.0 <= (tc.start_ts - ft) <= 300.0:
                            key = (c.cluster_id, tc.cluster_id, f"lateral:{fev.dst_port}")
                            if key not in seen_edges:
                                seen_edges.add(key)
                                self.cross_cluster_links.append(
                                    {
                                        "src": c.cluster_id,
                                        "dst": tc.cluster_id,
                                        "type": "lateral_flow",
                                        "indicator": f"{node.host}->{target_host}:{fev.dst_port}",
                                    }
                                )

    def _cluster_pattern_key(self, cluster: EntityCluster) -> str:
        valid_pkeys = [k for k in cluster.process_keys if k in self.procs]
        if valid_pkeys:
            ordered = sorted(valid_pkeys, key=self._proc_highlight_key)
            parts: list[str] = []
            for pk in ordered[:3]:
                node = self.procs[pk]
                pbase = _basename(node.parent_image)
                base = _basename(node.image) or "proc"
                ncmd = _normalize_pattern_cmd(node.command_line or node.image, host=node.host, user=node.user)
                parts.append(f"{pbase}->{base}:{ncmd}")
            if parts:
                return "P|" + "||".join(sorted(set(parts))[:2])
        ev_parts: list[str] = []
        for pid in cluster.event_ids[:3]:
            ev = self.events.get(pid)
            if ev is None:
                continue
            raw_s = ev.command_line or ev.target_path or ev.url or ev.summary or ev.event_type
            ev_parts.append(f"{ev.event_type}:{_normalize_pattern_cmd(raw_s, host=ev.host, user=ev.user)}")
        if ev_parts:
            return "E|" + ",".join(cluster.modalities[:2]) + "|" + "||".join(sorted(set(ev_parts))[:2])
        return cluster.signature or cluster.cluster_id

    def _cluster_anomaly_info(
        self,
        cluster: EntityCluster,
    ) -> tuple[tuple[float, int, int, int, int, int, int, float], str]:
        if cluster.ext_ips or cluster.ext_domains or cluster.search_text or cluster.has_self_signed_ip_cert or cluster.has_bare_ip_tls:
            cert_anom = 1 if cluster.has_self_signed_ip_cert else 0
            bare_ip_tls = 1 if cluster.has_bare_ip_tls else 0
            rare_ips = [ip for ip in cluster.ext_ips if self.is_rare_ext_ip(ip)]
            min_ext_hits = min((self.ext_ip_total_hits.get(ip, 1) for ip in rare_ips), default=999999)
            rare_ext = 1 if rare_ips or any(self.is_rare_ext_domain(d) for d in cluster.ext_domains) else 0
        else:
            cert_anom = 0
            bare_ip_tls = 0
            min_ext_hits = 999999
            rare_ext = 0
            for pid in cluster.event_ids:
                ev = self.events.get(pid)
                if ev is None:
                    continue
                if ev.source_type == "zeek_x509":
                    subj = str(ev.extra.get("certificate.subject") or "").strip()
                    iss = str(ev.extra.get("certificate.issuer") or "").strip()
                    if subj and iss and subj == iss and _IPV4_RE.search(subj):
                        cert_anom = 1
                elif ev.source_type == "zeek_ssl" and ip_class(ev.dst_ip) == "ext" and not ev.domain:
                    bare_ip_tls = 1
                for ip in (ev.dst_ip, ev.src_ip):
                    if ip and self.is_rare_ext_ip(ip):
                        rare_ext = 1
                        cnt = self.ext_ip_total_hits.get(ip, 1)
                        if cnt < min_ext_hits:
                            min_ext_hits = cnt
                if ev.domain and self.is_rare_ext_domain(ev.domain):
                    rare_ext = 1
        rank = (
            round(cluster.max_rule_score, 3),
            cert_anom,
            bare_ip_tls,
            rare_ext,
            -min_ext_hits if (rare_ext and min_ext_hits < 999999) else 0,
            1 if cluster.has_novel_image else 0,
            1 if len(cluster.hosts) >= 2 else 0,
            round(cluster.score, 4),
        )
        tags: list[str] = []
        if cluster.max_rule_score >= 0.70:
            tags.append(f"r={cluster.max_rule_score:.2f}")
        if cert_anom:
            tags.append("self_signed_ip_cert")
        elif bare_ip_tls:
            tags.append("bare_ip_tls")
        if rare_ext:
            tags.append(f"rare_ext({min_ext_hits})" if min_ext_hits < 999999 else "rare_ext")
        if cluster.has_novel_image:
            tags.append("NEW_BIN")
        if len(cluster.hosts) >= 2:
            tags.append("xhost")
        return rank, ",".join(tags)

    def _build_pattern_dedup_pool(self) -> list[EntityCluster]:
        groups: dict[str, list[EntityCluster]] = defaultdict(list)
        for c in self.clusters:
            groups[self._cluster_pattern_key(c)].append(c)

        notes: dict[str, str] = {}
        eligible_ids: set[str] = set()
        for members in groups.values():
            if len(members) <= 2:
                for m in members:
                    eligible_ids.add(m.cluster_id)
                continue
            scored = [(self._cluster_anomaly_info(m), m) for m in members]
            scored.sort(key=lambda item: (item[0][0], item[1].score), reverse=True)
            chosen_here: list[EntityCluster] = [scored[0][1], scored[1][1]]
            chosen_ids = {m.cluster_id for m in chosen_here}
            covered_hosts = {
                h for m in chosen_here for h in m.hosts if h and not self.is_sensor_host(h)
            }
            for (rank_t, _), m in scored[2:]:
                if len(chosen_here) >= 6:
                    break
                if m.cluster_id in chosen_ids:
                    continue
                m_hosts = {h for h in m.hosts if h and not self.is_sensor_host(h)}
                adds_new_host = bool(m_hosts - covered_hosts)
                is_strong = rank_t[0] >= 0.85 or (rank_t[5] == 1 and m.score >= 3.5)
                if adds_new_host or (is_strong and len(chosen_here) < 4):
                    chosen_here.append(m)
                    chosen_ids.add(m.cluster_id)
                    covered_hosts.update(m_hosts)
            for m in chosen_here:
                eligible_ids.add(m.cluster_id)

            all_group_hosts = {h for m in members for h in m.hosts if h and not self.is_sensor_host(h)}
            anomalous_labels: list[str] = []
            for (rank_t, tag_str), m in scored[:4]:
                if tag_str and (rank_t[0] >= 0.70 or rank_t[1] == 1 or rank_t[2] == 1 or rank_t[3] == 1 or rank_t[5] == 1):
                    anomalous_labels.append(f"{m.cluster_id}({tag_str})")
            rep = scored[0][1]
            host_span_note = f" across {len(all_group_hosts)} hosts" if len(all_group_hosts) >= 2 else ""
            if anomalous_labels:
                notes[rep.cluster_id] = (
                    f" [pattern_group: {len(members)} similar clusters{host_span_note}; anomalous: {', '.join(anomalous_labels[:3])}]"
                )
            else:
                notes[rep.cluster_id] = f" [pattern_group: {len(members)} similar clusters{host_span_note}]"

        self._pattern_group_notes = notes
        return [c for c in self.clusters if c.cluster_id in eligible_ids]

    def select_stratified_clusters(self, max_clusters: int = 75) -> list[EntityCluster]:
        limit = max(1, int(max_clusters))
        pool = self._build_pattern_dedup_pool()
        if len(pool) <= limit:
            return list(pool)

        selected: list[EntityCluster] = []
        seen: set[str] = set()

        def _take(c: EntityCluster) -> bool:
            if len(selected) >= limit or c.cluster_id in seen:
                return False
            seen.add(c.cluster_id)
            selected.append(c)
            return True

        primary_quota = min(30, limit)
        for c in pool[:primary_quota]:
            _take(c)

        cross_link_quota = min(6, max(0, limit - len(selected)))
        if cross_link_quota > 0 and self.cross_cluster_links:
            added_links = 0
            for lk in self.cross_cluster_links[:16]:
                for k in ("src", "dst"):
                    if added_links >= cross_link_quota or len(selected) >= limit:
                        break
                    cid = str(lk.get(k, ""))
                    c_obj = self.cluster_by_id.get(cid)
                    if c_obj is not None and _take(c_obj):
                        added_links += 1

        host_quota = min(15, max(0, limit - len(selected)))
        if host_quota > 0:
            by_host: dict[str, list[EntityCluster]] = defaultdict(list)
            for c in pool:
                for h in c.hosts:
                    if h and not self.is_sensor_host(h):
                        by_host[h].append(c)
            added_host = 0
            for pass_idx in (0, 1):
                if added_host >= host_quota or len(selected) >= limit:
                    break
                for h in sorted(by_host):
                    if added_host >= host_quota or len(selected) >= limit:
                        break
                    cands = [c for c in by_host[h] if c.cluster_id not in seen]
                    if cands and (pass_idx == 0 or len(by_host) <= 8) and _take(cands[0]):
                        added_host += 1

        entity_quota = min(10, max(0, limit - len(selected)))
        if entity_quota > 0:
            added_ent = 0
            for c in pool:
                if added_ent >= entity_quota or len(selected) >= limit:
                    break
                if c.cluster_id in seen:
                    continue
                if (c.has_novel_image or len(c.hosts) >= 2 or len(c.modalities) >= 2) and _take(c):
                    added_ent += 1

        rare_ext_quota = min(4, max(0, limit - len(selected)))
        if rare_ext_quota > 0:
            rare_cands: list[tuple[tuple[float, int, int, int, int, int, int, float], EntityCluster]] = []
            for c in pool:
                if c.cluster_id in seen:
                    continue
                rank_t, _ = self._cluster_anomaly_info(c)
                if rank_t[1] == 1 or rank_t[2] == 1 or rank_t[3] == 1:
                    rare_cands.append((rank_t, c))
            rare_cands.sort(key=lambda item: item[0], reverse=True)
            added_rare = 0
            for _, c in rare_cands:
                if added_rare >= rare_ext_quota or len(selected) >= limit:
                    break
                if _take(c):
                    added_rare += 1

        low_rule_quota = min(10, max(0, limit - len(selected)))
        if low_rule_quota > 0:
            mod_order = (
                "web_access",
                "zeek_smtp",
                "zeek_http",
                "zeek_x509",
                "zeek_ssl",
                "zeek_files",
                "zeek_pe",
                "winsec_high",
                "bash_history",
                "syslog",
                "zeek_other",
            )
            by_mod: dict[str, list[EntityCluster]] = defaultdict(list)
            for c in pool:
                if c.cluster_id in seen:
                    continue
                bucket_key = ""
                for m in c.modalities:
                    if m in {"web_access", "zeek_smtp", "zeek_http", "zeek_x509", "zeek_ssl", "zeek_files", "zeek_pe", "bash_history", "syslog"}:
                        bucket_key = m
                        break
                if not bucket_key and any(
                    self.events[pid].event_type in _LOW_RULE_EVENT_TYPES
                    for pid in c.event_ids[:16]
                    if pid in self.events
                ):
                    bucket_key = "winsec_high"
                if not bucket_key and any(m in _LOW_RULE_MODALITIES for m in c.modalities):
                    bucket_key = "zeek_other"
                if bucket_key:
                    by_mod[bucket_key].append(c)
            for cands in by_mod.values():
                cands.sort(key=lambda c: (-c.max_novelty, -c.score, c.cluster_id))
            cursors = {k: 0 for k in mod_order}
            added_low = 0
            progressed = True
            while added_low < low_rule_quota and len(selected) < limit and progressed:
                progressed = False
                for mk in mod_order:
                    if added_low >= low_rule_quota or len(selected) >= limit:
                        break
                    cands = by_mod.get(mk, ())
                    while cursors[mk] < len(cands):
                        cand = cands[cursors[mk]]
                        cursors[mk] += 1
                        if _take(cand):
                            added_low += 1
                            progressed = True
                            break

        for c in pool:
            if len(selected) >= limit:
                break
            _take(c)

        return selected

    def render_scenario_overview(self) -> str:
        endpoint_list = sorted(
            h for h in (self.endpoint_hosts | set(self.host_to_ips.keys())) if h and not self.is_sensor_host(h)
        )
        host_entries: list[str] = []
        for h in endpoint_list[:20]:
            ips = sorted(self.host_to_ips.get(h, ()))
            host_entries.append(f"{h}({','.join(ips[:2])})" if ips else h)
        src_parts = [f"{k}:{v}" for k, v in self.source_counts.most_common(12)]
        rare_ext = sorted(
            ((ip, cnt) for ip, cnt in self.ext_ip_total_hits.items() if self.is_rare_ext_ip(ip)),
            key=lambda item: (item[1], item[0]),
        )[:12]
        rule_counts: Counter[str] = Counter()
        for hits in self.rule_hits_by_id.values():
            for h in hits:
                rule_counts[h.rule_id] += 1
        top_rules = [f"{r}:{cnt}" for r, cnt in rule_counts.most_common(12)]
        lines = [
            "Scenario: isolated_enterprise_case",
            f"Total raw events scanned: {self.total_events} | Retained in memory: {len(self.events)} | Candidate clusters: {len(self.clusters)}",
            f"Endpoint hosts ({len(endpoint_list)}): {', '.join(host_entries) or '-'}",
            f"Telemetry sources: {', '.join(src_parts) or '-'}",
            f"Top behavioral rule hits: {', '.join(top_rules) or 'none'}",
            f"Rare external IPs (<=20 hits): {', '.join(f'{ip}({cnt})' for ip, cnt in rare_ext) or 'none'}",
        ]
        if self.cross_cluster_links:
            link_strs = [
                f"{lk['src']}<->{lk['dst']}({lk['type']}:{lk['indicator']})"
                for lk in self.cross_cluster_links[:10]
            ]
            lines.append(f"Cross-cluster hints: {'; '.join(link_strs)}")
        return "\n".join(lines)

    def render_cluster_cards(
        self,
        *,
        max_clusters: int = 75,
        clusters: list[EntityCluster] | None = None,
    ) -> str:
        chosen = clusters if clusters is not None else self.select_stratified_clusters(max_clusters=max_clusters)
        if not self._pattern_group_notes and len(self.clusters) >= 3:
            self._build_pattern_dedup_pool()
        return "\n".join(
            f"{c.card_summary}{self._pattern_group_notes.get(c.cluster_id, '')}"
            for c in chosen
        )

    def get_cluster(self, cluster_id: str) -> EntityCluster | None:
        target = cluster_id.strip().upper()
        found = self.cluster_by_id.get(target)
        if found is not None:
            return found
        for c in self.clusters:
            if c.cluster_id == target:
                return c
        return None
