from __future__ import annotations

import re
from dataclasses import dataclass, field

from submission_agent.env.templates import normalize_text
from submission_agent.schema import (
    BENIGN_INFRA_DOMAIN_SUFFIXES as BENIGN_INFRA_DOMAIN_SUFFIXES,
)
from submission_agent.schema import (
    CandidateHit,
    NormalizedEvent,
    path_basename,
)
from submission_agent.schema import (
    is_benign_infra_domain as is_benign_infra_domain,
)
from submission_agent.schema import (
    normalize_logon_id as normalize_logon_id,
)

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
CMD_TOKEN_RE = re.compile(r"[a-z0-9_.-]+")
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

OS_SERVICE_CONTAINERS = frozenset(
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
        "tomcat",
        "tomcat9",
        "php-fpm",
        "php-fpm7.4",
        "php-fpm8.1",
        "java",
        "dockerd",
        "containerd",
    }
)
CONTAINER_BASENAMES = OS_SERVICE_CONTAINERS
CONTAINER_DROP_EXTS = (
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
INTERACTIVE_SHELL_BASENAMES = frozenset({"bash", "sh", "zsh", "dash", "fish"})
REMOTE_EXEC_PARENTS = frozenset({"wsmprovhost.exe", "wmiprvse.exe", "sshd"})
SYSTEM_LOGON_IDS = frozenset({"", "0x3e7", "0x3e4", "0x3e5", "0x0"})
GENERIC_CACHE_EXTS = frozenset({".tmp", ".log", ".dat", ".ldb", ".sqlite", ".journal", ".wal", ".cache", ".lock"})
RARE_EXT_IP_MAX_HITS = 20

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
_NON_DOMAIN_EXTS = frozenset(
    {
        "exe", "dll", "jar", "py", "sh", "ps1", "bat", "cmd", "vbs", "js", "ts", "so", "bin",
        "elf", "msi", "sys", "ocx", "cpl", "hta", "log", "txt", "json", "xml", "yml", "yaml",
        "conf", "cfg", "ini", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip", "tar",
        "gz", "tgz", "7z", "rar", "tmp", "dat", "db", "sqlite", "pid", "sock", "service", "timer",
        "key", "pem", "crt", "cer", "pfx", "dmp", "core", "php", "jsp", "asp", "aspx", "html",
        "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "bak", "old", "c", "h", "cpp", "go",
        "rs", "java", "class", "o", "a",
    }
)


def is_web_server_basename(base: str) -> bool:
    if not base:
        return False
    return base in _WEB_SERVER_BASENAMES or base.startswith(_WEB_SERVER_PREFIXES)


def is_interactive_shell_node(node: ProcessNode) -> bool:
    base = path_basename(node.image)
    if base in INTERACTIVE_SHELL_BASENAMES:
        if any(h.score >= 0.85 for h in node.rule_hits):
            return False
        if is_web_server_basename(path_basename(node.parent_image)):
            return False
        cmd_pad = f" {node.command_line.lower()} "
        return " -c " not in cmd_pad
    if base not in _WIN_INTERACTIVE_SHELL_BASENAMES:
        return False
    if path_basename(node.parent_image) not in _WIN_TERMINAL_PARENTS:
        return False
    if any(h.score >= 0.85 for h in node.rule_hits):
        return False
    cmd_pad = f" {node.command_line.lower()} "
    return not any(tok in cmd_pad for tok in _NON_INTERACTIVE_CMD_TOKENS)


def norm_ext_domain(domain: str) -> str:
    d = (domain or "").strip().lower()
    if not d or d.startswith("["):
        return ""
    if d.count(":") == 1:
        host_part, port_part = d.rsplit(":", 1)
        if port_part.isdigit():
            d = host_part
    elif ":" in d:
        return ""
    d = d.rstrip(".")
    if not d or "." not in d or IPV4_RE.fullmatch(d):
        return ""
    if is_benign_infra_domain(d):
        return ""
    return d


def format_duration(start_ts: float | None, end_ts: float | None) -> str:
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


def normalize_pattern_cmd(text: str, *, host: str = "", user: str = "") -> str:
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
class ActionAtom:
    atom_id: str
    cluster_id: str
    host: str
    proc_key: str
    atom_type: str
    ts: float | None = None
    primary_pid: str = ""
    member_pids: list[str] = field(default_factory=list)
    non_term_pids: list[str] = field(default_factory=list)
    tier: str = "T2_SKELETON"
    max_rule_score: float = 0.0
    rule_ids: list[str] = field(default_factory=list)
    is_locked: bool = False
    summary: str = ""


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
    core_witness_ids: list[str] = field(default_factory=list)
    ambient_ids: list[str] = field(default_factory=list)
    action_atoms: list[ActionAtom] = field(default_factory=list)
    seed_ids: list[str] = field(default_factory=list)
    rule_hits: list[CandidateHit] = field(default_factory=list)
    max_novelty: float = 0.0
    max_rule_score: float = 0.0
    has_novel_image: bool = False
    signature: str = ""
    repeat_count: int = 1
    cadence_tag: str = ""
    card_summary: str = ""
    modalities: list[str] = field(default_factory=list)
    ext_ips: list[str] = field(default_factory=list)
    ext_domains: list[str] = field(default_factory=list)
    has_self_signed_ip_cert: bool = False
    has_bare_ip_tls: bool = False
    search_text: str = ""


def cluster_core_ids(cluster: EntityCluster) -> list[str]:
    if cluster.core_witness_ids:
        return cluster.core_witness_ids
    if cluster.ambient_ids:
        return []
    return cluster.event_ids


class DisjointSet:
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
