from __future__ import annotations

import re
import time
from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Collection
from dataclasses import dataclass, field
from operator import itemgetter
from pathlib import Path

from submission_agent.detectors.universal_rules import (
    BG_SUPPRESSIBLE_RULES,
    evaluate_universal_rules,
)
from submission_agent.novelty.baseline import CrossScenarioBaseline, SceneRuleEvidence
from submission_agent.novelty.templates import (
    build_image_key,
    build_template_key,
    contextual_events,
    endpoint_address,
    event_family,
    hash_template,
    ip_class,
    normalize_text,
    share_document_group,
)
from submission_agent.parsers import iter_normalized_events
from submission_agent.schema import CandidateHit, NormalizedEvent, ScanCoverage

_DROP_BACKGROUND_EVENT_TYPES = frozenset(
    {
        "eCAR:USER_SESSION:LOGOUT",
        "WinSec:4634",
        "WinSec:4647",
        "WinSec:4672",
        "WinSec:4770",
        "WinSec:4776",
        "WinSec:4800",
        "WinSec:4801",
        "WinSec:5156",
        "zeek:dhcp",
        "zeek:ocsp",
    }
)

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
        "code.exe",
        "teams.exe",
        "webex.exe",
        "slack.exe",
        "postman.exe",
        "onedrive.exe",
        "outlook.exe",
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
_UNIX_TERMINALS = frozenset({"sshd", "login", "systemd", "tmux", "screen", "gnome-terminal", "gnome-terminal-server"})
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
_WEB_SERVER_BASENAMES = frozenset({"w3wp.exe", "httpd", "httpd.exe", "nginx", "nginx.exe", "apache2", "tomcat", "php-fpm"})
_NOVELTY_SEED_THRESHOLD = 0.55
_SYSTEM_LOGON_IDS = frozenset({"", "0x3e7", "0x3e4", "0x3e5", "0x0"})
_LATERAL_PORTS = frozenset({"22", "135", "139", "445", "3389", "5985", "5986"})
_GENERIC_CACHE_EXTS = (".tmp", ".log", ".dat", ".ldb", ".sqlite", ".journal", ".wal", ".cache", ".lock")
_CROSS_PROCESS_TYPES = frozenset({"Sysmon:8", "Sysmon:10", "eCAR:THREAD:REMOTE_CREATE", "eCAR:PROCESS:OPEN"})


def _is_interactive_shell_node(node: ProcessNode) -> bool:
    base = _basename(node.image)
    if base in _INTERACTIVE_SHELL_BASENAMES:
        cmd = node.command_line.strip().lower()
        if "/dev/tcp/" in cmd or re.search(r"(?:^|\s)-[a-z]*[ic][a-z]*(?:\s|$)", cmd):
            return False
        parent = _basename(node.parent_image)
        return parent in _UNIX_TERMINALS or (not parent and cmd.split()[:1] == [f"-{base}"])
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


def _short_user(user: str) -> str:
    low = (user or "").strip().lower()
    if "\\" in low:
        low = low.rsplit("\\", 1)[-1]
    if "@" in low:
        low = low.split("@", 1)[0]
    return low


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


@dataclass(frozen=True, slots=True)
class ProcessEdge:
    source_key: str
    target_key: str
    event_id: str
    relation: str
    login_id: str = ""


class _FileWrites:
    def __init__(self, graph: ScenarioEntityGraph, seeds: set[str]) -> None:
        self.by_path: dict[tuple[str, str], list[tuple[float, str, str, str]]] = defaultdict(list)
        self.by_oid: dict[tuple[str, str], list[tuple[float, str, str, str]]] = defaultdict(list)
        self.seed_paths: dict[str, set[str]] = defaultdict(set)
        self.seed_writers = seeds.copy()
        for key, node in graph.procs.items():
            for aid in node.action_ids:
                ev = graph.events[aid]
                if ev.event_type not in {"eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "Sysmon:11"} or ev.timestamp is None:
                    continue
                path = _norm_exact_path(ev.target_path)
                if path.endswith(_GENERIC_CACHE_EXTS):
                    continue
                oid = ev.object_id if ev.source_type == "ecar" else ""
                write = (ev.timestamp, key, ev.source_type, oid)
                if oid:
                    self.by_oid[(node.host, oid)].append(write)
                if path:
                    self.by_path[(node.host, path)].append(write)
                    if key in seeds and len(path) >= 12 and len(_basename(path)) >= 4:
                        self.seed_paths[node.host].add(path)
        for index in (self.by_path, self.by_oid):
            for writes in index.values():
                writes.sort()

    def latest(self, host: str, path: str, consumer: NormalizedEvent, oid: str = "") -> str | None:
        ts = consumer.timestamp
        writes = self.by_oid.get((host, oid)) if oid else None
        writes = writes or self.by_path.get((host, path))
        if ts is None or not writes:
            return None
        pos = bisect_right(writes, ts, key=itemgetter(0))
        if pos:
            latest = writes[pos - 1][0]
            first = bisect_left(writes, latest, hi=pos, key=itemgetter(0))
            if writes[first][1] != writes[pos - 1][1]:
                return None
            _, writer, _, object_id = writes[pos - 1]
            if oid and object_id and oid != object_id:
                return None
        else:
            # Independent sensors may skew by two seconds. Never reverse a
            # single sensor's own order or override a known preceding write.
            end = bisect_right(writes, ts + 2.0, key=itemgetter(0))
            nearby = writes[:end]
            if not nearby or any(source == consumer.source_type for _, _, source, _ in nearby):
                return None
            owners = {key for _, key, _, _ in nearby}
            if len(owners) != 1:
                return None
            writer = owners.pop()
        return writer if writer in self.seed_writers else None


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
    users: list[str] = field(default_factory=list)
    cross_host_clues: list[str] = field(default_factory=list)
    related_cluster_ids: list[str] = field(default_factory=list)
    cross_host_edges: list[ProcessEdge] = field(default_factory=list)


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
        self.scan_coverage = ScanCoverage()
        self.sensor_hosts: set[str] = set()
        self.managed_assets: set[str] = set()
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
        self.ext_ip_peers: dict[str, set[str]] = defaultdict(set)
        self.ext_ip_procs: dict[str, set[str]] = defaultdict(set)
        self.process_edges: list[ProcessEdge] = []
        self.clusters: list[EntityCluster] = []

    @classmethod
    def build(
        cls,
        *,
        scenario_name: str,
        index_path: Path,
        data_dir: Path,
        baseline: CrossScenarioBaseline,
        deadline: float | None = None,
        managed_assets: Collection[str] = (),
    ) -> ScenarioEntityGraph:
        graph = cls(scenario_name)
        ip_votes: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        local_tpl_counts = baseline.per_scenario_counts.get(scenario_name)
        computed_local_counts: dict[str, int] = defaultdict(int)
        pending_novelty: dict[tuple[str, str], list[str]] = defaultdict(list)
        families: dict[str, str] = {}
        rule_templates: dict[str, str] = {}
        novelty_cache: dict[str, float] = {}
        observed_hosts: dict[str, set[str]] = defaultdict(set)
        evidence = SceneRuleEvidence() if local_tpl_counts is None else None
        graph.managed_assets.update(baseline.per_scenario_assets.get(scenario_name, ()))
        graph.managed_assets.update(managed_assets)
        kerb_spn_ips: dict[str, set[str]] = defaultdict(set)
        kerb_user_spn_counts: dict[tuple[str, str], int] = defaultdict(int)
        kerb_user_spns: dict[str, set[str]] = defaultdict(set)
        kerb_spn_total: dict[str, int] = defaultdict(int)

        retained_sysmon: list[NormalizedEvent] = []
        retained_winsec: list[NormalizedEvent] = []
        audit_execs: list[NormalizedEvent] = []
        retained_ecar_ops: list[NormalizedEvent] = []
        retained_ecar_terms: list[NormalizedEvent] = []

        stop = (lambda: time.monotonic() >= deadline) if deadline is not None else None
        events = iter_normalized_events(index_path, data_dir, coverage=graph.scan_coverage, should_stop=stop)
        for ev in contextual_events(events, graph.managed_assets, inventory_known=scenario_name in baseline.per_scenario_assets):
            if stop and stop():
                graph.scan_coverage.truncated_by_deadline = True
                break
            try:
                family = event_family(ev)
                tpl = build_template_key(ev, managed_assets=graph.managed_assets)
                tpl_hash = hash_template(tpl) if tpl is not None else ""
                doc_group = share_document_group(ev) if tpl else ""
                img_k = build_image_key(ev)
                novel_image = img_k is not None and baseline.is_novel_image(scenario_name, hash_template(img_k))
                rule_hits = evaluate_universal_rules(ev, managed_assets=graph.managed_assets)
                if evidence is not None:
                    evidence.observe(ev, family, tpl_hash, rule_hits)
                if tpl_hash and not doc_group and local_tpl_counts is not None and tpl_hash not in novelty_cache:
                    novelty_cache[tpl_hash] = baseline.novelty_score(scenario_name, tpl_hash, family=family)
            except (ValueError, TypeError, OverflowError, AttributeError):
                graph.scan_coverage.skipped_records += 1
                graph.scan_coverage.parsed_events -= 1
                continue
            if ev.host:
                observed_hosts[ev.host].add(family)
            if tpl_hash:
                families[tpl_hash] = family
                if local_tpl_counts is None:
                    computed_local_counts[tpl_hash] += 1
                if doc_group:
                    computed_local_counts[doc_group] += 1
                if local_tpl_counts is None or doc_group:
                    pending_novelty[(tpl_hash, doc_group or tpl_hash)].append(ev.physical_id)
                elif novelty_cache[tpl_hash] >= _NOVELTY_SEED_THRESHOLD:
                    graph.novelty_scores[ev.physical_id] = novelty_cache[tpl_hash]
            if novel_image:
                graph.novel_image_ids.add(ev.physical_id)
            if rule_hits:
                graph.rule_hits_by_id[ev.physical_id].extend(rule_hits)
                rule_templates[ev.physical_id] = tpl_hash

            if ev.event_type == "WinSec:4769":
                enc = str(ev.extra.get("TicketEncryptionType", "")).lower()
                svc = str(ev.target_path or ev.extra.get("ServiceName", "")).lower()
                if enc in {"0x17", "23"} and svc and not svc.endswith("$") and svc != "krbtgt":
                    su = _short_user(ev.user)
                    if ev.src_ip:
                        kerb_spn_ips[svc].add(ev.src_ip)
                    kerb_user_spn_counts[(su, svc)] += 1
                    kerb_spn_total[svc] += 1
                    if su:
                        kerb_user_spns[su].add(svc)

            if ev.src_ip or ev.dst_ip:
                for ip, peer in ((ev.dst_ip, ev.src_ip), (ev.src_ip, ev.dst_ip)):
                    if ip and ip_class(ip, graph.managed_assets) == "ext":
                        if peer and ip_class(peer, graph.managed_assets) == "int":
                            graph.ext_ip_peers[ip].add(peer)
                        elif ev.host and not ev.source_type.startswith("zeek_"):
                            graph.ext_ip_peers[ip].add(ev.host)

            if ev.source_type in {"ecar", "sysmon"} and ev.host:
                local_ip = endpoint_address(ev)
                if not local_ip and ev.event_type == "eCAR:FLOW:CONNECT" and ip_class(ev.src_ip, graph.managed_assets) == "int":
                    local_ip = ev.src_ip
                if local_ip and ip_class(local_ip, graph.managed_assets) == "int":
                    ip_votes[local_ip][ev.host] += 1

            is_hit = bool(rule_hits or ev.physical_id in graph.novelty_scores)
            if not is_hit and ev.event_type in _DROP_BACKGROUND_EVENT_TYPES:
                continue
            if not is_hit and ev.source_type == "syslog":
                prog = ev.action.lower()
                low_sum = ev.summary.lower()
                if prog not in {"sshd", "login", "systemd-logind", "sudo", "su", "cron", "usermod", "useradd"} and not (
                    "session opened" in low_sum or "new session" in low_sum or "accepted " in low_sum
                ):
                    continue

            graph.events[ev.physical_id] = ev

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
                    if ev.src_ip and ip_class(ev.src_ip, graph.managed_assets) in {"int", "ext"}:
                        graph.logins_by_host_src_ip[(ev.host, ev.src_ip)].append(ev.physical_id)
                else:
                    retained_ecar_ops.append(ev)
            elif ev.source_type == "sysmon":
                retained_sysmon.append(ev)
            elif ev.source_type in {"win_security", "win_xml"}:
                retained_winsec.append(ev)
            elif ev.source_type == "auditd":
                syscall = str(ev.extra.get("SYSCALL") or ev.extra.get("syscall") or "").lower()
                if ev.event_type == "audit:EXECVE" or (ev.event_type == "audit:SYSCALL" and syscall in
                                                       {"execve", "execveat", "59", "322"}):
                    audit_execs.append(ev)
            elif ev.source_type.startswith("zeek_"):
                graph._index_zeek_event(ev)
            elif ev.source_type == "syslog":
                graph._index_syslog_event(ev)
            elif ev.source_type == "bash_history":
                graph.bash_by_host_user[(ev.host, _short_user(ev.user))].append(ev.physical_id)
            elif ev.source_type == "web_access":
                graph.web_by_host[ev.host].append(ev.physical_id)

        graph.total_events = graph.scan_coverage.parsed_events
        graph.sensor_hosts = {host for host, types in observed_hosts.items() if types == {"zeek"}}
        for (tpl_hash, count_key), ids in pending_novelty.items():
            count = computed_local_counts[count_key]
            if count_key != tpl_hash:
                # Exact repeats count in full. Two touches of other documents in the
                # same directory count as one repeat of this unattributed operation.
                count = len(ids) + (count - len(ids)) // 2
            score = baseline.novelty_score(scenario_name, tpl_hash, local_count=count, family=families[tpl_hash])
            if score >= _NOVELTY_SEED_THRESHOLD:
                graph.novelty_scores.update(dict.fromkeys(ids, score))

        for ip, host_counts in ip_votes.items():
            best_host = max(host_counts.items(), key=lambda item: item[1])[0]
            graph.ip_to_host[ip] = best_host
            graph.host_to_ips[best_host].add(ip)

        graph._refine_kerberoast_hits(
            kerb_spn_ips=kerb_spn_ips,
            kerb_user_spn_counts=kerb_user_spn_counts,
            kerb_user_spns=kerb_user_spns,
            kerb_spn_total=kerb_spn_total,
        )
        if evidence is None:
            protected = baseline.per_scenario_protected_ids.get(scenario_name, set())
        else:
            protected = evidence.protected_ids()
            protected.update(pid for pid, tpl in evidence.corroborated_flows().items()
                             if not baseline.is_strong_background(scenario_name, tpl, family=families[tpl]))
        for pid, hits in list(graph.rule_hits_by_id.items()):
            tpl = rule_templates.get(pid, "")
            background = baseline.background_evidence(scenario_name, tpl, family=families.get(tpl, ""))
            if tpl and background.is_strong_background and pid not in protected:
                remaining = [hit for hit in hits if hit.rule_id not in BG_SUPPRESSIBLE_RULES]
                if remaining:
                    graph.rule_hits_by_id[pid] = remaining
                else:
                    del graph.rule_hits_by_id[pid]
                continue
            for hit in hits:
                if hit.rule_id not in BG_SUPPRESSIBLE_RULES:
                    continue
                if pid in protected:
                    if hit.score < 0.90:
                        hit.score = min(0.90, hit.score + 0.06)
                elif background.d_quiet or background.p_a * baseline.prior_weight > 0:
                    # One quiet peer out of two already weakens a standalone rule.
                    hit.score *= 1 - max(0.0, background.p_bg - 0.40)
        sysmon_ops = graph._attach_sysmon_creates(retained_sysmon)
        ecar_hosts = {host for host, types in observed_hosts.items() if "ecar" in types}
        graph._attach_fallback_creates(
            [ev for ev in retained_winsec if ev.event_type == "WinSec:4688"] + audit_execs, ecar_hosts,
        )
        graph._attach_ecar_events(retained_ecar_terms, retained_ecar_ops)
        graph._attach_sysmon_events(sysmon_ops)
        graph._attach_winsec_events(retained_winsec)
        graph._wire_process_tree(ecar_hosts)
        graph._mark_process_signals()
        graph._build_clusters()
        return graph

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
                elif pair_cnt >= 4 or svc_tot >= 4:
                    h.score = 0.62
                    updated.append(h)
                elif host_cnt >= 2:
                    continue
                elif svc_tot <= 2 and host_cnt <= 1 and (not svc.startswith("http/") or ":" in svc or distinct_spns >= 2):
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
                    if svc.startswith("http/") and ":" not in svc and distinct_spns < 2:
                        h.score = min(h.score, 0.62)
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
        msg = ev.summary.removeprefix(f"syslog:{ev.action} | ").lower()
        success = (ev.extra.get("auth_outcome") == "accepted" or msg.startswith(("accepted ", "new session "))
                   or "session opened" in msg)
        if (prog in {"login", "sshd", "systemd-logind"} and success and ev.extra.get("auth_outcome") != "failed"
                and not any(marker in msg for marker in ("failed password", "invalid user", "connection closed"))):
            if ev.session_id:
                self.syslog_by_session[(ev.host, ev.session_id)].append(ev.physical_id)
            if ev.user:
                self.syslog_auth_by_host_user[(ev.host, _short_user(ev.user))].append(ev.physical_id)
            if ev.src_ip and ip_class(ev.src_ip, self.managed_assets) in {"int", "ext"}:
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
                if ev.event_type == "eCAR:FLOW:CONNECT":
                    self._count_unowned_flow(ev, ev.actor_id)
                continue
            node = self.procs[pkey]
            if ev.event_type == "eCAR:MODULE:LOAD":
                node.module_events.append(ev)
            elif ev.event_type == "eCAR:FLOW:CONNECT":
                node.flow_events.append(ev)
            else:
                node.action_ids.append(ev.physical_id)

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

    def _pid_candidates(
        self, host: str, pid: str, ts: float | None, image: str = "", *, at_create: bool = False,
    ) -> list[str]:
        if not pid or pid == "0" or ts is None:
            return []
        keys = []
        hint = _norm_exact_path(image)
        for key in self.procs_by_host_pid.get((host, pid), ()):
            node = self.procs[key]
            if node.create_ts is None:
                continue
            if at_create:
                if abs(ts - node.create_ts) > 5.0:
                    continue
            elif not node.create_ts <= ts <= (node.term_ts if node.term_ts is not None else node.create_ts + 86400):
                continue
            actual = _norm_exact_path(node.image)
            if hint and actual and hint != actual:
                if ("/" in hint and "/" in actual) or _basename(hint) != _basename(actual):
                    continue
            keys.append(key)
        return keys

    def _attach_sysmon_creates(self, sysmon_events: list[NormalizedEvent]) -> list[NormalizedEvent]:
        others: list[NormalizedEvent] = []
        for ev in sysmon_events:
            if ev.action != "1":
                others.append(ev)
                continue
            pkey = (self.proc_by_sysmon_guid.get((ev.host, ev.object_id.lower()))
                    or self.proc_by_ecar_oid.get((ev.host, ev.object_id))) if ev.object_id else None
            if pkey is None:
                candidates = [k for k in self._pid_candidates(ev.host, ev.pid, ev.timestamp, ev.image_path, at_create=True)
                              if self.procs[k].ecar_oid and not self.procs[k].sysmon_guid]
                if len(candidates) == 1:
                    pkey = candidates[0]
            if pkey is not None:
                node = self.procs[pkey]
                node.create_ids.append(ev.physical_id)
                if ev.object_id:
                    node.sysmon_guid = ev.object_id
                    self.proc_by_sysmon_guid[(ev.host, ev.object_id.lower())] = pkey
                if ev.actor_id and not node.parent_sysmon_guid:
                    node.parent_sysmon_guid = ev.actor_id
                if not node.logon_id:
                    node.logon_id = ev.logon_id
                if not node.session_id:
                    node.session_id = ev.session_id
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
                    session_id=ev.session_id,
                    image=ev.image_path,
                    parent_image=ev.parent_image,
                    command_line=ev.command_line,
                    create_ts=ev.timestamp,
                    create_ids=[ev.physical_id],
                )
                self.procs[pkey] = node
                if ev.object_id:
                    self.proc_by_sysmon_guid[(ev.host, ev.object_id.lower())] = pkey
                if ev.pid:
                    self.procs_by_host_pid[(ev.host, ev.pid)].append(pkey)

        return others

    def _attach_fallback_creates(self, records: list[NormalizedEvent], ecar_hosts: set[str]) -> None:
        audit_keys: dict[tuple[str, float | None, str], str] = {}
        for ev in records:
            guid = str(ev.object_id or ev.extra.get("ProcessGuid") or ev.extra.get("process_guid") or "")
            serial = str(ev.extra.get("audit_serial", ""))
            audit_id = (ev.host, ev.timestamp, serial)
            pkey = audit_keys.get(audit_id) if serial else None
            if guid:
                pkey = (self.proc_by_sysmon_guid.get((ev.host, guid.lower()))
                        or self.proc_by_ecar_oid.get((ev.host, guid)) or pkey)
            if not pkey:
                candidates = [k for k in self._pid_candidates(ev.host, ev.pid, ev.timestamp, ev.image_path, at_create=True)
                              if self.procs[k].ecar_oid or self.procs[k].sysmon_guid]
                if guid:
                    candidates = [k for k in candidates if not self.procs[k].sysmon_guid
                                  or self.procs[k].sysmon_guid.lower() == guid.lower()]
                if len(candidates) > 1:
                    continue
                if candidates:
                    pkey = candidates[0]
            if not pkey:
                if ev.host in ecar_hosts or not ev.host or not (guid or (ev.pid and ev.pid != "0")):
                    continue
                pkey = f"{ev.host}:{ev.source_type}:{ev.physical_id}"
                self.procs[pkey] = ProcessNode(
                    key=pkey, host=ev.host, pid=ev.pid, ppid=ev.ppid, image=ev.image_path, parent_image=ev.parent_image,
                    parent_sysmon_guid=ev.actor_id, command_line=ev.command_line, create_ts=ev.timestamp,
                    user=ev.user, logon_id=ev.logon_id, session_id=ev.session_id,
                )
                if ev.pid:
                    self.procs_by_host_pid[(ev.host, ev.pid)].append(pkey)
            node = self.procs[pkey]
            node.create_ids.append(ev.physical_id)
            if guid:
                self.proc_by_sysmon_guid[(ev.host, guid.lower())] = pkey
            if serial:
                audit_keys[audit_id] = pkey
            if not node.logon_id:
                node.logon_id = ev.logon_id
            if not node.session_id:
                node.session_id = ev.session_id

    def _attach_sysmon_events(self, events: list[NormalizedEvent]) -> None:
        for ev in events:
            pkey = self.proc_by_sysmon_guid.get((ev.host, ev.object_id.lower())) if ev.object_id else None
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
                    if ev.event_type == "Sysmon:3":
                        self._count_unowned_flow(ev, ev.object_id)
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

    def _attach_winsec_events(self, winsec_events: list[NormalizedEvent]) -> None:
        for ev in winsec_events:
            eid = ev.action
            if eid == "4624":
                if ev.logon_id:
                    self.winsec_4624_by_logon[(ev.host, ev.logon_id)].append(ev.physical_id)
                if ev.src_ip and ip_class(ev.src_ip, self.managed_assets) in {"int", "ext"}:
                    self.logins_by_host_src_ip[(ev.host, ev.src_ip)].append(ev.physical_id)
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
                    if node.term_ts is None:
                        node.term_ts = ev.timestamp

    def _wire_process_tree(self, ecar_hosts: Collection[str] = ()) -> None:
        for pkey, node in self.procs.items():
            parent_key = ""
            if node.parent_ecar_oid:
                parent_key = self.proc_by_ecar_oid.get((node.host, node.parent_ecar_oid), "")
            if not parent_key and node.parent_sysmon_guid:
                parent_key = self.proc_by_sysmon_guid.get((node.host, node.parent_sysmon_guid.lower()), "")
            if not parent_key and (
                node.host not in ecar_hosts
                or (not node.parent_ecar_oid and not node.parent_sysmon_guid)
            ):
                parents = self._pid_candidates(node.host, node.ppid, node.create_ts, node.parent_image)
                if len(parents) == 1:
                    candidate = self.procs[parents[0]]
                    if not (node.parent_sysmon_guid and candidate.sysmon_guid
                            and node.parent_sysmon_guid.lower() != candidate.sysmon_guid.lower()):
                        parent_key = candidate.key
            if parent_key and parent_key != pkey:
                node.parent_key = parent_key
                if not node.parent_image:
                    node.parent_image = self.procs[parent_key].image
                self.procs[parent_key].child_keys.append(pkey)

    def _mark_process_signals(self) -> None:
        for node in self.procs.values():
            for cid in node.create_ids:
                ns = self.novelty_scores.get(cid, 0.0)
                rh = self.rule_hits_by_id.get(cid, [])
                if cid in self.novel_image_ids:
                    node.has_novel_image = True
                if ns > 0.0 or rh:
                    node.is_create_seed = True
                    node.seed_ids.append(cid)
                    node.max_novelty = max(node.max_novelty, ns)
                    node.rule_hits.extend(rh)
            for aid in node.action_ids:
                ns = self.novelty_scores.get(aid, 0.0)
                rh = self.rule_hits_by_id.get(aid, [])
                if ns > 0.0 or rh:
                    node.seed_ids.append(aid)
                    node.max_novelty = max(node.max_novelty, ns)
                    node.rule_hits.extend(rh)
            for mev in node.module_events:
                ns = self.novelty_scores.get(mev.physical_id, 0.0)
                rh = self.rule_hits_by_id.get(mev.physical_id, [])
                if ns > 0.0 or rh:
                    node.seed_ids.append(mev.physical_id)
                    node.max_novelty = max(node.max_novelty, ns)
                    node.rule_hits.extend(rh)
            for fev in node.flow_events:
                ns = self.novelty_scores.get(fev.physical_id, 0.0)
                rh = self.rule_hits_by_id.get(fev.physical_id, [])
                if ns > 0.0 or rh:
                    node.seed_ids.append(fev.physical_id)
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

    @staticmethod
    def _matches_lateral_login(node: ProcessNode, login: NormalizedEvent) -> bool:
        logon = node.logon_id.lower()
        other = login.logon_id.lower()
        if logon and other and logon != other:
            return False
        if logon and logon == other and logon not in _SYSTEM_LOGON_IDS:
            return True
        if node.session_id and login.session_id:
            return node.session_id == login.session_id and node.session_id not in {"0", "-1"}
        return (not logon and bool(_short_user(node.user)) and _short_user(node.user) == _short_user(login.user)
                and node.create_ts is not None and login.timestamp is not None
                and -2.0 <= node.create_ts - login.timestamp <= 60.0)

    def _link_cross_host_lateral(
        self, seeds: set[str], weak_readers: set[str], dsu: _DisjointSet,
        login_ids: dict[str, list[str]], claimed: set[str],
    ) -> None:
        by_host: dict[str, list[ProcessNode]] = defaultdict(list)
        for key in sorted(seeds):
            by_host[self.procs[key].host].append(self.procs[key])
        for key in sorted(seeds - weak_readers):
            node = self.procs[key]
            for flow in node.flow_events:
                if flow.timestamp is None or flow.dst_port not in _LATERAL_PORTS:
                    continue
                host = self.ip_to_host.get(flow.dst_ip)
                if not host or host == node.host:
                    continue
                src_ips = (flow.src_ip,) if flow.src_ip else self.host_to_ips.get(node.host, ())
                logins = [self.events[lid] for ip in src_ips for lid in self.logins_by_host_src_ip.get((host, ip), ())
                          if self.events[lid].timestamp is not None and -5 <= self.events[lid].timestamp - flow.timestamp <= 25]
                if not logins:
                    continue
                for target in by_host[host]:
                    matches = [ev for ev in logins if self._matches_lateral_login(target, ev)]
                    if not matches:
                        continue
                    # A user and timestamp cannot choose between two explicit logons.
                    if len({ev.logon_id for ev in matches if ev.logon_id}) > 1:
                        continue
                    dsu.union(f"P:{key}", f"P:{target.key}")
                    for ev in matches:
                        if ev.physical_id not in login_ids[key]:
                            login_ids[key].append(ev.physical_id)
                        claimed.add(ev.physical_id)
                        self.process_edges.append(ProcessEdge(key, target.key, flow.physical_id, "lateral_login", ev.physical_id))

    def _link_process_access(self, seeds: set[str], dsu: _DisjointSet) -> None:
        for key in sorted(seeds):
            node = self.procs[key]
            for aid in node.action_ids:
                ev = self.events[aid]
                if ev.event_type not in _CROSS_PROCESS_TYPES:
                    continue
                if ev.source_type == "sysmon" and ev.object_id:
                    source = self.proc_by_sysmon_guid.get((node.host, ev.object_id.lower()))
                elif ev.source_type == "ecar" and ev.actor_id:
                    source = self.proc_by_ecar_oid.get((node.host, ev.actor_id))
                else:
                    sources = self._pid_candidates(node.host, ev.pid, ev.timestamp, ev.image_path)
                    source = sources[0] if len(sources) == 1 else None
                if source != key:
                    continue
                guid = ev.extra.get("TargetProcessGuid") or ev.extra.get("TargetProcessGUID")
                pid = str(ev.extra.get("target_pid") or "")
                if guid:
                    target = self.proc_by_sysmon_guid.get((node.host, str(guid).lower()))
                else:
                    target = (self.proc_by_ecar_oid.get((node.host, ev.object_id))
                              if ev.event_type == "eCAR:PROCESS:OPEN" and ev.object_id else None)
                    if not target:
                        candidates = self._pid_candidates(node.host, pid, ev.timestamp, ev.target_path)
                        target = candidates[0] if len(candidates) == 1 else None
                if not target or target == key or (pid and self.procs[target].pid and pid != self.procs[target].pid):
                    continue
                if target not in seeds:
                    if not any(h.score >= 0.85 for h in self.rule_hits_by_id.get(aid, ())):
                        continue
                    seeds.add(target)
                    dsu.find(f"P:{target}")
                self.process_edges.append(ProcessEdge(key, target, aid, ev.event_type))

    def _is_rare_ext_ip(self, ip: str) -> bool:
        return (len(self.ext_ip_procs.get(ip, ())) <= 2
                and len({self.ip_to_host.get(peer, peer) for peer in self.ext_ip_peers.get(ip, ())}) <= 2)

    def _count_unowned_flow(self, event: NormalizedEvent, process_id: str) -> None:
        if event.host and ip_class(event.dst_ip, self.managed_assets) == "ext":
            if event.pid and event.pid != "0":
                identity = f"pid:{event.pid}"
            elif process_id:
                identity = f"{event.source_type}:{process_id}"
            else:
                return
            self.ext_ip_procs[event.dst_ip].add(f"{event.host}:unobserved:{identity}")

    def _shares_authenticated_terminal(self, child: ProcessNode, shell: ProcessNode) -> bool:
        if not child.has_novel_image or not child.is_create_seed or shell.create_ts is None:
            return False
        if (not shell.session_id or shell.session_id != child.session_id or shell.logon_id in _SYSTEM_LOGON_IDS
                or shell.logon_id != child.logon_id or not shell.user or _short_user(shell.user) != _short_user(child.user)):
            return False
        for lid in self.ecar_logins_by_session.get((shell.host, shell.session_id), ()):
            login = self.events[lid]
            if (login.logon_id == shell.logon_id and _short_user(login.user) == _short_user(shell.user)
                    and str(login.extra.get("outcome", "")).lower() in {"success", "accepted"}
                    and login.timestamp is not None and -2 <= shell.create_ts - login.timestamp <= 60):
                return True
        return False

    def _rank_zeek_uids(self, uids: set[str]) -> list[str]:
        if len(uids) <= 40:
            return sorted(uids)
        ranks = []
        for uid in uids:
            ids = self._expand_zeek_uid(uid)
            rule = max((h.score for pid in ids for h in self.rule_hits_by_id.get(pid, ())), default=0.0)
            novelty = max((self.novelty_scores.get(pid, 0.0) for pid in ids), default=0.0)
            times = [self.events[pid].timestamp for pid in ids if self.events[pid].timestamp is not None]
            ranks.append((uid, rule, novelty, min(times, default=float("inf")), max(times, default=-float("inf"))))
        first = min(ranks, key=itemgetter(3, 0))[0]
        last = max(ranks, key=itemgetter(4, 0))[0]
        ranks.sort(key=lambda r: (-r[1], -r[2], r[0] not in {first, last}, r[3], r[0]))
        return [r[0] for r in ranks[:40]]

    def _build_clusters(self) -> None:
        seed_proc_keys: set[str] = {k for k, n in self.procs.items() if n.has_signal()}
        claimed_event_ids: set[str] = set()

        zeek_uid_to_proc: dict[str, str] = {}
        for pkey, node in self.procs.items():
            is_container = _basename(node.image) in _CONTAINER_BASENAMES
            for fev in node.flow_events:
                if ip_class(fev.dst_ip, self.managed_assets) == "ext":
                    self.ext_ip_procs[fev.dst_ip].add(pkey)
                    self.ext_ip_peers[fev.dst_ip].add(node.host)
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

            if len(node.zeek_uids) > 40:
                node.zeek_uids = set(self._rank_zeek_uids(node.zeek_uids))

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
                if owner is not None and uid in self.procs[owner].zeek_uids:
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

        for pkey in list(seed_proc_keys):
            node = self.procs[pkey]
            if node.create_ts is None:
                continue
            su = _short_user(node.user)
            if su:
                for bpid in self.bash_by_host_user.get((node.host, su), ()):
                    bev = self.events[bpid]
                    if (
                        bev.timestamp is not None
                        and abs(bev.timestamp - node.create_ts) <= 5.0
                        and (
                            bpid in self.novelty_scores
                            or bpid in self.rule_hits_by_id
                            or (node.image and _basename(node.image) in bev.command_line.lower())
                        )
                    ):
                        node.aux_ids.append(bpid)
                        node.rule_hits.extend(self.rule_hits_by_id.get(bpid, []))
                        claimed_event_ids.add(bpid)
            for spid in self.syslog_sudo_by_host.get(node.host, ()):
                sev = self.events[spid]
                if (
                    sev.timestamp is not None
                    and abs(sev.timestamp - node.create_ts) <= 5.0
                    and (
                        (sev.pid and sev.pid == node.pid)
                        or (
                            node.command_line
                            and sev.command_line
                            and sev.command_line.lower() in node.command_line.lower()
                        )
                    )
                ):
                    node.aux_ids.append(spid)
                    node.rule_hits.extend(self.rule_hits_by_id.get(spid, []))
                    claimed_event_ids.add(spid)

        high_signal_shell_groups: dict[str, list[str]] = defaultdict(list)
        for pkey in list(seed_proc_keys):
            node = self.procs[pkey]
            if node.parent_key and node.parent_key in self.procs:
                pnode = self.procs[node.parent_key]
                if not _is_interactive_shell_node(pnode):
                    continue
                if _basename(pnode.image) in _WIN_INTERACTIVE_SHELL_BASENAMES:
                    link = node.has_novel_image or bool(node.rule_hits)
                else:
                    link = self._shares_authenticated_terminal(node, pnode)
                if link:
                    high_signal_shell_groups[node.parent_key].append(pkey)
        for children in high_signal_shell_groups.values():
            for i in range(1, len(children)):
                dsu.union(f"P:{children[0]}", f"P:{children[i]}")

        file_writes = _FileWrites(self, seed_proc_keys)
        weak_read_procs: set[str] = set()
        for pkey, node in self.procs.items():
            matched_strong: set[str] = set()
            matched_read: set[str] = set()
            if node.create_ids:
                create = self.events[node.create_ids[0]]
                if writer := file_writes.latest(node.host, _norm_exact_path(node.image), create):
                    matched_strong.add(writer)
                cmd = _norm_exact_path(node.command_line)
                if cmd:
                    for path in file_writes.seed_paths.get(node.host, ()):
                        if path in cmd and (writer := file_writes.latest(node.host, path, create)):
                            matched_strong.add(writer)
            for mev in node.module_events:
                if writer := file_writes.latest(node.host, _norm_exact_path(mev.target_path), mev):
                    matched_strong.add(writer)
            for aid in node.action_ids:
                ev = self.events[aid]
                if ev.event_type == "eCAR:FILE:READ":
                    path = _norm_exact_path(ev.target_path)
                    if not path.endswith(_GENERIC_CACHE_EXTS):
                        if writer := file_writes.latest(node.host, path, ev, ev.object_id):
                            matched_read.add(writer)
            matched_strong.discard(pkey)
            matched_read.discard(pkey)
            if matched_strong:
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

        for pid, ev in self.events.items():
            if ev.event_type != "WinSec:4698":
                continue
            if pid not in self.novelty_scores and pid not in self.rule_hits_by_id:
                continue
            tcontent = str(ev.extra.get("TaskContent", "")).replace("\\", "/").lower()
            linked_k: str | None = None
            writers = {writer for path in file_writes.seed_paths.get(ev.host, ())
                       if path in tcontent and (writer := file_writes.latest(ev.host, path, ev))}
            if len(writers) == 1:
                linked_k = writers.pop()
            if linked_k is None:
                for pkey in seed_proc_keys:
                    node = self.procs[pkey]
                    if node.host == ev.host and node.image and _norm_exact_path(node.image) in tcontent:
                        linked_k = pkey
                        break
                    if (
                        node.host == ev.host
                        and _basename(node.image) == "schtasks.exe"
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

        for pkey in list(seed_proc_keys):
            node = self.procs[pkey]
            if node.create_ts is not None and (_basename(node.parent_image) in _WEB_SERVER_BASENAMES
                    or any(hit.rule_id == "EXEC_WEBSHELL_CHILD" for hit in node.rule_hits)):
                for wpid in self.web_by_host.get(node.host, ()):
                    if wpid not in self.novelty_scores and wpid not in self.rule_hits_by_id:
                        continue
                    wev = self.events[wpid]
                    if wev.timestamp is not None and -2.0 <= (node.create_ts - wev.timestamp) <= 30.0:
                        node.aux_ids.append(wpid)
                        node.rule_hits.extend(self.rule_hits_by_id.get(wpid, []))
                        claimed_event_ids.add(wpid)
                        for zuid in list(seed_zeek_uids):
                            for zpid in self.zeek_by_uid.get(zuid, ()):
                                zev = self.events[zpid]
                                if (
                                    zev.source_type == "zeek_http"
                                    and zev.src_ip == wev.src_ip
                                    and zev.timestamp is not None
                                    and abs(zev.timestamp - wev.timestamp) <= 5.0
                                ):
                                    node.zeek_uids.add(zuid)

        lateral_login_ids_by_proc: dict[str, list[str]] = defaultdict(list)
        self._link_cross_host_lateral(seed_proc_keys, weak_read_procs, dsu, lateral_login_ids_by_proc, claimed_event_ids)
        self._link_process_access(seed_proc_keys, dsu)

        ext_ep_flows: dict[tuple[str, str], list[tuple[float | None, str]]] = defaultdict(list)
        ext_ip_flows: dict[str, list[tuple[float | None, str]]] = defaultdict(list)
        for pkey in list(seed_proc_keys):
            if pkey in weak_read_procs:
                continue
            node = self.procs[pkey]
            if _basename(node.image) in _CONTAINER_BASENAMES and not any(h.score >= 0.85 for h in node.rule_hits):
                continue
            for fev in node.flow_events:
                if ip_class(fev.dst_ip, self.managed_assets) == "ext":
                    ext_ep_flows[(fev.dst_ip, fev.dst_port)].append((fev.timestamp, pkey))
                    ext_ip_flows[fev.dst_ip].append((fev.timestamp, pkey))

        claimed_zeek_uids: set[str] = set()
        for pkey in seed_proc_keys:
            node = self.procs[pkey]
            is_container = _basename(node.image) in _CONTAINER_BASENAMES
            if len(node.zeek_uids) > 40:
                node.zeek_uids = set(self._rank_zeek_uids(node.zeek_uids))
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
                    if ip_class(cand_ip, self.managed_assets) != "ext" or not self._is_rare_ext_ip(cand_ip):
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
            if ev.event_type in {"WinSec:4769", "WinSec:4768", "WinSec:4648"} and ev.src_ip:
                src_host = self.ip_to_host.get(ev.src_ip)
                if src_host and ev.timestamp is not None:
                    ev_su = _short_user(ev.user)
                    best_k: str | None = None
                    best_d = 180.1
                    for pkey in seed_proc_keys:
                        pnode = self.procs[pkey]
                        if pnode.host != src_host or pnode.create_ts is None:
                            continue
                        if _basename(pnode.image) in _CONTAINER_BASENAMES:
                            continue
                        if not (pnode.has_novel_image or any(h.score >= 0.85 for h in pnode.rule_hits)):
                            continue
                        p_su = _short_user(pnode.user)
                        if ev_su and p_su and ev_su != p_su:
                            continue
                        dist = abs(pnode.create_ts - ev.timestamp)
                        if dist < best_d:
                            best_d = dist
                            best_k = pkey
                    if best_k is not None:
                        dsu.union(snode, f"P:{best_k}")
            if ev.source_type == "web_access" and ip_class(ev.src_ip, self.managed_assets) == "ext" and self._is_rare_ext_ip(ev.src_ip):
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
        owners = {key: c for c in self.clusters for key in c.process_keys}
        for edge in self.process_edges:
            source, target = owners.get(edge.source_key), owners.get(edge.target_key)
            if source is None or target is None:
                continue
            if self.procs[edge.source_key].host != self.procs[edge.target_key].host:
                source.cross_host_edges.append(edge)
            if source is not target and target.cluster_id not in source.related_cluster_ids:
                source.related_cluster_ids.append(target.cluster_id)
        for c in self.clusters:
            if c.related_cluster_ids:
                c.related_cluster_ids.sort()
                c.card_summary += " related->" + ",".join(c.related_cluster_ids[:4])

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
        for aid in node.action_ids:
            if is_container and aid not in self.novelty_scores and aid not in self.rule_hits_by_id:
                continue
            _add(aid)
        for xid in node.aux_ids:
            _add(xid)

        for mev in node.module_events:
            if mev.source_type == "sysmon":
                _add(mev.physical_id)
                continue
            tgt_norm = _norm_exact_path(mev.target_path)
            is_sys32 = tgt_norm.startswith("c:/windows/system32/")
            near_create = (
                node.create_ts is not None
                and mev.timestamp is not None
                and -1.0 <= (mev.timestamp - node.create_ts) <= 5.0
            )
            if (not is_sys32) or (tgt_norm in node.sysmon7_targets) or near_create:
                _add(mev.physical_id)

        include_all_flows = (not is_container) and (
            node.is_create_seed or any(h.score >= 0.85 for h in node.rule_hits)
        )
        flow_uids: set[str] = set()
        for fev in node.flow_events:
            if (
                include_all_flows
                or fev.physical_id in self.novelty_scores
                or fev.physical_id in self.rule_hits_by_id
                or (not is_container and ip_class(fev.dst_ip, self.managed_assets) == "ext")
            ):
                _add(fev.physical_id)
                flow_uids.update(self._match_zeek_for_flow(fev))
        for zuid in self._rank_zeek_uids(node.zeek_uids | flow_uids):
            zpids = self._expand_zeek_uid(zuid)
            if is_container and zuid not in flow_uids and not any(
                zpid in self.novelty_scores or zpid in self.rule_hits_by_id for zpid in zpids
            ):
                continue
            for zpid in zpids:
                _add(zpid)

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
                if _basename(cur.image) in _INTERACTIVE_SHELL_BASENAMES:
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
                elif (
                    _basename(cur.image) == "wsmprovhost.exe"
                    and cur.logon_id
                    and cur.logon_id not in _SYSTEM_LOGON_IDS
                    and (node.is_create_seed or any(h.score >= 0.85 for h in node.rule_hits))
                ):
                    for cid in cur.create_ids:
                        if cid not in seen_anc:
                            seen_anc.add(cid)
                            ancestor_ids.append(cid)
                    for tid in cur.term_ids:
                        if tid not in seen_anc:
                            seen_anc.add(tid)
                            ancestor_ids.append(tid)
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
        hosts = sorted({e.host for e in evs if e.host and e.host not in self.sensor_hosts})
        modalities = sorted({e.source_type for e in evs})

        distinct_procs = len(pkeys)
        distinct_rules = len({h.rule_id for h in uniq_hits})
        has_cross_source = len(modalities) >= 2
        has_ext_flow = any(
            (e.event_type == "eCAR:FLOW:CONNECT" or e.source_type.startswith("zeek_"))
            and ip_class(e.dst_ip, self.managed_assets) == "ext"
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

        sig, card, users, cross_host_clues = self._build_cluster_card(
            cluster_id=cluster_id,
            hosts=hosts,
            evs=evs,
            pkeys=pkeys,
            uniq_hits=uniq_hits,
            modalities=modalities,
            login_ids=login_ids,
            has_novel_img=has_novel_img,
        )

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
            users=users,
            cross_host_clues=cross_host_clues,
            modalities=modalities,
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
    ) -> tuple[str, str, list[str], list[str]]:
        sig_parts: list[str] = []
        highlights: list[str] = []

        ordered_pkeys = sorted(
            pkeys,
            key=lambda k: (self.procs[k].create_ts if self.procs[k].create_ts is not None else 0.0),
        )
        for pkey in ordered_pkeys[:5]:
            node = self.procs[pkey]
            base = _basename(node.image) or "proc"
            pbase = _basename(node.parent_image)
            cmd = (node.command_line or node.image or "")[:130]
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
                if ip_class(fev.dst_ip, self.managed_assets) == "ext" or fev.dst_port in _LATERAL_PORTS:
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

        ranked_hits = sorted(uniq_hits, key=lambda h: (-h.score, h.rule_id))
        rule_tags = list(dict.fromkeys(h.rule_id for h in ranked_hits))[:4]
        rule_str = f" rules={','.join(rule_tags)}" if rule_tags else ""
        img_str = " NEW_BIN" if has_novel_img else ""
        login_str = f" +login({len(login_ids)})" if login_ids else ""
        timed = [e for e in evs if e.timestamp is not None]
        start, end = (timed[0].ts_iso(), timed[-1].ts_iso()) if timed else ("-", "-")
        users = sorted({e.user for e in evs if e.user})
        cross_host: set[str] = set()
        if len(hosts) >= 2:
            for event in evs:
                source = self.ip_to_host.get(event.src_ip, "")
                target = self.ip_to_host.get(event.dst_ip, "")
                if source != target and source in hosts and target in hosts:
                    cross_host.add(f"{source}->{target}:{event.dst_port or '-'}")
        clues = sorted(cross_host)
        clue_str = f" cross_host={','.join(clues[:2])}" if clues else ""
        card = (
            f"[{cluster_id}] ts={start}..{end} host={','.join(hosts[:3]) or '-'} "
            f"users={','.join(users[:3]) or '-'} procs={len(pkeys)} evts={len(evs)} "
            f"src={','.join(modalities[:5])}{img_str}{login_str}{rule_str}{clue_str} | "
            + " | ".join(highlights[:5])
        )
        signature = "|".join(hosts[:2]) + "|" + "||".join(sorted(set(sig_parts))[:2])
        return signature, card[:560], users, clues

    def _dedupe_and_rank_clusters(self, clusters: list[EntityCluster]) -> list[EntityCluster]:
        by_sig: dict[str, list[EntityCluster]] = defaultdict(list)
        for c in clusters:
            by_sig[c.signature].append(c)

        merged: list[EntityCluster] = []
        edge_nodes = {key for edge in self.process_edges for key in (edge.source_key, edge.target_key)}
        owners = {key: c for c in clusters for key in c.process_keys if key in edge_nodes}
        separate = set()
        for edge in self.process_edges:
            src, dst = owners.get(edge.source_key), owners.get(edge.target_key)
            if src and dst and src is not dst and src.signature == dst.signature:
                separate.add(src.signature)
        for group in by_sig.values():
            group.sort(key=lambda c: (-c.score, c.start_ts or 0.0, c.cluster_id))
            rep = group[0]
            high = any(c.has_novel_image or c.max_rule_score >= 0.85 for c in group)
            combined = False
            if 1 < len(group) <= 5 and high and rep.signature not in separate:
                combined_ids: list[str] = []
                seen_ids: set[str] = set()
                for member in group:
                    for pid in member.event_ids:
                        if pid not in seen_ids and pid in self.events:
                            seen_ids.add(pid)
                            combined_ids.append(pid)
                if len(combined_ids) <= 120:
                    combined = True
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
                    _, rep.card_summary, rep.users, rep.cross_host_clues = self._build_cluster_card(
                        cluster_id=rep.cluster_id, hosts=rep.hosts, evs=evs, pkeys=rep.process_keys,
                        uniq_hits=rep.rule_hits, modalities=rep.modalities, login_ids=rep.login_ids,
                        has_novel_img=rep.has_novel_image,
                    )
            keep = {rep.cluster_id}
            if len(group) > 1 and not combined:
                signatures = set()
                for member in group:
                    actions = frozenset((self.events[i].event_type, self.events[i].action) for i in member.event_ids)
                    evidence = (actions, frozenset(h.rule_id for h in member.rule_hits))
                    if evidence not in signatures or not edge_nodes.isdisjoint(member.process_keys):
                        keep.add(member.cluster_id)
                    signatures.add(evidence)
                if high or len(signatures) > 1:
                    first = min(group, key=lambda c: (c.start_ts is None, c.start_ts, c.cluster_id))
                    last = max(group, key=lambda c: (c.end_ts is not None, c.end_ts, c.cluster_id))
                    keep.update((first.cluster_id, last.cluster_id))
            for member in group:
                if member.cluster_id in keep:
                    member.repeat_count = len(group)
                    if member.repeat_count >= 4 and member.max_rule_score < 0.80:
                        member.score = round(member.score * 0.45, 4)
                    elif member.repeat_count >= 2 and member.max_rule_score < 0.80:
                        member.score = round(member.score * 0.75, 4)
                    merged.append(member)

        merged.sort(key=lambda c: (-c.score, c.start_ts or 0.0, c.cluster_id))
        for idx, c in enumerate(merged, start=1):
            old_prefix = f"[{c.cluster_id}]"
            c.cluster_id = f"C{idx:03d}"
            rep_note = f" (x{c.repeat_count})" if c.repeat_count > 1 else ""
            c.card_summary = c.card_summary.replace(old_prefix, f"[{c.cluster_id}]{rep_note}", 1)
        return merged

    def render_cluster_cards(self, *, max_clusters: int = 80) -> str:
        lines: list[str] = []
        for c in self.clusters[:max_clusters]:
            lines.append(c.card_summary)
        return "\n".join(lines)

    def get_cluster(self, cluster_id: str) -> EntityCluster | None:
        target = cluster_id.strip().upper()
        for c in self.clusters:
            if c.cluster_id == target:
                return c
        return None
