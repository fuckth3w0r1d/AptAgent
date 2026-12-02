from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from submission_agent.detectors.universal_rules import (
    BG_SUPPRESSIBLE_RULES,
    evaluate_universal_rules,
)
from submission_agent.novelty.baseline import CrossScenarioBaseline
from submission_agent.novelty.templates import (
    build_image_key,
    build_template_key,
    hash_template,
    ip_class,
    normalize_text,
)
from submission_agent.parsers import iter_normalized_events
from submission_agent.schema import CandidateHit, NormalizedEvent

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
_WEB_SERVER_BASENAMES = frozenset({"w3wp.exe", "httpd", "httpd.exe", "nginx", "nginx.exe", "apache2", "tomcat", "java"})
_SYSTEM_LOGON_IDS = frozenset({"", "0x3e7", "0x3e4", "0x3e5", "0x0"})
_LATERAL_PORTS = frozenset({"22", "135", "139", "445", "3389", "5985", "5986"})
_GENERIC_CACHE_EXTS = frozenset({".tmp", ".log", ".dat", ".ldb", ".sqlite", ".journal", ".wal", ".cache", ".lock"})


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
        self.clusters: list[EntityCluster] = []

    @classmethod
    def build(
        cls,
        *,
        scenario_name: str,
        index_path: Path,
        data_dir: Path,
        baseline: CrossScenarioBaseline,
    ) -> ScenarioEntityGraph:
        graph = cls(scenario_name)
        ip_votes: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        local_tpl_counts = baseline.per_scenario_counts.get(scenario_name)
        computed_local_counts: dict[str, int] = defaultdict(int)
        pending_tpl_hashes: list[tuple[str, str]] = []

        retained_sysmon: list[NormalizedEvent] = []
        retained_winsec: list[NormalizedEvent] = []
        retained_ecar_ops: list[NormalizedEvent] = []
        retained_ecar_terms: list[NormalizedEvent] = []

        for ev in iter_normalized_events(index_path, data_dir):
            graph.total_events += 1
            tpl = build_template_key(ev)
            tpl_hash = hash_template(tpl) if tpl is not None else ""
            if local_tpl_counts is None and tpl_hash:
                computed_local_counts[tpl_hash] += 1

            is_strong_bg = bool(tpl_hash and baseline.is_strong_background(scenario_name, tpl_hash))

            rule_hits = evaluate_universal_rules(ev)
            if rule_hits and is_strong_bg:
                rule_hits = [h for h in rule_hits if h.rule_id not in BG_SUPPRESSIBLE_RULES]
            if rule_hits:
                graph.rule_hits_by_id[ev.physical_id].extend(rule_hits)

            if local_tpl_counts is not None and tpl_hash:
                nscore = baseline.novelty_score(scenario_name, tpl_hash)
                if nscore > 0.0:
                    graph.novelty_scores[ev.physical_id] = nscore
            elif tpl_hash:
                pending_tpl_hashes.append((ev.physical_id, tpl_hash))

            img_k = build_image_key(ev)
            if img_k is not None and baseline.is_novel_image(scenario_name, hash_template(img_k)):
                graph.novel_image_ids.add(ev.physical_id)

            if ev.source_type == "ecar" and ev.event_type == "eCAR:FLOW:CONNECT":
                direction = str(ev.extra.get("direction", "")).upper()
                if ev.src_ip and ip_class(ev.src_ip) == "int" and direction != "INBOUND":
                    ip_votes[ev.src_ip][ev.host] += 1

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

        if local_tpl_counts is None and pending_tpl_hashes:
            for pid, th in pending_tpl_hashes:
                nscore = baseline.novelty_score(
                    scenario_name,
                    th,
                    local_count=computed_local_counts[th],
                )
                if nscore > 0.0:
                    graph.novelty_scores[pid] = nscore

        for ip, host_counts in ip_votes.items():
            best_host = max(host_counts.items(), key=lambda item: item[1])[0]
            graph.ip_to_host[ip] = best_host
            graph.host_to_ips[best_host].add(ip)

        graph._attach_ecar_events(retained_ecar_terms, retained_ecar_ops)
        graph._attach_sysmon_events(retained_sysmon)
        graph._attach_winsec_events(retained_winsec)
        graph._wire_process_tree()
        graph._mark_process_signals()
        graph._build_clusters()
        return graph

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
        if prog in {"login", "sshd", "systemd-logind"} or "session opened" in low_sum or "new session" in low_sum or "accepted " in low_sum:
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
            elif eid == "4689":
                pkey = self._match_proc_by_pid_time(
                    ev.host,
                    ev.pid,
                    ev.timestamp,
                    is_term=True,
                    max_delta=5.0,
                )
                if pkey is not None:
                    self.procs[pkey].term_ids.append(ev.physical_id)

    def _wire_process_tree(self) -> None:
        for pkey, node in self.procs.items():
            parent_key = ""
            if node.parent_ecar_oid:
                parent_key = self.proc_by_ecar_oid.get((node.host, node.parent_ecar_oid), "")
            if not parent_key and node.parent_sysmon_guid:
                parent_key = self.proc_by_sysmon_guid.get((node.host, node.parent_sysmon_guid), "")
            if parent_key and parent_key != pkey:
                node.parent_key = parent_key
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

    def _build_clusters(self) -> None:
        seed_proc_keys: set[str] = {k for k, n in self.procs.items() if n.has_signal()}
        claimed_event_ids: set[str] = set()

        zeek_uid_to_proc: dict[str, str] = {}
        for pkey, node in self.procs.items():
            for fev in node.flow_events:
                for uid in self._match_zeek_for_flow(fev):
                    zeek_uid_to_proc[uid] = pkey
                    node.zeek_uids.add(uid)
            for aid in node.action_ids:
                ev = self.events[aid]
                if ev.event_type == "Sysmon:22" and ev.domain:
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
            if base in _CONTAINER_BASENAMES or base in _INTERACTIVE_SHELL_BASENAMES:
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
                pbase = _basename(self.procs[node.parent_key].image)
                if pbase not in _CONTAINER_BASENAMES and pbase not in _INTERACTIVE_SHELL_BASENAMES:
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
                if _basename(pnode.image) in _INTERACTIVE_SHELL_BASENAMES and (
                    node.has_novel_image or bool(node.rule_hits)
                ):
                    high_signal_shell_groups[node.parent_key].append(pkey)
        for children in high_signal_shell_groups.values():
            for i in range(1, len(children)):
                dsu.union(f"P:{children[0]}", f"P:{children[i]}")

        file_prod_by_oid: dict[tuple[str, str], str] = {}
        file_prod_by_path: dict[tuple[str, str], str] = {}
        file_prods_by_host: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
        for pkey in list(seed_proc_keys):
            node = self.procs[pkey]
            for aid in node.action_ids:
                ev = self.events[aid]
                if ev.event_type in {"eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "Sysmon:11"}:
                    if ev.object_id and ev.source_type == "ecar":
                        file_prod_by_oid[(node.host, ev.object_id)] = pkey
                    npath = _norm_exact_path(ev.target_path)
                    if npath and not any(npath.endswith(ext) for ext in _GENERIC_CACHE_EXTS):
                        file_prod_by_path[(node.host, npath)] = pkey
                        fname = _basename(npath)
                        if len(npath) >= 12 and len(fname) >= 4:
                            file_prods_by_host[node.host].append((fname, npath, pkey))

        for pkey, node in self.procs.items():
            matched_prods: set[str] = set()
            img_p = _norm_exact_path(node.image)
            if img_p and (node.host, img_p) in file_prod_by_path:
                matched_prods.add(file_prod_by_path[(node.host, img_p)])
            host_prods = file_prods_by_host.get(node.host)
            if host_prods and node.command_line:
                cmd_low = node.command_line.replace("\\", "/").lower()
                for fname, fpath, prod_k in host_prods:
                    if prod_k != pkey and fname in cmd_low and fpath in cmd_low:
                        matched_prods.add(prod_k)
            for mev in node.module_events:
                mp = _norm_exact_path(mev.target_path)
                if mp and (node.host, mp) in file_prod_by_path:
                    matched_prods.add(file_prod_by_path[(node.host, mp)])
            for aid in node.action_ids:
                ev = self.events[aid]
                if ev.event_type == "eCAR:FILE:READ":
                    if ev.object_id and (node.host, ev.object_id) in file_prod_by_oid:
                        matched_prods.add(file_prod_by_oid[(node.host, ev.object_id)])
                    rp = _norm_exact_path(ev.target_path)
                    if rp and (node.host, rp) in file_prod_by_path:
                        matched_prods.add(file_prod_by_path[(node.host, rp)])
            matched_prods.discard(pkey)
            if matched_prods:
                seed_proc_keys.add(pkey)
                for prod_k in matched_prods:
                    dsu.union(f"P:{prod_k}", f"P:{pkey}")

        for pid, ev in self.events.items():
            if ev.event_type != "WinSec:4698":
                continue
            if pid not in self.novelty_scores and pid not in self.rule_hits_by_id:
                continue
            tcontent = str(ev.extra.get("TaskContent", "")).replace("\\", "/").lower()
            linked_k: str | None = None
            for fname, fpath, prod_k in file_prods_by_host.get(ev.host, ()):
                if fname in tcontent and fpath in tcontent:
                    linked_k = prod_k
                    break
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
            if _basename(node.parent_image) in _WEB_SERVER_BASENAMES and node.create_ts is not None:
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
        for pkey in list(seed_proc_keys):
            node = self.procs[pkey]
            for fev in node.flow_events:
                if ip_class(fev.dst_ip) != "int" or fev.dst_port not in _LATERAL_PORTS:
                    continue
                target_host = self.ip_to_host.get(fev.dst_ip)
                if not target_host or target_host == node.host:
                    continue
                src_ips = self.host_to_ips.get(node.host, set())
                if fev.src_ip:
                    src_ips = src_ips | {fev.src_ip}
                ft = fev.timestamp or 0.0
                matched_logon_ids: set[str] = set()
                matched_logins: list[str] = []
                for sip in src_ips:
                    for lpid in self.logins_by_host_src_ip.get((target_host, sip), ()):
                        lev = self.events[lpid]
                        if lev.timestamp is not None and -5.0 <= (lev.timestamp - ft) <= 25.0:
                            matched_logins.append(lpid)
                            if lev.logon_id and lev.logon_id not in _SYSTEM_LOGON_IDS:
                                matched_logon_ids.add(lev.logon_id)
                if matched_logins:
                    target_procs: list[str] = []
                    for tkey in list(seed_proc_keys):
                        tnode = self.procs[tkey]
                        if tnode.host != target_host:
                            continue
                        if tnode.logon_id and tnode.logon_id in matched_logon_ids or tnode.create_ts is not None and -2.0 <= (tnode.create_ts - ft) <= 60.0:
                            target_procs.append(tkey)
                    if target_procs:
                        for lpid in matched_logins:
                            lateral_login_ids_by_proc[pkey].append(lpid)
                            claimed_event_ids.add(lpid)
                        for tkey in target_procs:
                            dsu.union(f"P:{pkey}", f"P:{tkey}")

        ext_ip_to_nodes: dict[str, list[str]] = defaultdict(list)
        for pkey in list(seed_proc_keys):
            node = self.procs[pkey]
            for fev in node.flow_events:
                if ip_class(fev.dst_ip) == "ext":
                    ext_ip_to_nodes[fev.dst_ip].append(f"P:{pkey}")

        claimed_zeek_uids: set[str] = set()
        for pkey in seed_proc_keys:
            node = self.procs[pkey]
            for uid in node.zeek_uids:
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

        unclaimed_zeek_uids = [u for u in sorted(seed_zeek_uids) if u not in claimed_zeek_uids]
        for zuid in unclaimed_zeek_uids:
            znode = f"Z:{zuid}"
            dsu.find(znode)
            for zpid in self._expand_zeek_uid(zuid):
                claimed_event_ids.add(zpid)
                zev = self.events[zpid]
                for cand_ip in (zev.src_ip, zev.dst_ip):
                    if ip_class(cand_ip) == "ext" and cand_ip in ext_ip_to_nodes:
                        for pnode_tag in ext_ip_to_nodes[cand_ip]:
                            dsu.union(znode, pnode_tag)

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
                    for pkey in seed_proc_keys:
                        pnode = self.procs[pkey]
                        if (
                            pnode.host == src_host
                            and (pnode.has_novel_image or bool(pnode.rule_hits))
                            and pnode.create_ts is not None
                            and abs(pnode.create_ts - ev.timestamp) <= 300.0
                        ):
                            dsu.union(snode, f"P:{pkey}")
                            break
            if ev.source_type == "web_access" and ip_class(ev.src_ip) == "ext" and ev.src_ip in ext_ip_to_nodes:
                for pnode_tag in ext_ip_to_nodes[ev.src_ip]:
                    dsu.union(snode, pnode_tag)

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

    def _collect_process_events(self, node: ProcessNode) -> list[str]:
        ids: list[str] = []
        seen: set[str] = set()

        def _add(pid: str) -> None:
            if pid and pid not in seen:
                seen.add(pid)
                ids.append(pid)

        for cid in node.create_ids:
            _add(cid)
        for tid in node.term_ids:
            _add(tid)
        for aid in node.action_ids:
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

        include_all_flows = node.is_create_seed or any(h.score >= 0.85 for h in node.rule_hits)
        for fev in node.flow_events:
            if (
                include_all_flows
                or fev.physical_id in self.novelty_scores
                or fev.physical_id in self.rule_hits_by_id
                or ip_class(fev.dst_ip) == "ext"
            ):
                _add(fev.physical_id)
                for zuid in self._match_zeek_for_flow(fev):
                    for zpid in self._expand_zeek_uid(zuid):
                        _add(zpid)

        for zuid in node.zeek_uids:
            for zpid in self._expand_zeek_uid(zuid):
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
        hosts = sorted({e.host for e in evs if e.host and e.host != "sensor-net-01"})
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
    ) -> tuple[str, str]:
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

        rule_tags = sorted({h.rule_id for h in uniq_hits})[:4]
        rule_str = f" rules={','.join(rule_tags)}" if rule_tags else ""
        img_str = " NEW_BIN" if has_novel_img else ""
        login_str = f" +login({len(login_ids)})" if login_ids else ""
        ts_start = evs[0].ts_iso()
        host_str = ",".join(hosts[:3]) or "-"
        mod_str = ",".join(modalities[:5])
        card = (
            f"[{cluster_id}] ts={ts_start} host={host_str} evts={len(evs)} "
            f"src={mod_str}{img_str}{login_str}{rule_str} | " + " ; ".join(highlights[:5])
        )
        signature = "|".join(hosts[:2]) + "|" + "||".join(sorted(set(sig_parts))[:2])
        return signature, card[:440]

    def _dedupe_and_rank_clusters(self, clusters: list[EntityCluster]) -> list[EntityCluster]:
        by_sig: dict[str, list[EntityCluster]] = defaultdict(list)
        for c in clusters:
            by_sig[c.signature].append(c)

        merged: list[EntityCluster] = []
        for group in by_sig.values():
            group.sort(key=lambda c: (-c.score, c.start_ts or 0.0, c.cluster_id))
            rep = group[0]
            rep.repeat_count = len(group)
            if rep.repeat_count >= 4 and rep.max_rule_score < 0.80:
                rep.score = round(rep.score * 0.45, 4)
            elif rep.repeat_count >= 2 and rep.max_rule_score < 0.80:
                rep.score = round(rep.score * 0.75, 4)
            merged.append(rep)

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
