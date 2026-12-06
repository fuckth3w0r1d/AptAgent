from __future__ import annotations

import bisect
import re
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from submission_agent.detectors.sequence_detectors import (
    AuthBruteToCompromiseDetector,
    C2BeaconDetector,
    LotlDiscoveryBurstDetector,
    PersistenceInstallSequenceDetector,
    RansomwareFileBurstDetector,
    WebScanToExploitDetector,
    ZeekReconBurstDetector,
)
from submission_agent.detectors.ta_semantics import parse_access_mask
from submission_agent.detectors.universal_rules import (
    BG_SUPPRESSIBLE_RULES,
    evaluate_universal_rules,
    is_kerberoast_candidate_spn,
)
from submission_agent.env.baseline import CrossScenarioBaseline, source_family
from submission_agent.env.causal_bridges import attach_exec_pid_host_bridges
from submission_agent.env.cluster_builder import (
    build_clusters,
    collect_session_ancestors_and_logins,
)
from submission_agent.env.cluster_ranking import (
    render_cluster_cards,
    render_scenario_overview,
    select_stratified_clusters,
)
from submission_agent.env.cohesion_guard import filter_host_cohesion
from submission_agent.env.models import (
    GENERIC_CACHE_EXTS,
    IPV4_RE,
    RARE_EXT_IP_MAX_HITS,
    SYSTEM_LOGON_IDS,
    DisjointSet,
    EntityCluster,
    ProcessNode,
    norm_ext_domain,
    normalize_logon_id,
)
from submission_agent.env.telemetry_store import ScenarioTelemetryStore
from submission_agent.env.templates import (
    DROP_BACKGROUND_EVENT_TYPES,
    build_entity_key,
    build_image_key,
    build_template_key,
    discover_scenario_host_pattern,
    hash_template,
)
from submission_agent.parsers import iter_normalized_events
from submission_agent.parsers.common import normalize_guid
from submission_agent.schema import (
    LATERAL_PORTS,
    CandidateHit,
    NormalizedEvent,
    ip_class,
    is_benign_infra_domain,
    is_strict_benign_infra_domain,
    norm_path,
    path_basename,
    short_user,
)

__all__ = ["DisjointSet", "EntityCluster", "ProcessNode", "ScenarioEntityGraph"]

_COMPACT_RETAIN_TYPES = frozenset(
    {
        "eCAR:USER_SESSION:LOGIN",
        "eCAR:THREAD:REMOTE_CREATE",
        "eCAR:PROCESS:OPEN",
        "Sysmon:4",
        "Sysmon:8",
        "Sysmon:10",
        "Sysmon:12",
        "Sysmon:13",
        "Sysmon:14",
        "Sysmon:16",
        "Sysmon:19",
        "Sysmon:20",
        "Sysmon:21",
        "Sysmon:22",
        "WinSec:1100",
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
        "WinSec:4946",
        "WinSec:4947",
        "WinSec:4948",
        "WinSec:4950",
        "WinSec:5136",
        "WinSec:5140",
        "WinSec:5145",
        "WinSec:1102",
        "WinDef:1116",
        "WinDef:1117",
        "WinDef:5001",
        "WinDef:5007",
        "WinSys:7045",
        "WinPS:4104",
        "WinWMI:5861",
        "WinApp:1040",
        "WinApp:1042",
        "WinBits:59",
        "WinTS:1149",
        "WinTS:21",
        "WinTS:24",
        "WinTS:25",
        "bash_history",
    }
)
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
_CONDITIONAL_SYSLOG_PROGS = frozenset(
    {"systemd", "cron", "crond", "anacron", "nginx", "apache2", "httpd", "dockerd", "kernel"}
)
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


_INFRA_PRUNABLE_EXFIL_RULES = frozenset(
    {
        "EXFIL_HIGH_RATIO_EXT_UPLOAD",
        "EXFIL_LARGE_EXT_UPLOAD",
        "EXFIL_HTTP_POST_UPLOAD",
    }
)
_PROCESS_OPEN_BG_SOURCES = frozenset(
    {
        "svchost.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "smss.exe",
        "msmpeng.exe",
        "sysmon.exe",
        "sysmon64.exe",
        "taskmgr.exe",
        "werfault.exe",
        "lsm.exe",
        "wmiprvse.exe",
    }
)


def _clean_domain_candidate(raw: str) -> str:
    d = (raw or "").strip().lower()
    if not d or d.startswith("["):
        return ""
    if ":" in d:
        host_part, _, port_part = d.rpartition(":")
        if ":" in host_part or not port_part.isdigit():
            return ""
        d = host_part
    d = d.rstrip(".")
    if not d or "." not in d or IPV4_RE.fullmatch(d):
        return ""
    if ip_class(d) in {"int", "ext", "local"}:
        return ""
    return d


class ScenarioEntityGraph:
    def __init__(
        self,
        scenario_name: str,
        *,
        index_path: Path | None = None,
        data_dir: Path | None = None,
    ) -> None:
        self.scenario_name = scenario_name
        self.index_path = index_path
        self.data_dir = data_dir
        self.store = ScenarioTelemetryStore(
            scenario_name=scenario_name,
            index_path=index_path,
            data_dir=data_dir,
        )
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
        self.zeek_conn_by_tuple: dict[tuple[str, str, str, str], list[tuple[float, float, str]]] = defaultdict(list)
        self.zeek_conn_by_3tuple: dict[tuple[str, str, str], list[tuple[float, float, str]]] = defaultdict(list)
        self.zeek_dns_by_src_dom: dict[tuple[str, str], list[tuple[float, str]]] = defaultdict(list)
        self.ecar_logins_by_logon: dict[tuple[str, str], list[str]] = defaultdict(list)
        self.ecar_logins_by_session: dict[tuple[str, str], list[str]] = defaultdict(list)
        self.winsec_4624_by_logon: dict[tuple[str, str], list[str]] = defaultdict(list)
        self.winsec_linked_logon: dict[tuple[str, str], set[str]] = defaultdict(set)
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
        self.ext_ip_domains: dict[str, set[str]] = defaultdict(set)
        self.ext_ip_bare_access: set[str] = set()
        self.ext_ip_c2_rule_ips: set[str] = set()
        self.ext_dom_c2_rule_domains: set[str] = set()
        self.known_infra_ext_ips: set[str] = set()
        self.known_strict_infra_ext_ips: set[str] = set()
        self.proc_injection_edges: list[tuple[str, str, str]] = []
        self.file_write_events_by_path: dict[tuple[str, str], list[tuple[float | None, str]]] = defaultdict(list)
        self.source_counts: Counter[str] = Counter()
        self.sensor_hosts: set[str] = set()
        self.endpoint_hosts: set[str] = set()
        self.clusters: list[EntityCluster] = []
        self.cluster_by_id: dict[str, EntityCluster] = {}
        self.cross_cluster_links: list[dict[str, Any]] = []
        self.slow_causal_host_links: list[dict[str, str]] = []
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

    def is_rare_ext_ip(self, ip: str, *, allow_multi_tenant_cloud: bool = False) -> bool:
        if not ip or ip_class(ip) != "ext":
            return False
        if allow_multi_tenant_cloud:
            if ip in self.known_strict_infra_ext_ips:
                return False
        elif ip in self.known_infra_ext_ips:
            return False
        if self.baseline is not None:
            online_other = max(0, self.baseline.num_online_scenarios - 1)
            df_thresh = max(3, int(0.25 * online_other))
            ent_h = hash_template(f"ent:ip|{ip}")
            src_h = hash_template(f"ent:src_ip|{ip}")
            if (
                self.baseline.entity_other_df(self.scenario_name, ent_h) >= df_thresh
                or self.baseline.entity_other_df(self.scenario_name, src_h) >= df_thresh
            ):
                return False
        total_hits = self.ext_ip_total_hits.get(ip, 0)
        is_c2_priority = ip in self.ext_ip_bare_access or ip in self.ext_ip_c2_rule_ips
        if total_hits > 120 and not is_c2_priority:
            return False
        hosts = self.ext_ip_hosts.get(ip)
        procs = self.ext_ip_procs.get(ip)
        if hosts or procs:
            h_cnt = len(hosts) if hosts else 0
            p_cnt = len(procs) if procs else 0
            return h_cnt <= 2 and p_cnt <= 2
        return total_hits <= RARE_EXT_IP_MAX_HITS or is_c2_priority

    def is_rare_ext_domain(self, domain: str) -> str:
        d = norm_ext_domain(domain)
        if not d:
            return ""
        if self.baseline is not None:
            online_other = max(0, self.baseline.num_online_scenarios - 1)
            df_thresh = max(3, int(0.25 * online_other))
            dom_h = hash_template(f"ent:dom|{d}")
            dns_h = hash_template(f"ent:dns|{d}")
            if (
                self.baseline.entity_other_df(self.scenario_name, dom_h) >= df_thresh
                or self.baseline.entity_other_df(self.scenario_name, dns_h) >= df_thresh
            ):
                return ""
        total_hits = self.ext_dom_total_hits.get(d, 0)
        if total_hits > 120 and d not in self.ext_dom_c2_rule_domains:
            return ""
        hosts = self.ext_dom_hosts.get(d)
        procs = self.ext_dom_procs.get(d)
        if hosts or procs:
            h_cnt = len(hosts) if hosts else 0
            p_cnt = len(procs) if procs else 0
            if h_cnt > 2 or p_cnt > 2:
                return ""
            return d
        if total_hits <= RARE_EXT_IP_MAX_HITS or d in self.ext_dom_c2_rule_domains:
            return d
        return ""

    def get_event_or_hydrate(self, pid: str) -> NormalizedEvent | None:
        ev = self.events.get(pid)
        if ev is not None:
            return ev
        hydrated = self.store.hydrate_events([pid])
        ev = hydrated.get(pid)
        if ev is not None:
            self.events[pid] = ev
        return ev

    def _observe_ext_ip_bare_access(
        self,
        ev: NormalizedEvent,
        bare_ips: set[str],
        *,
        expand_zeek: bool = False,
    ) -> None:
        if ev.dst_ip and ip_class(ev.dst_ip) == "ext":
            cand_dom = _clean_domain_candidate(ev.domain) if ev.domain else ""
            if ev.source_type in {"zeek_ssl", "zeek_http"}:
                if cand_dom:
                    self.ext_ip_domains[ev.dst_ip].add(cand_dom)
                else:
                    bare_ips.add(ev.dst_ip)
            elif ev.domain and not cand_dom:
                bare_ips.add(ev.dst_ip)
        if ev.source_type == "zeek_x509":
            subj = str(ev.extra.get("certificate.subject") or "").strip()
            iss = str(ev.extra.get("certificate.issuer") or "").strip()
            is_self_or_ip_cert = bool((subj and iss and subj == iss) or (subj and IPV4_RE.search(subj)))
            if is_self_or_ip_cert:
                for cand_ip in (ev.dst_ip, ev.src_ip):
                    if cand_ip and ip_class(cand_ip) == "ext":
                        bare_ips.add(cand_ip)
                for m_ip in IPV4_RE.finditer(subj):
                    ip_val = m_ip.group(0)
                    if ip_class(ip_val) == "ext":
                        bare_ips.add(ip_val)
                if expand_zeek:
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
                            for cand_ip in (zev.dst_ip, zev.src_ip):
                                if cand_ip and ip_class(cand_ip) == "ext":
                                    bare_ips.add(cand_ip)

    def _build_ext_entity_stats(self, *, observe_bare_access: bool = True) -> None:
        self.ext_ip_hosts.clear()
        self.ext_ip_procs.clear()
        self.ext_dom_hosts.clear()
        self.ext_dom_procs.clear()
        self.ext_ip_c2_rule_ips.clear()
        self.ext_dom_c2_rule_domains.clear()
        self.known_infra_ext_ips.clear()
        self.known_strict_infra_ext_ips.clear()
        bare_ips = set(self.ext_ip_bare_access)
        beacon_cand_ips: set[str] = set()
        for ev in self.events.values():
            if observe_bare_access or ev.source_type == "zeek_x509":
                self._observe_ext_ip_bare_access(ev, bare_ips, expand_zeek=True)
            ev_hits = self.rule_hits_by_id.get(ev.physical_id, ())
            has_high_c2 = any(
                (h.rule_id.startswith("C2_") and h.score >= 0.85) or h.rule_id == "C2_SELF_SIGNED_IP_CERT"
                for h in ev_hits
            )
            if has_high_c2:
                for cand_ip in (ev.dst_ip, ev.src_ip):
                    if cand_ip and ip_class(cand_ip) == "ext":
                        self.ext_ip_c2_rule_ips.add(cand_ip)
                        if any(h.rule_id == "C2_SELF_SIGNED_IP_CERT" for h in ev_hits):
                            bare_ips.add(cand_ip)
                if ev.domain:
                    c2_dom = norm_ext_domain(ev.domain)
                    if c2_dom:
                        self.ext_dom_c2_rule_domains.add(c2_dom)
            elif not ev.domain and any(h.rule_id == "C2_PERIODIC_BEACONING" for h in ev_hits):
                for cand_ip in (ev.dst_ip, ev.src_ip):
                    if cand_ip and ip_class(cand_ip) == "ext":
                        beacon_cand_ips.add(cand_ip)
            ep_hosts: set[str] = set()
            if ev.host and not self.is_sensor_host(ev.host):
                ep_hosts.add(ev.host.lower())
            else:
                for cand_ip in (ev.src_ip, ev.dst_ip):
                    if cand_ip and ip_class(cand_ip) == "int":
                        h = self.resolve_ip_host(cand_ip, ev.timestamp)
                        if h and not self.is_sensor_host(h):
                            ep_hosts.add(h.lower())
            pbase = path_basename(ev.image_path)
            for ext_ip in (ev.dst_ip, ev.src_ip):
                if ext_ip and ip_class(ext_ip) == "ext":
                    if ep_hosts:
                        self.ext_ip_hosts[ext_ip].update(ep_hosts)
                    if pbase:
                        self.ext_ip_procs[ext_ip].add(pbase)
            if ev.domain:
                dom = norm_ext_domain(ev.domain)
                if dom:
                    if ep_hosts:
                        self.ext_dom_hosts[dom].update(ep_hosts)
                    if pbase:
                        self.ext_dom_procs[dom].add(pbase)
        self.ext_ip_bare_access.update(bare_ips)
        for ip, doms in self.ext_ip_domains.items():
            if ip in self.ext_ip_bare_access:
                continue
            if doms and all(is_benign_infra_domain(d) for d in doms):
                self.known_infra_ext_ips.add(ip)
                if all(is_strict_benign_infra_domain(d) for d in doms):
                    self.known_strict_infra_ext_ips.add(ip)
        for ip in beacon_cand_ips:
            if ip not in self.known_strict_infra_ext_ips and (
                ip in self.ext_ip_bare_access
                or not self.ext_ip_domains.get(ip)
                or any(not is_strict_benign_infra_domain(d) for d in self.ext_ip_domains.get(ip, ()))
            ):
                self.ext_ip_c2_rule_ips.add(ip)
        self._prune_known_infra_exfil_hits()

    def _prune_known_infra_exfil_hits(self) -> None:
        to_pop: list[str] = []
        for pid, hits in list(self.rule_hits_by_id.items()):
            if not any(h.rule_id in _INFRA_PRUNABLE_EXFIL_RULES for h in hits):
                continue
            ev = self.events.get(pid)
            if ev is None:
                continue
            is_infra_dst = ev.dst_ip in self.known_strict_infra_ext_ips or bool(
                ev.domain and is_strict_benign_infra_domain(ev.domain)
            )
            if not is_infra_dst:
                continue
            kept = [h for h in hits if h.rule_id not in _INFRA_PRUNABLE_EXFIL_RULES]
            if kept:
                self.rule_hits_by_id[pid] = kept
            else:
                to_pop.append(pid)
        for pid in to_pop:
            self.rule_hits_by_id.pop(pid, None)

    def _event_lateral_pair(self, ev: NormalizedEvent) -> tuple[str, str] | None:
        ev_host = self.resolve_host_name(ev.host)
        src_h = self.resolve_ip_host(ev.src_ip, ev.timestamp) if ev.src_ip else ""
        dst_h = ""
        et_low = ev.event_type.lower()
        if ev.dst_ip and ev.dst_port in LATERAL_PORTS:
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
                or ev.event_type in {"WinTS:1149", "WinTS:21", "WinTS:24", "WinTS:25"}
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
        extra_causal_host_pairs: set[tuple[str, str]] | None = None,
    ) -> tuple[list[str], set[str]]:
        return filter_host_cohesion(
            self,
            pids,
            strong_score=strong_score,
            window_before_s=window_before_s,
            window_after_s=window_after_s,
            max_routine_pair_records=max_routine_pair_records,
            burst_rate_ratio=burst_rate_ratio,
            extra_causal_host_pairs=extra_causal_host_pairs,
        )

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
        graph = cls(scenario_name, index_path=index_path, data_dir=data_dir)
        ip_votes: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        raw_ip_obs: dict[str, list[tuple[float, str, int]]] = defaultdict(list)
        auth_det = AuthBruteToCompromiseDetector()
        web_det = WebScanToExploitDetector()
        persist_det = PersistenceInstallSequenceDetector()
        zeek_recon_det = ZeekReconBurstDetector()
        lotl_disc_det = LotlDiscoveryBurstDetector()
        ransom_det = RansomwareFileBurstDetector()
        beacon_det = C2BeaconDetector()
        local_tpl_counts = baseline.per_scenario_counts.get(scenario_name)
        kerb_spn_ips: dict[str, set[str]] = defaultdict(set)
        kerb_user_spn_counts: dict[tuple[str, str], int] = defaultdict(int)
        kerb_user_spns: dict[str, set[str]] = defaultdict(set)
        kerb_spn_total: dict[str, int] = defaultdict(int)
        seen_ext_ip_buckets: set[tuple[str, str, int]] = set()

        def _count_ext_ip_hit(ip: str, peer_ip: str, host: str, ts: float | None) -> None:
            cur = graph.ext_ip_total_hits[ip]
            if ts is None or cur > 200:
                graph.ext_ip_total_hits[ip] = cur + 1
                return
            host_or_src = (
                peer_ip
                if (peer_ip and ip_class(peer_ip) == "int")
                else (host.lower() if host else peer_ip)
            )
            bkey = (host_or_src, ip, int(ts // 2))
            if bkey not in seen_ext_ip_buckets:
                seen_ext_ip_buckets.add(bkey)
                graph.ext_ip_total_hits[ip] = cur + 1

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
        retained_auditd: list[NormalizedEvent] = []
        bg_suppressed_pids: set[str] = set()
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

        fast_tail = False
        for ev in iter_normalized_events(index_path, data_dir):
            graph.total_events += 1
            if deadline is not None and (graph.total_events & 8191) == 0:
                now_mono = time.monotonic()
                if now_mono >= deadline + 8.0:
                    break
                if now_mono >= deadline:
                    fast_tail = True
            try:
                graph.store.add_event(ev)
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
                ent_k = build_entity_key(ev)
                ent_hash = hash_template(ent_k) if ent_k is not None else ""

                should_suppress_bg_rule = bool(
                    tpl_hash
                    and baseline.should_suppress_rule(
                        scenario_name,
                        tpl_hash,
                        source_family=fam,
                        entity_hash=ent_hash,
                    )
                )

                if ev.source_type == "zeek_dhcp":
                    dhcp_ip = str(ev.extra.get("assigned_addr") or ev.src_ip or "").strip()
                    dhcp_host = str(ev.extra.get("host_name") or "").strip()
                    _record_ip_vote(dhcp_ip, dhcp_host, 2, ev.timestamp)
                elif ev.source_type == "zeek_ntlm":
                    ntlm_client = str(ev.extra.get("hostname") or "").strip()
                    if ntlm_client:
                        _record_ip_vote(ev.src_ip, ntlm_client, 2, ev.timestamp)
                    ntlm_server = str(ev.extra.get("server_dns_computer_name") or "").strip()
                    if ntlm_server:
                        _record_ip_vote(ev.dst_ip, ntlm_server, 2, ev.timestamp)
                elif ev.source_type == "zeek_rdp":
                    rdp_client = str(ev.extra.get("client_name") or "").strip()
                    if rdp_client and ev.src_ip and ip_class(ev.src_ip) == "int":
                        _record_ip_vote(ev.src_ip, rdp_client, 2, ev.timestamp)
                elif ev.source_type == "web_access":
                    srv_ip = str(ev.extra.get("server_ip") or ev.dst_ip or "").strip()
                    if srv_ip and ev.host:
                        _record_ip_vote(srv_ip, ev.host, 2, ev.timestamp)

                if ev.event_type == "WinSec:4769":
                    enc = str(ev.extra.get("TicketEncryptionType", "")).lower()
                    svc = str(ev.target_path or ev.extra.get("ServiceName", "")).lower()
                    if enc in {"0x17", "23"} and is_kerberoast_candidate_spn(svc, ev.user):
                        su = short_user(ev.user)
                        if ev.src_ip:
                            kerb_spn_ips[svc].add(ev.src_ip)
                        kerb_user_spn_counts[(su, svc)] += 1
                        kerb_spn_total[svc] += 1
                        if su:
                            kerb_user_spns[su].add(svc)

                auth_det.observe(ev)
                web_det.observe(ev)
                persist_det.observe(ev)
                zeek_recon_det.observe(ev)
                lotl_disc_det.observe(ev)
                ransom_det.observe(ev)
                beacon_det.observe(ev)

                if ev.dst_ip and ip_class(ev.dst_ip) == "ext":
                    _count_ext_ip_hit(ev.dst_ip, ev.src_ip, ev.host, ev.timestamp)
                if ev.src_ip and ip_class(ev.src_ip) == "ext":
                    _count_ext_ip_hit(ev.src_ip, ev.dst_ip, ev.host, ev.timestamp)
                graph._observe_ext_ip_bare_access(ev, graph.ext_ip_bare_access)
                if ev.domain:
                    dom_clean = _clean_domain_candidate(ev.domain)
                    if dom_clean:
                        ext_dom = norm_ext_domain(dom_clean)
                        if ext_dom:
                            graph.ext_dom_total_hits[ext_dom] += 1
                        if ev.source_type == "zeek_dns":
                            raw_ans = ev.extra.get("answers")
                            ans_items = raw_ans if isinstance(raw_ans, list) else ([str(raw_ans)] if raw_ans else [])
                            for ans_item in ans_items:
                                for m_ip in IPV4_RE.finditer(str(ans_item)):
                                    ip_val = m_ip.group(0)
                                    if ip_class(ip_val) == "ext":
                                        graph.ext_ip_domains[ip_val].add(dom_clean)
                        elif ev.event_type == "Sysmon:22":
                            qres = str(ev.extra.get("QueryResults") or "")
                            if qres:
                                for m_ip in IPV4_RE.finditer(qres):
                                    ip_val = m_ip.group(0)
                                    if ip_class(ip_val) == "ext":
                                        graph.ext_ip_domains[ip_val].add(dom_clean)

                rule_hits = evaluate_universal_rules(ev)
                if rule_hits and should_suppress_bg_rule:
                    rule_hits = [
                        h
                        for h in rule_hits
                        if h.score >= 0.86 or h.rule_id not in BG_SUPPRESSIBLE_RULES
                    ]
                if rule_hits:
                    graph.rule_hits_by_id[ev.physical_id].extend(rule_hits)

                if fast_tail and ev.event_type in DROP_BACKGROUND_EVENT_TYPES and not rule_hits:
                    continue

                if tpl_hash or ent_hash:
                    nscore = baseline.novelty_score(
                        scenario_name,
                        tpl_hash,
                        local_count=local_tpl_counts.get(tpl_hash, 1) if tpl_hash else 1,
                        source_family=fam,
                        entity_hash=ent_hash,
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
                        image_path=ev.image_path,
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
                if should_suppress_bg_rule:
                    bg_suppressed_pids.add(ev.physical_id)
                if ev.event_type in {"eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "Sysmon:11"} and ev.host and ev.target_path:
                    npath = norm_path(ev.target_path)
                    if npath and not any(npath.endswith(ext) for ext in GENERIC_CACHE_EXTS):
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
                        norm_lid = normalize_logon_id(ev.logon_id)
                        if norm_lid:
                            graph.ecar_logins_by_logon[(ev.host, norm_lid)].append(ev.physical_id)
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
                elif ev.source_type == "auditd":
                    retained_auditd.append(ev)
                elif ev.source_type.startswith("zeek_"):
                    graph._index_zeek_event(ev)
                elif ev.source_type == "syslog":
                    graph._index_syslog_event(ev)
                elif ev.source_type == "bash_history":
                    graph.bash_by_host_user[(ev.host, short_user(ev.user))].append(ev.physical_id)
                elif ev.source_type in {"web_access", "web_error"}:
                    graph.web_by_host[ev.host].append(ev.physical_id)
            except Exception:
                continue

        graph.store.finalize()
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

        graph._build_ext_entity_stats(observe_bare_access=False)
        graph._refine_kerberoast_hits(
            kerb_spn_ips=kerb_spn_ips,
            kerb_user_spn_counts=kerb_user_spn_counts,
            kerb_user_spns=kerb_user_spns,
            kerb_spn_total=kerb_spn_total,
        )
        valid_pids = set(graph.events)

        def _should_keep_seq_hit(hit: CandidateHit) -> bool:
            if (
                hit.physical_id in bg_suppressed_pids
                and hit.score < 0.86
                and hit.rule_id in BG_SUPPRESSIBLE_RULES
            ):
                return False
            existing_rids = {h.rule_id for h in graph.rule_hits_by_id.get(hit.physical_id, ())}
            return hit.rule_id not in existing_rids

        beacon_rare_ext_ips = {
            ip for ip in graph.ext_ip_total_hits if graph.is_rare_ext_ip(ip, allow_multi_tenant_cloud=True)
        }
        beacon_hits = beacon_det.finalize(
            valid_pids,
            known_infra_ips=graph.known_strict_infra_ext_ips,
            ip_domains=graph.ext_ip_domains,
            rare_ext_ips=beacon_rare_ext_ips,
        )
        for det in (auth_det, web_det, persist_det, ransom_det):
            for hit in det.finalize(valid_pids):
                if not _should_keep_seq_hit(hit):
                    continue
                graph.rule_hits_by_id[hit.physical_id].append(hit)
                if hit.rule_id.startswith("C2_") and hit.score >= 0.85:
                    hev = graph.events.get(hit.physical_id)
                    if hev is not None:
                        for cand_ip in (hev.dst_ip, hev.src_ip):
                            if cand_ip and ip_class(cand_ip) == "ext":
                                graph.ext_ip_c2_rule_ips.add(cand_ip)
                        if hev.domain and (cdom := norm_ext_domain(hev.domain)):
                            graph.ext_dom_c2_rule_domains.add(cdom)
        for hit in beacon_hits:
            if not _should_keep_seq_hit(hit):
                continue
            graph.rule_hits_by_id[hit.physical_id].append(hit)
            hev = graph.events.get(hit.physical_id)
            if hev is not None:
                if hev.domain and (cdom := norm_ext_domain(hev.domain)):
                    graph.ext_dom_c2_rule_domains.add(cdom)
                for cand_ip in (hev.dst_ip, hev.src_ip):
                    if (
                        cand_ip
                        and ip_class(cand_ip) == "ext"
                        and cand_ip not in graph.known_strict_infra_ext_ips
                        and (
                            cand_ip in graph.ext_ip_bare_access
                            or not graph.ext_ip_domains.get(cand_ip)
                            or any(not is_strict_benign_infra_domain(d) for d in graph.ext_ip_domains.get(cand_ip, ()))
                        )
                    ):
                        graph.ext_ip_c2_rule_ips.add(cand_ip)

        anchor_ips_ts: dict[str, list[float]] = defaultdict(list)
        unmapped_anchor_ts: list[float] = []
        for pid, r_hits in graph.rule_hits_by_id.items():
            if not any(h.score >= 0.80 and h.rule_id != "RECON_NET_SCAN_BURST" for h in r_hits):
                continue
            ev = graph.events.get(pid)
            if ev is None or ev.timestamp is None:
                continue
            had_ip = False
            for ip in (ev.src_ip, ev.dst_ip):
                if ip and ip_class(ip) in {"int", "ext"}:
                    anchor_ips_ts[ip].append(ev.timestamp)
                    had_ip = True
            if ev.host:
                for hip in graph.host_to_ips.get(ev.host.lower(), ()):
                    if ip_class(hip) in {"int", "ext"}:
                        anchor_ips_ts[hip].append(ev.timestamp)
                        had_ip = True
            if (
                not had_ip
                and not ev.source_type.startswith("zeek_")
                and any(h.score >= 0.85 and h.rule_id != "RECON_NET_SCAN_BURST" for h in r_hits)
            ):
                unmapped_anchor_ts.append(ev.timestamp)
        novel_pids = set(graph.novelty_scores)
        for hit in lotl_disc_det.finalize(valid_pids, novel_pids=novel_pids):
            if _should_keep_seq_hit(hit):
                graph.rule_hits_by_id[hit.physical_id].append(hit)
        for hit in zeek_recon_det.finalize(
            valid_pids,
            anchor_ips_ts=anchor_ips_ts,
            novel_pids=novel_pids,
            unmapped_anchor_ts=unmapped_anchor_ts or None,
        ):
            if _should_keep_seq_hit(hit):
                graph.rule_hits_by_id[hit.physical_id].append(hit)

        graph._attach_ecar_events(retained_ecar_terms, retained_ecar_ops)
        graph._attach_sysmon_events(retained_sysmon)
        graph._attach_winsec_events(retained_winsec)
        graph._attach_auditd_events(retained_auditd)
        graph._wire_process_tree()
        attach_exec_pid_host_bridges(graph)
        graph._mark_process_signals()
        graph._build_clusters()
        graph._build_lateral_pair_index()
        graph._compact_post_build()
        return graph

    def _attach_auditd_events(self, auditd_events: list[NormalizedEvent]) -> None:
        proc_by_audit_seq: dict[tuple[str, str], str] = {}
        execve_seqs: set[tuple[str, str]] = set()
        execve_ts_by_host_pid: dict[tuple[str, str], list[float]] = defaultdict(list)
        for ev in auditd_events:
            atype = str(ev.extra.get("audit_type") or "").upper()
            aseq = str(ev.extra.get("audit_seq") or "").strip()
            if atype == "EXECVE":
                if aseq:
                    execve_seqs.add((ev.host, aseq))
                if ev.pid and ev.timestamp is not None:
                    execve_ts_by_host_pid[(ev.host, ev.pid)].append(ev.timestamp)
        for ev in auditd_events:
            atype = str(ev.extra.get("audit_type") or "").upper()
            if atype == "SYSCALL" and ev.pid and ev.timestamp is not None:
                sc = str(ev.extra.get("syscall") or ev.action or "").lower()
                if sc in {"execve", "execveat", "59", "322"}:
                    execve_ts_by_host_pid[(ev.host, ev.pid)].append(ev.timestamp)
        for ts_list in execve_ts_by_host_pid.values():
            ts_list.sort()

        deferred: list[NormalizedEvent] = []
        for ev in auditd_events:
            atype = str(ev.extra.get("audit_type") or "").upper()
            aseq = str(ev.extra.get("audit_seq") or "").strip()
            if atype not in {"SYSCALL", "EXECVE"} or not ev.pid:
                deferred.append(ev)
                continue
            sc = str(ev.extra.get("syscall") or ev.action or "").lower()
            is_exec = (
                atype == "EXECVE"
                or (bool(aseq) and (ev.host, aseq) in execve_seqs)
                or sc in {"execve", "execveat", "59", "322"}
            )
            pkey = proc_by_audit_seq.get((ev.host, aseq)) if aseq else None
            if pkey is None:
                pkey = self._match_proc_by_pid_time(
                    ev.host,
                    ev.pid,
                    ev.timestamp,
                    is_create=is_exec,
                    max_delta=2.0 if is_exec else None,
                    image_hint=ev.image_path,
                    strict_window=not is_exec,
                    next_exec_ts_map=execve_ts_by_host_pid if not is_exec else None,
                )
            if pkey is not None:
                node = self.procs[pkey]
                if is_exec or not node.create_ids:
                    if ev.physical_id not in node.create_ids:
                        node.create_ids.append(ev.physical_id)
                elif ev.dst_ip:
                    if ev.physical_id not in {fe.physical_id for fe in node.flow_events}:
                        node.flow_events.append(ev)
                elif ev.physical_id not in node.action_ids:
                    node.action_ids.append(ev.physical_id)
                if ev.command_line and len(ev.command_line) > len(node.command_line):
                    node.command_line = ev.command_line
                if ev.image_path and not node.image:
                    node.image = ev.image_path
                if ev.session_id and not node.session_id:
                    node.session_id = ev.session_id
                if ev.ppid and not node.ppid:
                    node.ppid = ev.ppid
                if ev.user and not node.user:
                    node.user = ev.user
            else:
                pkey = f"{ev.host}:aud:{ev.pid}:{ev.linenumber}"
                node = ProcessNode(
                    key=pkey,
                    host=ev.host,
                    pid=ev.pid,
                    ppid=ev.ppid,
                    user=ev.user,
                    session_id=ev.session_id,
                    image=ev.image_path,
                    command_line=ev.command_line,
                    create_ts=ev.timestamp,
                    create_ids=[ev.physical_id],
                )
                if ev.dst_ip:
                    node.flow_events.append(ev)
                self.procs[pkey] = node
                self.procs_by_host_pid[(ev.host, ev.pid)].append(pkey)
            if aseq:
                proc_by_audit_seq[(ev.host, aseq)] = pkey

        for ev in deferred:
            atype = str(ev.extra.get("audit_type") or "").upper()
            aseq = str(ev.extra.get("audit_seq") or "").strip()
            pkey = proc_by_audit_seq.get((ev.host, aseq)) if aseq else None
            if pkey is None and ev.pid:
                pkey = self._match_proc_by_pid_time(
                    ev.host,
                    ev.pid,
                    ev.timestamp,
                    is_create=False,
                    image_hint=ev.image_path,
                    strict_window=True,
                    next_exec_ts_map=execve_ts_by_host_pid,
                )
            if pkey is None:
                continue
            node = self.procs[pkey]
            if atype in {"EXECVE", "PROCTITLE"}:
                if ev.physical_id not in node.create_ids:
                    node.create_ids.append(ev.physical_id)
                if ev.command_line and len(ev.command_line) > len(node.command_line):
                    node.command_line = ev.command_line
            elif atype == "SOCKADDR" or ev.dst_ip:
                if ev.physical_id not in {fe.physical_id for fe in node.flow_events}:
                    node.flow_events.append(ev)
            elif ev.physical_id not in node.action_ids:
                node.action_ids.append(ev.physical_id)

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
                or (
                    (norm_node_lid := normalize_logon_id(node.logon_id))
                    and norm_node_lid not in SYSTEM_LOGON_IDS
                    and node.zeek_uids
                )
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
                or ev.source_type in {"syslog", "web_access", "web_error", "bash_history", "auditd", "ids_alert", "structured_json"}
                or ev.source_type in _COMPACT_RETAIN_ZEEK_SOURCES
            ):
                keep_ids.add(pid)
                continue
            if ev.event_type in {"Sysmon:11", "eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "eCAR:FILE:READ", "eCAR:FILE:DELETE"}:
                npath = norm_path(ev.target_path)
                if npath and not any(npath.endswith(ext) for ext in GENERIC_CACHE_EXTS):
                    keep_ids.add(pid)
                    continue
            if ev.event_type.startswith("eCAR:REGISTRY:"):
                tlow = ev.target_path.lower()
                if any(tok in tlow for tok in ("\\currentversion\\run", "\\services\\", "image file execution")):
                    keep_ids.add(pid)
                    continue
            if (
                ev.dst_port in LATERAL_PORTS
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
            for fuid_key in ("cert_chain_fuids", "orig_fuids", "resp_fuids", "fuids"):
                flist = ev.extra.get(fuid_key)
                if isinstance(flist, list):
                    for cf in flist:
                        if cf:
                            keep_fuids.add(str(cf))
        for uid in keep_uids:
            for zpid in self.zeek_by_uid.get(uid, ()):
                keep_ids.add(zpid)
                zev = self.events.get(zpid)
                if zev is not None:
                    if zev.object_id:
                        keep_fuids.add(zev.object_id)
                    for fuid_key in ("cert_chain_fuids", "orig_fuids", "resp_fuids", "fuids"):
                        flist = zev.extra.get(fuid_key)
                        if isinstance(flist, list):
                            for cf in flist:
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
        self.zeek_conn_by_3tuple.clear()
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
            su = short_user(ev.user)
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
                elif (
                    (host_cnt >= 3 or svc_tot >= 6)
                    if not svc.startswith("http/")
                    else (host_cnt >= 2 or pair_cnt >= 4 or svc_tot >= 6)
                ):
                    continue
                elif svc_tot <= 2 and host_cnt <= 1 and not svc.startswith("http/"):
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
        for fuid_key in ("cert_chain_fuids", "orig_fuids", "resp_fuids", "fuids"):
            fuid_list = ev.extra.get(fuid_key)
            if isinstance(fuid_list, list) and ev.uid:
                for cf in fuid_list:
                    s_cf = str(cf).strip()
                    if s_cf:
                        self.zeek_fuid_to_uids[s_cf].add(ev.uid)
        if stream == "conn" and ev.src_ip and ev.dst_ip and ev.uid:
            raw_dur = ev.extra.get("duration")
            try:
                z_dur = max(0.0, float(raw_dur)) if raw_dur not in (None, "", "-") else 0.0
            except (TypeError, ValueError):
                z_dur = 0.0
            ts_val = ev.timestamp or 0.0
            self.zeek_conn_by_tuple[(ev.src_ip, ev.src_port, ev.dst_ip, ev.dst_port)].append(
                (ts_val, z_dur, ev.uid)
            )
            if ev.dst_port:
                self.zeek_conn_by_3tuple[(ev.src_ip, ev.dst_ip, ev.dst_port)].append(
                    (ts_val, z_dur, ev.uid)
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
                self.syslog_auth_by_host_user[(ev.host, short_user(ev.user))].append(ev.physical_id)
            if ev.src_ip and ip_class(ev.src_ip) in {"int", "ext"}:
                self.logins_by_host_src_ip[(ev.host, ev.src_ip)].append(ev.physical_id)
        if prog == "sudo":
            self.syslog_sudo_by_host[ev.host].append(ev.physical_id)

    def _is_high_risk_process_open(self, ev: NormalizedEvent) -> bool:
        hits = self.rule_hits_by_id.get(ev.physical_id, ())
        if any(
            h.rule_id.startswith(("CRED_", "EVASION_REMOTE_THREAD", "EVASION_PROCESS_"))
            or h.score >= 0.85
            for h in hits
        ):
            return True
        if path_basename(ev.image_path) in _PROCESS_OPEN_BG_SOURCES:
            return False
        acc = str(
            ev.extra.get("GrantedAccess")
            or ev.extra.get("granted_access")
            or ev.extra.get("access_mask")
            or ""
        ).strip().lower()
        mask = parse_access_mask(acc)
        if mask is None:
            return any(tok in acc for tok in ("vm_write", "create_thread", "all_access"))
        if (mask & 0x0022) != 0:
            return True
        return (mask & 0x0050) != 0 and ev.target_path.lower().endswith("lsass.exe")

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
                is_anon_seed = bool(ev.actor_id or ev.pid) and (
                    ev.physical_id in self.rule_hits_by_id
                    or ev.event_type == "eCAR:THREAD:REMOTE_CREATE"
                    or (ev.physical_id in self.novelty_scores and ev.event_type != "eCAR:MODULE:LOAD")
                )
                if not is_anon_seed:
                    continue
                anon_id = ev.actor_id or ev.pid or str(ev.linenumber)
                pkey = f"{ev.host}:ecar_anon:{anon_id}"
                if pkey not in self.procs:
                    self.procs[pkey] = ProcessNode(
                        key=pkey,
                        host=ev.host,
                        ecar_oid=ev.actor_id,
                        pid=ev.pid,
                        user=ev.user,
                        logon_id=ev.logon_id,
                        session_id=ev.session_id,
                        image=ev.image_path,
                        command_line=ev.command_line,
                        create_ts=ev.timestamp,
                    )
                    if ev.actor_id:
                        self.proc_by_ecar_oid[(ev.host, ev.actor_id)] = pkey
                    if ev.pid:
                        self.procs_by_host_pid[(ev.host, ev.pid)].append(pkey)
            node = self.procs[pkey]
            if ev.event_type == "eCAR:MODULE:LOAD":
                node.module_events.append(ev)
            elif ev.event_type == "eCAR:FLOW:CONNECT":
                node.flow_events.append(ev)
            else:
                node.action_ids.append(ev.physical_id)
                if ev.event_type == "eCAR:THREAD:REMOTE_CREATE" or (
                    ev.event_type == "eCAR:PROCESS:OPEN"
                    and self._is_high_risk_process_open(ev)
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
        max_delta: float | None = None,
        image_hint: str = "",
        strict_window: bool = False,
        next_exec_ts_map: dict[tuple[str, str], list[float]] | None = None,
    ) -> str | None:
        if not pid:
            return None
        cands = self.procs_by_host_pid.get((host, pid))
        if not cands:
            return None
        hint_base = path_basename(image_hint)
        eff_delta = 5.0 if max_delta is None else max_delta
        if len(cands) == 1 and ts is None:
            cand_node = self.procs[cands[0]]
            if is_create and hint_base and cand_node.image and path_basename(cand_node.image) != hint_base:
                return None
            return cands[0]
        best_key: str | None = None
        best_rank: tuple[int, float] = (3, float("inf"))
        for pkey in cands:
            node = self.procs[pkey]
            if is_create:
                if hint_base and node.image and path_basename(node.image) != hint_base:
                    continue
                if node.create_ts is None or ts is None:
                    dist = 0.0
                else:
                    dist = abs(ts - node.create_ts)
                    if dist > eff_delta:
                        continue
                rank = (0, dist)
                if rank < best_rank:
                    best_rank = rank
                    best_key = pkey
            elif is_term:
                if node.term_ts is not None and ts is not None:
                    dist = abs(ts - node.term_ts)
                    if dist <= eff_delta and (0, dist) < best_rank:
                        best_rank = (0, dist)
                        best_key = pkey
                elif (
                    node.create_ts is not None
                    and ts is not None
                    and node.create_ts - 2.0 <= ts <= node.create_ts + 86400.0
                ):
                    dist = abs(ts - node.create_ts) + 100.0
                    if (0, dist) < best_rank:
                        best_rank = (0, dist)
                        best_key = pkey
            else:
                if node.create_ts is not None and ts is not None:
                    if strict_window:
                        if node.term_ts is not None:
                            end = node.term_ts + 5.0
                        else:
                            next_ts: float | None = None
                            for other_k in cands:
                                if other_k == pkey:
                                    continue
                                other_ts = self.procs[other_k].create_ts
                                if other_ts is not None and other_ts > node.create_ts + 0.001 and (
                                    next_ts is None or other_ts < next_ts
                                ):
                                    next_ts = other_ts
                            if next_exec_ts_map is not None:
                                e_list = next_exec_ts_map.get((host, pid))
                                if e_list:
                                    idx = bisect.bisect_right(e_list, node.create_ts + 0.001)
                                    if idx < len(e_list) and (next_ts is None or e_list[idx] < next_ts):
                                        next_ts = e_list[idx]
                            if next_ts is not None:
                                end = next_ts - 1e-6
                            elif max_delta is not None:
                                end = node.create_ts + max_delta
                            else:
                                end = node.create_ts + 86400.0
                        lo = node.create_ts - min(5.0, eff_delta)
                    else:
                        end = node.term_ts + 5.0 if node.term_ts is not None else node.create_ts + 86400.0
                        lo = node.create_ts - 5.0
                    if lo <= ts <= end:
                        dist = abs(ts - node.create_ts)
                        if not hint_base:
                            hint_rank = 0
                        elif not node.image:
                            hint_rank = 1
                        elif path_basename(node.image) == hint_base:
                            hint_rank = 0
                        else:
                            hint_rank = 2
                        rank = (hint_rank, dist)
                        if rank < best_rank:
                            best_rank = rank
                            best_key = pkey
        return best_key

    def _attach_sysmon_events(self, sysmon_events: list[NormalizedEvent]) -> None:
        others: list[NormalizedEvent] = []
        for ev in sysmon_events:
            if ev.action != "1":
                others.append(ev)
                continue
            norm_oid = normalize_guid(ev.object_id) if ev.object_id else ""
            norm_aid = normalize_guid(ev.actor_id) if ev.actor_id else ""
            pkey = self.proc_by_sysmon_guid.get((ev.host, norm_oid)) if norm_oid else None
            if pkey is None and ev.pid:
                cand = self._match_proc_by_pid_time(
                    ev.host,
                    ev.pid,
                    ev.timestamp,
                    is_create=True,
                    max_delta=5.0,
                    image_hint=ev.image_path,
                )
                if cand is not None:
                    cand_node = self.procs[cand]
                    cand_guid = normalize_guid(cand_node.sysmon_guid) if cand_node.sysmon_guid else ""
                    if not (cand_guid and norm_oid and cand_guid != norm_oid):
                        pkey = cand
            if pkey is not None:
                node = self.procs[pkey]
                node.create_ids.append(ev.physical_id)
                if norm_oid:
                    node.sysmon_guid = norm_oid
                    self.proc_by_sysmon_guid[(ev.host, norm_oid)] = pkey
                if norm_aid and not node.parent_sysmon_guid:
                    node.parent_sysmon_guid = norm_aid
            else:
                guid = norm_oid or f"pid:{ev.pid}:{ev.linenumber}"
                pkey = f"{ev.host}:sys:{guid}"
                node = ProcessNode(
                    key=pkey,
                    host=ev.host,
                    sysmon_guid=norm_oid,
                    parent_sysmon_guid=norm_aid,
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
                if norm_oid:
                    self.proc_by_sysmon_guid[(ev.host, norm_oid)] = pkey
                if ev.pid:
                    self.procs_by_host_pid[(ev.host, ev.pid)].append(pkey)

        for ev in others:
            norm_oid = normalize_guid(ev.object_id) if ev.object_id else ""
            pkey = self.proc_by_sysmon_guid.get((ev.host, norm_oid)) if norm_oid else None
            if pkey is None and ev.pid:
                cand = self._match_proc_by_pid_time(
                    ev.host,
                    ev.pid,
                    ev.timestamp,
                    is_term=(ev.action == "5"),
                )
                if cand is not None:
                    cand_node = self.procs[cand]
                    cand_guid = normalize_guid(cand_node.sysmon_guid) if cand_node.sysmon_guid else ""
                    if not (cand_guid and norm_oid and cand_guid != norm_oid):
                        pkey = cand
            if pkey is None:
                if ev.physical_id in self.novelty_scores or ev.physical_id in self.rule_hits_by_id:
                    guid = norm_oid or f"anon:{ev.pid}:{ev.linenumber}"
                    pkey = f"{ev.host}:sys:{guid}"
                    if pkey not in self.procs:
                        node = ProcessNode(
                            key=pkey,
                            host=ev.host,
                            sysmon_guid=norm_oid,
                            pid=ev.pid,
                            user=ev.user,
                            image=ev.image_path,
                            create_ts=ev.timestamp,
                        )
                        self.procs[pkey] = node
                        if norm_oid:
                            self.proc_by_sysmon_guid[(ev.host, norm_oid)] = pkey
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
                    node.sysmon7_targets.add(norm_path(ev.target_path))
            elif ev.action == "3":
                node.flow_events.append(ev)
            else:
                node.action_ids.append(ev.physical_id)
                if ev.action == "8" or (
                    ev.action == "10"
                    and self._is_high_risk_process_open(ev)
                ):
                    tguid = normalize_guid(ev.extra.get("TargetProcessGuid") or ev.extra.get("TargetProcessGUID") or "")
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
                    norm_lid = normalize_logon_id(ev.logon_id)
                    self.winsec_4624_by_logon[(ev.host, norm_lid)].append(ev.physical_id)
                    if norm_lid != ev.logon_id:
                        self.winsec_4624_by_logon[(ev.host, ev.logon_id)].append(ev.physical_id)
                    raw_linked = str(ev.extra.get("TargetLinkedLogonId") or "")
                    linked_lid = normalize_logon_id(raw_linked) if raw_linked.strip() else ""
                    if (
                        norm_lid
                        and norm_lid not in SYSTEM_LOGON_IDS
                        and linked_lid
                        and linked_lid not in SYSTEM_LOGON_IDS
                        and linked_lid != norm_lid
                    ):
                        self.winsec_linked_logon[(ev.host, norm_lid)].add(linked_lid)
                        self.winsec_linked_logon[(ev.host, linked_lid)].add(norm_lid)
                if ev.src_ip and ip_class(ev.src_ip) in {"int", "ext"}:
                    self.logins_by_host_src_ip[(ev.host, ev.src_ip)].append(ev.physical_id)
            elif eid == "4688":
                pkey = (
                    self._match_proc_by_pid_time(
                        ev.host,
                        ev.pid,
                        ev.timestamp,
                        is_create=True,
                        max_delta=5.0,
                        image_hint=ev.image_path,
                    )
                    if ev.pid
                    else None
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
            elif eid == "4689" and ev.pid:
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
            elif ev.event_type in {"WinTS:1149", "WinTS:21", "WinTS:24", "WinTS:25"}:
                if ev.src_ip and ip_class(ev.src_ip) in {"int", "ext"}:
                    self.logins_by_host_src_ip[(ev.host, ev.src_ip)].append(ev.physical_id)
                if ev.session_id and ev.session_id != "0":
                    self.ecar_logins_by_session[(ev.host, ev.session_id)].append(ev.physical_id)
            elif ev.event_type == "WinPS:4104" and ev.pid:
                pkey = self._match_proc_by_pid_time(
                    ev.host,
                    ev.pid,
                    ev.timestamp,
                    is_create=False,
                )
                if pkey is not None:
                    self.procs[pkey].action_ids.append(ev.physical_id)

    def _wire_process_tree(self) -> None:
        for pkey, node in self.procs.items():
            parent_key = ""
            if node.parent_ecar_oid:
                parent_key = self.proc_by_ecar_oid.get((node.host, node.parent_ecar_oid), "")
            if not parent_key and node.parent_sysmon_guid:
                norm_pguid = normalize_guid(node.parent_sysmon_guid)
                if norm_pguid:
                    parent_key = self.proc_by_sysmon_guid.get((node.host, norm_pguid), "")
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
                    pbase = path_basename(pnode.image)
                    hint_base = path_basename(node.parent_image)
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
                *node.aux_ids,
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
        ts = ev.timestamp or 0.0
        for tup in (
            (ev.src_ip, ev.src_port, ev.dst_ip, ev.dst_port),
            (ev.dst_ip, ev.dst_port, ev.src_ip, ev.src_port),
        ):
            cands = self.zeek_conn_by_tuple.get(tup)
            if not cands:
                continue
            matched = [
                uid
                for zts, z_dur, uid in cands
                if abs(zts - ts) <= 12.0 or (z_dur > 0.0 and (zts - 12.0) <= ts <= (zts + z_dur + 12.0))
            ]
            if matched:
                return matched
        fallback_tuples: list[tuple[str, str, str]] = []
        if not ev.src_port and ev.dst_port:
            fallback_tuples.append((ev.src_ip, ev.dst_ip, ev.dst_port))
            fallback_tuples.append((ev.dst_ip, ev.src_ip, ev.dst_port))
        elif ev.src_port and not ev.dst_port:
            fallback_tuples.append((ev.dst_ip, ev.src_ip, ev.src_port))
            fallback_tuples.append((ev.src_ip, ev.dst_ip, ev.src_port))
        for tup3 in fallback_tuples:
            cands3 = self.zeek_conn_by_3tuple.get(tup3)
            if not cands3:
                continue
            matched3 = [
                uid
                for zts, z_dur, uid in cands3
                if abs(zts - ts) <= 6.0 or (z_dur > 0.0 and (zts - 6.0) <= ts <= (zts + z_dur + 6.0))
            ]
            if matched3:
                return matched3[:4]
        return []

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
                for fuid_key in ("cert_chain_fuids", "orig_fuids", "resp_fuids", "fuids"):
                    flist = ev.extra.get(fuid_key)
                    if isinstance(flist, list):
                        for cf in flist:
                            if cf:
                                fuids.add(str(cf))
        for fuid in fuids:
            for pid in self.zeek_by_fuid.get(fuid, []):
                if pid not in seen:
                    seen.add(pid)
                    ids.append(pid)
        return ids

    def _build_clusters(self) -> None:
        build_clusters(self)

    def _collect_session_ancestors_and_logins(self, pkeys: list[str]) -> tuple[list[str], list[str]]:
        return collect_session_ancestors_and_logins(self, pkeys)

    def select_stratified_clusters(self, max_clusters: int = 75) -> list[EntityCluster]:
        return select_stratified_clusters(self, max_clusters=max_clusters)

    def render_scenario_overview(self) -> str:
        return render_scenario_overview(self)

    def render_cluster_cards(
        self,
        *,
        max_clusters: int = 75,
        clusters: list[EntityCluster] | None = None,
    ) -> str:
        return render_cluster_cards(self, max_clusters=max_clusters, clusters=clusters)

    def get_cluster(self, cluster_id: str) -> EntityCluster | None:
        target = cluster_id.strip().upper()
        found = self.cluster_by_id.get(target)
        if found is not None:
            return found
        for c in self.clusters:
            if c.cluster_id == target:
                return c
        return None
