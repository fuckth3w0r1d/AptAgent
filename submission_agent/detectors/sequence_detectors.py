from __future__ import annotations

import re
import statistics
from collections import Counter, defaultdict

from submission_agent.schema import (
    CandidateHit,
    NormalizedEvent,
    ip_class,
    is_benign_infra_domain,
    is_strict_benign_infra_domain,
    path_basename,
    safe_int,
    short_user,
)

_DYNAMIC_WEB_EXT_RE = re.compile(
    r"\.(?:php|jsp|jspx|asp|aspx|cgi|ashx|do|action)(?:$|\?)|/(?:api|admin|console|portal|shell|upload|cmd|exec)",
    re.IGNORECASE,
)
_PERSIST_INSTALL_SYS_WRITERS = frozenset(
    {
        "trustedinstaller.exe",
        "tiworker.exe",
        "msiexec.exe",
        "dismhost.exe",
        "wuauclt.exe",
        "usoclient.exe",
        "services.exe",
        "dpkg",
        "apt",
        "apt-get",
        "yum",
        "dnf",
        "rpm",
        "pacman",
    }
)


class AuthBruteToCompromiseDetector:
    def __init__(self, *, window_seconds: float = 600.0) -> None:
        self.window_seconds = window_seconds
        self._failures_by_pair: dict[tuple[str, str], list[tuple[float, str, str]]] = defaultdict(list)
        self._success_by_pair: dict[tuple[str, str], list[tuple[float, str, str]]] = defaultdict(list)

    def observe(self, ev: NormalizedEvent) -> None:
        if ev.timestamp is None or not ev.host or not ev.src_ip:
            return
        if ip_class(ev.src_ip) not in {"int", "ext"}:
            return
        h = ev.host.lower()
        su = short_user(ev.user)
        if ev.event_type in {"WinSec:4625", "WinSec:4771"} or (
            ev.source_type == "syslog"
            and ev.action.lower() == "sshd"
            and ev.extra.get("auth_outcome") == "failed"
        ):
            self._failures_by_pair[(h, ev.src_ip)].append((ev.timestamp, su, ev.physical_id))
        elif ev.event_type == "WinSec:4624" or (
            ev.source_type == "syslog"
            and ev.action.lower() == "sshd"
            and ev.extra.get("auth_outcome") == "accepted"
        ):
            self._success_by_pair[(h, ev.src_ip)].append((ev.timestamp, su, ev.physical_id))

    def finalize(self, valid_pids: set[str]) -> list[CandidateHit]:
        hits: list[CandidateHit] = []
        emitted_pairs: set[tuple[str, str]] = set()
        for (host, src_ip), fails in self._failures_by_pair.items():
            if len(fails) < 5:
                continue
            fails.sort(key=lambda x: (x[0], x[2]))
            succs = sorted(self._success_by_pair.get((host, src_ip), ()), key=lambda x: (x[0], x[2]))
            if succs:
                matched_chain = False
                for s_ts, s_user, s_pid in succs:
                    prior_fails = [
                        (fts, fu, fpid)
                        for fts, fu, fpid in fails
                        if 0.0 <= (s_ts - fts) <= max(self.window_seconds, 1800.0)
                    ]
                    same_user_fails = [item for item in prior_fails if s_user and item[1] == s_user]
                    distinct_users = {u for _, u, _ in prior_fails if u}
                    pool = (
                        same_user_fails
                        if len(same_user_fails) >= 5
                        else (prior_fails if len(distinct_users) >= 5 or len(prior_fails) >= 6 else [])
                    )
                    if len(pool) >= 5:
                        matched_chain = True
                        emitted_pairs.add((host, src_ip))
                        rep_pids = [pool[0][2], pool[-1][2], s_pid]
                        seen_r: set[str] = set()
                        for rpid in rep_pids:
                            if rpid in seen_r or rpid not in valid_pids:
                                continue
                            seen_r.add(rpid)
                            hits.append(
                                CandidateHit(
                                    physical_id=rpid,
                                    detector="sequence_detectors",
                                    rule_id="CRED_BRUTE_TO_COMPROMISE",
                                    score=0.90,
                                    tactics=("TA0006", "TA0001") if ip_class(src_ip) == "ext" else ("TA0006", "TA0008"),
                                    reason=f"Brute-force/spray ({len(pool)} failures) followed by successful login from {src_ip} on {host}",
                                )
                            )
                        break
                if matched_chain:
                    continue

            thresh = 5 if ip_class(src_ip) == "ext" else 8
            if len(fails) < thresh or (host, src_ip) in emitted_pairs:
                continue
            best_window: list[tuple[float, str, str]] = []
            left = 0
            for right in range(len(fails)):
                while fails[right][0] - fails[left][0] > 120.0:
                    left += 1
                if (right - left + 1) >= thresh and (right - left + 1) > len(best_window):
                    best_window = fails[left : right + 1]
            if not best_window:
                continue
            for _, _, rpid in (best_window[0], best_window[-1]):
                if rpid in valid_pids:
                    hits.append(
                        CandidateHit(
                            physical_id=rpid,
                            detector="sequence_detectors",
                            rule_id="CRED_AUTH_BRUTEFORCE",
                            score=0.83,
                            tactics=("TA0006",),
                            reason=f"Authentication brute-force burst ({len(best_window)} failures in 120s) on {host} from {src_ip}",
                        )
                    )
        return hits


class WebScanToExploitDetector:
    def __init__(self, *, window_seconds: float = 300.0) -> None:
        self.window_seconds = window_seconds
        self._errs_by_pair: dict[tuple[str, str], list[tuple[float, str, str]]] = defaultdict(list)
        self._ok_by_pair: dict[tuple[str, str], list[tuple[float, str, str, str]]] = defaultdict(list)

    def observe(self, ev: NormalizedEvent) -> None:
        if ev.source_type not in {"web_access", "zeek_http"}:
            return
        if ev.timestamp is None or not ev.src_ip or ip_class(ev.src_ip) != "ext":
            return
        status = str(ev.extra.get("status_code") or ev.action or "").strip()
        key = (ev.host.lower(), ev.src_ip)
        path_only = (ev.url or "").split("?", 1)[0][:120]
        if status in {"400", "403", "404", "405"}:
            self._errs_by_pair[key].append((ev.timestamp, path_only, ev.physical_id))
        elif status in {"200", "302", "500"} and ev.url and _DYNAMIC_WEB_EXT_RE.search(ev.url):
            self._ok_by_pair[key].append((ev.timestamp, ev.url[:160], status, ev.physical_id))

    def finalize(self, valid_pids: set[str]) -> list[CandidateHit]:
        hits: list[CandidateHit] = []
        for (host, src_ip), errs in self._errs_by_pair.items():
            if len(errs) < 12:
                continue
            errs.sort(key=lambda x: (x[0], x[2]))
            best_window: list[tuple[float, str, str]] = []
            left = 0
            path_counts: Counter[str] = Counter()
            for right in range(len(errs)):
                path_counts[errs[right][1]] += 1
                while errs[right][0] - errs[left][0] > 120.0:
                    old_p = errs[left][1]
                    path_counts[old_p] -= 1
                    if path_counts[old_p] <= 0:
                        del path_counts[old_p]
                    left += 1
                wlen = right - left + 1
                if wlen >= 12 and len(path_counts) >= 8 and wlen > len(best_window):
                    best_window = errs[left : right + 1]
            if not best_window:
                continue

            win_start = best_window[0][0]
            win_end = best_window[-1][0]
            breakthroughs = [
                (ts, url, st, pid)
                for ts, url, st, pid in self._ok_by_pair.get((host, src_ip), ())
                if (win_start - 30.0) <= ts <= (win_end + self.window_seconds) and pid in valid_pids
            ]
            if breakthroughs:
                breakthroughs.sort(key=lambda x: (x[0], x[3]))
                for _, url, st, pid in breakthroughs[:6]:
                    hits.append(
                        CandidateHit(
                            physical_id=pid,
                            detector="sequence_detectors",
                            rule_id="INIT_WEB_SCAN_TO_EXPLOIT",
                            score=0.89,
                            tactics=("TA0001", "TA0043"),
                            reason=f"Web scan followed by status={st} dynamic endpoint hit {url[:100]} from {src_ip}",
                        )
                    )
            else:
                for _, _, pid in (best_window[0], best_window[len(best_window) // 2], best_window[-1]):
                    if pid in valid_pids:
                        hits.append(
                            CandidateHit(
                                physical_id=pid,
                                detector="sequence_detectors",
                                rule_id="RECON_WEB_SCAN_BURST",
                                score=0.82,
                                tactics=("TA0043",),
                                reason=f"Web path scanning burst ({len(best_window)} error requests in 120s) on {host} from {src_ip}",
                            )
                        )
        return hits


class PersistenceInstallSequenceDetector:
    def __init__(self) -> None:
        self._candidates: list[tuple[str, str, str]] = []

    def observe(self, ev: NormalizedEvent) -> None:
        img_base = (ev.image_path or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
        if img_base in _PERSIST_INSTALL_SYS_WRITERS:
            return
        et = ev.event_type
        tgt = (ev.target_path or "").replace("\\", "/").lower()
        cmd = (ev.command_line or "").lower()
        if et in {"WinWMI:5861", "Sysmon:19", "Sysmon:20", "Sysmon:21"}:
            self._candidates.append((ev.physical_id, "PERSIST_WMI_SUBSCRIPTION", f"WMI persistence event {et}: {tgt or cmd[:100]}"))
        elif (
            et in {"eCAR:FILE:WRITE", "eCAR:FILE:CREATE", "eCAR:FILE:MODIFY", "Sysmon:11"}
            and tgt
            and (
                tgt.endswith(("/.bashrc", "/.bash_profile", "/.profile", "/.zshrc"))
                or "/etc/profile.d/" in tgt
            )
        ):
            self._candidates.append((ev.physical_id, "PERSIST_SHELL_PROFILE", f"Shell profile persistence write: {ev.target_path[:120]}"))

    def finalize(self, valid_pids: set[str]) -> list[CandidateHit]:
        hits: list[CandidateHit] = []
        seen: set[tuple[str, str]] = set()
        for pid, rule_id, reason in self._candidates:
            if pid not in valid_pids or (pid, rule_id) in seen:
                continue
            seen.add((pid, rule_id))
            hits.append(
                CandidateHit(
                    physical_id=pid,
                    detector="sequence_detectors",
                    rule_id=rule_id,
                    score=0.86 if rule_id == "PERSIST_WMI_SUBSCRIPTION" else 0.82,
                    tactics=("TA0003",),
                    reason=reason,
                )
            )
        return hits


_RECON_SKIP_PORTS = frozenset({53, 67, 68, 123, 137, 138, 1900, 5353, 5355})
_HORIZ_SKIP_PORTS = _RECON_SKIP_PORTS | frozenset({88, 389, 636})
_LOW_PORT_BURST_SKIP = frozenset({67, 68, 80, 88, 123, 137, 138, 389, 443, 445, 636, 1900, 5353, 5355})
_RECON_FAIL_STATES = frozenset({"S0", "REJ", "RSTO", "RSTR", "SH", "SHR"})


class ZeekReconBurstDetector:
    def __init__(self, *, burst_window: float = 120.0, anchor_window: float = 3600.0) -> None:
        self.burst_window = burst_window
        self.anchor_window = anchor_window
        self._ext_to_int: dict[tuple[str, str], list[tuple[float, int, str]]] = defaultdict(list)
        self._fail_scan: dict[tuple[str, str], list[tuple[float, int, str]]] = defaultdict(list)
        self._horiz_scan: dict[tuple[str, int], list[tuple[float, str, str]]] = defaultdict(list)
        self._low_port_burst: dict[tuple[str, str, int], list[tuple[float, str]]] = defaultdict(list)

    def observe(self, ev: NormalizedEvent) -> None:
        if ev.source_type != "zeek_conn" or ev.timestamp is None:
            return
        if not ev.src_ip or not ev.dst_ip or ev.src_ip == ev.dst_ip:
            return
        s_cls = ip_class(ev.src_ip)
        d_cls = ip_class(ev.dst_ip)
        if s_cls not in {"int", "ext"} or d_cls not in {"int", "ext"}:
            return
        try:
            dp = int(ev.dst_port or 0)
        except ValueError:
            return
        if dp <= 0 or dp >= 32768:
            return
        orig_b = safe_int(ev.extra.get("orig_bytes")) or safe_int(ev.extra.get("orig_ip_bytes"))
        resp_b = safe_int(ev.extra.get("resp_bytes")) or safe_int(ev.extra.get("resp_ip_bytes"))
        if s_cls == "ext" and d_cls == "int" and dp >= 1024 and dp not in _RECON_SKIP_PORTS:
            self._ext_to_int[(ev.src_ip, ev.dst_ip)].append((ev.timestamp, dp, ev.physical_id))
        if dp < 1024 and dp not in _LOW_PORT_BURST_SKIP and orig_b <= 2048 and resp_b <= 4096:
            self._low_port_burst[(ev.src_ip, ev.dst_ip, dp)].append((ev.timestamp, ev.physical_id))
        state = str(ev.extra.get("conn_state") or "").upper()
        if state in _RECON_FAIL_STATES and dp not in _RECON_SKIP_PORTS:
            self._fail_scan[(ev.src_ip, ev.dst_ip)].append((ev.timestamp, dp, ev.physical_id))
        if d_cls == "int" and dp not in _HORIZ_SKIP_PORTS and (
            state in _RECON_FAIL_STATES or (orig_b <= 1024 and resp_b <= 2048)
        ):
            self._horiz_scan[(ev.src_ip, dp)].append((ev.timestamp, ev.dst_ip, ev.physical_id))

    def finalize(
        self,
        valid_pids: set[str],
        *,
        anchor_ips_ts: dict[str, list[float]] | None = None,
        novel_pids: set[str] | None = None,
        unmapped_anchor_ts: list[float] | None = None,
    ) -> list[CandidateHit]:
        hits: list[CandidateHit] = []
        emitted: set[str] = set()

        def _near_anchor(ip: str, win_start: float, win_end: float) -> bool:
            if anchor_ips_ts is None:
                return True
            ts_list = anchor_ips_ts.get(ip)
            if not ts_list:
                return False
            return any((win_start - 300.0) <= ats <= (win_end + self.anchor_window) for ats in ts_list)

        for (src_ip, dst_ip), rows in self._ext_to_int.items():
            if len(rows) < 6:
                continue
            rows.sort(key=lambda x: (x[0], x[2]))
            best_win: list[tuple[float, int, str]] = []
            left = 0
            for right in range(len(rows)):
                while rows[right][0] - rows[left][0] > self.burst_window:
                    left += 1
                if (right - left + 1) >= 6 and (right - left + 1) > len(best_win):
                    best_win = rows[left : right + 1]
            if not best_win:
                continue
            if not _near_anchor(dst_ip, best_win[0][0], best_win[-1][0]):
                continue
            ports = sorted({dp for _, dp, _ in best_win})
            step = max(1, len(best_win) // 10)
            rep_rows = [best_win[i] for i in range(0, len(best_win), step)][:10]
            for _, _, pid in rep_rows:
                if pid in valid_pids and pid not in emitted:
                    emitted.add(pid)
                    hits.append(
                        CandidateHit(
                            physical_id=pid,
                            detector="sequence_detectors",
                            rule_id="RECON_NET_SCAN_BURST",
                            score=0.84,
                            tactics=("TA0043", "TA0007"),
                            reason=f"External probe burst ({len(best_win)} conns) from {src_ip} to {dst_ip}:{ports[:3]} preceding host compromise",
                        )
                    )

        for (src_ip, dst_ip), rows in self._fail_scan.items():
            if len(rows) < 25:
                continue
            rows.sort(key=lambda x: (x[0], x[2]))
            best_win = []
            left = 0
            port_counts: Counter[int] = Counter()
            for right in range(len(rows)):
                port_counts[rows[right][1]] += 1
                while rows[right][0] - rows[left][0] > 30.0:
                    old_p = rows[left][1]
                    port_counts[old_p] -= 1
                    if port_counts[old_p] <= 0:
                        del port_counts[old_p]
                    left += 1
                if len(port_counts) >= 25 and (right - left + 1) > len(best_win):
                    best_win = rows[left : right + 1]
            if not best_win:
                continue
            if anchor_ips_ts is not None and not (
                _near_anchor(src_ip, best_win[0][0], best_win[-1][0])
                or _near_anchor(dst_ip, best_win[0][0], best_win[-1][0])
            ):
                continue
            tactics = ("TA0043",) if ip_class(src_ip) == "ext" else ("TA0007",)
            step = max(1, len(best_win) // 6)
            reps = [best_win[i] for i in range(0, len(best_win), step)][:6]
            if best_win[-1] not in reps:
                reps.append(best_win[-1])
            for _, _, pid in reps:
                if pid in valid_pids and pid not in emitted:
                    emitted.add(pid)
                    hits.append(
                        CandidateHit(
                            physical_id=pid,
                            detector="sequence_detectors",
                            rule_id="RECON_NET_SCAN_BURST",
                            score=0.83,
                            tactics=tactics,
                            reason=f"Vertical port scan ({len({dp for _, dp, _ in best_win})} distinct ports in 30s) from {src_ip} to {dst_ip}",
                        )
                    )

        for (src_ip, dp), h_rows in self._horiz_scan.items():
            if len(h_rows) < 6:
                continue
            h_rows.sort(key=lambda x: (x[0], x[2]))
            left = 0
            best_l = 0
            best_r = -1
            best_dsts = 0
            dst_counts: Counter[str] = Counter()
            for right in range(len(h_rows)):
                dst_counts[h_rows[right][1]] += 1
                while h_rows[right][0] - h_rows[left][0] > 60.0:
                    old_d = h_rows[left][1]
                    dst_counts[old_d] -= 1
                    if dst_counts[old_d] <= 0:
                        del dst_counts[old_d]
                    left += 1
                cur_dsts = len(dst_counts)
                if cur_dsts >= 6 and cur_dsts > best_dsts:
                    best_dsts = cur_dsts
                    best_l = left
                    best_r = right
            if best_dsts < 6:
                continue
            best_h_win = h_rows[best_l : best_r + 1]
            win_start = best_h_win[0][0]
            win_end = best_h_win[-1][0]
            distinct_dsts = {dip for _, dip, _ in best_h_win}
            if anchor_ips_ts is not None and not (
                _near_anchor(src_ip, win_start, win_end)
                or any(_near_anchor(dip, win_start, win_end) for dip in distinct_dsts)
            ):
                continue
            tactics = ("TA0043",) if ip_class(src_ip) == "ext" else ("TA0007",)
            seen_h_dsts: set[str] = set()
            picked_h: list[str] = []
            for _, dip, pid in best_h_win:
                if dip not in seen_h_dsts and pid in valid_pids and pid not in emitted:
                    seen_h_dsts.add(dip)
                    picked_h.append(pid)
                if len(picked_h) >= 6:
                    break
            for pid in picked_h:
                emitted.add(pid)
                hits.append(
                    CandidateHit(
                        physical_id=pid,
                        detector="sequence_detectors",
                        rule_id="RECON_NET_SCAN_BURST",
                        score=0.83,
                        tactics=tactics,
                        reason=f"Horizontal network sweep ({best_dsts} distinct internal hosts on port {dp} in 60s) from {src_ip}",
                    )
                )

        for (src_ip, dst_ip, dp), lp_rows in self._low_port_burst.items():
            if len(lp_rows) < 8:
                continue
            lp_rows.sort(key=lambda x: (x[0], x[1]))
            left = 0
            best_l = 0
            best_r = -1
            best_len = 0
            for right in range(len(lp_rows)):
                while lp_rows[right][0] - lp_rows[left][0] > 60.0:
                    left += 1
                wlen = right - left + 1
                if wlen >= 8 and wlen > best_len:
                    best_len = wlen
                    best_l = left
                    best_r = right
            if best_len < 8:
                continue
            best_lp_win = lp_rows[best_l : best_r + 1]
            if novel_pids is not None:
                novel_in_win = [item for item in best_lp_win if item[1] in novel_pids]
                if len(novel_in_win) < 8:
                    continue
                best_lp_win = novel_in_win
            ip_anchored = anchor_ips_ts is None or (
                _near_anchor(src_ip, best_lp_win[0][0], best_lp_win[-1][0])
                or _near_anchor(dst_ip, best_lp_win[0][0], best_lp_win[-1][0])
            )
            host_unmapped_anchored = bool(
                not ip_anchored
                and unmapped_anchor_ts
                and len(lp_rows) <= 30
                and any(
                    (best_lp_win[0][0] - 300.0) <= ats <= (best_lp_win[-1][0] + self.anchor_window)
                    for ats in unmapped_anchor_ts
                )
            )
            if not ip_anchored and not host_unmapped_anchored:
                continue
            for _, pid in best_lp_win[:12]:
                if pid in valid_pids and pid not in emitted:
                    emitted.add(pid)
                    hits.append(
                        CandidateHit(
                            physical_id=pid,
                            detector="sequence_detectors",
                            rule_id="RECON_NET_SCAN_BURST",
                            score=0.83,
                            tactics=("TA0043", "TA0007"),
                            reason=f"Low-port/DNS probe burst ({len(best_lp_win)} conns in 60s) from {src_ip} to {dst_ip}:{dp}",
                        )
                    )
        return hits


_LOTL_DISC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("whoami", re.compile(r"(?:^|[\s/\\])whoami(?:\.exe)?(?:\s|$)", re.IGNORECASE)),
    ("id_cmd", re.compile(r"(?:^|[\s/])id(?:\s+-[a-z]+|\s*$)", re.IGNORECASE)),
    ("ip_net", re.compile(r"(?:^|[\s/\\])(?:ipconfig(?:\.exe)?|ifconfig|ip\s+(?:addr|a|route|r)\b)", re.IGNORECASE)),
    ("netstat", re.compile(r"(?:^|[\s/\\])(?:netstat(?:\.exe)?|ss\s+-[a-z]+)", re.IGNORECASE)),
    ("proc_list", re.compile(r"(?:^|[\s/\\])(?:tasklist(?:\.exe)?|ps\s+(?:aux|-ef)\b)", re.IGNORECASE)),
    ("sysinfo", re.compile(r"(?:^|[\s/\\])(?:systeminfo(?:\.exe)?|uname\s+-a\b)", re.IGNORECASE)),
    ("net_enum", re.compile(r"\bnet1?(?:\.exe)?\s+(?:user|group|localgroup|view|share|accounts|config)\b", re.IGNORECASE)),
    ("nltest", re.compile(r"\bnltest(?:\.exe)?\s+/", re.IGNORECASE)),
    ("arp_route", re.compile(r"(?:^|[\s/\\])(?:arp(?:\.exe)?\s+-a\b|route(?:\.exe)?\s+print\b)", re.IGNORECASE)),
    ("host_user", re.compile(r"(?:^|[\s/\\])(?:hostname(?:\.exe)?|quser(?:\.exe)?|qwinsta(?:\.exe)?)(?:\s|$)", re.IGNORECASE)),
)


class LotlDiscoveryBurstDetector:
    def __init__(self, *, window_seconds: float = 90.0) -> None:
        self.window_seconds = window_seconds
        self._events_by_ppid: dict[tuple[str, str], list[tuple[float, str, str, str]]] = defaultdict(list)
        self._events_by_user: dict[tuple[str, str], list[tuple[float, str, str, str]]] = defaultdict(list)

    def observe(self, ev: NormalizedEvent) -> None:
        if ev.timestamp is None or not ev.host:
            return
        if ev.event_type not in {"eCAR:PROCESS:CREATE", "Sysmon:1", "WinSec:4688", "bash_history", "auditd:SYSCALL", "auditd:EXECVE"}:
            return
        text = ev.command_line or ev.image_path
        if not text:
            return
        cat = ""
        for cname, pat in _LOTL_DISC_PATTERNS:
            if pat.search(text):
                cat = cname
                break
        if not cat:
            return
        cmd_norm = " ".join(text.strip().lower().split())[:120]
        host_low = ev.host.lower()
        row = (ev.timestamp, cat, cmd_norm, ev.physical_id)
        if ev.ppid:
            self._events_by_ppid[(host_low, ev.ppid)].append(row)
        su = short_user(ev.user) or "-"
        self._events_by_user[(host_low, su)].append(row)

    def _scan_group_map(
        self,
        groups: dict[tuple[str, str], list[tuple[float, str, str, str]]],
        valid_pids: set[str],
        novel_pids: set[str] | None,
        emitted: set[str],
        hits: list[CandidateHit],
    ) -> None:
        for (host, actor), raw_rows in groups.items():
            deduped: list[tuple[float, str, str, bool]] = []
            by_dkey: dict[tuple[int, str, str], int] = {}
            for ts, cat, cmd_norm, pid in sorted(raw_rows, key=lambda x: (x[0], x[3])):
                dkey = (int(ts // 2), cat, cmd_norm)
                is_nov = novel_pids is None or pid in novel_pids
                ex_idx = by_dkey.get(dkey)
                if ex_idx is None:
                    by_dkey[dkey] = len(deduped)
                    deduped.append((ts, cat, pid, is_nov))
                else:
                    old_ts, old_cat, old_pid, old_nov = deduped[ex_idx]
                    prefer_new = (pid in valid_pids and old_pid not in valid_pids) or (
                        pid in valid_pids and is_nov and not old_nov
                    )
                    if prefer_new:
                        deduped[ex_idx] = (old_ts, old_cat, pid, old_nov or is_nov)
                    elif is_nov and not old_nov:
                        deduped[ex_idx] = (old_ts, old_cat, old_pid, True)
            if len(deduped) < 4:
                continue
            best_l = 0
            best_r = -1
            best_cats = 0
            left = 0
            cat_counts: Counter[str] = Counter()
            for right in range(len(deduped)):
                cat_counts[deduped[right][1]] += 1
                while deduped[right][0] - deduped[left][0] > self.window_seconds:
                    old_c = deduped[left][1]
                    cat_counts[old_c] -= 1
                    if cat_counts[old_c] <= 0:
                        del cat_counts[old_c]
                    left += 1
                if len(cat_counts) >= 4 and len(cat_counts) > best_cats:
                    best_cats = len(cat_counts)
                    best_l = left
                    best_r = right
            if best_cats < 4:
                continue
            best_win = deduped[best_l : best_r + 1]
            if novel_pids is not None and not any(is_nov for _, _, _, is_nov in best_win):
                continue
            picked: list[str] = []
            seen_cats: set[str] = set()
            for _, cat, pid, _ in best_win:
                if cat not in seen_cats and pid in valid_pids and pid not in emitted:
                    seen_cats.add(cat)
                    picked.append(pid)
                if len(picked) >= 4:
                    break
            for pid in picked:
                emitted.add(pid)
                hits.append(
                    CandidateHit(
                        physical_id=pid,
                        detector="sequence_detectors",
                        rule_id="DISCOVERY_LOTL_BURST",
                        score=0.82,
                        tactics=("TA0007",),
                        reason=f"Multi-command LOTL discovery burst ({best_cats} distinct categories in 90s) on {host} ({actor})",
                    )
                )

    def finalize(self, valid_pids: set[str], *, novel_pids: set[str] | None = None) -> list[CandidateHit]:
        hits: list[CandidateHit] = []
        emitted: set[str] = set()
        self._scan_group_map(self._events_by_ppid, valid_pids, novel_pids, emitted, hits)
        self._scan_group_map(self._events_by_user, valid_pids, novel_pids, emitted, hits)
        return hits


_RANSOM_EXTS = (
    ".locked",
    ".enc",
    ".encrypted",
    ".crypt",
    ".crypted",
    ".ransom",
    ".wcry",
    ".wannacry",
    ".lockbit",
    ".blackcat",
    ".ryuk",
    ".conti",
    ".akira",
    ".clop",
    ".revil",
    ".darkside",
    ".blackbasta",
    ".medusa",
)
_RANSOM_SKIP_PROCS = frozenset(
    {"trustedinstaller.exe", "tiworker.exe", "msiexec.exe", "msmpeng.exe", "searchindexer.exe", "dpkg", "apt", "yum", "rpm", "tar", "unzip"}
)
_RANSOM_SKIP_PATH_TOKENS = (
    "/appdata/",
    "/temp/",
    "/tmp/",
    "/programdata/",
    "/windows/",
    "/var/cache/",
    "/proc/",
    "/node_modules/",
    "/.git/",
    "/__pycache__/",
    "/build/",
    "/dist/",
    "/target/",
    "/site-packages/",
    "/vendor/",
    "/installer/",
    "/program files/",
    "/program files (x86)/",
)


class RansomwareFileBurstDetector:
    def __init__(self, *, window_seconds: float = 60.0) -> None:
        self.window_seconds = window_seconds
        self._ops_by_proc: dict[tuple[str, str], list[tuple[float, str, str]]] = defaultdict(list)

    def observe(self, ev: NormalizedEvent) -> None:
        if ev.timestamp is None or not ev.host:
            return
        if ev.event_type not in {"eCAR:FILE:MODIFY", "eCAR:FILE:RENAME", "eCAR:FILE:DELETE", "eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "Sysmon:11", "Sysmon:23"}:
            return
        img_base = (ev.image_path.replace("\\", "/").rsplit("/", 1)[-1]).lower()
        if img_base in _RANSOM_SKIP_PROCS:
            return
        tgt = (str(ev.extra.get("new_file_path") or "") or ev.target_path or "").strip().lower()
        tgt_norm = tgt.replace("\\", "/")
        if not tgt_norm or any(tok in tgt_norm for tok in _RANSOM_SKIP_PATH_TOKENS):
            return
        if not tgt_norm.endswith(_RANSOM_EXTS):
            return
        proc_k = ev.pid or img_base or "-"
        self._ops_by_proc[(ev.host.lower(), proc_k)].append((ev.timestamp, tgt_norm, ev.physical_id))

    def finalize(self, valid_pids: set[str]) -> list[CandidateHit]:
        hits: list[CandidateHit] = []
        emitted: set[str] = set()
        for (host, proc_k), rows in self._ops_by_proc.items():
            if len(rows) < 6:
                continue
            rows.sort(key=lambda x: (x[0], x[2]))
            left = 0
            best_l = 0
            best_r = -1
            best_len = 0
            target_counts: Counter[str] = Counter()
            for right in range(len(rows)):
                target_counts[rows[right][1]] += 1
                while rows[right][0] - rows[left][0] > self.window_seconds:
                    old_t = rows[left][1]
                    target_counts[old_t] -= 1
                    if target_counts[old_t] <= 0:
                        del target_counts[old_t]
                    left += 1
                wlen = right - left + 1
                if len(target_counts) >= 6 and wlen > best_len:
                    best_len = wlen
                    best_l = left
                    best_r = right
            if best_len < 6:
                continue
            chosen = rows[best_l : best_r + 1]
            reason = f"High-frequency ransomware file encryption/destruction burst ({len(chosen)} ops in 60s) on {host} ({proc_k})"
            reps = [chosen[0][2], chosen[len(chosen) // 2][2], chosen[-1][2]]
            for pid in reps:
                if pid in valid_pids and pid not in emitted:
                    emitted.add(pid)
                    hits.append(
                        CandidateHit(
                            physical_id=pid,
                            detector="sequence_detectors",
                            rule_id="IMPACT_RANSOMWARE_BURST",
                            score=0.90,
                            tactics=("TA0040",),
                            reason=reason,
                        )
                    )
        return hits


_BEACON_SKIP_PROCS = frozenset(
    {
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "iexplore.exe",
        "safari",
        "svchost.exe",
        "wuauclt.exe",
        "usoclient.exe",
        "trustedinstaller.exe",
        "microsoftedgeupdate.exe",
        "googleupdate.exe",
        "onedrive.exe",
        "teams.exe",
        "slack.exe",
    }
)


_BEACON_SUSP_PORTS = frozenset({"4444", "4445", "6666", "1337", "31337"})


class C2BeaconDetector:
    def __init__(self, *, min_hits: int = 6) -> None:
        self.min_hits = min_hits
        self._flows: dict[tuple[str, str, str], list[tuple[float, str, bool, str, str]]] = defaultdict(list)

    def observe(self, ev: NormalizedEvent) -> None:
        if ev.timestamp is None or not ev.dst_ip or ip_class(ev.dst_ip) != "ext":
            return
        if ev.event_type not in {"eCAR:FLOW:CONNECT", "Sysmon:3"} and ev.source_type != "zeek_conn":
            return
        dom_clean = (ev.domain or "").strip().lower().rstrip(".")
        if dom_clean and is_strict_benign_infra_domain(dom_clean):
            return
        img_base = path_basename(ev.image_path)
        if img_base in _BEACON_SKIP_PROCS:
            return
        orig_b = safe_int(ev.extra.get("orig_bytes")) or safe_int(ev.extra.get("orig_ip_bytes")) or safe_int(ev.extra.get("bytes_sent"))
        if orig_b > 200_000:
            return
        if ev.source_type == "zeek_conn":
            src_key = (ev.src_ip or ev.host).strip().lower()
            if not src_key:
                return
            actor = "-"
        else:
            src_key = ev.host.strip().lower()
            if not src_key:
                return
            actor = img_base or ev.pid or "-"
        bare_ip_target = not dom_clean
        self._flows[(src_key, actor, ev.dst_ip)].append(
            (ev.timestamp, ev.physical_id, bare_ip_target, str(ev.dst_port or ""), dom_clean)
        )

    def finalize(
        self,
        valid_pids: set[str],
        *,
        known_infra_ips: set[str] | None = None,
        ip_domains: dict[str, set[str]] | None = None,
        rare_ext_ips: set[str] | None = None,
    ) -> list[CandidateHit]:
        hits: list[CandidateHit] = []
        emitted: set[str] = set()
        for (host, actor, dst_ip), rows in self._flows.items():
            if len(rows) < self.min_hits:
                continue
            if known_infra_ips and dst_ip in known_infra_ips:
                continue
            doms = set(ip_domains.get(dst_ip, ())) if ip_domains else set()
            for _, _, _, _, d_item in rows:
                if d_item:
                    doms.add(d_item)
            if doms and all(is_strict_benign_infra_domain(d) for d in doms):
                continue
            rows.sort(key=lambda x: (x[0], x[1]))
            gaps = [rows[i + 1][0] - rows[i][0] for i in range(len(rows) - 1)]
            pos_gaps = [g for g in gaps if g >= 5.0]
            if len(pos_gaps) < self.min_hits - 1:
                continue
            med_gap = statistics.median(pos_gaps)
            mean_gap = sum(pos_gaps) / len(pos_gaps)
            cv = (statistics.pstdev(pos_gaps) / mean_gap) if mean_gap > 1e-6 else 1.0
            all_bare = all(b for _, _, b, _, _ in rows)
            is_true_bare = all_bare and not doms
            has_non_strict_dom = bool(doms and any(not is_strict_benign_infra_domain(d) for d in doms))
            all_cloud_only = bool(doms and all(is_benign_infra_domain(d) for d in doms))
            has_susp_port = any(p in _BEACON_SUSP_PORTS for _, _, _, p, _ in rows)
            is_rare_ip = rare_ext_ips is None or dst_ip in rare_ext_ips
            if all_cloud_only and not ((rare_ext_ips is not None and dst_ip in rare_ext_ips) or has_susp_port):
                continue
            if actor == "-":
                if not (is_true_bare or has_non_strict_dom):
                    continue
                if not is_rare_ip and not has_susp_port:
                    continue
            elif not is_rare_ip and not is_true_bare and not has_susp_port:
                continue
            if med_gap >= 10.0 and cv <= 0.35:
                reps = [rows[0][1], rows[len(rows) // 2][1], rows[-1][1]]
                score = 0.78 if is_true_bare else 0.74
                for pid in reps:
                    if pid in valid_pids and pid not in emitted:
                        emitted.add(pid)
                        hits.append(
                            CandidateHit(
                                physical_id=pid,
                                detector="sequence_detectors",
                                rule_id="C2_PERIODIC_BEACONING",
                                score=score,
                                tactics=("TA0011",),
                                reason=f"Periodic C2 beaconing ({len(rows)} conns, med_gap={med_gap:.1f}s, cv={cv:.2f}) from {host} ({actor}) to {dst_ip}",
                            )
                        )
        return hits
