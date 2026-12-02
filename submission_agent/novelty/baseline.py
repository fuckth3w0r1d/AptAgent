from __future__ import annotations

import gzip
import json
import math
import os
import time
from bisect import bisect_left
from collections import Counter, defaultdict
from collections.abc import Collection
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

from submission_agent.novelty.templates import (
    TEMPLATE_VERSION, build_image_key, build_template_key, contextual_events, event_family, hash_template,
)
from submission_agent.parsers import iter_normalized_events
from submission_agent.schema import CandidateHit, NormalizedEvent, ScanCoverage

DEFAULT_PRIOR_PATH = Path(__file__).resolve().parent / "a_board_bg_templates.json.gz"
_PROCESS_FAMILIES = {"ecar", "sysmon", "winsec"}
_IMAGE_FAMILY = "process_image"


@dataclass(slots=True)
class ScenarioTemplateScan:
    name: str
    coverage: ScanCoverage = field(default_factory=ScanCoverage)
    failure: str = ""
    counts: Counter[str] = field(default_factory=Counter)
    template_families: dict[str, str] = field(default_factory=dict)
    families: set[str] = field(default_factory=set)
    images: set[str] = field(default_factory=set)
    risky_templates: set[str] = field(default_factory=set)
    risky_images: set[str] = field(default_factory=set)
    protected_ids: set[str] = field(default_factory=set)
    corroborated_flows: dict[str, str] = field(default_factory=dict)
    managed_assets: set[str] = field(default_factory=set)


class SceneRuleEvidence:
    """Join rule hits to strong behavior on a process/session, or to an independent flow witness."""

    def __init__(self) -> None:
        self.strong_entities: set[tuple] = set()
        self.strong_times: dict[tuple, list[float]] = defaultdict(list)
        self.weak: list[tuple[str, list[tuple], list[tuple], float | None]] = []
        self.strong: set[str] = set()
        self.endpoint_flows: dict[tuple, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
        self.flow_hits: list[tuple[str, str, tuple, str, float]] = []

    def observe(self, ev: NormalizedEvent, family: str, template: str, hits: list[CandidateHit]) -> None:
        ts = ev.timestamp
        if (ev.event_type in {"eCAR:FLOW:CONNECT", "Sysmon:3", "zeek:conn"} and ev.host
                and ts is not None and math.isfinite(ts) and ev.src_ip and ev.dst_ip
                and ev.src_ip != ev.dst_ip and ev.src_port and ev.dst_port):
            flow = (ev.src_ip, ev.src_port, ev.dst_ip, ev.dst_port)
            if family in {"ecar", "sysmon"}:
                self.endpoint_flows[flow][ev.host].append(ts)
            if hits and template:
                self.flow_hits.append((ev.physical_id, template, flow, ev.host, ts))
        if not hits:
            return
        from submission_agent.detectors.universal_rules import BG_SUPPRESSIBLE_RULES

        exact = []
        timed = []
        if ev.host:
            if family == "ecar":
                process = ev.object_id if ev.event_type in {"eCAR:PROCESS:CREATE", "eCAR:PROCESS:TERMINATE"} else ev.actor_id
                if process:
                    exact.append((ev.host, "ecar-process", process))
            elif family == "sysmon" and ev.object_id:
                exact.append((ev.host, "process-guid", ev.object_id))
            elif family == "zeek" and ev.uid and ev.uid != ev.object_id:
                exact.append((ev.host, "connection", ev.uid))
            if ev.pid and ev.pid != "0":
                timed.append((ev.host, "pid", ev.pid))
            if ev.session_id and ev.session_id != "0":
                timed.append((ev.host, "session", ev.session_id))
            if ev.logon_id.lower() not in {"", "0", "0x0", "0x3e4", "0x3e5", "0x3e7", "996", "997", "999"}:
                timed.append((ev.host, "logon", ev.logon_id.lower()))
        if any(h.score >= 0.88 and h.rule_id not in BG_SUPPRESSIBLE_RULES for h in hits):
            self.strong.add(ev.physical_id)
            self.strong_entities.update(exact)
            if ts is not None and math.isfinite(ts):
                for key in timed:
                    self.strong_times[key].append(ts)
        elif exact or timed:
            self.weak.append((ev.physical_id, exact, timed, ts))

    @staticmethod
    def _near(times: list[float], ts: float) -> bool:
        pos = bisect_left(times, ts - 10.0)
        return pos < len(times) and times[pos] <= ts + 10.0

    def protected_ids(self) -> set[str]:
        for times in self.strong_times.values():
            times.sort()
        protected = self.strong.copy()
        for pid, exact, timed, ts in self.weak:
            if not self.strong_entities.isdisjoint(exact):
                protected.add(pid)
            elif ts is not None and math.isfinite(ts) and any(
                key in self.strong_times and self._near(self.strong_times[key], ts) for key in timed
            ):
                protected.add(pid)
        return protected

    def corroborated_flows(self) -> dict[str, str]:
        linked = {}
        for flow in {flow for _, _, flow, _, _ in self.flow_hits}:
            for times in self.endpoint_flows.get(flow, {}).values():
                times.sort()
        for pid, template, flow, host, ts in self.flow_hits:
            if any(other != host and self._near(times, ts)
                   for other, times in self.endpoint_flows.get(flow, {}).items()):
                linked[pid] = template
        return linked


def scan_scenario(
    name: str, index_path: Path, data_dir: Path, *, deadline: float | None = None,
    managed_assets: Collection[str] = (), excluded_ids: set[str] | None = None,
) -> ScenarioTemplateScan:
    # Rules import the package's templates. Keep the import out of package initialization.
    from submission_agent.detectors.universal_rules import evaluate_universal_rules

    scan = ScenarioTemplateScan(name=name, managed_assets=set(managed_assets))
    evidence = SceneRuleEvidence()
    rule_templates: dict[str, tuple[str, str]] = {}
    stop = (lambda: time.monotonic() >= deadline) if deadline is not None else None
    try:
        events = iter_normalized_events(index_path, data_dir, coverage=scan.coverage, should_stop=stop)
        if excluded_ids is not None:
            events = (ev for ev in events if ev.physical_id not in excluded_ids)
        for ev in contextual_events(events, scan.managed_assets):
            if stop and stop():
                scan.coverage.truncated_by_deadline = True
                break
            try:
                family = event_family(ev)
                key = build_template_key(ev, managed_assets=scan.managed_assets)
                tpl = hash_template(key) if key is not None else ""
                image_key = build_image_key(ev)
                img = hash_template(image_key) if image_key else ""
                if excluded_ids is None:
                    hits = evaluate_universal_rules(ev, managed_assets=scan.managed_assets)
                    evidence.observe(ev, family, tpl, hits)
                    if hits:
                        rule_templates[ev.physical_id] = tpl, img
            except (ValueError, TypeError, OverflowError, AttributeError):
                scan.coverage.skipped_records += 1
                scan.coverage.parsed_events -= 1
                continue
            scan.families.add(family)
            if tpl:
                scan.template_families[tpl] = family
                if scan.counts[tpl] < 100:
                    scan.counts[tpl] += 1
            if img:
                scan.images.add(img)
        if scan.coverage.truncated_by_deadline:
            scan.failure = "deadline interrupted the template scan"
        elif not scan.coverage.parsed_events:
            scan.failure = "no readable indexed events"
        if not scan.failure:
            scan.protected_ids = evidence.protected_ids()
            scan.corroborated_flows = evidence.corroborated_flows()
            for pid in scan.protected_ids:
                tpl, img = rule_templates[pid]
                if tpl:
                    scan.risky_templates.add(tpl)
                if img:
                    scan.risky_images.add(img)
    except Exception as err:
        scan.failure = f"{type(err).__name__}: {err}"
    return scan


@dataclass(frozen=True, slots=True)
class BackgroundEvidence:
    family: str
    n_eligible: int
    raw_df: int
    d_quiet: int
    p_a: float
    p_bg: float

    @property
    def is_strong_background(self) -> bool:
        return self.p_bg >= 0.70


@dataclass(slots=True)
class CrossScenarioBaseline:
    num_online_scenarios: int = 0
    num_prior_scenarios: int = 0
    prior_df: dict[str, int] = field(default_factory=dict)
    prior_image_df: dict[str, int] = field(default_factory=dict)
    online_df: Counter[str] = field(default_factory=Counter)
    online_image_df: Counter[str] = field(default_factory=Counter)
    online_total: Counter[str] = field(default_factory=Counter)
    per_scenario_counts: dict[str, dict[str, int]] = field(default_factory=dict)
    per_scenario_images: dict[str, set[str]] = field(default_factory=dict)
    prior_weight: float = 1.0
    prior_family_counts: dict[str, int] = field(default_factory=dict)
    online_quiet_df: Counter[str] = field(default_factory=Counter)
    online_quiet_image_df: Counter[str] = field(default_factory=Counter)
    family_scenario_counts: Counter[str] = field(default_factory=Counter)
    template_families: dict[str, str] = field(default_factory=dict)
    per_scenario_families: dict[str, set[str]] = field(default_factory=dict)
    per_scenario_risky: dict[str, set[str]] = field(default_factory=dict)
    per_scenario_risky_images: dict[str, set[str]] = field(default_factory=dict)
    per_scenario_protected_ids: dict[str, set[str]] = field(default_factory=dict)
    per_scenario_assets: dict[str, set[str]] = field(default_factory=dict)
    scan_coverage: dict[str, ScanCoverage] = field(default_factory=dict)
    scan_failures: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_prior(cls, *, use_prior: bool = True, prior_path: Path | None = None,
                   prior_weight: float = 1.0) -> CrossScenarioBaseline:
        path = prior_path or DEFAULT_PRIOR_PATH
        baseline = cls(prior_weight=0.0)
        if not use_prior:
            return baseline
        try:
            with gzip.open(path, "rt", encoding="utf-8") as handle:
                data = json.load(handle)
            if data.get("template_version") != TEMPLATE_VERSION:
                return baseline
            num_scenarios = int(data["num_scenarios"])
            counts = [{str(k): int(v) for k, v in data.get(key, {}).items()}
                      for key in ("df", "image_df", "family_counts")]
            if num_scenarios < 1 or any(v < 0 or v > num_scenarios for group in counts for v in group.values()):
                return baseline
            baseline.num_prior_scenarios = num_scenarios
            baseline.prior_df, baseline.prior_image_df, baseline.prior_family_counts = counts
            if math.isfinite(prior_weight):
                baseline.prior_weight = min(1.0, max(0.0, prior_weight))
        except (OSError, EOFError, ValueError, KeyError, TypeError, AttributeError, OverflowError):
            pass
        return baseline

    @classmethod
    def load_prior(cls, prior_path: Path | None = None) -> tuple[int, dict[str, int], dict[str, int]]:
        b = cls.from_prior(prior_path=prior_path)
        return b.num_prior_scenarios, b.prior_df, b.prior_image_df

    def add_scan(self, scan: ScenarioTemplateScan) -> None:
        name = scan.name
        if name in self.per_scenario_counts:
            return
        self.scan_coverage[name] = scan.coverage
        if scan.failure:
            self.scan_failures[name] = scan.failure
            return
        self.scan_failures.pop(name, None)
        self.num_online_scenarios += 1
        self.per_scenario_counts[name] = scan.counts
        self.per_scenario_images[name] = scan.images
        families = set(scan.families)
        if families & _PROCESS_FAMILIES:
            families.add(_IMAGE_FAMILY)
        self.per_scenario_families[name] = families
        self.family_scenario_counts.update(families)
        self.template_families.update(scan.template_families)
        self.per_scenario_risky[name] = scan.risky_templates
        self.per_scenario_risky_images[name] = scan.risky_images
        self.per_scenario_protected_ids[name] = scan.protected_ids
        self.per_scenario_assets[name] = scan.managed_assets
        self.online_df.update(scan.counts.keys())
        self.online_quiet_df.update(scan.counts.keys() - scan.risky_templates)
        self.online_total.update(scan.counts)
        self.online_image_df.update(scan.images)
        self.online_quiet_image_df.update(scan.images - scan.risky_images)

    @classmethod
    def build(
        cls, scenarios: list[tuple[str, Path, Path]], *, use_prior: bool = True,
        prior_path: Path | None = None, max_workers: int | None = None,
        deadline: float | None = None, prior_weight: float = 1.0,
    ) -> CrossScenarioBaseline:
        baseline = cls.from_prior(use_prior=use_prior, prior_path=prior_path, prior_weight=prior_weight)
        workers = max_workers if max_workers is not None else min(os.cpu_count() or 1, 4)
        pending = {s[0]: s for s in scenarios}
        scans = []
        if len(pending) > 1 and workers > 1:
            try:
                with ProcessPoolExecutor(max_workers=min(len(pending), workers)) as pool:
                    futures = {pool.submit(scan_scenario, *s, deadline=deadline): s[0] for s in pending.values()}
                    for future in as_completed(futures):
                        try:
                            scan = future.result()
                        except Exception:
                            # Recover only the missing result if a worker exits unexpectedly.
                            continue
                        scans.append(scan)
                        del pending[futures[future]]
            except (OSError, RuntimeError):
                pass
        for scenario in pending.values():
            scans.append(scan_scenario(*scenario, deadline=deadline))
        for scan in scans:
            baseline.add_scan(scan)
        # Decide all flow-only exceptions against the same leave-one-out quiet votes.
        # Otherwise repeated observations of a routine flow can erase their own background.
        linked_by_scene = {
            scan.name: {pid: tpl for pid, tpl in scan.corroborated_flows.items()
                        if not baseline.is_strong_background(scan.name, tpl)}
            for scan in scans if not scan.failure and scan.corroborated_flows
        }
        for name, linked in linked_by_scene.items():
            risky = baseline.per_scenario_risky[name]
            new_risks = set(linked.values()) - risky
            baseline.online_quiet_df.subtract(new_risks)
            risky.update(new_risks)
            baseline.per_scenario_protected_ids[name].update(linked)
        return baseline

    def scenario_local_count(self, scenario_name: str, tpl_hash: str) -> int:
        return self.per_scenario_counts.get(scenario_name, {}).get(tpl_hash, 1)

    def other_scenario_df(self, scenario_name: str, tpl_hash: str) -> tuple[int, int]:
        own = tpl_hash in self.per_scenario_counts.get(scenario_name, {})
        return self.prior_df.get(tpl_hash, 0), max(0, self.online_df[tpl_hash] - own)

    def background_evidence(self, scenario_name: str, tpl_hash: str, *, family: str = "") -> BackgroundEvidence:
        family = family or self.template_families.get(tpl_hash, "")
        is_image = family == _IMAGE_FAMILY
        local = self.per_scenario_images if is_image else self.per_scenario_counts
        risky = self.per_scenario_risky_images if is_image else self.per_scenario_risky
        present = tpl_hash in local.get(scenario_name, ())
        raw = (self.online_image_df if is_image else self.online_df)[tpl_hash] - present
        quiet = (self.online_quiet_image_df if is_image else self.online_quiet_df)[tpl_hash]
        quiet -= present and tpl_hash not in risky.get(scenario_name, ())
        n = self.family_scenario_counts[family] - (family in self.per_scenario_families.get(scenario_name, ()))
        prior_n = self.prior_family_counts.get(family, 0) if self.prior_family_counts else self.num_prior_scenarios
        df = (self.prior_image_df if is_image else self.prior_df).get(tpl_hash, 0)
        p_a = min(1.0, max(0.0, df / prior_n)) if prior_n else 0.0
        weight = min(1.0, max(0.0, self.prior_weight)) if prior_n else 0.0
        quiet = max(0, min(n, quiet))
        return BackgroundEvidence(family, n, max(raw, 0), quiet, p_a, (quiet + 1 + weight * p_a) / (n + 2 + weight))

    def is_novel_image(self, scenario_name: str, img_hash: str) -> bool:
        evidence = self.background_evidence(scenario_name, img_hash, family=_IMAGE_FAMILY)
        if evidence.n_eligible <= 2 and self.prior_weight > 0 and evidence.p_a > 0:
            return False
        return evidence.p_bg < 0.40

    def is_strong_background(self, scenario_name: str, tpl_hash: str, *, family: str = "") -> bool:
        return self.background_evidence(scenario_name, tpl_hash, family=family).is_strong_background

    def novelty_score(self, scenario_name: str, tpl_hash: str, *, local_count: int | None = None,
                      max_novel_local_count: int = 8, family: str = "") -> float:
        count = local_count if local_count is not None else self.scenario_local_count(scenario_name, tpl_hash)
        evidence = self.background_evidence(scenario_name, tpl_hash, family=family)
        local_weight = 1 / math.sqrt(1 + max(0, count - 1) / max(1, max_novel_local_count))
        if not evidence.n_eligible and not (self.prior_weight > 0 and evidence.p_a > 0):
            # Without reference observations, keep the local rarity fallback.
            return min(0.95, 1.4 * (1 - evidence.p_bg)) * local_weight
        return min(0.95, max(0.0, (0.65 - evidence.p_bg) / 0.65)) * local_weight


def build_and_save_a_board_prior(train_root: Path, output_path: Path = DEFAULT_PRIOR_PATH) -> dict[str, int]:
    baseline = CrossScenarioBaseline()
    for folder in sorted(train_root.iterdir()):
        index, labels, data = folder / "Label_Index.json", folder / "Label.json", folder / "data"
        if not (index.is_file() and labels.is_file() and data.is_dir()):
            continue
        gold = json.loads(labels.read_text(encoding="utf-8"))
        gold_ids = set(gold["physical_id_set"])
        for field_name in ("ta_physical_ids", "storyline_attack_steps"):
            for ids in gold.get(field_name, {}).values():
                gold_ids.update(ids)
        scan = scan_scenario(folder.name, index, data, excluded_ids=gold_ids)
        if scan.failure:
            raise ValueError(f"Cannot build prior for {folder.name}: {scan.failure}")
        baseline.add_scan(scan)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"template_version": TEMPLATE_VERSION, "num_scenarios": baseline.num_online_scenarios,
               "df": baseline.online_df, "image_df": baseline.online_image_df, "family_counts": baseline.family_scenario_counts}
    with gzip.open(output_path, "wt", encoding="utf-8") as handle:
        json.dump(payload, handle, separators=(",", ":"), sort_keys=True)
    return {"num_scenarios": baseline.num_online_scenarios, "templates": len(baseline.online_df),
            "images": len(baseline.online_image_df), "bytes": output_path.stat().st_size}
