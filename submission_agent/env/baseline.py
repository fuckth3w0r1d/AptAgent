from __future__ import annotations

import gzip
import json
import os
import statistics
import time
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

from submission_agent.env.templates import (
    build_entity_key,
    build_image_key,
    build_template_key,
    discover_scenario_host_pattern,
    hash_template,
)
from submission_agent.parsers import iter_normalized_events
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.env.baseline")

DEFAULT_PRIOR_PATH = Path(__file__).resolve().parent / "a_board_bg_templates.json.gz"
_PRIOR_SOFT_WEIGHT = 0.35
_PROCESS_SOURCE_FAMILIES = frozenset({"ecar", "sysmon", "win_security", "auditd"})
_LINUX_IMAGE_SOURCE_FAMILIES = frozenset({"auditd", "syslog"})
_HIGH_RISK_DROP_MARKERS = (
    "/tmp/",
    "/dev/shm/",
    "/var/tmp/",
    "/users/public/",
)
_ALL_TEMP_IMAGE_MARKERS = _HIGH_RISK_DROP_MARKERS + (
    "/appdata/local/temp/",
    "/windows/temp/",
)
_DAEMON_EXEMPT_PATH_MARKERS = _ALL_TEMP_IMAGE_MARKERS + (
    "/downloads/",
    "/temp/",
)
_DAEMON_EXEMPT_EXT_MARKERS = (
    "|ext:",
    "|ext|",
    "|cloud:",
    "zeek:x509|self_signed_ip|",
)


def source_family(source_type: str) -> str:
    src = (source_type or "").strip().lower()
    if src == "ecar":
        return "ecar"
    if src == "sysmon":
        return "sysmon"
    if src in {"win_security", "win_xml"}:
        return "win_security"
    if src.startswith("zeek_"):
        return "zeek"
    if src == "syslog":
        return "syslog"
    if src == "auditd":
        return "auditd"
    if src == "ids_alert":
        return "ids_alert"
    if src in {"web_access", "web_error"}:
        return "web_access"
    if src == "bash_history":
        return "bash_history"
    return "other"


def classify_cadence(timestamps: list[float]) -> tuple[str, float, float]:
    if len(timestamps) < 2:
        return "single_event", 0.0, 0.0
    ordered = sorted(timestamps)
    gaps = [ordered[i + 1] - ordered[i] for i in range(len(ordered) - 1)]
    med_gap = statistics.median(gaps)
    span_s = max(0.0, ordered[-1] - ordered[0])
    mean_gap = sum(gaps) / len(gaps)
    cv = (statistics.pstdev(gaps) / mean_gap) if mean_gap > 1e-6 and len(gaps) >= 2 else 0.0
    if len(ordered) >= 4 and med_gap >= 30.0:
        near_med = sum(1 for g in gaps if 0.5 * med_gap <= g <= 1.5 * med_gap)
        if cv <= 0.25 or (near_med / len(gaps)) >= 0.65:
            return "PERIODIC_BG", med_gap, cv
        return "irregular/ad-hoc", med_gap, cv
    if span_s <= 120.0:
        return "short_burst", med_gap, cv
    return "ad-hoc", med_gap, cv


def _scan_scenario_templates(
    args: tuple[str, str, str],
) -> tuple[
    str,
    dict[str, int],
    dict[str, int],
    dict[str, int],
    set[str],
    set[str],
    dict[str, set[int]],
    dict[str, set[str]],
    set[str],
    set[str],
    str,
]:
    name, index_str, data_str = args
    counts: Counter[str] = Counter()
    image_counts: Counter[str] = Counter()
    entity_counts: Counter[str] = Counter()
    families: set[str] = set()
    temp_image_hashes: set[str] = set()
    tpl_hours: dict[str, set[int]] = defaultdict(set)
    tpl_hosts: dict[str, set[str]] = defaultdict(set)
    temp_tpl_hashes: set[str] = set()
    ext_tpl_hashes: set[str] = set()
    try:
        data_dir = Path(data_str)
        host_pat = discover_scenario_host_pattern(data_dir)
        for ev in iter_normalized_events(Path(index_str), data_dir):
            try:
                fam = source_family(ev.source_type)
                if fam != "other":
                    families.add(fam)
                hr_bucket = int(ev.timestamp // 3600) if ev.timestamp is not None else -1
                host_tok = (ev.host or "").split(".", 1)[0].lower()
                is_host = bool(
                    host_tok
                    and not ev.source_type.startswith("zeek_")
                    and "sensor" not in host_tok
                    and "zeek" not in host_tok
                )
                tpl = build_template_key(ev, host_pattern=host_pat)
                tpl_h = ""
                if tpl is not None:
                    h = hash_template(tpl)
                    tpl_h = h
                    prev_cnt = counts[h]
                    if prev_cnt == 0:
                        if any(tok in tpl for tok in _DAEMON_EXEMPT_PATH_MARKERS):
                            temp_tpl_hashes.add(h)
                        if any(tok in tpl for tok in _DAEMON_EXEMPT_EXT_MARKERS):
                            ext_tpl_hashes.add(h)
                    if prev_cnt < 200:
                        counts[h] = prev_cnt + 1
                    if hr_bucket >= 0:
                        hrs = tpl_hours[h]
                        if len(hrs) < 24:
                            hrs.add(hr_bucket)
                    if is_host:
                        hsts = tpl_hosts[h]
                        if len(hsts) < 16:
                            hsts.add(host_tok)
                img_k = build_image_key(ev, host_pattern=host_pat)
                if img_k is not None:
                    ih = hash_template(img_k)
                    prev_icnt = image_counts[ih]
                    if prev_icnt == 0 and any(tok in img_k for tok in _ALL_TEMP_IMAGE_MARKERS):
                        temp_image_hashes.add(ih)
                    if prev_icnt < 200:
                        image_counts[ih] = prev_icnt + 1
                ent_k = build_entity_key(ev)
                if ent_k is not None:
                    eh = hash_template(ent_k)
                    prev_ecnt = entity_counts[eh]
                    if prev_ecnt < 200:
                        entity_counts[eh] = prev_ecnt + 1
                    if tpl_h and tpl_h not in ext_tpl_hashes:
                        ext_tpl_hashes.add(tpl_h)
            except Exception:
                continue
    except Exception as err:
        return name, {}, {}, {}, set(), set(), {}, {}, set(), set(), f"{type(err).__name__}: {err}"
    return (
        name,
        dict(counts),
        dict(image_counts),
        dict(entity_counts),
        families,
        temp_image_hashes,
        {h: hrs for h, hrs in tpl_hours.items() if hrs},
        {h: hsts for h, hsts in tpl_hosts.items() if hsts},
        temp_tpl_hashes,
        ext_tpl_hashes,
        "",
    )


@dataclass(slots=True)
class CrossScenarioBaseline:
    num_online_scenarios: int = 0
    num_prior_scenarios: int = 0
    prior_df: dict[str, int] = field(default_factory=dict)
    prior_image_df: dict[str, int] = field(default_factory=dict)
    prior_family_scenarios: dict[str, int] = field(default_factory=dict)
    online_df: Counter[str] = field(default_factory=Counter)
    online_image_df: Counter[str] = field(default_factory=Counter)
    online_entity_df: Counter[str] = field(default_factory=Counter)
    online_total: Counter[str] = field(default_factory=Counter)
    modality_online_df: Counter[str] = field(default_factory=Counter)
    per_scenario_counts: dict[str, dict[str, int]] = field(default_factory=dict)
    per_scenario_images: dict[str, set[str]] = field(default_factory=dict)
    per_scenario_image_counts: dict[str, dict[str, int]] = field(default_factory=dict)
    per_scenario_entities: dict[str, dict[str, int]] = field(default_factory=dict)
    per_scenario_modalities: dict[str, set[str]] = field(default_factory=dict)
    per_scenario_tpl_hours: dict[str, dict[str, set[int]]] = field(default_factory=dict)
    per_scenario_tpl_hosts: dict[str, dict[str, set[str]]] = field(default_factory=dict)
    temp_image_hashes: set[str] = field(default_factory=set)
    temp_tpl_hashes: set[str] = field(default_factory=set)
    ext_tpl_hashes: set[str] = field(default_factory=set)

    @classmethod
    def load_prior(
        cls,
        prior_path: Path | None = None,
    ) -> tuple[int, dict[str, int], dict[str, int]]:
        num_sc, df_map, img_map, _ = cls.load_prior_with_families(prior_path)
        return num_sc, df_map, img_map

    @classmethod
    def load_prior_with_families(
        cls,
        prior_path: Path | None = None,
    ) -> tuple[int, dict[str, int], dict[str, int], dict[str, int]]:
        path = prior_path or DEFAULT_PRIOR_PATH
        if not path.is_file():
            alt = Path(__file__).resolve().parent / "a_board_bg_templates.json.gz"
            if not alt.is_file():
                return 0, {}, {}, {}
            path = alt
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            data = json.load(handle)
        num_sc = int(data.get("num_scenarios", 0))
        raw_df = data.get("df", {})
        raw_img_df = data.get("image_df", {})
        raw_fam_sc = data.get("family_scenarios", {})
        df_map = {str(k): int(v) for k, v in raw_df.items() if int(v) >= 1} if isinstance(raw_df, dict) else {}
        img_map = (
            {str(k): int(v) for k, v in raw_img_df.items() if int(v) >= 1}
            if isinstance(raw_img_df, dict)
            else {}
        )
        fam_map = {str(k): int(v) for k, v in raw_fam_sc.items()} if isinstance(raw_fam_sc, dict) else {}
        return num_sc, df_map, img_map, fam_map

    @classmethod
    def build(
        cls,
        scenarios: list[tuple[str, Path, Path]],
        *,
        use_prior: bool = True,
        prior_path: Path | None = None,
        max_workers: int | None = None,
        deadline: float | None = None,
    ) -> CrossScenarioBaseline:
        prior_n, prior_df, prior_img_df, prior_fam_sc = (
            cls.load_prior_with_families(prior_path) if use_prior else (0, {}, {}, {})
        )
        baseline = cls(
            num_online_scenarios=0,
            num_prior_scenarios=prior_n,
            prior_df=prior_df,
            prior_image_df=prior_img_df,
            prior_family_scenarios=prior_fam_sc,
        )
        if not scenarios:
            return baseline

        tasks = [(name, str(idx_p), str(data_p)) for name, idx_p, data_p in scenarios]
        workers = max_workers if max_workers is not None else min(len(tasks), max(1, min(os.cpu_count() or 2, 6)))
        results: list[
            tuple[
                str,
                dict[str, int],
                dict[str, int],
                dict[str, int],
                set[str],
                set[str],
                dict[str, set[int]],
                dict[str, set[str]],
                set[str],
                set[str],
                str,
            ]
        ] = []
        if workers > 1 and len(tasks) > 1:
            pool = ProcessPoolExecutor(max_workers=workers)
            try:
                fut_to_name = {pool.submit(_scan_scenario_templates, task): task[0] for task in tasks}
                timeout = max(1.0, deadline - time.monotonic()) if deadline is not None else None
                try:
                    for fut in as_completed(fut_to_name, timeout=timeout):
                        sc_name = fut_to_name[fut]
                        try:
                            results.append(fut.result())
                        except Exception as err:
                            logger.warning("基线扫描场景 %s 进程异常，跳过该场景: %s", sc_name, err)
                except TimeoutError:
                    pending_names = [n for f, n in fut_to_name.items() if not f.done()]
                    logger.warning("基线扫描触及截止时间，跳过未完成场景: %s", pending_names)
                    for fut in fut_to_name:
                        fut.cancel()
            finally:
                pool.shutdown(wait=False, cancel_futures=True)
        else:
            for task in tasks:
                if deadline is not None and time.monotonic() >= deadline:
                    logger.warning("基线扫描触及截止时间，提前结束剩余场景")
                    break
                try:
                    results.append(_scan_scenario_templates(task))
                except Exception as err:
                    logger.warning("基线扫描场景 %s 异常，跳过该场景: %s", task[0], err)

        for (
            name,
            counts,
            image_counts,
            entity_counts,
            families,
            temp_imgs,
            tpl_hours,
            tpl_hosts,
            temp_tpls,
            ext_tpls,
            err_msg,
        ) in results:
            if err_msg:
                logger.warning("基线扫描场景 %s 失败，不计入文档频率: %s", name, err_msg)
                continue
            baseline.num_online_scenarios += 1
            baseline.per_scenario_counts[name] = counts
            baseline.per_scenario_images[name] = set(image_counts.keys())
            baseline.per_scenario_image_counts[name] = image_counts
            baseline.per_scenario_entities[name] = entity_counts
            baseline.per_scenario_modalities[name] = families
            baseline.per_scenario_tpl_hours[name] = tpl_hours
            baseline.per_scenario_tpl_hosts[name] = tpl_hosts
            baseline.temp_image_hashes.update(temp_imgs)
            baseline.temp_tpl_hashes.update(temp_tpls)
            baseline.ext_tpl_hashes.update(ext_tpls)
            for fam in families:
                baseline.modality_online_df[fam] += 1
            if families & _PROCESS_SOURCE_FAMILIES:
                baseline.modality_online_df["_proc"] += 1
            for h, cnt in counts.items():
                baseline.online_df[h] += 1
                baseline.online_total[h] += cnt
            for ih in image_counts:
                baseline.online_image_df[ih] += 1
            for eh in entity_counts:
                baseline.online_entity_df[eh] += 1
        return baseline

    def slice_for_scenario(self, scenario_name: str) -> CrossScenarioBaseline:
        sc_counts = self.per_scenario_counts.get(scenario_name)
        sc_images = self.per_scenario_images.get(scenario_name)
        sc_img_counts = self.per_scenario_image_counts.get(scenario_name)
        sc_ents = self.per_scenario_entities.get(scenario_name)
        sc_mods = self.per_scenario_modalities.get(scenario_name)
        sc_tpl_hours = self.per_scenario_tpl_hours.get(scenario_name)
        sc_tpl_hosts = self.per_scenario_tpl_hosts.get(scenario_name)
        sc_temp_imgs = self.temp_image_hashes & sc_images if sc_images is not None else set(self.temp_image_hashes)
        sc_temp_tpls = (
            self.temp_tpl_hashes & set(sc_counts) if sc_counts is not None else set(self.temp_tpl_hashes)
        )
        sc_ext_tpls = (
            self.ext_tpl_hashes & set(sc_counts) if sc_counts is not None else set(self.ext_tpl_hashes)
        )
        return CrossScenarioBaseline(
            num_online_scenarios=self.num_online_scenarios,
            num_prior_scenarios=self.num_prior_scenarios,
            prior_df=self.prior_df,
            prior_image_df=self.prior_image_df,
            prior_family_scenarios=self.prior_family_scenarios,
            online_df=self.online_df,
            online_image_df=self.online_image_df,
            online_entity_df=self.online_entity_df,
            online_total=self.online_total,
            modality_online_df=self.modality_online_df,
            per_scenario_counts={scenario_name: sc_counts} if sc_counts is not None else {},
            per_scenario_images={scenario_name: sc_images} if sc_images is not None else {},
            per_scenario_image_counts={scenario_name: sc_img_counts} if sc_img_counts is not None else {},
            per_scenario_entities={scenario_name: sc_ents} if sc_ents is not None else {},
            per_scenario_modalities={scenario_name: sc_mods} if sc_mods is not None else {},
            per_scenario_tpl_hours={scenario_name: sc_tpl_hours} if sc_tpl_hours is not None else {},
            per_scenario_tpl_hosts={scenario_name: sc_tpl_hosts} if sc_tpl_hosts is not None else {},
            temp_image_hashes=sc_temp_imgs,
            temp_tpl_hashes=sc_temp_tpls,
            ext_tpl_hashes=sc_ext_tpls,
        )

    def _prior_scenarios_for_family(self, fam: str = "") -> int:
        if self.num_prior_scenarios <= 0:
            return 0
        if self.prior_family_scenarios and fam and fam != "other":
            return self.prior_family_scenarios.get(fam, 0)
        return self.num_prior_scenarios

    def _prior_scenarios_for_process(self) -> int:
        if self.num_prior_scenarios <= 0:
            return 0
        if self.prior_family_scenarios:
            return max(
                (self.prior_family_scenarios.get(f, 0) for f in _PROCESS_SOURCE_FAMILIES),
                default=self.num_prior_scenarios,
            )
        return self.num_prior_scenarios

    def _online_other_for_family(self, scenario_name: str, fam: str = "") -> int:
        default_other = max(0, self.num_online_scenarios - 1)
        if not fam or fam == "other" or not self.modality_online_df:
            return default_other
        fam_total = self.modality_online_df.get(fam, 0)
        if fam_total <= 0:
            return default_other
        sc_mods = self.per_scenario_modalities.get(scenario_name)
        in_self = 1 if (sc_mods is not None and fam in sc_mods) else 0
        return min(default_other, max(0, fam_total - in_self))

    def _online_other_for_process_modalities(self, scenario_name: str, fam: str = "") -> int:
        default_other = max(0, self.num_online_scenarios - 1)
        if not self.modality_online_df:
            return default_other
        sc_mods = self.per_scenario_modalities.get(scenario_name)
        in_self = 1 if (sc_mods is not None and bool(sc_mods & _PROCESS_SOURCE_FAMILIES)) else 0
        if "_proc" in self.modality_online_df:
            proc_total = self.modality_online_df["_proc"]
            return min(default_other, max(0, proc_total - in_self))
        proc_sum = sum(self.modality_online_df.get(pf, 0) for pf in _PROCESS_SOURCE_FAMILIES)
        if proc_sum <= 0:
            return self._online_other_for_family(scenario_name, fam)
        return min(default_other, max(0, min(self.num_online_scenarios, proc_sum) - in_self))

    def scenario_local_count(self, scenario_name: str, tpl_hash: str) -> int:
        sc = self.per_scenario_counts.get(scenario_name)
        if sc is None:
            return 1
        return sc.get(tpl_hash, 1)

    def other_scenario_df(self, scenario_name: str, tpl_hash: str) -> tuple[int, int]:
        a_df = self.prior_df.get(tpl_hash, 0)
        sc = self.per_scenario_counts.get(scenario_name)
        in_self = 1 if (sc is not None and tpl_hash in sc) else 0
        b_other = max(0, self.online_df.get(tpl_hash, 0) - in_self)
        return a_df, b_other

    def entity_other_df(self, scenario_name: str, entity_hash: str) -> int:
        if not entity_hash:
            return 0
        sc = self.per_scenario_entities.get(scenario_name)
        in_self = 1 if (sc is not None and entity_hash in sc) else 0
        return max(0, self.online_entity_df.get(entity_hash, 0) - in_self)

    def _other_online_avg_count(self, scenario_name: str, tpl_hash: str, b_other: int) -> float:
        if b_other <= 0:
            return 0.0
        sc = self.per_scenario_counts.get(scenario_name)
        self_cnt = sc.get(tpl_hash, 0) if sc is not None else 0
        other_tot = max(0, self.online_total.get(tpl_hash, 0) - self_cnt)
        if other_tot <= 0:
            return 0.0
        return other_tot / b_other

    def _soft_prior_active(self, online_other: int) -> bool:
        return online_other >= 5

    def _online_other_for_image_os(self, scenario_name: str, source_family: str = "") -> int:
        proc_other = self._online_other_for_process_modalities(scenario_name, source_family)
        if not source_family or source_family == "other" or not self.modality_online_df:
            return proc_other
        default_other = max(0, self.num_online_scenarios - 1)
        fam_total = self.modality_online_df.get(source_family, 0)
        if fam_total > 0:
            fam_other = self._online_other_for_family(scenario_name, source_family)
            if fam_other > 0:
                return fam_other
            if source_family in _LINUX_IMAGE_SOURCE_FAMILIES:
                other_linux = sum(
                    self._online_other_for_family(scenario_name, lf)
                    for lf in _LINUX_IMAGE_SOURCE_FAMILIES
                    if lf != source_family and self.modality_online_df.get(lf, 0) > 0
                )
                return min(default_other, other_linux)
            return proc_other
        if source_family in _LINUX_IMAGE_SOURCE_FAMILIES:
            linux_sum = sum(
                self._online_other_for_family(scenario_name, lf)
                for lf in _LINUX_IMAGE_SOURCE_FAMILIES
                if self.modality_online_df.get(lf, 0) > 0
            )
            return min(default_other, linux_sum)
        return proc_other

    def is_single_scenario_daemon(
        self,
        scenario_name: str,
        tpl_hash: str,
        *,
        local_count: int | None = None,
        entity_hash: str = "",
    ) -> bool:
        if not tpl_hash or tpl_hash in self.temp_tpl_hashes or tpl_hash in self.ext_tpl_hashes:
            return False
        if entity_hash and self.entity_other_df(scenario_name, entity_hash) == 0:
            return False
        lcnt = local_count if local_count is not None else self.scenario_local_count(scenario_name, tpl_hash)
        if lcnt < 20:
            return False
        sc_hours = self.per_scenario_tpl_hours.get(scenario_name)
        if not sc_hours:
            return False
        raw_hours = sc_hours.get(tpl_hash)
        hours = (
            len(raw_hours)
            if isinstance(raw_hours, (set, frozenset, list, tuple))
            else (raw_hours if isinstance(raw_hours, int) else 0)
        )
        if hours < 4:
            return False
        if lcnt >= 30 and hours >= 6:
            return True
        sc_hosts = self.per_scenario_tpl_hosts.get(scenario_name)
        raw_hosts = sc_hosts.get(tpl_hash) if sc_hosts else None
        hosts = (
            len(raw_hosts)
            if isinstance(raw_hosts, (set, frozenset, list, tuple))
            else (raw_hosts if isinstance(raw_hosts, int) else 0)
        )
        return lcnt >= 20 and hours >= 4 and hosts >= 2

    def is_novel_image(
        self,
        scenario_name: str,
        img_hash: str,
        *,
        source_family: str = "",
        local_count: int | None = None,
        image_path: str = "",
    ) -> bool:
        a_df = self.prior_image_df.get(img_hash, 0)
        if a_df >= 1:
            return False
        sc = self.per_scenario_images.get(scenario_name)
        in_self = 1 if (sc is not None and img_hash in sc) else 0
        b_other = max(0, self.online_image_df.get(img_hash, 0) - in_self)
        denom = self._online_other_for_image_os(scenario_name, source_family)
        prior_proc = self._prior_scenarios_for_process()
        if prior_proc + denom <= 0:
            return False

        img_lcnt = local_count
        if img_lcnt is None:
            sc_img_cnts = self.per_scenario_image_counts.get(scenario_name)
            img_lcnt = sc_img_cnts.get(img_hash, 1) if sc_img_cnts is not None else 1

        norm_img = image_path.replace("\\", "/").lower() if image_path else ""
        is_high_risk_drop = bool(norm_img and any(tok in norm_img for tok in _HIGH_RISK_DROP_MARKERS))
        is_temp_path = img_hash in self.temp_image_hashes or bool(
            norm_img and any(tok in norm_img for tok in _ALL_TEMP_IMAGE_MARKERS)
        )

        if b_other >= 2 and img_lcnt >= 15:
            return False
        if denom <= 3:
            if is_high_risk_drop and denom >= 2:
                return b_other <= 1
            return b_other == 0
        if img_lcnt >= 15:
            return b_other == 0
        if is_high_risk_drop:
            if denom >= 12:
                return b_other <= min(4, max(1, int(0.20 * denom)))
            return b_other <= min(3, max(1, int(0.18 * denom)))
        if is_temp_path:
            return b_other <= min(2, max(1, int(0.12 * denom)))
        return b_other <= min(2, max(1, int(0.10 * denom)))

    def should_suppress_rule(
        self,
        scenario_name: str,
        tpl_hash: str,
        *,
        source_family: str = "",
        entity_hash: str = "",
    ) -> bool:
        if self.is_single_scenario_daemon(scenario_name, tpl_hash, entity_hash=entity_hash):
            return True
        a_df, b_other = self.other_scenario_df(scenario_name, tpl_hash)
        online_other = self._online_other_for_family(scenario_name, source_family)
        prior_fam = self._prior_scenarios_for_family(source_family)
        if self._soft_prior_active(online_other):
            if a_df >= 2 and b_other >= 1:
                return True
            if a_df >= 1 and b_other >= 2:
                return True
            eff_other = b_other + _PRIOR_SOFT_WEIGHT * a_df
            eff_total = online_other + _PRIOR_SOFT_WEIGHT * prior_fam
            if eff_total > 0 and (eff_other >= 0.70 * eff_total or b_other >= int(0.75 * online_other + 0.5)):
                return True
            other_avg = self._other_online_avg_count(scenario_name, tpl_hash, b_other)
            return b_other >= max(3, int(0.55 * online_other + 0.5)) and other_avg >= 4.0

        if a_df >= 2:
            return True
        total_other = prior_fam + online_other
        if total_other < 2:
            return False
        other_df = a_df + b_other
        if total_other <= 4:
            return other_df >= 2
        if other_df >= int(0.75 * total_other + 0.5):
            return True
        if online_other >= 3 and b_other >= int(0.75 * online_other + 0.5):
            return True
        if other_df >= max(4, int(0.60 * total_other + 0.5)):
            other_avg = self._other_online_avg_count(scenario_name, tpl_hash, b_other)
            return bool(b_other <= 0 or other_avg >= 4.0)
        return False

    def is_strong_background(
        self,
        scenario_name: str,
        tpl_hash: str,
        *,
        local_count: int | None = None,
        source_family: str = "",
        entity_hash: str = "",
    ) -> bool:
        if self.is_single_scenario_daemon(
            scenario_name,
            tpl_hash,
            local_count=local_count,
            entity_hash=entity_hash,
        ):
            return True
        a_df, b_other = self.other_scenario_df(scenario_name, tpl_hash)
        online_other = self._online_other_for_family(scenario_name, source_family)
        prior_fam = self._prior_scenarios_for_family(source_family)
        if self._soft_prior_active(online_other):
            if a_df >= 2 and b_other >= 1:
                return True
            if a_df >= 1 and b_other >= 2:
                return True
            eff_other = b_other + _PRIOR_SOFT_WEIGHT * a_df
            eff_total = online_other + _PRIOR_SOFT_WEIGHT * prior_fam
            if eff_total > 0 and (eff_other >= 0.70 * eff_total or b_other >= int(0.75 * online_other + 0.5)):
                return True
            other_avg = self._other_online_avg_count(scenario_name, tpl_hash, b_other)
            if b_other >= max(3, int(0.45 * online_other + 0.5)) and other_avg >= 3.0:
                return True
            return bool(b_other >= max(2, int(0.25 * online_other + 0.5)) and other_avg >= 5.0)

        if a_df >= 2:
            return True
        total_other = prior_fam + online_other
        if total_other < 2:
            return False
        other_df = a_df + b_other
        if total_other <= 4:
            return other_df >= 2
        if other_df >= int(0.75 * total_other + 0.5):
            return True
        if online_other >= 3 and b_other >= int(0.75 * online_other + 0.5):
            return True
        other_avg = self._other_online_avg_count(scenario_name, tpl_hash, b_other)
        if online_other >= 3 and b_other >= max(2, int(0.45 * online_other + 0.5)) and other_avg >= 3.0:
            return True
        if other_df >= max(3, int(0.45 * total_other + 0.5)):
            return bool(b_other <= 0 or other_avg >= 3.0)
        return bool(other_df >= max(2, int(0.25 * total_other + 0.5)) and other_avg >= 5.0)

    def novelty_score(
        self,
        scenario_name: str,
        tpl_hash: str,
        *,
        local_count: int | None = None,
        max_novel_local_count: int = 8,
        source_family: str = "",
        entity_hash: str = "",
    ) -> float:
        lcnt = max(1, local_count if local_count is not None else self.scenario_local_count(scenario_name, tpl_hash))
        a_df, b_other = self.other_scenario_df(scenario_name, tpl_hash)
        online_other = self._online_other_for_family(scenario_name, source_family)
        prior_fam = self._prior_scenarios_for_family(source_family)
        soft_prior = self._soft_prior_active(online_other)
        total_other = online_other if soft_prior else (prior_fam + online_other)
        other_df = b_other if soft_prior else (a_df + b_other)

        ent_bonus = 0.0
        if entity_hash and self.num_online_scenarios >= 2:
            ent_other = self.entity_other_df(scenario_name, entity_hash)
            sc_ents = self.per_scenario_entities.get(scenario_name)
            ent_lcnt = sc_ents.get(entity_hash, 1) if sc_ents is not None else lcnt
            if ent_other == 0 and ent_lcnt <= 16:
                ent_bonus = 0.78 if ent_lcnt <= 4 else 0.64

        if not tpl_hash:
            return ent_bonus

        if self.is_single_scenario_daemon(scenario_name, tpl_hash, local_count=lcnt, entity_hash=entity_hash):
            return ent_bonus

        is_bg = self.is_strong_background(
            scenario_name,
            tpl_hash,
            local_count=lcnt,
            source_family=source_family,
            entity_hash=entity_hash,
        )
        if not soft_prior and a_df >= 2:
            return ent_bonus
        if not soft_prior and prior_fam >= 2 and self.num_online_scenarios <= 1 and a_df >= 1:
            return ent_bonus
        if is_bg:
            return ent_bonus
        if not soft_prior and 2 <= total_other <= 3 and other_df >= 1:
            return ent_bonus

        other_avg = self._other_online_avg_count(scenario_name, tpl_hash, b_other)
        base_cap = max(8, int(max_novel_local_count))
        prior_damp = (0.85 if a_df >= 2 else (0.93 if a_df == 1 else 1.0)) if soft_prior else 1.0

        tpl_score = 0.0
        other_frac = (other_df / total_other) if total_other > 0 else 1.0
        if other_df == 0:
            if lcnt <= 1:
                tpl_score = 0.95
            elif lcnt <= 3:
                tpl_score = 0.88
            elif lcnt <= base_cap:
                tpl_score = 0.78
            elif lcnt <= 16:
                tpl_score = 0.62 if total_other >= 1 else 0.0
            elif lcnt <= 25:
                tpl_score = 0.50 if total_other >= 1 else 0.0
            elif lcnt <= 30 and total_other >= 1:
                tpl_score = 0.42
        elif other_df == 1 and total_other >= 4:
            if lcnt <= 2:
                tpl_score = 0.72
            elif lcnt <= base_cap:
                tpl_score = 0.58
            elif other_avg <= 3.0:
                if lcnt <= 16:
                    tpl_score = 0.48
                elif lcnt <= 25:
                    tpl_score = 0.40
        elif total_other >= 10 and other_frac <= 0.32 and other_avg <= 2.5:
            if other_df == 2:
                if lcnt <= 2:
                    tpl_score = 0.62
                elif lcnt <= base_cap:
                    tpl_score = 0.48
                elif lcnt <= 16:
                    tpl_score = 0.42
            elif other_df == 3 and total_other >= 12:
                if lcnt <= 2:
                    tpl_score = 0.54
                elif lcnt <= 4:
                    tpl_score = 0.46
                elif lcnt <= base_cap:
                    tpl_score = 0.40
            elif 4 <= other_df <= 6 and total_other >= 14 and other_avg <= 2.2:
                if lcnt <= 2:
                    tpl_score = 0.46
                elif lcnt <= 4:
                    tpl_score = 0.38

        tpl_score = round(tpl_score * prior_damp, 4)
        return max(tpl_score, ent_bonus)


def build_and_save_a_board_prior(
    train_root: Path,
    output_path: Path = DEFAULT_PRIOR_PATH,
) -> dict[str, int]:
    df: Counter[str] = Counter()
    image_df: Counter[str] = Counter()
    family_scenarios: Counter[str] = Counter()
    num_scenarios = 0
    for scen_dir in sorted(train_root.iterdir()):
        if not scen_dir.is_dir():
            continue
        index_path = scen_dir / "Label_Index.json"
        label_path = scen_dir / "Label.json"
        data_dir = scen_dir / "data"
        if not (index_path.is_file() and label_path.is_file() and data_dir.is_dir()):
            continue
        num_scenarios += 1
        gold_ids = set(json.loads(label_path.read_text(encoding="utf-8-sig")).get("physical_id_set", []))
        seen_in_scen: set[str] = set()
        seen_imgs: set[str] = set()
        seen_fams: set[str] = set()
        host_pat = discover_scenario_host_pattern(data_dir)
        for ev in iter_normalized_events(index_path, data_dir):
            if ev.physical_id in gold_ids:
                continue
            fam = source_family(ev.source_type)
            if fam != "other":
                seen_fams.add(fam)
            tpl = build_template_key(ev, host_pattern=host_pat)
            if tpl is not None:
                seen_in_scen.add(hash_template(tpl))
            img_k = build_image_key(ev, host_pattern=host_pat)
            if img_k is not None:
                seen_imgs.add(hash_template(img_k))
        for fam in seen_fams:
            family_scenarios[fam] += 1
        for h in seen_in_scen:
            df[h] += 1
        for ih in seen_imgs:
            image_df[ih] += 1

    filtered_df = {h: cnt for h, cnt in df.items() if cnt >= 1}
    filtered_img_df = {ih: cnt for ih, cnt in image_df.items() if cnt >= 1}
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "num_scenarios": num_scenarios,
        "family_scenarios": dict(family_scenarios),
        "df": filtered_df,
        "image_df": filtered_img_df,
    }
    with gzip.open(output_path, "wt", encoding="utf-8") as handle:
        json.dump(payload, handle, separators=(",", ":"))
    return {
        "num_scenarios": num_scenarios,
        "templates": len(filtered_df),
        "images": len(filtered_img_df),
        "bytes": output_path.stat().st_size,
    }
