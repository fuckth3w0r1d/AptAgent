from __future__ import annotations

import gzip
import io
import json
import shutil
import time
import unittest
import urllib.error
from email.message import Message
from pathlib import Path
from typing import Any
from unittest import mock

from scripts.simulate_platform_budget import simulate_log_to_five_model_platform
from submission_agent.app import runner as app_runner
from submission_agent.config import DEFAULT_ANALYZER, PipelineConfig, RuntimeEnv
from submission_agent.context.assembler import (
    build_adjudicator_bundle,
    build_investigator_initial_messages,
)
from submission_agent.detectors.sequence_detectors import RansomwareFileBurstDetector
from submission_agent.detectors.universal_rules import (
    BG_SUPPRESSIBLE_RULES,
    evaluate_universal_rules,
)
from submission_agent.env.baseline import DEFAULT_PRIOR_PATH, CrossScenarioBaseline
from submission_agent.env.cluster_ranking import (
    _compute_stratified_quotas,
    select_stratified_clusters,
)
from submission_agent.env.cohesion_guard import filter_host_cohesion
from submission_agent.env.graph_builder import ScenarioEntityGraph
from submission_agent.env.models import EntityCluster, ProcessNode
from submission_agent.env.telemetry_store import ScenarioTelemetryStore
from submission_agent.env.templates import _port_bucket, build_template_key, hash_template
from submission_agent.env.witness_extractor import classify_process_events
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.client import LLMResponse, OpenAICompatClient, extract_json_object
from submission_agent.llm.router import ModelRouter, StructuredCallResult
from submission_agent.llm.structured import validate_role_output
from submission_agent.orchestration.nodes.adjudicate import adjudicate_node
from submission_agent.orchestration.nodes.triage import triage_node
from submission_agent.orchestration.state import (
    InvestigationProposal,
    InvestigationState,
    ScenarioRunContext,
)
from submission_agent.orchestration.ta_calibrator import aggregate_voted_tactics
from submission_agent.parsers.auditd import parse_auditd_record
from submission_agent.parsers.structured_logs import parse_wazuh_json_record
from submission_agent.parsers.windows_xml import parse_windows_xml_record
from submission_agent.parsers.zeek import parse_zeek_record
from submission_agent.schema import (
    BENIGN_INFRA_DOMAIN_SUFFIXES,
    ROUTINE_CLOUD_CDN_SUFFIXES,
    CandidateHit,
    IndexedRef,
    NormalizedEvent,
    ip_class,
    is_benign_infra_domain,
    is_tenant_cloud_domain,
)
from submission_agent.tools.basket import EvidenceBasket
from submission_agent.tools.forensic_tools import ForensicToolbox


def _ev(
    pid: str,
    *,
    source_type: str = "sysmon",
    event_type: str = "Sysmon:1",
    action: str = "1",
    host: str = "wks-01",
    ts: float = 1704100000.0,
    user: str = "",
    image_path: str = "",
    parent_image: str = "",
    command_line: str = "",
    target_path: str = "",
    src_ip: str = "",
    dst_ip: str = "",
    dst_port: str = "",
    domain: str = "",
    url: str = "",
    summary: str = "",
    extra: dict[str, Any] | None = None,
) -> NormalizedEvent:
    return NormalizedEvent(
        physical_id=pid,
        filepath=f"data/{host}/{source_type}.log",
        linenumber=1,
        source_type=source_type,
        timestamp=ts,
        host=host,
        event_type=event_type,
        action=action,
        user=user,
        image_path=image_path,
        parent_image=parent_image,
        command_line=command_line,
        target_path=target_path,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=dst_port,
        domain=domain,
        url=url,
        summary=summary,
        extra=dict(extra or {}),
    )


class _FakeHTTPResponse:
    def __init__(self, body: bytes, content_type: str = "application/json") -> None:
        self._body = body
        self.headers = {"Content-Type": content_type}

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *_args: object) -> None:
        return None


def _http_err(code: int, body: str) -> urllib.error.HTTPError:
    hdrs = Message()
    hdrs["Content-Type"] = "application/json"
    return urllib.error.HTTPError(
        url="http://localhost:9999/v1/chat/completions",
        code=code,
        msg="err",
        hdrs=hdrs,
        fp=io.BytesIO(body.encode("utf-8")),
    )


def _make_state(
    graph: ScenarioEntityGraph,
    clusters: list[EntityCluster],
    *,
    models: list[str] | None = None,
    rem_budget: float = 2.0,
    rem_seconds: float = 300.0,
    tier: int = 1,
) -> InvestigationState:
    cfg = PipelineConfig.load()
    avail = models or ["glm-5.3-flash", "glm-5.3", "deepseek-v4.1-flash", "hy4", "hy4-flash"]
    env = RuntimeEnv(
        answer_path="",
        data_path="",
        openai_base_url="http://localhost:9999/v1",
        openai_api_key="dummy",
        openai_models=avail,
    )
    budget = BudgetTracker(max_budget_cny=10.0, total_time_limit_seconds=600.0)
    client = OpenAICompatClient(
        base_url=env.openai_base_url,
        api_key=env.openai_api_key,
        budget=budget,
        max_retries=0,
    )
    deadline = time.monotonic() + rem_seconds
    ctx = ScenarioRunContext(
        scenario_name=graph.scenario_name,
        index_path=Path("Label_Index.json"),
        data_dir=Path("data"),
        config=cfg,
        runtime_env=env,
        budget=budget,
        llm_client=client,
        scenario_budget_cny=rem_budget,
        scenario_deadline=deadline,
        prebuilt_graph=graph,
    )
    basket = EvidenceBasket(graph)
    basket.register_visible_clusters([c.cluster_id for c in clusters], is_initial=True)
    return InvestigationState(
        ctx=ctx,
        scenario_deadline=deadline,
        can_use_llm=True,
        tier=tier,
        graph=graph,
        basket=basket,
        toolbox=ForensicToolbox(graph, basket),
        router=ModelRouter(client=client, config=cfg, available_models=avail),
        initial_clusters=list(clusters),
        rem_budget=rem_budget,
    )


class TestV20Features(unittest.TestCase):
    def test_defense1_baseline_21_scenario_monotonic_and_prior_archive(self) -> None:
        self.assertEqual(DEFAULT_ANALYZER, "aptagent_v23")
        tpl_h = hash_template("v20_grid_template")
        lcnt_grid = (1, 2, 3, 5, 8, 12, 16, 25, 30, 40)
        for avg_other in (1, 2, 4):
            scores: dict[tuple[int, int, int], float] = {}
            for a_df in range(4):
                for b_other in range(9):
                    for lcnt in lcnt_grid:
                        bl = CrossScenarioBaseline(
                            num_online_scenarios=21,
                            num_prior_scenarios=3,
                            prior_df={tpl_h: a_df} if a_df else {},
                            online_df={tpl_h: b_other + 1},
                            online_total={tpl_h: lcnt + b_other * avg_other},
                            per_scenario_counts={"sc0": {tpl_h: lcnt}},
                            modality_online_df={"sysmon": 21},
                            per_scenario_modalities={"sc0": {"sysmon"}},
                        )
                        scores[(a_df, b_other, lcnt)] = bl.novelty_score(
                            "sc0",
                            tpl_h,
                            local_count=lcnt,
                            source_family="sysmon",
                        )
            for a_df in range(4):
                for b_other in range(9):
                    for l1, l2 in zip(lcnt_grid[:-1], lcnt_grid[1:], strict=False):
                        self.assertGreaterEqual(scores[(a_df, b_other, l1)], scores[(a_df, b_other, l2)])
                    if a_df + 1 < 4:
                        for lcnt in lcnt_grid:
                            self.assertGreaterEqual(scores[(a_df, b_other, lcnt)], scores[(a_df + 1, b_other, lcnt)])
                    if b_other + 1 < 9:
                        for lcnt in lcnt_grid:
                            self.assertGreaterEqual(scores[(a_df, b_other, lcnt)], scores[(a_df, b_other + 1, lcnt)])
            for a_df in (2, 3):
                for lcnt in (1, 2, 3, 5, 8):
                    self.assertGreaterEqual(scores[(a_df, 0, lcnt)], 0.66)

        bl_sup = CrossScenarioBaseline(
            num_online_scenarios=21,
            num_prior_scenarios=3,
            prior_df={tpl_h: 2},
            online_df={tpl_h: 2},
            online_total={tpl_h: 10},
            per_scenario_counts={"sc0": {tpl_h: 2}},
            modality_online_df={"sysmon": 21},
            per_scenario_modalities={"sc0": {"sysmon"}},
        )
        self.assertTrue(bl_sup.should_suppress_rule("sc0", tpl_h, source_family="sysmon"))
        bl_sup.prior_df[tpl_h] = 1
        self.assertFalse(bl_sup.should_suppress_rule("sc0", tpl_h, source_family="sysmon"))

        bl_sup_hit = CrossScenarioBaseline(
            num_online_scenarios=21,
            num_prior_scenarios=3,
            prior_df={tpl_h: 2},
            online_df={tpl_h: 5},
            online_total={tpl_h: 14},
            per_scenario_counts={"sc0": {tpl_h: 2}},
            modality_online_df={"sysmon": 21},
            per_scenario_modalities={"sc0": {"sysmon"}},
        )
        self.assertTrue(bl_sup_hit.should_suppress_rule("sc0", tpl_h, source_family="sysmon"))

        img_h = hash_template("img|c:/tools/helper.exe")
        bl_img3 = CrossScenarioBaseline(
            num_online_scenarios=21,
            num_prior_scenarios=3,
            prior_image_df={img_h: 3},
            online_image_df={img_h: 1},
            per_scenario_images={"sc0": {img_h}},
            per_scenario_image_counts={"sc0": {img_h: 1}},
            modality_online_df={"_proc": 21, "sysmon": 21},
            per_scenario_modalities={"sc0": {"sysmon"}},
        )
        self.assertFalse(bl_img3.is_novel_image("sc0", img_h, source_family="sysmon"))

        bl_img1 = CrossScenarioBaseline(
            num_online_scenarios=21,
            num_prior_scenarios=3,
            prior_image_df={img_h: 1},
            online_image_df={img_h: 1},
            per_scenario_images={"sc0": {img_h}},
            per_scenario_image_counts={"sc0": {img_h: 1}},
            modality_online_df={"_proc": 21, "sysmon": 21},
            per_scenario_modalities={"sc0": {"sysmon"}},
        )
        self.assertFalse(bl_img1.is_novel_image("sc0", img_h, source_family="sysmon", image_path="c:/tools/helper.exe"))

        self.assertTrue(DEFAULT_PRIOR_PATH.is_file())
        num_sc, df_map, img_map = CrossScenarioBaseline.load_prior(DEFAULT_PRIOR_PATH)
        self.assertEqual(num_sc, 3)
        self.assertGreater(len(df_map), 100)
        self.assertGreater(len(img_map), 20)
        self.assertTrue(all(1 <= v <= num_sc for v in df_map.values()))
        self.assertTrue(all(1 <= v <= num_sc for v in img_map.values()))
        with gzip.open(DEFAULT_PRIOR_PATH, "rt", encoding="utf-8") as handle:
            raw_prior = json.load(handle)
        self.assertIsInstance(raw_prior, dict)
        self.assertEqual(set(raw_prior.keys()), {"num_scenarios", "df", "image_df", "family_scenarios"})

    def test_defense1_graph_builder_schema_and_templates(self) -> None:
        for tenant_suffix in (
            ".amazonaws.com",
            ".cloudfront.net",
            ".cloudflare.com",
            ".azure.com",
            ".azureedge.net",
            ".googleapis.com",
        ):
            self.assertIn(tenant_suffix, BENIGN_INFRA_DOMAIN_SUFFIXES)
            self.assertIn(tenant_suffix, ROUTINE_CLOUD_CDN_SUFFIXES)
            self.assertTrue(is_benign_infra_domain(f"bucket.s3{tenant_suffix}"))
            self.assertTrue(is_tenant_cloud_domain(f"bucket.s3{tenant_suffix}"))
        self.assertTrue(is_benign_infra_domain("update.microsoft.com"))
        self.assertFalse(is_tenant_cloud_domain("update.microsoft.com"))

        self.assertEqual(_port_bucket("4444"), "hi:4444")
        self.assertEqual(_port_bucket("1337"), "hi:1337")
        self.assertEqual(_port_bucket("8444"), "hi:8444")
        self.assertEqual(_port_bucket("50050"), "eph")
        self.assertNotEqual(_port_bucket("4444"), _port_bucket("8444"))

        ev_shadow_root = _ev(
            "sh-r",
            source_type="bash_history",
            event_type="bash_history",
            action="bash",
            host="lnx-01",
            user="root",
            command_line="cat /etc/shadow",
        )
        ev_shadow_user = _ev(
            "sh-u",
            source_type="bash_history",
            event_type="bash_history",
            action="bash",
            host="lnx-01",
            user="alice",
            command_line="cat /etc/shadow",
        )
        tpl_root = build_template_key(ev_shadow_root)
        tpl_user = build_template_key(ev_shadow_user)
        assert tpl_root is not None and tpl_user is not None
        self.assertTrue(tpl_root.endswith("|priv"))
        self.assertFalse(tpl_user.endswith("|priv"))
        self.assertNotEqual(tpl_root, tpl_user)

        ev_reg_benign = _ev(
            "r-ben",
            source_type="sysmon",
            event_type="Sysmon:13",
            action="13",
            image_path=r"C:\Program Files\Vendor\updater.exe",
            target_path=r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\VendorApp",
            extra={"Details": r"C:\Program Files\Vendor\agent.exe"},
        )
        ev_reg_mal = _ev(
            "r-mal",
            source_type="sysmon",
            event_type="Sysmon:13",
            action="13",
            image_path=r"C:\Program Files\Vendor\updater.exe",
            target_path=r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\VendorApp",
            extra={"Details": r"powershell.exe -enc AAAA C:\Users\Public\run.ps1"},
        )
        ev_reg_num0 = _ev(
            "r-n0",
            source_type="sysmon",
            event_type="Sysmon:13",
            action="13",
            image_path=r"C:\Windows\System32\reg.exe",
            target_path=r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware",
            extra={"Details": "DWORD (0x00000000)"},
        )
        ev_reg_num1 = _ev(
            "r-n1",
            source_type="sysmon",
            event_type="Sysmon:13",
            action="13",
            image_path=r"C:\Windows\System32\reg.exe",
            target_path=r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware",
            extra={"Details": "DWORD (0x00000001)"},
        )
        self.assertNotEqual(build_template_key(ev_reg_benign), build_template_key(ev_reg_mal))
        self.assertNotEqual(build_template_key(ev_reg_num0), build_template_key(ev_reg_num1))

        g_ext = ScenarioEntityGraph("v20-ext")
        c2_ip = "198.51.100.44"
        g_ext.ext_ip_total_hits[c2_ip] = 200
        g_ext.ext_ip_hosts[c2_ip] = {"wks-01"}
        g_ext.ext_ip_procs[c2_ip] = {"beacon.exe"}
        ent_h = hash_template(f"ent:ip|{c2_ip}")
        g_ext.baseline = CrossScenarioBaseline(
            num_online_scenarios=21,
            num_prior_scenarios=3,
            online_entity_df={ent_h: 3},
            per_scenario_entities={"v20-ext": {ent_h: 200}},
        )
        g_ext.ext_ip_bare_access.add(c2_ip)
        self.assertTrue(g_ext.is_rare_ext_ip(c2_ip))
        g_ext.baseline.online_entity_df[ent_h] = 6
        self.assertFalse(g_ext.is_rare_ext_ip(c2_ip))

        g_infra = ScenarioEntityGraph("v20-infra")
        mixed_ip = "203.0.113.50"
        clean_ip = "203.0.113.51"
        g_infra.events["e-dom"] = _ev(
            "e-dom",
            source_type="zeek_ssl",
            event_type="zeek:ssl",
            action="ssl",
            host="sensor",
            src_ip="10.0.0.5",
            dst_ip=mixed_ip,
            dst_port="443",
            domain="update.microsoft.com",
        )
        g_infra.events["e-bare"] = _ev(
            "e-bare",
            source_type="zeek_http",
            event_type="zeek:http",
            action="POST",
            host="sensor",
            src_ip="10.0.0.5",
            dst_ip=mixed_ip,
            dst_port="443",
            domain="",
        )
        g_infra.events["e-clean"] = _ev(
            "e-clean",
            source_type="zeek_ssl",
            event_type="zeek:ssl",
            action="ssl",
            host="sensor",
            src_ip="10.0.0.5",
            dst_ip=clean_ip,
            dst_port="443",
            domain="update.microsoft.com",
        )
        g_infra._build_ext_entity_stats()
        self.assertNotIn(mixed_ip, g_infra.known_infra_ext_ips)
        self.assertIn(clean_ip, g_infra.known_infra_ext_ips)

        tmp_dir = Path.cwd() / ".test_v20_tmp_gb_sup"
        if tmp_dir.exists():
            shutil.rmtree(tmp_dir)
        tmp_dir.mkdir(parents=True, exist_ok=True)
        try:
            data_dir = tmp_dir / "data" / "wks-01"
            data_dir.mkdir(parents=True, exist_ok=True)
            xml_hi = (
                '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
                '<System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>13</EventID>'
                '<TimeCreated SystemTime="2025-01-01T10:00:00Z"/>'
                '<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>wks-01</Computer></System>'
                '<EventData><Data Name="ProcessId">100</Data>'
                '<Data Name="Image">C:\\Tools\\setup.exe</Data>'
                '<Data Name="TargetObject">HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\HiKey</Data>'
                '<Data Name="Details">C:\\Users\\Public\\implant.exe</Data></EventData></Event>'
            )
            xml_lo = (
                '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
                '<System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>13</EventID>'
                '<TimeCreated SystemTime="2025-01-01T10:00:02Z"/>'
                '<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>wks-01</Computer></System>'
                '<EventData><Data Name="ProcessId">101</Data>'
                '<Data Name="Image">C:\\Tools\\setup.exe</Data>'
                '<Data Name="TargetObject">HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\LoKey</Data>'
                '<Data Name="Details">C:\\Vendor\\agent.exe</Data></EventData></Event>'
            )
            log_file = data_dir / "windows_event_sysmon.xml"
            log_file.write_text(f"{xml_hi}\n{xml_lo}\n", encoding="utf-8")
            idx_path = tmp_dir / "Label_Index.json"
            idx_path.write_text(
                json.dumps(
                    {
                        "pid-hi": {"filepath": "data/wks-01/windows_event_sysmon.xml", "linenumber": 1},
                        "pid-lo": {"filepath": "data/wks-01/windows_event_sysmon.xml", "linenumber": 2},
                    }
                ),
                encoding="utf-8",
            )
            ev_hi_check = parse_windows_xml_record(
                IndexedRef("pid-hi", "data/wks-01/windows_event_sysmon.xml", 1),
                {"raw_text": xml_hi},
                source_type="sysmon",
            )
            ev_lo_check = parse_windows_xml_record(
                IndexedRef("pid-lo", "data/wks-01/windows_event_sysmon.xml", 2),
                {"raw_text": xml_lo},
                source_type="sysmon",
            )
            hits_hi = evaluate_universal_rules(ev_hi_check)
            hits_lo = evaluate_universal_rules(ev_lo_check)
            self.assertTrue(any(h.rule_id == "PERSIST_REGISTRY_RUN" and h.score >= 0.86 for h in hits_hi))
            self.assertTrue(any(h.rule_id == "PERSIST_REGISTRY_RUN" and h.score < 0.86 for h in hits_lo))
            self.assertIn("PERSIST_REGISTRY_RUN", BG_SUPPRESSIBLE_RULES)

            t_hi = build_template_key(ev_hi_check)
            t_lo = build_template_key(ev_lo_check)
            assert t_hi is not None and t_lo is not None
            h_hi = hash_template(t_hi)
            h_lo = hash_template(t_lo)
            bl_force_sup = CrossScenarioBaseline(
                num_online_scenarios=21,
                num_prior_scenarios=3,
                prior_df={h_hi: 3, h_lo: 3},
                online_df={h_hi: 18, h_lo: 18},
                online_total={h_hi: 90, h_lo: 90},
                per_scenario_counts={"sc-sup": {h_hi: 1, h_lo: 1}},
                modality_online_df={"sysmon": 21},
                per_scenario_modalities={"sc-sup": {"sysmon"}},
            )
            self.assertTrue(bl_force_sup.should_suppress_rule("sc-sup", h_hi, source_family="sysmon"))
            self.assertTrue(bl_force_sup.should_suppress_rule("sc-sup", h_lo, source_family="sysmon"))

            built = ScenarioEntityGraph.build(
                scenario_name="sc-sup",
                index_path=idx_path,
                data_dir=tmp_dir / "data",
                baseline=bl_force_sup,
            )
            self.assertTrue(
                any(h.rule_id == "PERSIST_REGISTRY_RUN" and h.score >= 0.86 for h in built.rule_hits_by_id.get("pid-hi", ()))
            )
            self.assertFalse(
                any(h.rule_id == "PERSIST_REGISTRY_RUN" for h in built.rule_hits_by_id.get("pid-lo", ()))
            )
        finally:
            if tmp_dir.exists():
                shutil.rmtree(tmp_dir)

    def test_defense2_stratified_sampling_witness_ransomware_and_cohesion(self) -> None:
        self.assertEqual(_compute_stratified_quotas(75), (30, 6, 15, 10, 4, 10))
        q45 = _compute_stratified_quotas(45)
        self.assertEqual(sum(q45), 45)
        self.assertTrue(all(x > 0 for x in q45))

        graph = ScenarioEntityGraph("v20-large-strat")
        entity_cids: set[str] = set()
        rare_cids: set[str] = set()
        low_rule_cids: set[str] = set()
        clusters: list[EntityCluster] = []
        cid_num = 0

        def _add_cluster(
            *,
            host: str,
            score: float,
            max_rule: float,
            max_nov: float,
            modalities: list[str],
            has_novel: bool = False,
            ext_ips: list[str] | None = None,
            source_type: str = "sysmon",
            event_type: str = "Sysmon:1",
            bucket_tag: str = "",
        ) -> EntityCluster:
            nonlocal cid_num
            cid_num += 1
            cid = f"C{cid_num:04d}"
            pid = f"ev-{cid}"
            alpha_tag = "".join(chr(ord("a") + ((cid_num // (26**k)) % 26)) for k in range(4))
            dst_ip = ext_ips[0] if ext_ips else ""
            ev = _ev(
                pid,
                source_type=source_type,
                event_type=event_type,
                host=host,
                ts=1704100000.0 + cid_num,
                dst_ip=dst_ip,
                dst_port="443" if dst_ip else "",
                summary=f"unique-cluster-{alpha_tag}",
            )
            graph.events[pid] = ev
            if dst_ip:
                graph.ext_ip_total_hits[dst_ip] = 1
                graph.ext_ip_hosts[dst_ip] = {host}
                graph.ext_ip_procs[dst_ip] = {f"p-{cid}.exe"}
            c = EntityCluster(
                cluster_id=cid,
                hosts=[host],
                modalities=list(modalities),
                start_ts=1704100000.0 + cid_num,
                end_ts=1704100001.0 + cid_num,
                score=score,
                max_rule_score=max_rule,
                max_novelty=max_nov,
                has_novel_image=has_novel,
                event_ids=[pid],
                core_witness_ids=[pid],
                ext_ips=list(ext_ips or []),
                signature=f"sig-{cid}",
                card_summary=f"[{cid}] {host}",
            )
            clusters.append(c)
            graph.cluster_by_id[cid] = c
            if bucket_tag == "entity":
                entity_cids.add(cid)
            elif bucket_tag == "rare_ext":
                rare_cids.add(cid)
            elif bucket_tag == "low_rule":
                low_rule_cids.add(cid)
            return c

        for i in range(900):
            _add_cluster(
                host=f"host-{i % 25:02d}",
                score=10.0 - i * 0.001,
                max_rule=0.80,
                max_nov=0.50,
                modalities=["sysmon"],
            )
        for i in range(100):
            _add_cluster(
                host=f"host-{i % 10:02d}",
                score=4.5 - i * 0.001,
                max_rule=0.40,
                max_nov=0.60,
                modalities=["sysmon", "ecar"],
                has_novel=True,
                bucket_tag="entity",
            )
        for i in range(100):
            _add_cluster(
                host=f"host-{i % 10:02d}",
                score=3.5 - i * 0.001,
                max_rule=0.0,
                max_nov=0.55,
                modalities=["sysmon"],
                ext_ips=[f"198.51.100.{(i % 200) + 1}"],
                bucket_tag="rare_ext",
            )
        low_mods = ("web_access", "auditd", "zeek_http", "syslog", "bash_history")
        for i in range(100):
            mod = low_mods[i % len(low_mods)]
            _add_cluster(
                host=f"host-{i % 10:02d}",
                score=2.5 - i * 0.001,
                max_rule=0.0,
                max_nov=0.85,
                modalities=[mod],
                source_type=mod,
                event_type=mod,
                bucket_tag="low_rule",
            )
        graph.clusters = sorted(clusters, key=lambda c: (-c.score, c.cluster_id))
        graph.cross_cluster_links = [
            {"src": graph.clusters[60].cluster_id, "dst": graph.clusters[61].cluster_id, "type": "lateral", "indicator": "445"}
        ]

        for lim in (75, 45):
            picked = select_stratified_clusters(graph, max_clusters=lim)
            picked_ids = {c.cluster_id for c in picked}
            self.assertEqual(len(picked), lim)
            self.assertGreater(len(picked_ids & entity_cids), 0)
            self.assertGreater(len(picked_ids & rare_cids), 0)
            self.assertGreater(len(picked_ids & low_rule_cids), 0)

        g_wit = ScenarioEntityGraph("v20-wit")
        atk_node = ProcessNode(
            key="wks-01:p99",
            host="wks-01",
            image=r"C:\Users\Public\implant.exe",
            create_ts=500.0,
            has_novel_image=True,
            create_ids=["p-c"],
        )
        ev_c = _ev("p-c", ts=500.0, image_path=atk_node.image)
        ev_s7 = _ev(
            "p-s7",
            source_type="sysmon",
            event_type="Sysmon:7",
            action="7",
            ts=500.2,
            image_path=atk_node.image,
            target_path=r"C:\Windows\System32\kernel32.dll",
        )
        ev_ecar_ml = _ev(
            "p-eml",
            source_type="ecar",
            event_type="eCAR:MODULE:LOAD",
            action="LOAD",
            ts=500.3,
            image_path=atk_node.image,
            target_path=r"C:\Windows\System32\advapi32.dll",
        )
        for ev in (ev_c, ev_s7, ev_ecar_ml):
            g_wit.events[ev.physical_id] = ev
        atk_node.module_events = [ev_s7, ev_ecar_ml]
        atk_node.sysmon7_targets = {ev_s7.target_path.replace("\\", "/").lower()}
        core_w, _ = classify_process_events(g_wit, atk_node, is_container=False)
        self.assertIn("p-s7", core_w)
        self.assertIn("p-eml", core_w)

        det_benign = RansomwareFileBurstDetector()
        benign_pids: set[str] = set()
        exts = (".txt", ".csv", ".png", ".docx")
        for i in range(20):
            pid = f"dev-{i}"
            benign_pids.add(pid)
            det_benign.observe(
                _ev(
                    pid,
                    source_type="ecar",
                    event_type="eCAR:FILE:RENAME" if i % 2 == 0 else "eCAR:FILE:DELETE",
                    action="RENAME" if i % 2 == 0 else "DELETE",
                    ts=1000.0 + i,
                    image_path=r"C:\Tools\ide\devenv.exe",
                    target_path=rf"C:\Work\project\file_{i}{exts[i % len(exts)]}",
                )
            )
        self.assertEqual(det_benign.finalize(benign_pids), [])

        det_ransom = RansomwareFileBurstDetector()
        ransom_pids: set[str] = set()
        for i in range(8):
            pid = f"enc-{i}"
            ransom_pids.add(pid)
            det_ransom.observe(
                _ev(
                    pid,
                    source_type="ecar",
                    event_type="eCAR:FILE:RENAME",
                    action="RENAME",
                    ts=2000.0 + i,
                    image_path=r"C:\Users\Public\locker.exe",
                    target_path=rf"C:\Users\alice\Documents\doc_{i}.docx",
                    extra={"new_file_path": rf"C:\Users\alice\Documents\doc_{i}.docx.locked"},
                )
            )
        ransom_hits = det_ransom.finalize(ransom_pids)
        self.assertTrue(ransom_hits)
        self.assertTrue(all(h.rule_id == "IMPACT_RANSOMWARE_BURST" and h.score == 0.90 for h in ransom_hits))

        g_coh = ScenarioEntityGraph("v20-cohesion")
        g_coh.host_aliases["app2-alias"] = "app-02"
        e_wks = _ev("e-wks", host="wks-01", ts=1000.0)
        e_app_fqdn = _ev("e-app", host="APP-02.corp.local", ts=1100.0)
        e_app_alias = _ev("e-app2", host="app2-alias", ts=1105.0)
        e_db = _ev("e-db", host="db-03", ts=1200.0)
        e_dc_slow = _ev("e-dc", host="dc-01", ts=8400.0)
        e_noise = _ev("e-noise", host="printer-99", ts=1150.0)
        e_bridge_only = _ev("e-mid", host="wks-01", ts=1050.0)
        for ev in (e_wks, e_app_fqdn, e_app_alias, e_db, e_dc_slow, e_noise, e_bridge_only):
            g_coh.events[ev.physical_id] = ev
        g_coh.rule_hits_by_id["e-wks"] = [
            CandidateHit("e-wks", "universal_rules", "EXEC_PS_ENCODED", 0.90, ("TA0002",), "anchor")
        ]
        c_mid = EntityCluster(
            cluster_id="C010",
            hosts=["wks-01"],
            event_ids=["e-mid"],
            core_witness_ids=["e-mid"],
            start_ts=1050.0,
            end_ts=1051.0,
            score=2.0,
        )
        c_app = EntityCluster(
            cluster_id="C011",
            hosts=["APP-02.corp.local"],
            event_ids=["e-app"],
            core_witness_ids=["e-app"],
            start_ts=1100.0,
            end_ts=1101.0,
            score=2.0,
        )
        c_db = EntityCluster(
            cluster_id="C012",
            hosts=["db-03"],
            event_ids=["e-db"],
            core_witness_ids=["e-db"],
            start_ts=1200.0,
            end_ts=1201.0,
            score=2.0,
        )
        for cl in (c_mid, c_app, c_db):
            g_coh.cluster_by_id[cl.cluster_id] = cl
        g_coh.cross_cluster_links = [
            {"src": "C010", "dst": "C011", "type": "lateral_flow", "indicator": "wks-01->app-02:445"},
            {"src": "C011", "dst": "C012", "type": "lateral_flow", "indicator": "app-02->db-03:1433"},
        ]
        g_coh.slow_causal_host_links = [
            {"src_host": "app2-alias", "dst_host": "DC-01.corp.local", "type": "slow_ad_session"}
        ]
        kept_no_src, _ = filter_host_cohesion(
            g_coh,
            ["e-wks", "e-app", "e-app2", "e-db", "e-dc", "e-noise"],
        )
        self.assertIn("e-wks", kept_no_src)
        self.assertNotIn("e-app", kept_no_src)

        kept, pruned = filter_host_cohesion(
            g_coh,
            ["e-wks", "e-mid", "e-app", "e-app2", "e-db", "e-dc", "e-noise"],
        )
        for pid in ("e-wks", "e-mid", "e-app", "e-app2", "e-db", "e-dc"):
            self.assertIn(pid, kept)
        self.assertNotIn("e-noise", kept)
        self.assertEqual(pruned, {"printer-99"})

        g_dom = ScenarioEntityGraph("v20-cohesion-domain")
        e_anchor = _ev("d-anchor", host="wks-01", source_type="sysmon", ts=1000.0)
        e_win_sys = _ev("d-win-sys", host="win-multisource", source_type="sysmon", ts=1100.0)
        e_win_sec = _ev("d-win-sec", host="win-multisource", source_type="win_security", ts=1100.0)
        e_win_ecar = _ev("d-win-ecar", host="win-multisource", source_type="ecar", ts=1100.0)
        e_xd_end = _ev("d-xd-end", host="win-cross", source_type="sysmon", ts=1200.0)
        e_xd_net = _ev("d-xd-net", host="win-cross", source_type="zeek_conn", ts=1200.0)
        for ev in (e_anchor, e_win_sys, e_win_sec, e_win_ecar, e_xd_end, e_xd_net):
            g_dom.events[ev.physical_id] = ev
        g_dom.rule_hits_by_id["d-anchor"] = [
            CandidateHit("d-anchor", "universal_rules", "EXEC_PS_ENCODED", 0.90, ("TA0002",), "anchor")
        ]
        for pid in ("d-win-sys", "d-win-sec", "d-win-ecar", "d-xd-end", "d-xd-net"):
            g_dom.rule_hits_by_id[pid] = [
                CandidateHit(pid, "universal_rules", "LATERAL_WINRM_SESSION", 0.80, ("TA0008",), "winrm")
            ]
        pids_dom = ["d-anchor", "d-win-sys", "d-win-sec", "d-win-ecar", "d-xd-end", "d-xd-net"]
        kept_dom, pruned_dom = filter_host_cohesion(g_dom, pids_dom)
        self.assertEqual(pruned_dom, {"win-multisource"})
        self.assertEqual(kept_dom, ["d-anchor", "d-xd-end", "d-xd-net"])

        # One endpoint source alone does not corroborate the weaker signal.
        kept_single, pruned_single = filter_host_cohesion(g_dom, ["d-anchor", "d-win-sys", "d-xd-end", "d-xd-net"])
        self.assertEqual(pruned_single, {"win-multisource"})
        self.assertEqual(kept_single, ["d-anchor", "d-xd-end", "d-xd-net"])

    def test_defense3_five_model_router_and_triage_panel(self) -> None:
        five_models = ["glm-5.3-flash", "glm-5.3", "deepseek-v4.1-flash", "hy4", "hy4-flash"]
        cfg = PipelineConfig.load()
        budget = BudgetTracker(max_budget_cny=10.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(
            base_url="http://localhost:9999/v1",
            api_key="dummy",
            budget=budget,
            max_retries=0,
        )
        router = ModelRouter(client=client, config=cfg, available_models=five_models)

        graph = ScenarioEntityGraph("v20-triage-5m")
        ev = _ev("p1", image_path="/tmp/implant", command_line="/tmp/implant")
        graph.events["p1"] = ev
        c1 = EntityCluster(
            cluster_id="C001",
            hosts=["wks-01"],
            start_ts=1704100000.0,
            end_ts=1704100005.0,
            score=5.0,
            event_ids=["p1"],
            core_witness_ids=["p1"],
            max_rule_score=0.80,
        )
        graph.clusters = [c1]
        graph.cluster_by_id = {"C001": c1}
        st = _make_state(graph, [c1], models=five_models, tier=1)
        triage_calls: list[tuple[str, str, int]] = []

        def _fake_triage(**kwargs: object) -> StructuredCallResult:
            mdl = str(kwargs.get("model") or "")
            eff = str(kwargs.get("effort_override") or "")
            toks = int(kwargs.get("max_tokens_override") or 0)
            triage_calls.append((mdl, eff, toks))
            return StructuredCallResult(
                ok=True,
                data={"verdict": "attack", "confirmed_clusters": ["C001"], "confidence": 0.9},
                response=LLMResponse("{}", mdl, eff, 10, 10, 0.001),
                model=mdl,
                effort=eff,
                cost_cny=0.001,
            )

        with mock.patch.object(st.router, "call_structured", side_effect=_fake_triage):
            triage_node(st)
        self.assertCountEqual(triage_calls, [
            ("deepseek-v4.1-flash", "low", 4096),
            ("deepseek-v4.1-flash", "none", 3072),
            ("hy4-flash", "low", 4096),
            ("glm-5.3-flash", "low", 4096),
        ])

        fb_adj = router.pick_fallback_model(
            "adjudicator",
            "deepseek-v4.1-flash",
            exclude_families={"glm"},
            strong_tier=True,
        )
        self.assertEqual(fb_adj, "hy4")
        fb_ta = router.pick_fallback_model(
            "ta_specialist",
            "deepseek-v4.1-flash",
            exclude_families={"glm"},
            strong_tier=True,
        )
        self.assertEqual(fb_ta, "hy4")

        attempted: list[str] = []

        def _fail_ds_then_hy4(**kwargs: object) -> Any:
            mdl = str(kwargs.get("model") or "")
            attempted.append(mdl)
            if mdl == "deepseek-v4.1-flash":
                return mock.MagicMock(response=None, timed_out=False, error="HTTP 503", charged_cny=0.0)
            body = '{"action":"finalize","verdict":"attack","confirmed_clusters":["C001"]}'
            return mock.MagicMock(
                response=LLMResponse(body, mdl, "low", 10, 10, 0.002, raw_json=json.loads(body)),
                timed_out=False,
                error="",
                charged_cny=0.002,
            )

        with mock.patch.object(client, "chat_completion_outcome", side_effect=_fail_ds_then_hy4):
            res_fb = router.call_structured(
                role="adjudicator",
                messages=[{"role": "user", "content": "audit"}],
                model="deepseek-v4.1-flash",
                valid_clusters={"C001"},
                exclude_families={"glm"},
                strong_tier=True,
            )
        self.assertTrue(res_fb.ok)
        self.assertEqual(attempted, ["deepseek-v4.1-flash", "hy4"])
        self.assertEqual(res_fb.model, "hy4")

        flash_models = {"deepseek-v4.1-flash", "glm-5.3-flash", "hy4-flash"}
        for flash_m in flash_models:
            client._mark_provider_cooling(flash_m, seconds=60.0)
        for flash_role in ("triage", "blindspot_audit", "investigator"):
            with self.subTest(role=flash_role):
                self.assertIn(router.pick_model(flash_role, flash_only=True), flash_models)
                panel_m = router.pick_diverse_panel(flash_role, count=3, strong_tier=False)
                self.assertCountEqual(panel_m, flash_models)
                fb_m = router.pick_fallback_model(flash_role, "deepseek-v4.1-flash", strong_tier=False)
                self.assertIn(fb_m, flash_models - {"deepseek-v4.1-flash"})
        for role in ("blindspot_audit", "investigator"):
            with self.subTest(role=role):
                self.assertEqual(router.pick_model(role), "glm-5.3")
                self.assertIn("glm-5.3", router.pick_diverse_panel(role, count=3, strong_tier=True))
                self.assertEqual(router.pick_fallback_model(role, "deepseek-v4.1-flash", strong_tier=True), "glm-5.3")

    def test_defense3_client_structured_and_runner_regressions(self) -> None:
        mixed_json = (
            r'{"action":"finalize","verdict":"attack","confirmed_clusters":["C001"],'
            r'"summary":"C:\\Users\\a.exe dropped C:\ProgramData\b.dll"}'
        )
        parsed_mixed = extract_json_object(mixed_json)
        self.assertIsNotNone(parsed_mixed)
        assert parsed_mixed is not None
        self.assertEqual(parsed_mixed["verdict"], "attack")
        self.assertIn(r"C:\Users\a.exe", parsed_mixed["summary"])
        self.assertIn(r"C:\ProgramData", parsed_mixed["summary"])

        mixed_exact = (
            r'{"action":"finalize","verdict":"attack","confirmed_clusters":["C001"],'
            r'"summary":"C:\\Users\\a.exe dropped C:\ProgramData\payload.dll"}'
        )
        parsed_exact = extract_json_object(mixed_exact)
        self.assertIsNotNone(parsed_exact)
        assert parsed_exact is not None
        self.assertEqual(parsed_exact["summary"], r"C:\Users\a.exe dropped C:\ProgramData\payload.dll")

        prefixed_unclosed = (
            'Raw log excerpt: {"host": "wks-01", "note": "truncated line\n'
            'Final answer:\n'
            '{"action":"finalize","verdict":"attack","confirmed_clusters":["C001"]}'
        )
        parsed_prefixed = extract_json_object(prefixed_unclosed)
        self.assertIsNotNone(parsed_prefixed)
        assert parsed_prefixed is not None
        self.assertEqual(parsed_prefixed["verdict"], "attack")
        self.assertEqual(parsed_prefixed["confirmed_clusters"], ["C001"])

        truncated_attack = (
            '{"action":"finalize","verdict":"attack","summary":"rebutted {"verdict":"benign"} claim",'
            '"confirmed_clusters":["C001"'
        )
        self.assertIsNone(extract_json_object(truncated_attack))

        budget = BudgetTracker(max_budget_cny=10.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(
            base_url="http://localhost:9999/v1",
            api_key="dummy",
            budget=budget,
            max_retries=0,
        )
        sent_efforts: list[str | None] = []

        def _fake_urlopen(req: Any, **_kwargs: object) -> _FakeHTTPResponse:
            payload = json.loads(req.data.decode("utf-8"))
            sent_efforts.append(payload.get("reasoning_effort"))
            if payload.get("reasoning_effort") == "none":
                raise _http_err(400, '{"error":{"message":"invalid reasoning_effort value: none"}}')
            return _FakeHTTPResponse(
                json.dumps(
                    {
                        "choices": [{"message": {"content": '{"verdict":"benign"}'}}],
                        "usage": {"prompt_tokens": 50, "completion_tokens": 20},
                    }
                ).encode("utf-8")
            )

        with mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen):
            out1 = client.chat_completion_outcome(
                model="deepseek-v4.1-flash",
                messages=[{"role": "user", "content": "hi"}],
                reasoning_effort="none",
                max_tokens=1024,
            )
            out2 = client.chat_completion_outcome(
                model="deepseek-v4.1-flash",
                messages=[{"role": "user", "content": "hi again"}],
                reasoning_effort="none",
                max_tokens=1024,
            )
        self.assertIsNotNone(out1.response)
        self.assertIsNotNone(out2.response)
        self.assertEqual(sent_efforts, ["none", "low", "low"])
        self.assertNotIn("deepseek-v4.1-flash", client._no_effort_models)
        self.assertIn("none", client._unsupported_efforts.get("deepseek-v4.1-flash", set()))

        adj_sel = validate_role_output(
            "adjudicator",
            {
                "action": "verdict",
                "verdict": "attack",
                "selected_clusters": "C1, C002",
                "include_event_aliases": "E1, [E2]",
            },
            valid_clusters={"C001", "C002"},
            valid_aliases={"E1", "E2"},
        )
        self.assertTrue(adj_sel.ok)
        self.assertEqual(adj_sel.normalized["confirmed_clusters"], ["C001", "C002"])
        self.assertEqual(adj_sel.normalized["include_event_aliases"], ["E1", "E2"])

        adj_query = validate_role_output(
            "adjudicator",
            {"action": "query", "calls": [{"tool": "list_clusters", "args": {}}]},
            valid_clusters={"C001"},
        )
        self.assertFalse(adj_query.ok)

        ta_list = validate_role_output(
            "ta_specialist",
            {
                "tactics": [
                    {"ta": "TA0005 (Defense Evasion)", "confidence": 0.9, "evidence_aliases": "E1, E2"},
                    {"ta": "NOT_A_TACTIC", "confidence": 0.9, "evidence_aliases": ["E3"]},
                    "garbage_item",
                ]
            },
        )
        self.assertTrue(ta_list.ok)
        self.assertEqual(len(ta_list.normalized["tactics"]), 1)
        self.assertEqual(ta_list.normalized["tactics"][0]["ta"], "TA0005")
        self.assertEqual(ta_list.normalized["tactics"][0]["evidence_aliases"], ["E1", "E2"])

        ta_nested = validate_role_output(
            "ta_specialist",
            {
                "tactics": {
                    "TA0002 (Execution)": {"confidence": 0.92, "evidence_aliases": "E1"},
                    "TA9999": {"confidence": 0.9, "evidence_aliases": ["E2"]},
                }
            },
        )
        self.assertTrue(ta_nested.ok)
        self.assertEqual(len(ta_nested.normalized["tactics"]), 1)
        self.assertEqual(ta_nested.normalized["tactics"][0]["ta"], "TA0002")
        self.assertEqual(ta_nested.normalized["tactics"][0]["confidence"], 0.92)
        self.assertEqual(ta_nested.normalized["tactics"][0]["evidence_aliases"], ["E1"])

        tmp_root = Path.cwd() / ".test_v20_tmp_runner"
        if tmp_root.exists():
            shutil.rmtree(tmp_root)
        tmp_root.mkdir(parents=True, exist_ok=True)
        try:
            data_root = tmp_root / "inputs"
            ans_root = tmp_root / "answers"
            for sc_name in ("sc_a", "sc_b"):
                sc_dir = data_root / sc_name / "data" / "wks-01"
                sc_dir.mkdir(parents=True, exist_ok=True)
                rec = {
                    "hostname": "wks-01",
                    "object": "PROCESS",
                    "action": "CREATE",
                    "pid": 100,
                    "timestamp": "2025-01-01T10:00:00Z",
                    "properties": {
                        "image_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                        "command_line": "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA5ADgALgA1ADEALgAxADAAMAAuADkALwBhAC4AcABzADEAJwApAA==",
                    },
                }
                (sc_dir / "ecar.json").write_text(json.dumps(rec) + "\n", encoding="utf-8")
                (data_root / sc_name / "Label_Index.json").write_text(
                    json.dumps({"id-1": {"filepath": "data/wks-01/ecar.json", "linenumber": 1}}),
                    encoding="utf-8",
                )

            cfg_llm = PipelineConfig.load()
            cfg_llm.enable_llm = True
            cfg_llm.scenario_workers = 2
            cfg_llm.detectors["use_a_board_prior"] = False
            env_llm = RuntimeEnv(
                answer_path=str(ans_root),
                data_path=str(data_root),
                openai_base_url="http://localhost:9999/v1",
                openai_api_key="dummy",
                openai_models=["deepseek-v4.1-flash"],
            )

            class _ImmediatePool:
                shutdown_calls: list[tuple[bool, bool]] = []

                def __init__(self, **_kwargs: object) -> None:
                    pass

                def submit(self, fn: Any, arg: Any) -> Any:
                    res = fn(arg)
                    fut = mock.MagicMock()
                    fut.result.return_value = res
                    fut.done.return_value = True
                    return fut

                def shutdown(self, wait: bool = True, cancel_futures: bool = False) -> None:
                    self.shutdown_calls.append((wait, cancel_futures))

            def _explode_workflow(ctx: ScenarioRunContext) -> Any:
                ctx.checkpoint_prediction = None
                raise ValueError("simulated workflow crash")

            with (
                mock.patch.object(app_runner, "_PROCESS_GRAPH_MIN_INDEX_BYTES", 1),
                mock.patch.object(app_runner, "ProcessPoolExecutor", _ImmediatePool),
                mock.patch.object(app_runner, "run_scenario_workflow", side_effect=_explode_workflow),
            ):
                app_runner.run_scenarios(
                    data_root=data_root,
                    answer_root=ans_root,
                    config=cfg_llm,
                    runtime_env=env_llm,
                )
            pred_a = json.loads((ans_root / "sc_a" / "predict.json").read_text(encoding="utf-8"))
            self.assertEqual(pred_a["physical_id_set"], ["id-1"])
            self.assertIn("TA0002", pred_a["ta_physical_ids"])

            timeout_shutdowns: list[tuple[bool, bool]] = []

            class _TimeoutPool:
                def __init__(self, **_kwargs: object) -> None:
                    pass

                def submit(self, _fn: Any, _arg: Any) -> Any:
                    fut = mock.MagicMock()
                    fut.result.side_effect = TimeoutError("graph worker hung")
                    fut.done.return_value = False
                    return fut

                def shutdown(self, wait: bool = True, cancel_futures: bool = False) -> None:
                    timeout_shutdowns.append((wait, cancel_futures))

            cfg_nollm = PipelineConfig.load()
            cfg_nollm.enable_llm = False
            cfg_nollm.scenario_workers = 2
            cfg_nollm.detectors["use_a_board_prior"] = False
            with (
                mock.patch.object(app_runner, "_PROCESS_GRAPH_MIN_INDEX_BYTES", 1),
                mock.patch.object(app_runner, "ProcessPoolExecutor", _TimeoutPool),
            ):
                app_runner.run_scenarios(
                    data_root=data_root,
                    answer_root=ans_root,
                    config=cfg_nollm,
                    runtime_env=env_llm,
                )
            self.assertEqual(timeout_shutdowns, [(False, True)])
        finally:
            if tmp_root.exists():
                shutil.rmtree(tmp_root)

    def test_defense4_assembler_ta_calibrator_parsers_store_tools_and_sim(self) -> None:
        g_asm = ScenarioEntityGraph("v20-asm")
        st_pids: list[str] = []
        for i in range(40):
            pid = f"z-{i:02d}"
            g_asm.events[pid] = _ev(
                pid,
                source_type="zeek_http",
                event_type="zeek:http",
                action="GET",
                host="sensor",
                ts=1704100000.0 + i,
                src_ip="10.0.0.5",
                dst_ip="198.51.100.80",
                dst_port="80",
                url=f"/stage/{i}",
                summary=f"zeek:http GET /stage/{i}",
            )
            st_pids.append(pid)
        c_no_proc = EntityCluster(
            cluster_id="C001",
            hosts=["sensor"],
            start_ts=1704100000.0,
            end_ts=1704100040.0,
            score=5.0,
            event_ids=st_pids,
            core_witness_ids=st_pids,
            max_rule_score=0.90,
        )
        g_asm.clusters = [c_no_proc]
        g_asm.cluster_by_id = {"C001": c_no_proc}
        basket_asm = EvidenceBasket(g_asm)
        msgs_np, _ = build_adjudicator_bundle(
            graph=g_asm,
            basket=basket_asm,
            confirmed_clusters=[c_no_proc],
            extra_pids=[],
            excluded_pids=set(),
            attack_summary="zeek-only chain",
            pid_to_clusters={pid: ["C001"] for pid in st_pids},
            max_events=180,
        )
        body_np = msgs_np[1]["content"]
        self.assertIn("CLUSTER C001 [PROPOSED] hosts=sensor core=40 max_rule=0.90 shown=40", body_np)
        self.assertCountEqual(
            [basket_asm.resolve_alias(line.split(" ", 1)[0]) for line in body_np.splitlines() if " | zeek:http | " in line],
            st_pids,
        )

        g_weak = ScenarioEntityGraph("v20-weak")
        p_weak = ProcessNode(
            key="wks-01:w1",
            host="wks-01",
            pid="404",
            image=r"C:\Tools\script_host.exe",
            create_ts=100.0,
            create_ids=["w-ev1"],
        )
        g_weak.events["w-ev1"] = _ev("w-ev1", host="wks-01", ts=100.0, image_path=p_weak.image)
        g_weak.procs[p_weak.key] = p_weak
        c_weak = EntityCluster(
            cluster_id="C001",
            hosts=["wks-01"],
            process_keys=[p_weak.key],
            event_ids=["w-ev1"],
            core_witness_ids=["w-ev1"],
            start_ts=100.0,
            end_ts=101.0,
            score=3.0,
            max_rule_score=0.0,
        )
        g_weak.clusters = [c_weak]
        g_weak.cluster_by_id = {"C001": c_weak}
        basket_weak = EvidenceBasket(g_weak)
        msgs_wk, is_weak = build_adjudicator_bundle(
            graph=g_weak,
            basket=basket_weak,
            confirmed_clusters=[c_weak],
            extra_pids=[],
            excluded_pids=set(),
            attack_summary="Stealth LOTL chain summary",
            pid_to_clusters={"w-ev1": ["C001"]},
            ledger_summary="Baseline confirmed rare host behavior",
        )
        self.assertTrue(is_weak)
        self.assertNotIn("[PRUNABLE_BYSTANDER_CANDIDATE]", msgs_wk[1]["content"])
        weak_alias = basket_weak.pid_to_alias["w-ev1"]
        self.assertIn(f"{weak_alias} | Sysmon:1 | wks-01 |", msgs_wk[1]["content"])
        self.assertIn("Stealth LOTL chain summary", msgs_wk[1]["content"])
        self.assertIn("<INVESTIGATION_LEDGER>", msgs_wk[1]["content"])
        self.assertIn("Baseline confirmed rare host behavior", msgs_wk[1]["content"])

        msgs_comp, _ = build_adjudicator_bundle(
            graph=g_weak,
            basket=basket_weak,
            confirmed_clusters=[c_weak],
            extra_pids=[],
            excluded_pids=set(),
            attack_summary="Comp test",
            pid_to_clusters={"w-ev1": ["C001"]},
            companion_cids={"C001"},
        )
        self.assertIn("CLUSTER C001 [COMPANION_CANDIDATE]", msgs_comp[1]["content"])

        st_lock = _make_state(g_weak, [c_weak], models=["deepseek-v4.1-flash", "glm-5.3", "hy4"], tier=1)
        st_lock.proposal = InvestigationProposal(
            verdict="attack",
            confirmed_clusters=[c_weak],
            attack_summary="Stealth LOTL chain",
            confidence=0.9,
        )
        w_alias = st_lock.basket.register_event("w-ev1")

        def _fake_adj_excl_locked(**kwargs: object) -> StructuredCallResult:
            mdl = str(kwargs.get("model") or "deepseek-v4.1-flash")
            return StructuredCallResult(
                ok=True,
                data={
                    "action": "verdict",
                    "verdict": "attack",
                    "confirmed_clusters": ["C001"],
                    "exclude_event_aliases": [w_alias],
                    "confidence": 0.9,
                },
                response=LLMResponse("{}", mdl, "low", 10, 10, 0.001),
                model=mdl,
                effort="low",
                cost_cny=0.001,
            )

        with mock.patch.object(st_lock.router, "call_structured", side_effect=_fake_adj_excl_locked):
            adjudicate_node(st_lock)
        self.assertNotIn("w-ev1", st_lock.final_confirmed_ids)

        inv_msgs = build_investigator_initial_messages(
            graph=g_weak,
            basket=basket_weak,
            initial_clusters=[c_weak],
            is_compact=False,
            pid_to_clusters={"w-ev1": ["C001"]},
            preexpand_clusters=[c_weak],
            max_preexpand_events=56,
        )
        self.assertEqual([m["role"] for m in inv_msgs], ["system", "user"])
        self.assertIn("<INITIAL_LEAD_EVIDENCE>", inv_msgs[1]["content"])

        ev_map = {
            "ev-a": _ev("ev-a", source_type="ecar", event_type="eCAR:FILE:CREATE", action="CREATE", ts=100.0, target_path=r"C:\Work\stage1.bin"),
            "ev-b": _ev("ev-b", source_type="ecar", event_type="eCAR:FILE:CREATE", action="CREATE", ts=220.0, target_path=r"C:\Work\stage2.bin"),
            "ev-c": _ev("ev-c", source_type="ecar", event_type="eCAR:FILE:CREATE", action="CREATE", ts=340.0, target_path=r"C:\Work\stage3.bin"),
        }
        alias_map = {"E1": "ev-a", "E2": "ev-b", "E3": "ev-c"}
        confirmed = ["ev-a", "ev-b", "ev-c"]
        samples_3 = [
            [
                {"ta": "TA0009", "confidence": 0.88, "evidence_aliases": ["E1"]},
                {"ta": "TA0005", "confidence": 0.88, "evidence_aliases": ["E1"]},
                {"ta": "TA0040", "confidence": 0.90, "evidence_aliases": ["E1"]},
            ],
            [
                {"ta": "TA0009", "confidence": 0.86, "evidence_aliases": ["E2"]},
                {"ta": "TA0005", "confidence": 0.87, "evidence_aliases": ["E2"]},
                {"ta": "TA0040", "confidence": 0.88, "evidence_aliases": ["E2"]},
            ],
            [
                {"ta": "TA0040", "confidence": 0.89, "evidence_aliases": ["E3"]},
                {"ta": "TA0011", "confidence": 0.92, "evidence_aliases": ["E3"]},
            ],
        ]
        voted = aggregate_voted_tactics(
            samples_3,
            alias_to_pid=alias_map,
            confirmed_ids=confirmed,
            events_by_id=ev_map,
            rule_hits_by_id={},
            pid_to_cluster={"ev-a": "C001", "ev-b": "C001", "ev-c": "C002"},
            sample_families=["deepseek", "glm", "hy4"],
        )
        self.assertIn("TA0009", voted)
        self.assertIn("TA0005", voted)
        self.assertIn("TA0040", voted)
        self.assertNotIn("TA0011", voted)

        same_fam_halluc = aggregate_voted_tactics(
            [
                [{"ta": "TA0009", "confidence": 0.92, "evidence_aliases": ["E1"]}],
                [{"ta": "TA0009", "confidence": 0.91, "evidence_aliases": ["E2"]}],
                [{"ta": "TA0002", "confidence": 0.90, "evidence_aliases": ["E3"]}],
            ],
            alias_to_pid=alias_map,
            confirmed_ids=confirmed,
            events_by_id=ev_map,
            rule_hits_by_id={},
            pid_to_cluster={"ev-a": "C001", "ev-b": "C001", "ev-c": "C002"},
            sample_families=["deepseek", "deepseek", "glm"],
        )
        self.assertNotIn("TA0009", same_fam_halluc)

        wazuh_ev = parse_wazuh_json_record(
            IndexedRef("wz-1", "data/lnx-01/wazuh.json", 1),
            {
                "rule": {"id": "80790", "level": 10, "description": "Auditd alert"},
                "agent": {"name": "lnx-01"},
                "data": {"audit": {"execve": None}},
                "full_log": "audit execve null",
            },
        )
        self.assertEqual(wazuh_ev.event_type, "wazuh:80790")
        self.assertEqual(wazuh_ev.host, "lnx-01")
        wazuh_str = parse_wazuh_json_record(
            IndexedRef("wz-2", "data/lnx-01/wazuh.json", 2),
            {"rule": {"id": "80791"}, "agent": {"name": "lnx-01"}, "data": {"audit": "bad_str"}},
        )
        self.assertEqual(wazuh_str.event_type, "wazuh:80791")

        xml_unknown = (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            '<System><Provider Name="CustomVendor"/><EventID>4624</EventID>'
            '<TimeCreated SystemTime="2025-01-01T10:00:00Z"/>'
            '<Channel>CustomVendor-App/Operational</Channel><Computer>wks-01</Computer></System>'
            '<UserData><EventXML><Param1>C:\\Path\\NotAUser</Param1><Param3>99999</Param3></EventXML></UserData></Event>'
        )
        ev_unk = parse_windows_xml_record(
            IndexedRef("xml-u", "data/wks-01/custom.xml", 1),
            {"raw_text": xml_unknown},
        )
        self.assertFalse(ev_unk.event_type.startswith("WinSec"))
        self.assertEqual(ev_unk.user, "")
        self.assertEqual(ev_unk.src_ip, "")

        xml_rdp = (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            '<System><Provider Name="Microsoft-Windows-TerminalServices-RemoteConnectionManager"/><EventID>1149</EventID>'
            '<TimeCreated SystemTime="2025-01-01T10:00:00Z"/>'
            '<Channel>Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational</Channel><Computer>wks-01</Computer></System>'
            '<UserData><EventXML><Param1>bob</Param1><Param3>10.0.0.9</Param3></EventXML></UserData></Event>'
        )
        ev_rdp = parse_windows_xml_record(
            IndexedRef("xml-rdp", "data/wks-01/rdp.xml", 1),
            {"raw_text": xml_rdp},
        )
        self.assertEqual(ev_rdp.event_type, "WinTS:1149")
        self.assertEqual(ev_rdp.user, "bob")
        self.assertEqual(ev_rdp.src_ip, "10.0.0.9")

        ev_ssh = parse_zeek_record(
            IndexedRef("z-ssh", "data/sensor/ssh.log", 1),
            {
                "ts": 1704100000.0,
                "uid": "Css1",
                "id.orig_h": "198.51.100.7",
                "id.orig_p": 54321,
                "id.resp_h": "10.0.0.5",
                "id.resp_p": 22,
                "client": "SSH-2.0-OpenSSH_8.9p1",
            },
            zeek_stream="ssh",
        )
        self.assertEqual(ev_ssh.user, "")
        self.assertEqual(ev_ssh.extra.get("client"), "SSH-2.0-OpenSSH_8.9p1")

        ev_aud = parse_auditd_record(
            IndexedRef("aud-1", "data/lnx-01/audit.log", 1),
            {
                "raw_text": "type=USER_AUTH msg=audit(1704100000.123:42): pid=900 uid=0 msg='op=PAM:authentication acct=\"root\" addr=203.0.113.9'"
            },
        )
        self.assertEqual(ev_aud.src_ip, "203.0.113.9")
        self.assertEqual(ip_class(ev_aud.src_ip), "ext")

        store = ScenarioTelemetryStore(scenario_name="v20-store")
        store.add_event(_ev("s-exact", command_line="run evil now"))
        store.add_event(_ev("s-comp", image_path=r"C:\Users\Public\evil_dropper.exe"))
        store.add_event(
            _ev(
                "s-reg",
                event_type="Sysmon:13",
                action="13",
                target_path=r"HKLM\Software\Test\Key",
                extra={"Details": "payload=evil_stage_value"},
            )
        )
        store.finalize()
        slots, total_hits = store.search_indicator("evil")
        matched_pids = {store.pids[s] for s in slots}
        self.assertEqual(total_hits, 3)
        self.assertEqual(matched_pids, {"s-exact", "s-comp", "s-reg"})

        g_tool = ScenarioEntityGraph("v20-tools")
        g_tool.ip_to_host["10.0.0.5"] = "wks-01"
        g_tool.host_to_ips["wks-01"].add("10.0.0.5")
        ev_t1 = _ev(
            "t-1",
            host="wks-01",
            ts=1704100000.0,
            image_path=r"C:\Tools\runner.exe",
            command_line="runner.exe --beacon",
        )
        g_tool.events["t-1"] = ev_t1
        g_tool.store.add_event(ev_t1)
        g_tool.store.finalize()
        c_t1 = EntityCluster(
            cluster_id="C001",
            hosts=["wks-01"],
            event_ids=["t-1"],
            core_witness_ids=["t-1"],
            start_ts=1704100000.0,
            end_ts=1704100005.0,
            score=4.0,
            card_summary="[C001] wks-01 runner.exe",
        )
        g_tool.clusters = [c_t1]
        g_tool.cluster_by_id = {"C001": c_t1}
        tb = ForensicToolbox(g_tool, EvidenceBasket(g_tool))
        self.assertEqual(tb._resolve_host_key("10.0.0.5"), "wks-01")
        self.assertEqual(tb._resolve_host_key("10.0.0.99"), "10.0.0.99")
        lc_out, _, _ = tb.list_clusters(host="10.0.0.5")
        self.assertIn("C001", lc_out)
        si_out, _, _ = tb.search_indicator(indicator="beacon", host="10.0.0.5")
        self.assertIn("runner.exe", si_out)
        bl_out, _, _ = tb.get_entity_baseline(image_path=r"C:\Tools\runner.exe", host="10.0.0.5")
        self.assertIn("full_store_matches=1", bl_out)
        tl_spec = tb.registry._specs["search_host_timeline"]
        self.assertIn("window_seconds=600", tl_spec.signature)
        self.assertIn("limit=35", tl_spec.signature)
        assert tl_spec.key_normalizer is not None
        norm_tl = tl_spec.key_normalizer({"host": "10.0.0.5", "center_ts": 1704100000})
        self.assertEqual(norm_tl["host"], "wks-01")
        self.assertEqual(norm_tl["window_seconds"], 600)
        self.assertEqual(norm_tl["limit"], 35)

        tmp_sim = Path.cwd() / ".test_v20_tmp_sim"
        if tmp_sim.exists():
            shutil.rmtree(tmp_sim)
        tmp_sim.mkdir(parents=True, exist_ok=True)
        try:
            sim_log = tmp_sim / "v20_sim.log"
            sim_log.write_text(
                "\n".join(
                    [
                        "12:00:01 [INFO] aptagent.llm: LLM ok: role=triage model=deepseek-v4.1-flash effort=low pt=10000 ct=400 r_chars=0 c_chars=300 dt=1.0s cost=0.0206",
                        "12:00:02 [INFO] aptagent.llm: LLM ok: role=triage model=deepseek-v4.1-flash effort=none pt=10000 ct=200 r_chars=0 c_chars=300 dt=1.0s cost=0.0206",
                        "12:00:03 [INFO] aptagent.llm: LLM ok: role=triage model=deepseek-v4.1-flash effort=none pt=10000 ct=200 r_chars=0 c_chars=300 dt=1.0s cost=0.0206",
                        "12:00:04 [INFO] aptagent.llm: LLM ok: role=triage model=deepseek-v4.1-flash effort=none pt=10000 ct=200 r_chars=0 c_chars=300 dt=1.0s cost=0.0206",
                    ]
                ),
                encoding="utf-8",
            )
            sim = simulate_log_to_five_model_platform([sim_log], num_scenarios=21)
            self.assertEqual(sim["scenarios_observed"], 1)
            self.assertEqual(sim["completion_tokens"], 1000)
            self.assertEqual(sim["projected_21_completion_tokens"], 1000 * 21)
        finally:
            if tmp_sim.exists():
                shutil.rmtree(tmp_sim)


if __name__ == "__main__":
    unittest.main()
