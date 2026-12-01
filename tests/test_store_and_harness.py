"""Tests for P0 ForensicStore, P1 Harness (Tools/Pruner/Trace), and P2 Tiered Investigative Agent."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from scoring.score_predictions_v2 import evaluate_files
from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.correlator import ProvenanceCorrelator
from submission_agent.detectors import DetectionContext, RarityAnomalyDetector, RuleBasedDetector
from submission_agent.harness import (
    AgentHarness,
    ForensicToolRegistry,
    LLMCallRequest,
    ToolResultPruner,
    TraceRecorder,
)
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.client import LLMResponse
from submission_agent.llm.prompts import build_strong_verifier_messages
from submission_agent.runner import run_scenarios
from submission_agent.schema import NormalizedEvent
from submission_agent.store import ForensicStore


class _FakeLLMClient:
    def __init__(self, responses: list[dict[str, Any] | str | None]) -> None:
        self.responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def chat_completion(
        self,
        *,
        model: str,
        messages: list[dict[str, str]],
        reasoning_effort: str = "low",
        max_tokens: int = 2400,
        temperature: float | None = 0.0,
        scenario_budget_remaining_cny: float | None = None,
        max_wait_seconds: float | None = None,
    ) -> LLMResponse | None:
        self.calls.append(
            {
                "model": model,
                "reasoning_effort": reasoning_effort,
                "message_count": len(messages),
                "max_tokens": max_tokens,
            }
        )
        if not self.responses:
            return None
        nxt = self.responses.pop(0)
        if nxt is None:
            return None
        if isinstance(nxt, str):
            return LLMResponse(
                content=nxt,
                model=model,
                reasoning_effort=reasoning_effort,
                prompt_tokens=600,
                completion_tokens=max_tokens,
                cost_cny=0.002,
                raw_json=None,
            )
        content = json.dumps(nxt, ensure_ascii=False)
        return LLMResponse(
            content=content,
            model=model,
            reasoning_effort=reasoning_effort,
            prompt_tokens=600,
            completion_tokens=150,
            cost_cny=0.002,
            raw_json=nxt,
        )


class TestStoreAndHarness(unittest.TestCase):
    def test_forensic_store_build_cache_and_queries(self) -> None:
        events = [
            NormalizedEvent(
                physical_id="pr-login",
                filepath="data/WKS-01/ecar.json",
                linenumber=1,
                source_type="ecar",
                timestamp=1000.0,
                host="wks-01",
                event_type="eCAR:USER_SESSION:LOGIN",
                user="alice",
            ),
            NormalizedEvent(
                physical_id="pr-proc-root",
                filepath="data/WKS-01/ecar.json",
                linenumber=2,
                source_type="ecar",
                timestamp=1020.0,
                host="wks-01",
                event_type="eCAR:PROCESS:CREATE",
                user="alice",
                pid="5000",
                ppid="900",
                image_path="C:\\Users\\alice\\Downloads\\dropper.exe",
                parent_image="C:\\Windows\\explorer.exe",
            ),
            NormalizedEvent(
                physical_id="pr-proc-child",
                filepath="data/WKS-01/ecar.json",
                linenumber=3,
                source_type="ecar",
                timestamp=1025.0,
                host="wks-01",
                event_type="eCAR:PROCESS:CREATE",
                user="alice",
                pid="5010",
                ppid="5000",
                image_path="C:\\Windows\\System32\\cmd.exe",
                parent_image="C:\\Users\\alice\\Downloads\\dropper.exe",
            ),
            NormalizedEvent(
                physical_id="pr-flow-host",
                filepath="data/WKS-01/ecar.json",
                linenumber=4,
                source_type="ecar",
                timestamp=1030.0,
                host="wks-01",
                event_type="eCAR:FLOW:CONNECT",
                user="alice",
                pid="5010",
                image_path="C:\\Windows\\System32\\cmd.exe",
                src_ip="10.0.0.10",
                src_port="54321",
                dst_ip="198.51.100.7",
                dst_port="443",
            ),
            NormalizedEvent(
                physical_id="pr-zeek-conn",
                filepath="data/SENSOR/conn.json",
                linenumber=1,
                source_type="zeek_conn",
                timestamp=1030.5,
                host="sensor",
                event_type="zeek:conn",
                src_ip="10.0.0.10",
                src_port="54321",
                dst_ip="198.51.100.7",
                dst_port="443",
                uid="CzeekUid1234",
            ),
            NormalizedEvent(
                physical_id="pr-zeek-ssl",
                filepath="data/SENSOR/ssl.json",
                linenumber=1,
                source_type="zeek_ssl",
                timestamp=1031.0,
                host="sensor",
                event_type="zeek:ssl",
                src_ip="10.0.0.10",
                src_port="54321",
                dst_ip="198.51.100.7",
                dst_port="443",
                uid="CzeekUid1234",
            ),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            cache_file = Path(tmp) / "s1.sqlite"
            store, cached = ForensicStore.open_or_build(
                scenario_name="s1",
                events_factory=lambda: iter(events),
                cache_path=cache_file,
            )
            self.assertFalse(cached)
            try:
                tree = store.query_process_tree("wks-01", "5000", anchor_ts=1020.0)
                tree_ids = {e.physical_id for e in tree}
                self.assertEqual(tree_ids, {"pr-proc-root", "pr-proc-child", "pr-flow-host"})

                sibs = store.query_cross_source_siblings(events[3], window_seconds=5.0)
                sib_ids = {e.physical_id for e in sibs}
                self.assertIn("pr-zeek-conn", sib_ids)
                self.assertIn("pr-zeek-ssl", sib_ids)

                overview = store.get_scenario_overview()
                self.assertEqual(overview["total_events"], 6)
                self.assertTrue(
                    any(d["dst_ip"] == "198.51.100.7" for d in overview["rare_external_destinations"])
                )
            finally:
                store.close()

            # Second open hits cache without re-running events_factory
            replayed: list[str] = []
            store2, cached2 = ForensicStore.open_or_build(
                scenario_name="s1",
                events_factory=lambda: (_ for _ in ()).throw(AssertionError("should not rebuild")),
                cache_path=cache_file,
                on_event=lambda evt: replayed.append(evt.physical_id),
            )
            self.assertTrue(cached2)
            self.assertEqual(len(replayed), 6)
            store2.close()

    def test_tool_result_pruner_head_tail_and_dedup(self) -> None:
        events = [
            NormalizedEvent(
                physical_id=f"pr-{i:03d}",
                filepath="data/H1/ecar.json",
                linenumber=i + 1,
                source_type="ecar",
                timestamp=float(1000 + i),
                host="h1",
                event_type="eCAR:PROCESS:CREATE",
                command_line=f"cmd --step {i}",
            )
            for i in range(20)
        ]
        # Duplicate first item
        events.append(events[0])

        pruner = ToolResultPruner(max_rows=6, max_line_chars=120, max_total_chars=4000)
        res = pruner.prune_events(events)
        self.assertTrue(res.truncated)
        self.assertEqual(res.total_items, 20)
        self.assertEqual(res.kept_items, 6)
        self.assertIn("pr-000", res.observed_ids)
        self.assertIn("pr-019", res.observed_ids)
        self.assertIn("intermediate events omitted", res.text)

        tight_pruner = ToolResultPruner(max_rows=10, max_line_chars=120, max_total_chars=650)
        tight_res = tight_pruner.prune_events(events)
        self.assertTrue(tight_res.truncated)
        self.assertIn("pr-000", tight_res.observed_ids)
        self.assertIn("pr-019", tight_res.observed_ids)

    def test_waterfall_fallback_and_budget_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store, _ = ForensicStore.open_or_build(
                scenario_name="s_mw",
                events_factory=lambda: iter([]),
            )
            trace_path = Path(tmp) / "trace.jsonl"
            fake_llm = _FakeLLMClient(
                [
                    None,  # First preferred model fails -> middleware falls back to second
                    {"action": "conclude", "confirmed_physical_ids": [], "ta_physical_ids": {}},
                ]
            )
            budget = BudgetTracker(max_budget_cny=1.0, total_time_limit_seconds=600.0)
            with TraceRecorder(trace_path, scenario_name="s_mw") as trace:
                harness = AgentHarness(
                    llm_client=fake_llm,  # type: ignore[arg-type]
                    tools=ForensicToolRegistry(store),
                    budget=budget,
                    trace=trace,
                    scenario_budget_cny=0.20,
                    scenario_time_limit_seconds=120.0,
                )
                resp = harness.call_llm(
                    LLMCallRequest(
                        role="fast",
                        messages=[{"role": "user", "content": "check"}],
                        preferred_models=["glm-5.3-flash", "deepseek-v4.1-flash"],
                        available_models=["glm-5.3-flash", "deepseek-v4.1-flash"],
                        reasoning_effort="none",
                        step=1,
                    )
                )
                self.assertIsNotNone(resp)
                assert resp is not None
                # First candidate (glm-5.3-flash) coerced "none" -> "low" and failed;
                # second candidate (deepseek-v4.1-flash) still receives original "none"!
                self.assertEqual(fake_llm.calls[0]["model"], "glm-5.3-flash")
                self.assertEqual(fake_llm.calls[0]["reasoning_effort"], "low")
                self.assertEqual(resp.model, "deepseek-v4.1-flash")
                self.assertEqual(resp.reasoning_effort, "none")
                self.assertEqual(len(fake_llm.calls), 2)

                # Per-scenario deadline guard blocks calls cleanly when time slice exhausted
                tight_harness = AgentHarness(
                    llm_client=fake_llm,  # type: ignore[arg-type]
                    tools=ForensicToolRegistry(store),
                    budget=budget,
                    trace=trace,
                    scenario_budget_cny=0.20,
                    scenario_time_limit_seconds=1.0,
                )
                self.assertIsNone(
                    tight_harness.call_llm(
                        LLMCallRequest(
                            role="fast",
                            messages=[{"role": "user", "content": "check"}],
                            preferred_models=["deepseek-v4.1-flash"],
                            available_models=["deepseek-v4.1-flash"],
                            step=2,
                        )
                    )
                )

            store.close()
            trace_lines = trace_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(trace_lines), 2)
            self.assertEqual(json.loads(trace_lines[0])["event"], "llm/call")
            self.assertFalse(json.loads(trace_lines[1])["data"]["ok"])

    def test_config_patch_overlays(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "patch1.json"
            p2 = Path(tmp) / "patch2.json"
            p1.write_text(
                json.dumps(
                    {
                        "harness": {"max_investigation_steps": 6},
                        "llm": {
                            "roles": {
                                "verifier": {
                                    "reasoning_effort": "high",
                                    "models": ["deepseek-v4.1-flash", "hy4"],
                                }
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            p2.write_text(json.dumps({"output": {"max_physical_ids": 55}}), encoding="utf-8")
            cfg = PipelineConfig.load(profile="rule_only", patch_paths=[p1, p2])
            self.assertFalse(cfg.enable_llm)
            self.assertEqual(cfg.harness["max_investigation_steps"], 6)
            self.assertEqual(cfg.output["max_physical_ids"], 55)

            inv_role = cfg.resolve_llm_role("investigator")
            ver_role = cfg.resolve_llm_role("verifier")
            custom_role = cfg.resolve_llm_role("custom_ta_mapper")
            self.assertEqual(inv_role.models, ["deepseek-v4.1-flash", "deepseek-flash", "glm-5.3-flash"])
            self.assertEqual(
                inv_role.routine_models,
                ["glm-5.3-flash", "deepseek-v4.1-flash", "deepseek-flash"],
            )
            self.assertEqual(inv_role.reasoning_effort, "low")
            self.assertEqual(ver_role.models, ["deepseek-v4.1-flash", "hy4"])
            self.assertEqual(ver_role.reasoning_effort, "high")
            self.assertEqual(
                custom_role.models,
                ["deepseek-v4.1-flash", "deepseek-flash", "glm-5.3-flash"],
            )
            self.assertEqual(custom_role.reasoning_effort, "low")

    def test_tiered_investigative_pipeline_with_mock_llm_and_scorer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_root = root / "data_root"
            answer_root = root / "answer_root"
            cache_dir = root / "cache"
            trace_dir = root / "traces"

            s1 = data_root / "s_tier"
            host_dir = s1 / "data" / "WKS-01.example.local"
            host_dir.mkdir(parents=True)

            (host_dir / "ecar.json").write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "timestamp_ms": 1703862000000,
                                "hostname": "WKS-01",
                                "object": "USER_SESSION",
                                "action": "LOGIN",
                                "pid": 100,
                                "principal": "alice",
                                "properties": {},
                            }
                        ),
                        json.dumps(
                            {
                                "timestamp_ms": 1703862020000,
                                "hostname": "WKS-01",
                                "object": "PROCESS",
                                "action": "CREATE",
                                "pid": 7777,
                                "ppid": 500,
                                "principal": "alice",
                                "properties": {
                                    "image_path": "C:\\Users\\alice\\Downloads\\invoice\\invoice.exe",
                                    "parent_image_path": "C:\\Windows\\explorer.exe",
                                    "command_line": "C:\\Users\\alice\\Downloads\\invoice\\invoice.exe",
                                },
                            }
                        ),
                        json.dumps(
                            {
                                "timestamp_ms": 1703862030000,
                                "hostname": "WKS-01",
                                "object": "PROCESS",
                                "action": "CREATE",
                                "pid": 7788,
                                "ppid": 7777,
                                "principal": "alice",
                                "properties": {
                                    "image_path": "C:\\Windows\\System32\\cmd.exe",
                                    "parent_image_path": "C:\\Users\\alice\\Downloads\\invoice\\invoice.exe",
                                    "command_line": "cmd.exe /c whoami",
                                },
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (s1 / "Label_Index.json").write_text(
                json.dumps(
                    {
                        "pr-login": {"filepath": "data/WKS-01.example.local/ecar.json", "linenumber": 1},
                        "pr-dropper": {"filepath": "data/WKS-01.example.local/ecar.json", "linenumber": 2},
                        "pr-cmd": {"filepath": "data/WKS-01.example.local/ecar.json", "linenumber": 3},
                    }
                ),
                encoding="utf-8",
            )
            gold_path = s1 / "Label.json"
            gold_path.write_text(
                json.dumps(
                    {
                        "ta_physical_ids": {"TA0002": ["pr-dropper", "pr-cmd"]},
                        "physical_id_set": ["pr-login", "pr-dropper", "pr-cmd"],
                        "storyline_attack_steps": {
                            "S1": ["pr-login"],
                            "S2": ["pr-dropper"],
                            "S3": ["pr-cmd"],
                        },
                    }
                ),
                encoding="utf-8",
            )

            fake_client = _FakeLLMClient(
                [
                    {
                        "action": "tool_call",
                        "rationale": "expand dropper tree",
                        "calls": [{"name": "query_process_tree", "args": {"host": "wks-01", "pid": "7777"}}],
                    },
                    {
                        "action": "conclude",
                        "storyline_summary": "alice logged in, ran invoice.exe from Downloads, spawned cmd.exe",
                        "confirmed_physical_ids": ["pr-login", "pr-dropper", "pr-cmd"],
                        "ta_physical_ids": {"TA0002": ["pr-dropper", "pr-cmd"]},
                    },
                    {
                        "keep_blocks": ["B1", "B2", "B3"],
                        "storyline_summary": "Verified multi-step Downloads execution chain.",
                    },
                    {
                        "ta_physical_ids": {"TA0002": ["E2", "E3"]},
                    },
                ]
            )

            cfg = PipelineConfig.load(profile="default")
            cfg.llm["roles"]["verifier"]["reasoning_effort"] = "high"
            cfg.llm["roles"]["verifier"]["max_tokens"] = 8192
            env = RuntimeEnv(
                answer_path=str(answer_root),
                data_path=str(data_root),
                openai_base_url="http://localhost:9999/v1",
                openai_api_key="dummy-key",
                openai_models=["hy4-flash", "deepseek-v4.1-flash"],
            )

            with unittest.mock.patch(
                "submission_agent.runner.OpenAICompatClient", return_value=fake_client
            ):
                code, meta = run_scenarios(
                    data_root=data_root,
                    answer_root=answer_root,
                    config=cfg,
                    runtime_env=env,
                    cache_dir=cache_dir,
                    trace_dir=trace_dir,
                )

            self.assertEqual(code, 0)
            self.assertEqual(meta["s_tier"]["llm_steps"], 2)
            self.assertTrue(meta["s_tier"]["verifier_used"])
            self.assertTrue(meta["s_tier"]["ta_mapper_used"])
            self.assertEqual(fake_client.calls[0]["model"], "deepseek-v4.1-flash")
            self.assertEqual(fake_client.calls[0]["reasoning_effort"], "low")
            self.assertEqual(fake_client.calls[2]["model"], "deepseek-v4.1-flash")
            self.assertEqual(fake_client.calls[2]["reasoning_effort"], "high")
            self.assertEqual(fake_client.calls[3]["model"], "deepseek-v4.1-flash")
            self.assertEqual(fake_client.calls[3]["reasoning_effort"], "low")

            # Strict ANSWER_PATH purity check
            self.assertEqual(sorted(p.name for p in answer_root.iterdir()), ["done.txt", "s_tier"])
            self.assertTrue((trace_dir / "s_tier" / "trace.jsonl").is_file())
            self.assertTrue((cache_dir / "s_tier.sqlite").is_file())

            report = evaluate_files(gold_path, answer_root / "s_tier" / "predict.json")
            self.assertEqual(report["status"], "ok")
            self.assertAlmostEqual(report["score"], 100.0, places=4)

    def test_file_causal_edge_and_noise_suppression(self) -> None:
        events = [
            # Routine repeated admin command on dc-01 (6 distinct PIDs -> must be suppressed)
            *[
                NormalizedEvent(
                    physical_id=f"pr-admin-{i}",
                    filepath="data/DC-01/ecar.json",
                    linenumber=i + 1,
                    source_type="ecar",
                    timestamp=float(1000 + i * 60),
                    host="dc-01",
                    event_type="eCAR:PROCESS:CREATE",
                    pid=str(2000 + i),
                    image_path="C:\\Windows\\System32\\powershell.exe",
                    command_line=f"powershell.exe Invoke-Command -ComputerName 'SRV-{i}'",
                )
                for i in range(6)
            ],
            # Benign CDN flow with DNS answer -> must NOT fire direct-IP C2
            NormalizedEvent(
                physical_id="pr-dns-cdn",
                filepath="data/SENSOR/dns.json",
                linenumber=1,
                source_type="zeek_dns",
                timestamp=2000.0,
                host="sensor",
                event_type="zeek:dns",
                domain="cdn.example.net",
                extra={"answers": ["198.51.100.10"]},
            ),
            NormalizedEvent(
                physical_id="pr-flow-cdn",
                filepath="data/APP-01/ecar.json",
                linenumber=1,
                source_type="ecar",
                timestamp=2001.0,
                host="app-01",
                event_type="eCAR:FLOW:CONNECT",
                pid="3001",
                image_path="/usr/bin/java",
                dst_ip="198.51.100.10",
                dst_port="443",
            ),
            # Direct-IP C2 flow without DNS/SNI + self-signed IP cert
            NormalizedEvent(
                physical_id="pr-flow-c2",
                filepath="data/APP-01/ecar.json",
                linenumber=2,
                source_type="ecar",
                timestamp=2010.0,
                host="app-01",
                event_type="eCAR:FLOW:CONNECT",
                pid="3002",
                image_path="/usr/bin/java",
                dst_ip="203.0.113.55",
                dst_port="443",
            ),
            NormalizedEvent(
                physical_id="pr-ssl-c2",
                filepath="data/SENSOR/ssl.json",
                linenumber=1,
                source_type="zeek_ssl",
                timestamp=2010.2,
                host="sensor",
                event_type="zeek:ssl",
                dst_ip="203.0.113.55",
                dst_port="443",
                uid="CuidC2",
                extra={"cert_chain_fuids": ["FcertC2"]},
            ),
            NormalizedEvent(
                physical_id="pr-x509-c2",
                filepath="data/SENSOR/x509.json",
                linenumber=1,
                source_type="zeek_x509",
                timestamp=2010.3,
                host="sensor",
                event_type="zeek:x509",
                uid="FcertC2",
                target_path="CN=203.0.113.55",
                extra={
                    "certificate.subject": "CN=203.0.113.55",
                    "certificate.issuer": "CN=203.0.113.55",
                },
            ),
            # File drop -> unrelated service PID loads dropped DLL 5 minutes later
            NormalizedEvent(
                physical_id="pr-drop",
                filepath="data/WEB-01/ecar.json",
                linenumber=1,
                source_type="ecar",
                timestamp=3000.0,
                host="web-01",
                event_type="eCAR:FILE:CREATE",
                pid="4001",
                image_path="C:\\Windows\\System32\\cmd.exe",
                target_path="C:\\Windows\\CustomSvc\\hijack.dll",
                command_line='cmd.exe /c copy /y "C:\\Temp\\bad.dll" "C:\\Windows\\CustomSvc\\hijack.dll"',
            ),
            NormalizedEvent(
                physical_id="pr-svc-load",
                filepath="data/WEB-01/sysmon.xml",
                linenumber=1,
                source_type="sysmon",
                timestamp=3300.0,
                host="web-01",
                event_type="Sysmon:7",
                pid="4999",
                image_path="C:\\Windows\\CustomSvc\\svc.exe",
                target_path="C:\\Windows\\CustomSvc\\hijack.dll",
            ),
            NormalizedEvent(
                physical_id="pr-stage-pri-create",
                filepath="data/WEB-01/ecar.json",
                linenumber=3,
                source_type="ecar",
                timestamp=3100.0,
                host="web-01",
                event_type="eCAR:FILE:CREATE",
                pid="4002",
                image_path="C:\\Windows\\System32\\cmd.exe",
                target_path="C:\\Windows\\SystemResources\\staged.dat",
            ),
            NormalizedEvent(
                physical_id="pr-svc-read-staged",
                filepath="data/WEB-01/ecar.json",
                linenumber=4,
                source_type="ecar",
                timestamp=3320.0,
                host="web-01",
                event_type="eCAR:FILE:READ",
                pid="4999",
                image_path="C:\\Windows\\CustomSvc\\svc.exe",
                target_path="C:\\Windows\\SystemResources\\staged.dat",
            ),
            NormalizedEvent(
                physical_id="pr-readonly-winrm",
                filepath="data/DC-01/ecar.json",
                linenumber=99,
                source_type="ecar",
                timestamp=3500.0,
                host="dc-01",
                event_type="eCAR:PROCESS:CREATE",
                pid="8899",
                image_path="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                command_line="powershell.exe -Command \"Invoke-Command -ComputerName 'DC-01' -ScriptBlock { Get-Service }\"",
            ),
            NormalizedEvent(
                physical_id="pr-svc-term",
                filepath="data/WEB-01/ecar.json",
                linenumber=2,
                source_type="ecar",
                timestamp=3400.0,
                host="web-01",
                event_type="eCAR:PROCESS:TERMINATE",
                pid="4999",
                image_path="C:\\Windows\\CustomSvc\\svc.exe",
            ),
        ]

        det_ctx = DetectionContext(scenario_name="s_gen")
        rule_det = RuleBasedDetector()
        anom_det = RarityAnomalyDetector()
        rule_det.reset()
        anom_det.reset()

        store, _ = ForensicStore.open_or_build(
            scenario_name="s_gen",
            events_factory=lambda: iter(events),
            on_event=lambda e: (rule_det.process_event(e, det_ctx), anom_det.process_event(e, det_ctx)),
        )
        try:
            hits = rule_det.finalize(det_ctx) + anom_det.finalize(det_ctx)
            hit_ids = {h.physical_id for h in hits}
            self.assertNotIn("pr-admin-0", hit_ids)
            self.assertNotIn("pr-readonly-winrm", hit_ids)
            self.assertNotIn("pr-flow-cdn", hit_ids)
            self.assertIn("pr-flow-c2", hit_ids)
            self.assertIn("pr-x509-c2", hit_ids)
            self.assertIn("pr-drop", hit_ids)

            chains = ProvenanceCorrelator().correlate(hits, store, {"expand_file_consumers": True})
            web_chain = next(c for c in chains if c.host == "web-01")
            self.assertIn("pr-svc-load", web_chain.member_ids)
            self.assertIn("pr-svc-read-staged", web_chain.member_ids)
            self.assertIn("pr-stage-pri-create", web_chain.member_ids)
            self.assertIn("pr-svc-term", web_chain.member_ids)

            app_chain = next(c for c in chains if c.host == "app-01")
            self.assertIn("pr-ssl-c2", app_chain.member_ids)
            self.assertIn("pr-x509-c2", app_chain.member_ids)
        finally:
            store.close()

    def test_tool_iso_timestamps_network_fallback_and_readonly_sql(self) -> None:
        events = [
            NormalizedEvent(
                physical_id="pr-flow-1",
                filepath="data/H1/ecar.json",
                linenumber=1,
                source_type="ecar",
                timestamp=1704108619.0,
                host="h1",
                event_type="eCAR:FLOW:CONNECT",
                pid="4200",
                dst_ip="203.0.113.9",
                dst_port="443",
            ),
            NormalizedEvent(
                physical_id="pr-zeek-ssl-1",
                filepath="data/SENSOR/ssl.json",
                linenumber=1,
                source_type="zeek_ssl",
                timestamp=1704108619.2,
                host="sensor",
                event_type="zeek:ssl",
                dst_ip="203.0.113.9",
                dst_port="443",
                uid="CflowUid1",
                extra={"cert_chain_fuids": ["FcertUid1"]},
            ),
            NormalizedEvent(
                physical_id="pr-zeek-x509-1",
                filepath="data/SENSOR/x509.json",
                linenumber=1,
                source_type="zeek_x509",
                timestamp=1704108619.3,
                host="sensor",
                event_type="zeek:x509",
                uid="FcertUid1",
                target_path="CN=203.0.113.9",
            ),
        ]
        store, _ = ForensicStore.open_or_build(
            scenario_name="s_tools",
            events_factory=lambda: iter(events),
        )
        try:
            tools = ForensicToolRegistry(store)

            iso_res = tools.execute(
                "query_network_flow",
                {"ip": "203.0.113.9", "center_ts": "2024-01-01T11:30:19Z", "window_seconds": 60},
            )
            self.assertEqual(
                set(iso_res.observed_ids),
                {"pr-flow-1", "pr-zeek-ssl-1", "pr-zeek-x509-1"},
            )

            fallback_res = tools.execute(
                "query_network_flow",
                {"ip": "203.0.113.9", "center_ts": "2024-01-01T15:00:00Z", "window_seconds": 60},
            )
            self.assertEqual(
                set(fallback_res.observed_ids),
                {"pr-flow-1", "pr-zeek-ssl-1", "pr-zeek-x509-1"},
            )

            timeline_res = tools.execute(
                "query_host_timeline",
                {"host": "h1", "center_ts": "2024-01-01T11:30:20Z", "window_seconds": 30},
            )
            self.assertEqual(timeline_res.observed_ids, ["pr-flow-1"])

            sql_ok = tools.execute(
                "run_sql",
                {"query": "SELECT physical_id, host, dst_ip FROM events WHERE dst_ip = '203.0.113.9'"},
            )
            self.assertEqual(set(sql_ok.observed_ids), {"pr-flow-1", "pr-zeek-ssl-1"})
            self.assertIn("203.0.113.9", sql_ok.text)

            for bad_query in (
                "DELETE FROM events",
                "DROP TABLE events",
                "PRAGMA table_info(events)",
                "SELECT 1; DELETE FROM events",
                "SELECT physical_id FROM events -- comment",
            ):
                bad_res = tools.execute("run_sql", {"query": bad_query})
                self.assertIn("[error]", bad_res.text)
                self.assertEqual(bad_res.observed_ids, [])
        finally:
            store.close()

    def test_compressed_verifier_dossier_groups_mirrors_and_zeek_flows(self) -> None:
        events = [
            NormalizedEvent(
                physical_id="pr-ecar-create",
                filepath="data/W1/ecar.json",
                linenumber=1,
                source_type="ecar",
                timestamp=1000.0,
                host="w1",
                event_type="eCAR:PROCESS:CREATE",
                user="alice",
                pid="9001",
                ppid="500",
                image_path="C:\\Windows\\System32\\cmd.exe",
                command_line="cmd.exe /c whoami",
            ),
            NormalizedEvent(
                physical_id="pr-sysmon-create",
                filepath="data/W1/sysmon.xml",
                linenumber=1,
                source_type="sysmon",
                timestamp=1000.5,
                host="w1",
                event_type="Sysmon:1",
                user="alice",
                pid="9001",
                ppid="500",
                image_path="C:\\Windows\\System32\\cmd.exe",
                command_line="cmd.exe /c whoami",
            ),
            NormalizedEvent(
                physical_id="pr-ecar-term",
                filepath="data/W1/ecar.json",
                linenumber=2,
                source_type="ecar",
                timestamp=1005.0,
                host="w1",
                event_type="eCAR:PROCESS:TERMINATE",
                pid="9001",
                image_path="C:\\Windows\\System32\\cmd.exe",
            ),
            NormalizedEvent(
                physical_id="pr-z-conn",
                filepath="data/S1/conn.json",
                linenumber=1,
                source_type="zeek_conn",
                timestamp=1010.0,
                host="s1",
                event_type="zeek:conn",
                src_ip="10.0.0.5",
                src_port="51234",
                dst_ip="198.51.100.77",
                dst_port="443",
                uid="Cuid99",
            ),
            NormalizedEvent(
                physical_id="pr-z-ssl",
                filepath="data/S1/ssl.json",
                linenumber=1,
                source_type="zeek_ssl",
                timestamp=1010.1,
                host="s1",
                event_type="zeek:ssl",
                dst_ip="198.51.100.77",
                dst_port="443",
                uid="Cuid99",
                extra={"cert_chain_fuids": ["Fuid99"]},
            ),
            NormalizedEvent(
                physical_id="pr-z-x509",
                filepath="data/S1/x509.json",
                linenumber=1,
                source_type="zeek_x509",
                timestamp=1010.2,
                host="s1",
                event_type="zeek:x509",
                uid="Fuid99",
                target_path="CN=198.51.100.77",
            ),
        ]
        msgs, block_id_map = build_strong_verifier_messages(
            scenario_name="s_comp",
            dossier_events=events,
            draft_ids=["pr-ecar-create", "pr-z-conn", "pr-z-ssl", "pr-z-x509"],
            draft_tactics={"TA0002": ["pr-ecar-create"]},
            storyline_summary="test chain",
            max_events=20,
        )
        user_text = msgs[1]["content"]
        self.assertIn("### host=w1 | pid=9001", user_text)
        self.assertIn("B1 [PARTIAL]", user_text)
        self.assertIn("B2 [CTX]", user_text)
        self.assertIn("### network/zeek", user_text)
        self.assertIn("B3 [DRAFT]", user_text)
        self.assertNotIn("pr-ecar-create", user_text)
        self.assertEqual(block_id_map["B1"], ["pr-ecar-create", "pr-sysmon-create"])
        self.assertEqual(block_id_map["B2"], ["pr-ecar-term"])
        self.assertEqual(block_id_map["B3"], ["pr-z-conn", "pr-z-ssl", "pr-z-x509"])

    def test_verifier_truncation_retry_mirror_completion_and_ta_mapper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_root = root / "data_root"
            answer_root = root / "answer_root"
            s1 = data_root / "s_retry"
            host_dir = s1 / "data" / "WKS-02.example.local"
            host_dir.mkdir(parents=True)

            (host_dir / "ecar.json").write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "timestamp_ms": 1703862020000,
                                "hostname": "WKS-02",
                                "object": "PROCESS",
                                "action": "CREATE",
                                "pid": 8801,
                                "ppid": 500,
                                "principal": "bob",
                                "properties": {
                                    "image_path": "C:\\Users\\bob\\Downloads\\payload.exe",
                                    "parent_image_path": "C:\\Windows\\explorer.exe",
                                    "command_line": "C:\\Users\\bob\\Downloads\\payload.exe",
                                },
                            }
                        ),
                        json.dumps(
                            {
                                "timestamp_ms": 1703862025000,
                                "hostname": "WKS-02",
                                "object": "FLOW",
                                "action": "CONNECT",
                                "pid": 8801,
                                "principal": "bob",
                                "properties": {
                                    "image_path": "C:\\Users\\bob\\Downloads\\payload.exe",
                                    "src_ip": "10.0.0.22",
                                    "src_port": 55555,
                                    "dst_ip": "198.51.100.88",
                                    "dst_port": 443,
                                },
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (host_dir / "sysmon.xml").write_text(
                '<Event><System><EventID>1</EventID><TimeCreated SystemTime="2023-12-29T15:00:20.500Z"/>'
                "<Computer>WKS-02</Computer></System><EventData>"
                '<Data Name="ProcessId">8801</Data><Data Name="ParentProcessId">500</Data>'
                '<Data Name="User">bob</Data>'
                '<Data Name="Image">C:\\Users\\bob\\Downloads\\payload.exe</Data>'
                '<Data Name="CommandLine">C:\\Users\\bob\\Downloads\\payload.exe</Data>'
                "</EventData></Event>\n",
                encoding="utf-8",
            )
            sensor_dir = s1 / "data" / "SENSOR"
            sensor_dir.mkdir(parents=True)
            (sensor_dir / "ssl.json").write_text(
                json.dumps(
                    {
                        "ts": 1703862025.3,
                        "uid": "CuidRetry1",
                        "id.orig_h": "10.0.0.22",
                        "id.orig_p": 55555,
                        "id.resp_h": "198.51.100.88",
                        "id.resp_p": 443,
                        "cert_chain_fuids": ["FcertRetry1"],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            (sensor_dir / "x509.json").write_text(
                json.dumps(
                    {
                        "ts": 1703862025.4,
                        "id": "FcertRetry1",
                        "certificate.subject": "CN=198.51.100.88",
                        "certificate.issuer": "CN=198.51.100.88",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            (s1 / "Label_Index.json").write_text(
                json.dumps(
                    {
                        "pr-ecar-1": {"filepath": "data/WKS-02.example.local/ecar.json", "linenumber": 1},
                        "pr-flow-1": {"filepath": "data/WKS-02.example.local/ecar.json", "linenumber": 2},
                        "pr-sysmon-1": {"filepath": "data/WKS-02.example.local/sysmon.xml", "linenumber": 1},
                        "pr-ssl-1": {"filepath": "data/SENSOR/ssl.json", "linenumber": 1},
                        "pr-x509-1": {"filepath": "data/SENSOR/x509.json", "linenumber": 1},
                    }
                ),
                encoding="utf-8",
            )

            fake_client = _FakeLLMClient(
                [
                    {
                        "action": "conclude",
                        "storyline_summary": "payload executed and connected to C2 IP",
                        "confirmed_physical_ids": ["pr-ecar-1", "pr-flow-1"],
                        "ta_physical_ids": {"TA0002": ["pr-ecar-1"]},
                    },
                    "<think>long reasoning truncated before closing json",
                    {
                        "keep_blocks": ["B1", "B2"],
                        "storyline_summary": "payload executed from Downloads and contacted raw-IP C2",
                    },
                    {
                        "ta_physical_ids": {
                            "TA0002": ["E1", "E99"],
                            "TA0011": ["E3", "E4", "E5"],
                        }
                    },
                ]
            )

            cfg = PipelineConfig.load(profile="default")
            cfg.llm["roles"]["verifier"]["reasoning_effort"] = "high"
            cfg.llm["roles"]["verifier"]["max_tokens"] = 8192
            env = RuntimeEnv(
                answer_path=str(answer_root),
                data_path=str(data_root),
                openai_base_url="http://localhost:9999/v1",
                openai_api_key="dummy-key",
                openai_models=["deepseek-v4.1-flash"],
            )

            with unittest.mock.patch(
                "submission_agent.runner.OpenAICompatClient", return_value=fake_client
            ):
                code, meta = run_scenarios(
                    data_root=data_root,
                    answer_root=answer_root,
                    config=cfg,
                    runtime_env=env,
                )

            self.assertEqual(code, 0)
            self.assertTrue(meta["s_retry"]["verifier_used"])
            self.assertTrue(meta["s_retry"]["ta_mapper_used"])
            self.assertEqual(fake_client.calls[1]["reasoning_effort"], "high")
            self.assertEqual(fake_client.calls[1]["max_tokens"], 8192)
            self.assertEqual(fake_client.calls[2]["reasoning_effort"], "low")
            self.assertEqual(fake_client.calls[2]["max_tokens"], 6144)
            self.assertEqual(fake_client.calls[3]["reasoning_effort"], "low")
            self.assertEqual(fake_client.calls[3]["max_tokens"], 4096)

            pred = json.loads((answer_root / "s_retry" / "predict.json").read_text(encoding="utf-8"))
            self.assertEqual(
                set(pred["physical_id_set"]),
                {"pr-ecar-1", "pr-sysmon-1", "pr-flow-1", "pr-ssl-1", "pr-x509-1"},
            )
            self.assertEqual(pred["ta_physical_ids"]["TA0002"], ["pr-ecar-1"])
            self.assertEqual(
                pred["ta_physical_ids"]["TA0011"],
                ["pr-flow-1", "pr-ssl-1", "pr-x509-1"],
            )


if __name__ == "__main__":
    unittest.main()
