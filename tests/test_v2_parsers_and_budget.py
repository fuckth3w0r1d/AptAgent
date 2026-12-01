from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from submission_agent.correlator import ProvenanceCorrelator
from submission_agent.detectors import DetectionContext, DetectorRegistry
from submission_agent.harness import (
    AgentHarness,
    ForensicToolRegistry,
    LLMCallRequest,
    TraceRecorder,
)
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.client import LLMResponse
from submission_agent.parsers import ParserRegistry
from submission_agent.schema import CandidateHit, IndexedRef, NormalizedEvent
from submission_agent.store import ForensicStore


class _StubLLM:
    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []
        self.unavailable_models: set[str] = set()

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
    ) -> LLMResponse:
        self.calls.append({"model": model, "reasoning_effort": reasoning_effort})
        return LLMResponse(
            content='{"keep_blocks":[]}',
            model=model,
            reasoning_effort=reasoning_effort,
            prompt_tokens=100,
            completion_tokens=20,
            cost_cny=0.001,
            raw_json={"keep_blocks": []},
        )


class TestV2ParsersAndBudget(unittest.TestCase):
    def test_single_quoted_windows_evtx_and_ps4104_sigma(self) -> None:
        xml_ps = (
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            "<System><EventID>4104</EventID>"
            "<TimeCreated SystemTime='2024-11-26T16:12:56.3305577Z'/>"
            "<Execution ProcessID='3388' ThreadID='7376'/>"
            "<Channel>Microsoft-Windows-PowerShell/Operational</Channel>"
            "<Computer>WKS-PS-01</Computer></System>"
            "<EventData><Data Name='ScriptBlockText'>"
            "$addr = [System.Runtime.InteropServices.Marshal]::AllocHGlobal(64); "
            "[System.Runtime.InteropServices.Marshal]::Copy($buf, 0, $addr, 64)"
            "</Data></EventData></Event>"
        )
        parser = ParserRegistry.resolve("data/windows/Microsoft-Windows-PowerShell_Operational.xml")
        evt = parser(
            IndexedRef("pr-ps4104", "data/windows/Microsoft-Windows-PowerShell_Operational.xml", 1),
            {"raw_text": xml_ps},
        )
        self.assertEqual(evt.event_type, "WinPS:4104")
        self.assertIsNotNone(evt.timestamp)
        self.assertEqual(evt.pid, "3388")
        self.assertIn("AllocHGlobal", evt.command_line)

        store, _ = ForensicStore.open_or_build(
            scenario_name="s_ps4104",
            events_factory=lambda: iter([evt]),
        )
        try:
            det = DetectorRegistry.create("sigma", {})
            hits = det.evaluate_store(store, DetectionContext(scenario_name="s_ps4104"))
            self.assertTrue(any(h.physical_id == "pr-ps4104" for h in hits))
        finally:
            store.close()

    def test_auditd_hex_execve_parsing_and_uid_correlation(self) -> None:
        raw_syscall = (
            'type=SYSCALL msg=audit(1758696379.212:13496): arch=c000003e syscall=59 '
            'success=yes exit=0 ppid=1715 pid=2980 auid=1000 uid=0 comm="python3" exe="/usr/bin/python3"'
        )
        raw_execve = (
            'type=EXECVE msg=audit(1758696379.212:13496): argc=3 a0="python3" a1="-c" '
            "a2=696D706F7274207074793B7074792E737061776E28222F62696E2F626173682229"
        )
        parser = ParserRegistry.resolve("data/videoserver/audit.log")
        e1 = parser(IndexedRef("pr-aud-1", "data/videoserver/audit.log", 1), {"raw_text": raw_syscall})
        e2 = parser(IndexedRef("pr-aud-2", "data/videoserver/audit.log", 2), {"raw_text": raw_execve})
        self.assertEqual(e1.source_type, "auditd")
        self.assertEqual(e1.uid, "audit:13496")
        self.assertEqual(e2.uid, "audit:13496")
        self.assertIn('pty.spawn("/bin/bash")', e2.command_line)

        store, _ = ForensicStore.open_or_build(
            scenario_name="s_auditd",
            events_factory=lambda: iter([e1, e2]),
        )
        try:
            rule_det = DetectorRegistry.create("rules", {})
            det_ctx = DetectionContext(scenario_name="s_auditd")
            hits = []
            for e in (e1, e2):
                hits.extend(rule_det.process_event(e, det_ctx))
            hits.extend(rule_det.finalize(det_ctx))
            self.assertTrue(any(h.physical_id == "pr-aud-2" for h in hits))
            chains = ProvenanceCorrelator().correlate(hits, store, {})
            self.assertEqual(len(chains), 1)
            self.assertIn("pr-aud-1", chains[0].member_ids)
            self.assertIn("pr-aud-2", chains[0].member_ids)
        finally:
            store.close()

    def test_unknown_zeek_stream_auto_dispatch_and_victim_reverse_bridge(self) -> None:
        zeek_custom_parser = ParserRegistry.resolve("data/SENSOR-01/custom_zeek.json")
        z_evt = zeek_custom_parser(
            IndexedRef("pr-z-1", "data/SENSOR-01/custom_zeek.json", 1),
            {
                "ts": 1704106000.0,
                "uid": "Ctest1",
                "id.orig_h": "10.10.1.5",
                "id.orig_p": 54321,
                "id.resp_h": "198.51.100.9",
                "id.resp_p": 443,
                "service": "ssl",
            },
        )
        self.assertEqual(z_evt.source_type, "zeek_custom_zeek")
        self.assertEqual(z_evt.src_ip, "10.10.1.5")
        self.assertEqual(z_evt.dst_ip, "198.51.100.9")

        events = [
            NormalizedEvent(
                physical_id="pr-dhcp",
                filepath="data/SENSOR-01/dhcp.json",
                linenumber=1,
                source_type="zeek_dhcp",
                timestamp=1704105000.0,
                host="sensor-01",
                event_type="zeek:dhcp",
                src_ip="10.10.1.5",
                extra={"host_name": "APP-01"},
            ),
            z_evt,
            NormalizedEvent(
                physical_id="pr-host-flow",
                filepath="data/APP-01/ecar.json",
                linenumber=1,
                source_type="ecar",
                timestamp=1704106001.0,
                host="app-01",
                event_type="eCAR:FLOW:CONNECT",
                pid="4444",
                image_path="/tmp/implant",
                src_ip="10.10.1.5",
                dst_ip="198.51.100.9",
                dst_port="443",
            ),
            NormalizedEvent(
                physical_id="pr-host-proc",
                filepath="data/APP-01/ecar.json",
                linenumber=2,
                source_type="ecar",
                timestamp=1704105995.0,
                host="app-01",
                event_type="eCAR:PROCESS:CREATE",
                pid="4444",
                ppid="100",
                image_path="/tmp/implant",
                command_line="/tmp/implant --beacon",
            ),
        ]
        store, _ = ForensicStore.open_or_build(
            scenario_name="s_zbridge",
            events_factory=lambda: iter(events),
        )
        try:
            hits = [
                CandidateHit(
                    physical_id="pr-z-1",
                    detector="anomaly",
                    rule_id="TEST_ZEEK_C2",
                    score=0.90,
                    tactics=("TA0011",),
                    reason="Zeek C2 hit",
                )
            ]
            chains = ProvenanceCorrelator().correlate(hits, store, {"expand_cross_host": True})
            self.assertEqual(len(chains), 1)
            self.assertIn("app-01", chains[0].hosts)
            self.assertIn("pr-host-flow", chains[0].member_ids)
            self.assertIn("pr-host-proc", chains[0].member_ids)
        finally:
            store.close()

    def test_no_silent_downgrade_to_unlisted_weak_model_on_tight_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store, _ = ForensicStore.open_or_build(
                scenario_name="s_budget_guard",
                events_factory=lambda: iter([]),
            )
            stub: Any = _StubLLM()
            budget = BudgetTracker(max_budget_cny=3.0, total_time_limit_seconds=600.0)
            with TraceRecorder(Path(tmp) / "t.jsonl", scenario_name="s_budget_guard") as trace:
                harness = AgentHarness(
                    llm_client=stub,
                    tools=ForensicToolRegistry(store),
                    budget=budget,
                    trace=trace,
                    scenario_budget_cny=0.020,
                    scenario_time_limit_seconds=120.0,
                )
                resp = harness.call_llm(
                    LLMCallRequest(
                        role="verifier",
                        messages=[{"role": "user", "content": "x" * 6000}],
                        preferred_models=["deepseek-v4.1-flash"],
                        available_models=["hy4-flash", "glm-5.3-flash", "deepseek-v4.1-flash"],
                        reasoning_effort="high",
                        max_tokens=8192,
                        step=1,
                    )
                )
                self.assertIsNotNone(resp)
                assert resp is not None
                self.assertEqual(resp.model, "deepseek-v4.1-flash")
                self.assertEqual(resp.reasoning_effort, "low")
                self.assertEqual(len(stub.calls), 1)
            store.close()


if __name__ == "__main__":
    unittest.main()
