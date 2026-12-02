from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.client import LLMResponse
from submission_agent.pipeline.ta_calibrator import calibrate_llm_tactics, select_diverse_evidence
from submission_agent.runner import run_scenarios
from submission_agent.schema import CandidateHit, NormalizedEvent


class TestTAAndAdjudicator(unittest.TestCase):
    def test_select_diverse_evidence_spreads_across_steps_and_sources(self) -> None:
        events = {
            "pr-1": NormalizedEvent("pr-1", "f", 1, "ecar", timestamp=100.0, host="h1", pid="10", event_type="eCAR:PROCESS:CREATE"),
            "pr-2": NormalizedEvent("pr-2", "f", 2, "ecar", timestamp=101.0, host="h1", pid="10", event_type="eCAR:FILE:CREATE"),
            "pr-3": NormalizedEvent("pr-3", "f", 3, "sysmon", timestamp=100.5, host="h1", pid="10", event_type="Sysmon:1"),
            "pr-4": NormalizedEvent("pr-4", "f", 4, "win_security", timestamp=160.0, host="h1", pid="20", event_type="WinSec:4688"),
        }
        picked = select_diverse_evidence(["pr-1", "pr-2", "pr-3", "pr-4"], events_by_id=events, limit=3)
        self.assertEqual(picked[0], "pr-1")
        self.assertIn("pr-4", picked)
        self.assertIn("pr-3", picked)

    def test_calibrate_llm_tactics_prunes_low_confidence_non_core_ta(self) -> None:
        events = {
            "pr-1": NormalizedEvent("pr-1", "f", 1, "ecar", timestamp=100.0, host="h1", pid="10", event_type="eCAR:PROCESS:CREATE"),
            "pr-2": NormalizedEvent("pr-2", "f", 2, "sysmon", timestamp=101.0, host="h1", pid="10", event_type="Sysmon:7"),
        }
        raw_tactics = [
            {"ta": "TA0002", "confidence": 0.92, "evidence_aliases": ["E1"]},
            {"ta": "TA0005", "confidence": 0.65, "evidence_aliases": ["E2"]},
            {"ta": "TA0001", "confidence": 0.55, "evidence_aliases": ["E1"]},
            {"ta": "TA0003", "confidence": 0.68, "evidence_aliases": ["E2"]},
        ]
        res = calibrate_llm_tactics(
            raw_tactics,
            alias_to_pid={"E1": "pr-1", "E2": "pr-2"},
            confirmed_ids=["pr-1", "pr-2"],
            events_by_id=events,
            rule_hits_by_id={"pr-1": [CandidateHit("pr-1", "u", "R1", 0.9, ("TA0002",))]},
        )
        self.assertIn("TA0002", res)
        self.assertIn("TA0005", res)
        self.assertNotIn("TA0001", res)
        self.assertNotIn("TA0003", res)

    def test_two_pass_llm_adjudication_and_error_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_root = root / "data_root"
            ans_root = root / "ans_root"
            s1 = data_root / "scen_a"
            hdir = s1 / "data" / "WKS-01.example.local"
            hdir.mkdir(parents=True)
            (hdir / "ecar.json").write_text(
                json.dumps(
                    {
                        "timestamp_ms": 1704100000000,
                        "hostname": "WKS-01",
                        "object": "PROCESS",
                        "action": "CREATE",
                        "objectID": "oid-1",
                        "pid": 555,
                        "principal": "alice",
                        "properties": {
                            "image_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                            "command_line": "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=",
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            (s1 / "Label_Index.json").write_text(
                json.dumps({"pr-1": {"filepath": "data/WKS-01.example.local/ecar.json", "linenumber": 1}}),
                encoding="utf-8",
            )

            adj_json = {
                "verdict": "attack",
                "confirmed_clusters": ["C001"],
                "exclude_event_aliases": [],
                "include_borderline_aliases": [],
                "tactics": [
                    {"ta": "TA0002", "confidence": 0.95, "evidence_aliases": ["E1"]},
                    {"ta": "TA0005", "confidence": 0.85, "evidence_aliases": ["E1"]},
                ],
            }
            responses = [
                LLMResponse(json.dumps(adj_json), "deepseek-v4.1-flash", "low", 400, 120, 0.002, adj_json),
            ]
            env = RuntimeEnv(
                answer_path=str(ans_root),
                data_path=str(data_root),
                openai_base_url="http://localhost:9999/v1",
                openai_api_key="test-key",
                openai_models=["deepseek-v4.1-flash"],
            )
            cfg = PipelineConfig.load(profile="default")
            cfg.detectors["use_a_board_prior"] = False

            with mock.patch("submission_agent.llm.client.OpenAICompatClient.chat_completion", side_effect=responses):
                code, meta = run_scenarios(
                    data_root=data_root,
                    answer_root=ans_root,
                    config=cfg,
                    runtime_env=env,
                )

            self.assertEqual(code, 0)
            pred = json.loads((ans_root / "scen_a" / "predict.json").read_text(encoding="utf-8"))
            self.assertEqual(pred["physical_id_set"], ["pr-1"])
            self.assertEqual(sorted(pred["ta_physical_ids"].keys()), ["TA0002", "TA0005"])
            self.assertEqual(meta["scen_a"]["llm_calls"], 1)

    def test_timeout_charges_budget_conservatively(self) -> None:
        from submission_agent.llm.client import OpenAICompatClient

        budget = BudgetTracker(max_budget_cny=3.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(
            base_url="http://localhost:9999/v1",
            api_key="dummy",
            budget=budget,
            max_retries=0,
        )
        with mock.patch("urllib.request.urlopen", side_effect=TimeoutError("read timed out")):
            resp = client.chat_completion(
                model="deepseek-v4.1-flash",
                messages=[{"role": "user", "content": "x" * 3000}],
                reasoning_effort="low",
            )
        self.assertIsNone(resp)
        self.assertGreater(budget.spent_cny, 0.0)


if __name__ == "__main__":
    unittest.main()
