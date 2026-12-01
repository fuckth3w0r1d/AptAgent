"""End-to-end platform contract test integrating runner.py with official score_predictions_v2.py."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scoring.score_predictions_v2 import evaluate_files
from submission_agent import runner


class TestRunnerContract(unittest.TestCase):
    def test_multi_scenario_end_to_end_and_scoring(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_root = root / "data_root"
            answer_root = root / "answer_root"

            # Scenario 1: Attack with cross-source eCAR + Sysmon records on same host/pid/ts
            s1 = data_root / "scenario_attack"
            s1_host = s1 / "data" / "WKS-01.example.local"
            s1_host.mkdir(parents=True)

            (s1_host / "ecar.json").write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "timestamp_ms": 1703862000000,
                                "hostname": "WKS-01",
                                "object": "PROCESS",
                                "action": "CREATE",
                                "pid": 4242,
                                "ppid": 500,
                                "principal": "bob",
                                "properties": {
                                    "command_line": "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=",
                                    "image_path": "C:\\Windows\\System32\\powershell.exe",
                                },
                            }
                        ),
                        json.dumps(
                            {
                                "timestamp_ms": 1703862010000,
                                "hostname": "WKS-01",
                                "object": "PROCESS",
                                "action": "CREATE",
                                "pid": 9999,
                                "ppid": 100,
                                "principal": "system",
                                "properties": {
                                    "command_line": "svchost.exe -k netsvcs",
                                    "image_path": "C:\\Windows\\System32\\svchost.exe",
                                },
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (s1_host / "windows_event_sysmon.xml").write_text(
                """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>1</EventID>
    <TimeCreated SystemTime="2023-12-29T15:00:00.5000000Z"/>
    <Computer>WKS-01.example.local</Computer>
  </System>
  <EventData>
    <Data Name="ProcessId">4242</Data>
    <Data Name="Image">C:\\Windows\\System32\\powershell.exe</Data>
    <Data Name="CommandLine">powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=</Data>
  </EventData>
</Event>""",
                encoding="utf-8",
            )

            (s1 / "Label_Index.json").write_text(
                json.dumps(
                    {
                        "pr-atk-ecar": {"filepath": "data/WKS-01.example.local/ecar.json", "linenumber": 1},
                        "pr-benign": {"filepath": "data/WKS-01.example.local/ecar.json", "linenumber": 2},
                        "pr-atk-sysmon": {"filepath": "data/WKS-01.example.local/windows_event_sysmon.xml", "linenumber": 1},
                    }
                ),
                encoding="utf-8",
            )
            gold_s1 = s1 / "Label.json"
            gold_s1.write_text(
                json.dumps(
                    {
                        "ta_physical_ids": {
                            "TA0002": ["pr-atk-ecar", "pr-atk-sysmon"],
                            "TA0005": ["pr-atk-ecar", "pr-atk-sysmon"],
                        },
                        "physical_id_set": ["pr-atk-ecar", "pr-atk-sysmon"],
                        "storyline_attack_steps": {"S1": ["pr-atk-ecar", "pr-atk-sysmon"]},
                    }
                ),
                encoding="utf-8",
            )

            # Scenario 2: Purely benign scenario
            s2 = data_root / "scenario_benign"
            s2_host = s2 / "data" / "SRV-01.example.local"
            s2_host.mkdir(parents=True)
            (s2_host / "syslog.log").write_text(
                "<78>1 2023-12-29T15:00:00.000000Z SRV-01 CRON 101 - - (sysstat) CMD (debian-sa1 1 1)\n",
                encoding="utf-8",
            )
            (s2 / "Label_Index.json").write_text(
                json.dumps({"pr-ok-1": {"filepath": "data/SRV-01.example.local/syslog.log", "linenumber": 1}}),
                encoding="utf-8",
            )

            env_patch = {
                "DATA_PATH": str(data_root),
                "ANSWER_PATH": str(answer_root),
                "OPENAI_BASE_URL": "",
                "OPENAI_API_KEY": "",
                "OPENAI_MODEL": "[]",
                "AGENT_PROFILE": "rule_only",
            }
            with mock.patch.dict(os.environ, env_patch, clear=False):
                exit_code = runner.main()

            self.assertEqual(exit_code, 0)
            self.assertTrue((answer_root / "done.txt").is_file())

            pred_s1_path = answer_root / "scenario_attack" / "predict.json"
            pred_s2_path = answer_root / "scenario_benign" / "predict.json"
            self.assertTrue(pred_s1_path.is_file())
            self.assertTrue(pred_s2_path.is_file())

            # Check no extra files were written to ANSWER_PATH
            top_entries = sorted(p.name for p in answer_root.iterdir())
            self.assertEqual(top_entries, ["done.txt", "scenario_attack", "scenario_benign"])

            # Verify benign scenario yields clean empty prediction
            pred_s2 = json.loads(pred_s2_path.read_text(encoding="utf-8"))
            self.assertEqual(pred_s2, {"ta_physical_ids": {}, "physical_id_set": []})

            # Score attack scenario with official v2 scorer
            report = evaluate_files(gold_s1, pred_s1_path)
            self.assertEqual(report["status"], "ok")
            self.assertAlmostEqual(report["score"], 100.0, places=4)


if __name__ == "__main__":
    unittest.main()
