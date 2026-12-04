"""Tests for model catalog, reasoning_effort safety, budget guard, and JSON parsing."""

from __future__ import annotations

import io
import unittest
import urllib.error
from unittest import mock

from submission_agent.config import parse_openai_models
from submission_agent.llm import (
    BudgetTracker,
    OpenAICompatClient,
    estimate_cost_cny,
    extract_json_object,
    safe_reasoning_effort,
    select_available_model,
)


class TestLLMCatalogAndBudget(unittest.TestCase):
    def test_parse_openai_models_json_array(self) -> None:
        self.assertEqual(
            parse_openai_models('["deepseek-v4.1-flash", "glm-5.3-flash"]'),
            ["deepseek-v4.1-flash", "glm-5.3-flash"],
        )
        self.assertEqual(parse_openai_models('"hy4-flash"'), ["hy4-flash"])
        self.assertEqual(parse_openai_models("[]"), [])

    def test_safe_reasoning_effort_guards(self) -> None:
        self.assertEqual(safe_reasoning_effort("glm-5.3-flash", "none"), "low")
        self.assertEqual(safe_reasoning_effort("glm-5.3", "none"), "low")
        self.assertEqual(safe_reasoning_effort("deepseek-v4.1-flash", "none"), "none")
        self.assertEqual(safe_reasoning_effort("deepseek-v4.1-flash", "medium"), "medium")
        self.assertEqual(safe_reasoning_effort("deepseek-v4.1-flash", "high"), "high")
        self.assertEqual(safe_reasoning_effort("hy4", "none"), "none")
        self.assertEqual(safe_reasoning_effort("hy4", "medium"), "medium")

    def test_select_available_model(self) -> None:
        avail = ["glm-5.3", "deepseek-v4.1-flash", "hy4-flash"]
        chosen = select_available_model(avail, ["glm-5.3-flash", "hy4-flash", "deepseek-v4.1-flash"])
        self.assertEqual(chosen, "hy4-flash")

    def test_cost_calculation_matches_rule_example(self) -> None:
        # Rule 2.4.2 example: hy4 with 247,228 input & 3,391 output ~= 1.544 CNY
        cost = estimate_cost_cny("hy4", 247_228, 3_391)
        self.assertAlmostEqual(cost, 1.544406, places=3)

    def test_budget_tracker_hard_cap(self) -> None:
        tracker = BudgetTracker(max_budget_cny=1.0, total_time_limit_seconds=600.0)
        res = tracker.reserve(0.5)
        self.assertIsNotNone(res)
        assert res is not None
        tracker.settle(res, "hy4", 100_000, 10_000)
        self.assertAlmostEqual(tracker.spent_cny, 0.78, places=4)
        self.assertIsNone(tracker.reserve(0.30))

    def test_extract_json_object(self) -> None:
        fenced = 'Here is result:\n```json\n{"confirmed_physical_ids": ["pr-1"], "ta_physical_ids": {}}\n```'
        parsed = extract_json_object(fenced)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["confirmed_physical_ids"], ["pr-1"])

        with_think = (
            '<think>Consider {"draft": true} vs final output.</think>\n'
            '{"confirmed_physical_ids": ["pr-2"], "ta_physical_ids": {"TA0002": ["pr-2"]}}'
        )
        parsed2 = extract_json_object(with_think)
        self.assertIsNotNone(parsed2)
        assert parsed2 is not None
        self.assertEqual(parsed2["confirmed_physical_ids"], ["pr-2"])

    def test_marks_unsupported_model_unavailable_once(self) -> None:
        budget = BudgetTracker(max_budget_cny=3.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(
            base_url="http://localhost:9999/v1",
            api_key="dummy",
            budget=budget,
            max_retries=1,
        )
        err_body = b'{"error":{"message":"The supported API model names are deepseek-flash, but you passed deepseek-v4.1-flash."}}'
        http_err = urllib.error.HTTPError(
            url="http://localhost:9999/v1/chat/completions",
            code=400,
            msg="Bad Request",
            hdrs=None,  # type: ignore[arg-type]
            fp=io.BytesIO(err_body),
        )
        with mock.patch("urllib.request.urlopen", side_effect=http_err) as mocked:
            r1 = client.chat_completion_outcome(
                model="deepseek-v4.1-flash",
                messages=[{"role": "user", "content": "hi"}],
                reasoning_effort="none",
            )
            r2 = client.chat_completion_outcome(
                model="deepseek-v4.1-flash",
                messages=[{"role": "user", "content": "hi again"}],
                reasoning_effort="low",
            )
            self.assertIsNone(r1.response)
            self.assertIsNone(r2.response)
            self.assertIn("deepseek-v4.1-flash", client.unavailable_models)
            self.assertEqual(mocked.call_count, 1)

    def test_per_model_cooling_isolation_and_three_family_router(self) -> None:
        from submission_agent.config import PipelineConfig
        from submission_agent.llm import (
            FAMILY_DEEPSEEK,
            FAMILY_GLM,
            FAMILY_HY4,
            CallOutcome,
            LLMResponse,
            ModelRouter,
            calibrate_max_tokens,
            validate_role_output,
        )

        budget = BudgetTracker(max_budget_cny=3.0, total_time_limit_seconds=600.0)
        client = OpenAICompatClient(
            base_url="http://localhost:9999/v1",
            api_key="dummy",
            budget=budget,
            max_retries=0,
        )
        client._mark_provider_cooling("deepseek-v4.1-flash", seconds=30.0)
        self.assertTrue(client.is_provider_cooling("deepseek-v4.1-flash"))
        self.assertFalse(client.is_provider_cooling("glm-5.3-flash"))
        self.assertFalse(client.is_provider_cooling("hy4-flash"))

        cfg = PipelineConfig.load()
        router = ModelRouter(
            client=client,
            config=cfg,
            available_models=["deepseek-v4.1-flash", "glm-5.3-flash", "glm-5.3", "hy4-flash", "hy4"],
        )
        self.assertEqual(router.pick_model("triage"), "glm-5.3")
        self.assertGreaterEqual(calibrate_max_tokens("low", 3072), 6144)
        self.assertGreaterEqual(calibrate_max_tokens("medium", 3072), 6144)

        client._provider_cooldown_until.clear()
        panel = router.pick_diverse_panel(
            "adjudicator",
            count=3,
            strong_tier=True,
            family_sequence=[FAMILY_DEEPSEEK, FAMILY_GLM, FAMILY_HY4],
        )
        self.assertEqual(panel[:2], ["deepseek-v4.1-flash", "glm-5.3"])
        self.assertFalse(any("hy4" in m for m in panel))

        bad_val = validate_role_output("triage", {"verdict": "attack", "confirmed_clusters": []})
        self.assertFalse(bad_val.ok)

        bad_resp = LLMResponse(
            content='{"verdict": "attack", "confirmed_clusters": []}',
            model="deepseek-v4.1-flash",
            reasoning_effort="none",
            prompt_tokens=100,
            completion_tokens=20,
            cost_cny=0.001,
            raw_json={"verdict": "attack", "confirmed_clusters": []},
        )
        ok_resp = LLMResponse(
            content='{"verdict": "attack", "confirmed_clusters": ["C001"]}',
            model="deepseek-v4.1-flash",
            reasoning_effort="low",
            prompt_tokens=120,
            completion_tokens=20,
            cost_cny=0.001,
            raw_json={"verdict": "attack", "confirmed_clusters": ["C001"]},
        )
        with mock.patch.object(
            client,
            "chat_completion_outcome",
            side_effect=[
                CallOutcome(response=bad_resp, charged_cny=0.001),
                CallOutcome(response=ok_resp, charged_cny=0.001),
            ],
        ):
            res = router.call_structured(
                role="triage",
                messages=[{"role": "user", "content": "triage"}],
                valid_clusters={"C001"},
            )
            self.assertTrue(res.ok)
            self.assertTrue(res.repaired)
            self.assertEqual(res.data["confirmed_clusters"], ["C001"])


if __name__ == "__main__":
    unittest.main()
