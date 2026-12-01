"""Tests for model catalog, reasoning_effort safety, budget guard, and JSON parsing."""

from __future__ import annotations

import unittest

from submission_agent.config import parse_openai_models
from submission_agent.llm import (
    BudgetTracker,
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
        # glm-5.3 family rejects "none" with HTTP 400 -> must coerce to "low"
        self.assertEqual(safe_reasoning_effort("glm-5.3-flash", "none"), "low")
        self.assertEqual(safe_reasoning_effort("glm-5.3", "none"), "low")
        # deepseek-v4.1-flash supports "none" and "low", starter README says no "medium"
        self.assertEqual(safe_reasoning_effort("deepseek-v4.1-flash", "none"), "none")
        self.assertEqual(safe_reasoning_effort("deepseek-v4.1-flash", "medium"), "low")
        self.assertEqual(safe_reasoning_effort("deepseek-v4.1-flash", "high"), "high")
        self.assertEqual(safe_reasoning_effort("deepseek-flash", "none"), "none")
        self.assertEqual(safe_reasoning_effort("deepseek-flash", "medium"), "low")
        # hy4 supports all 5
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
        self.assertTrue(tracker.can_spend(0.5))
        tracker.record_usage("hy4", 100_000, 10_000)  # 0.6 + 0.18 = 0.78 CNY
        self.assertAlmostEqual(tracker.spent_cny, 0.78, places=4)
        self.assertFalse(tracker.can_spend(0.30))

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


if __name__ == "__main__":
    unittest.main()
