"""Tests for prediction sanitization and scorer v2 schema validation."""

from __future__ import annotations

import unittest

from submission_agent.validation import sanitize_prediction, validate_prediction


class TestValidation(unittest.TestCase):
    def test_sanitize_deduplicates_and_caps_ta_top3(self) -> None:
        valid_ids = {"pr-1", "pr-2", "pr-3", "pr-4"}
        raw = {
            "ta_physical_ids": {
                "TA0002": ["pr-1", "pr-1", "pr-bad", "pr-2", "pr-3", "pr-4"],
                "TA0112": "pr-4",
                "INVALID": ["pr-1"],
                "TA0005": ["   ", "pr-unknown"],
            },
            "physical_id_set": ["pr-1", "pr-2", "pr-1", "pr-unknown", ""],
            "extra_forbidden": True,
        }
        cleaned = sanitize_prediction(raw, valid_ids=valid_ids, ta_evidence_limit=3)
        self.assertEqual(set(cleaned.keys()), {"ta_physical_ids", "physical_id_set"})
        self.assertEqual(cleaned["ta_physical_ids"]["TA0002"], ["pr-1", "pr-2", "pr-3"])
        self.assertEqual(cleaned["ta_physical_ids"]["TA0112"], ["pr-4"])
        self.assertNotIn("INVALID", cleaned["ta_physical_ids"])
        self.assertNotIn("TA0005", cleaned["ta_physical_ids"])
        self.assertEqual(cleaned["physical_id_set"], ["pr-1", "pr-2"])
        validate_prediction(cleaned, valid_ids=valid_ids)

    def test_validate_allows_empty_prediction(self) -> None:
        validate_prediction({"ta_physical_ids": {}, "physical_id_set": []})

    def test_validate_rejects_extra_keys_and_bad_tactics(self) -> None:
        with self.assertRaises(ValueError):
            validate_prediction(
                {"ta_physical_ids": {}, "physical_id_set": [], "storyline_attack_steps": {}}
            )
        with self.assertRaises(ValueError):
            validate_prediction({"ta_physical_ids": {"ta0002": ["pr-1"]}, "physical_id_set": []})
        with self.assertRaises(ValueError):
            validate_prediction({"ta_physical_ids": {"TA0002": []}, "physical_id_set": []})
        with self.assertRaises(ValueError):
            validate_prediction({"ta_physical_ids": {}, "physical_id_set": ["   "]})


if __name__ == "__main__":
    unittest.main()
