from __future__ import annotations

import re
from collections.abc import Collection
from typing import Any

TACTIC_RE = re.compile(r"^TA\d{4}$")
ALLOWED_TOP_LEVEL_KEYS = {"ta_physical_ids", "physical_id_set"}
DEFAULT_TA_EVIDENCE_LIMIT = 3
VALID_ATTACK_V19_TACTICS = frozenset(
    {
        "TA0043",
        "TA0042",
        "TA0001",
        "TA0002",
        "TA0003",
        "TA0004",
        "TA0005",
        "TA0006",
        "TA0007",
        "TA0008",
        "TA0009",
        "TA0011",
        "TA0010",
        "TA0040",
        "TA0112",
    }
)


def sanitize_prediction(
    prediction: dict[str, Any],
    *,
    valid_ids: Collection[str] | None = None,
    ta_evidence_limit: int = DEFAULT_TA_EVIDENCE_LIMIT,
) -> dict[str, Any]:
    raw_tactics = prediction.get("ta_physical_ids", {})
    raw_physical = prediction.get("physical_id_set", [])

    clean_physical: list[str] = []
    seen_physical: set[str] = set()
    if isinstance(raw_physical, list):
        for item in raw_physical:
            if not isinstance(item, str) or not item.strip():
                continue
            if valid_ids is not None and item not in valid_ids:
                continue
            if item not in seen_physical:
                seen_physical.add(item)
                clean_physical.append(item)

    clean_tactics: dict[str, list[str]] = {}
    if isinstance(raw_tactics, dict):
        for tactic, raw_ids in raw_tactics.items():
            if not isinstance(tactic, str) or not TACTIC_RE.fullmatch(tactic) or tactic not in VALID_ATTACK_V19_TACTICS:
                continue
            items = raw_ids if isinstance(raw_ids, list) else [raw_ids]
            deduped: list[str] = []
            seen: set[str] = set()
            for item in items:
                if not isinstance(item, str) or not item.strip():
                    continue
                if valid_ids is not None and item not in valid_ids:
                    continue
                if item not in seen:
                    seen.add(item)
                    deduped.append(item)
                    if len(deduped) >= ta_evidence_limit:
                        break
            if deduped:
                clean_tactics[tactic] = deduped

    return {
        "ta_physical_ids": clean_tactics,
        "physical_id_set": clean_physical,
    }


def validate_prediction(
    prediction: dict[str, Any],
    *,
    valid_ids: Collection[str] | None = None,
    ta_evidence_limit: int = DEFAULT_TA_EVIDENCE_LIMIT,
) -> None:
    if not isinstance(prediction, dict):
        raise ValueError("predict.json 必须是 JSON 对象")
    if set(prediction) != ALLOWED_TOP_LEVEL_KEYS:
        raise ValueError("predict.json 顶层必须且只能有 ta_physical_ids、physical_id_set")

    tactics = prediction["ta_physical_ids"]
    physical_ids = prediction["physical_id_set"]
    if not isinstance(tactics, dict) or not isinstance(physical_ids, list):
        raise ValueError("predict.json 字段类型错误")

    for tactic, raw_ids in tactics.items():
        if not isinstance(tactic, str) or not TACTIC_RE.fullmatch(tactic) or tactic not in VALID_ATTACK_V19_TACTICS:
            raise ValueError(f"非法 ATT&CK tactic ID: {tactic!r}")
        values = raw_ids if isinstance(raw_ids, list) else [raw_ids]
        if not values:
            raise ValueError(f"{tactic} 至少需要一个证据 ID")
        if len(values) > ta_evidence_limit:
            raise ValueError(f"{tactic} 候选数 {len(values)} 超出上限 {ta_evidence_limit}")
        seen_ta_ids: set[str] = set()
        for value in values:
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{tactic} 包含无效证据 ID: {value!r}")
            if valid_ids is not None and value not in valid_ids:
                raise ValueError(f"{tactic} 引用了不存在于 Label_Index.json 的 ID: {value!r}")
            if value in seen_ta_ids:
                raise ValueError(f"{tactic} 包含重复证据 ID: {value!r}")
            seen_ta_ids.add(value)

    for value in physical_ids:
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"physical_id_set 包含无效 ID: {value!r}")
        if valid_ids is not None and value not in valid_ids:
            raise ValueError(f"physical_id_set 引用了不存在于 Label_Index.json 的 ID: {value!r}")
