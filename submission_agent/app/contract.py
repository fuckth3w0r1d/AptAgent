from __future__ import annotations

import contextlib
import json
from pathlib import Path
from typing import Any

from submission_agent.parsers import load_valid_id_set
from submission_agent.utils.logging_utils import get_logger
from submission_agent.validation import sanitize_prediction, validate_prediction

logger = get_logger("aptagent.app.contract")


def discover_scenarios(data_root: Path) -> list[tuple[str, Path, Path]]:
    scenarios: list[tuple[str, Path, Path]] = []
    for index_path in sorted(data_root.glob("*/Label_Index.json")):
        if not index_path.is_file():
            continue
        data_dir = index_path.parent / "data"
        if data_dir.is_dir():
            scenarios.append((index_path.parent.name, index_path, data_dir))
    return scenarios


def write_prediction_atomic(path: Path, prediction: dict[str, Any]) -> None:
    rendered = json.dumps(prediction, ensure_ascii=False, indent=2) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    try:
        temporary.write_text(rendered, encoding="utf-8")
        temporary.replace(path)
    except Exception:
        with contextlib.suppress(OSError):
            temporary.unlink(missing_ok=True)
        raise


def cleanup_stale_outputs(answer_root: Path) -> None:
    answer_root.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        (answer_root / "done.txt").unlink(missing_ok=True)
    for tmp_file in answer_root.rglob("*.tmp"):
        if tmp_file.is_file():
            with contextlib.suppress(OSError):
                tmp_file.unlink(missing_ok=True)


def verify_and_repair_predictions(
    *,
    scenarios: list[tuple[str, Path, Path]],
    answer_root: Path,
    checkpoints: dict[str, dict[str, Any]],
    ta_limit: int,
) -> bool:
    all_ok = True
    for name, index_path, _ in scenarios:
        pred_path = answer_root / name / "predict.json"
        valid_ids: set[str] | None = None
        with contextlib.suppress(Exception):
            valid_ids = load_valid_id_set(index_path)

        needs_repair = False
        try:
            loaded = json.loads(pred_path.read_text(encoding="utf-8"))
            validate_prediction(loaded, valid_ids=valid_ids, ta_evidence_limit=ta_limit)
        except Exception as err:
            logger.warning("场景 %s 磁盘回读校验失败，执行修复: %s", name, err)
            needs_repair = True

        if not needs_repair:
            continue

        repaired: dict[str, Any] = {"ta_physical_ids": {}, "physical_id_set": []}
        ckpt = checkpoints.get(name)
        if isinstance(ckpt, dict):
            with contextlib.suppress(Exception):
                cand = sanitize_prediction(ckpt, valid_ids=valid_ids, ta_evidence_limit=ta_limit)
                validate_prediction(cand, valid_ids=valid_ids, ta_evidence_limit=ta_limit)
                repaired = cand
        try:
            write_prediction_atomic(pred_path, repaired)
            reloaded = json.loads(pred_path.read_text(encoding="utf-8"))
            validate_prediction(reloaded, valid_ids=valid_ids, ta_evidence_limit=ta_limit)
        except Exception as err:
            logger.error("场景 %s 磁盘修复回读仍失败: %s", name, err)
            all_ok = False
    return all_ok


def mark_done(answer_root: Path) -> None:
    try:
        answer_root.mkdir(parents=True, exist_ok=True)
        (answer_root / "done.txt").write_text("", encoding="utf-8")
    except Exception as err:
        logger.error("写入 done.txt 失败: %s", err)
