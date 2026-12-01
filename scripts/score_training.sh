#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DATA_DIR=${DATA_DIR:-train}
SCENARIO=${SCENARIO:-}

if [ -z "$SCENARIO" ]; then
  echo "用法：make train-score SCENARIO=<训练场景名> [DATA_DIR=train]" >&2
  exit 2
fi
case "$SCENARIO" in *[!A-Za-z0-9_.-]*|'') echo "SCENARIO 名称无效" >&2; exit 2;; esac

case "$DATA_DIR" in
  /*) REFERENCE_LABEL="$DATA_DIR/$SCENARIO/Label.json" ;;
  *)  REFERENCE_LABEL="$ROOT/$DATA_DIR/$SCENARIO/Label.json" ;;
esac

OUTPUT_DIR="$ROOT/.local-output/docker/$SCENARIO"
PREDICTION="$OUTPUT_DIR/predict.json"
REPORT="$OUTPUT_DIR/evaluation.json"
SCORER_STDOUT="$OUTPUT_DIR/scorer_stdout.json"

python3 "$ROOT/scoring/score_predictions_v2.py" \
  --gold "$REFERENCE_LABEL" \
  --prediction "$PREDICTION" \
  --output "$REPORT" \
  --ta-evidence-limit 3 > "$SCORER_STDOUT"

python3 - "$REPORT" <<'PY'
import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print(f"公开训练场景总分：{report['score']:.2f} / 100.00 (overall_score={report['overall_score']:.6f})")
print(f"评估报告：{Path(sys.argv[1]).resolve()}")
PY
