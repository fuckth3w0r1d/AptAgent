#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
RAW_IMAGE_NAME=${IMAGE_NAME:-apt-agent}
# Strip any :tag suffix if caller passed IMAGE_NAME=apt-agent:local
BASE_NAME=${RAW_IMAGE_NAME%%:*}
TAG=${TAG:-v1}
TARGET_PLATFORM=${TARGET_PLATFORM:-}

case "$BASE_NAME" in
  *[!a-z0-9._-]*|'')
    echo "[ERROR] 镜像名不合规（仅允许小写字母、数字、-、_、.）：$BASE_NAME" >&2
    exit 2
    ;;
esac

if [ "$TAG" = "latest" ]; then
  echo "[ERROR] 官方建议不要使用 latest 作为提交 tag，请使用版本号（如 v1、v2）" >&2
  exit 2
fi
case "$TAG" in
  *[!A-Za-z0-9._-]*|'')
    echo "[ERROR] tag 不合规：$TAG" >&2
    exit 2
    ;;
esac

FULL_IMAGE="${BASE_NAME}:${TAG}"
OUT_DIR="$ROOT/.local-output/submissions"
mkdir -p "$OUT_DIR"
TAR_FILE="${OUT_DIR}/${BASE_NAME}_${TAG}.tar"

echo "[1/3] 运行单元测试..."
UV_BIN=$(command -v uv 2>/dev/null || (test -x "$HOME/.local/bin/uv" && echo "$HOME/.local/bin/uv") || true)
if [ -n "$UV_BIN" ] && [ -f "$ROOT/uv.lock" ]; then
  echo "[uv] 同步导出生产依赖 -> requirements.txt..."
  "$UV_BIN" export --frozen --no-dev --no-hashes --no-emit-project -o "$ROOT/requirements.txt"
  "$UV_BIN" run python -m unittest discover -s "$ROOT/tests" -v
else
  python3 -m unittest discover -s "$ROOT/tests" -v
fi

echo "[2/3] 构建 Docker 镜像 ${FULL_IMAGE}..."
if [ -n "$TARGET_PLATFORM" ]; then
  docker build --platform "$TARGET_PLATFORM" -t "$FULL_IMAGE" "$ROOT"
else
  docker build -t "$FULL_IMAGE" "$ROOT"
fi

echo "[3/3] 导出提交 tar 包 -> ${TAR_FILE}..."
docker save -o "$TAR_FILE" "$FULL_IMAGE"
ls -lh "$TAR_FILE"
echo "打包完成，可将此文件上传至比赛平台：${TAR_FILE}"
