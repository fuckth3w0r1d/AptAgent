#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
RAW_IMAGE_NAME=${IMAGE_NAME:-apt-agent}
BASE_NAME=${RAW_IMAGE_NAME%%:*}
TAG=${TAG:-v1}
TARGET_PLATFORM=${TARGET_PLATFORM:-linux/amd64}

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

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "[ERROR] 未检测到可用 Docker 服务，请先启动 Docker Engine / Docker Desktop" >&2
  exit 1
fi

FULL_IMAGE="${BASE_NAME}:${TAG}"
OUT_DIR="$ROOT/.local-output/submissions"
mkdir -p "$OUT_DIR"
TAR_FILE="${OUT_DIR}/${BASE_NAME}_${TAG}.tar"

echo "[1/4] 同步依赖并运行单元测试..."
UV_BIN=$(command -v uv 2>/dev/null || (test -x "$HOME/.local/bin/uv" && echo "$HOME/.local/bin/uv") || true)
if [ -n "$UV_BIN" ] && [ -f "$ROOT/uv.lock" ]; then
  (cd "$ROOT" && "$UV_BIN" export --frozen --no-dev --no-hashes --no-emit-project -o requirements.txt)
  "$UV_BIN" run python -m unittest discover -s "$ROOT/tests" -v
else
  python3 -m unittest discover -s "$ROOT/tests" -v
fi

echo "[2/4] 构建 Docker 镜像 ${FULL_IMAGE} (${TARGET_PLATFORM})..."
if docker buildx version >/dev/null 2>&1; then
  docker buildx build --provenance=false --sbom=false --platform "$TARGET_PLATFORM" --load -t "$FULL_IMAGE" "$ROOT"
else
  docker build --platform "$TARGET_PLATFORM" -t "$FULL_IMAGE" "$ROOT"
fi

echo "[3/4] 校验镜像架构与契约元数据..."
docker image inspect "$FULL_IMAGE" \
  --format 'OS={{.Os}} Arch={{.Architecture}} User={{.Config.User}} Entrypoint={{.Config.Entrypoint}}'

echo "[4/4] 导出提交 tar 包 -> ${TAR_FILE}..."
if docker buildx version >/dev/null 2>&1; then
  docker buildx build --provenance=false --sbom=false --platform "$TARGET_PLATFORM" -t "$FULL_IMAGE" --output "type=docker,dest=${TAR_FILE}" "$ROOT"
else
  docker save -o "$TAR_FILE" "$FULL_IMAGE"
fi
chmod 644 "$TAR_FILE"
ls -lh "$TAR_FILE"
echo "打包完成，可将此文件上传至比赛平台：${TAR_FILE}"
