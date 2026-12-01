SHELL := /bin/sh

UV ?= $(shell command -v uv 2>/dev/null || (test -x "$$HOME/.local/bin/uv" && echo "$$HOME/.local/bin/uv") || true)
PYTHON ?= $(if $(UV),$(UV) run python,python3)

IMAGE_NAME ?= apt-agent:local
TAG ?= v1
TARGET_PLATFORM ?=
PYTHON_BASE ?=
DATA_DIR ?= train
SCENARIO ?=
PROFILE ?= default
OUTPUT_DIR ?= .local-output/local

.PHONY: help sync lock export-req lint test eval eval-one inspect-errors check build train-run train-score train-test package clean

help:
	@echo "=== 依赖管理 (uv) ==="
	@echo "make sync                                      使用 uv sync 同步本地开发环境 (.venv)"
	@echo "make lock                                      更新 uv.lock"
	@echo "make export-req                                从 uv.lock 导出生产依赖到 requirements.txt (供 Docker)"
	@echo ""
	@echo "=== 本地开发与评测（无需 Docker）==="
	@echo "make test                                      运行单元测试与契约测试"
	@echo "make lint                                      运行 ruff 代码静态检查"
	@echo "make eval [PROFILE=default] [DATA_DIR=train]   在本地运行全部训练场景并汇总评分"
	@echo "make eval-one SCENARIO=<名> [PROFILE=default]  在本地运行单个场景并评分"
	@echo "make inspect-errors SCENARIO=<名>              输出漏报步骤、误报记录与 TA 偏差诊断"
	@echo ""
	@echo "=== Docker 构建、验证与打包提交 ==="
	@echo "make build [IMAGE_NAME=apt-agent:local]        导出 requirements.txt 并构建 Docker 镜像"
	@echo "make build TARGET_PLATFORM=linux/amd64         构建 amd64 平台镜像"
	@echo "make train-test SCENARIO=<名>                  按平台契约启动 Docker 容器并评分"
	@echo "make package IMAGE_NAME=apt-agent TAG=v1       构建并导出 {IMAGE_NAME}_{TAG}.tar 提交包"
	@echo "make clean                                     清理 .local-output 本地输出"

sync:
	@test -n "$(UV)" || { echo "[ERROR] 未找到 uv，请先安装 uv (https://docs.astral.sh/uv/)" >&2; exit 2; }
	$(UV) sync

lock:
	@test -n "$(UV)" || { echo "[ERROR] 未找到 uv" >&2; exit 2; }
	$(UV) lock

export-req:
	@if [ -n "$(UV)" ] && [ -f uv.lock ]; then \
		echo "[uv] 导出生产依赖 -> requirements.txt"; \
		$(UV) export --frozen --no-dev --no-hashes --no-emit-project -o requirements.txt; \
	else \
		echo "[INFO] 跳过 uv export（未检测到 uv 或 uv.lock），保留现有 requirements.txt"; \
	fi

lint:
	@test -n "$(UV)" || { echo "[ERROR] 需要 uv 环境运行 ruff，请先执行 make sync" >&2; exit 2; }
	$(UV) run ruff check submission_agent scripts tests

test:
	$(PYTHON) -m unittest discover -s tests -v

eval:
	$(PYTHON) scripts/evaluate_all.py --data-dir "$(DATA_DIR)" --output-dir "$(OUTPUT_DIR)" --profile "$(PROFILE)"

eval-one:
	@if [ -z "$(SCENARIO)" ]; then echo "用法: make eval-one SCENARIO=<场景名>" >&2; exit 2; fi
	$(PYTHON) scripts/evaluate_all.py --data-dir "$(DATA_DIR)" --output-dir "$(OUTPUT_DIR)" --profile "$(PROFILE)" --scenario "$(SCENARIO)"

inspect-errors:
	@if [ -z "$(SCENARIO)" ]; then echo "用法: make inspect-errors SCENARIO=<场景名>" >&2; exit 2; fi
	$(PYTHON) scripts/inspect_errors.py --data-dir "$(DATA_DIR)" --output-dir "$(OUTPUT_DIR)" --scenario "$(SCENARIO)"

check:
	@command -v docker >/dev/null
	@docker info >/dev/null
	@test -f Dockerfile
	@test -f submission_agent/runner.py

build: check export-req
	@if [ -n "$(TARGET_PLATFORM)" ]; then \
		if [ -n "$(PYTHON_BASE)" ]; then docker build --platform "$(TARGET_PLATFORM)" --build-arg "PYTHON_BASE=$(PYTHON_BASE)" -t "$(IMAGE_NAME)" .; else docker build --platform "$(TARGET_PLATFORM)" -t "$(IMAGE_NAME)" .; fi; \
	else \
		if [ -n "$(PYTHON_BASE)" ]; then docker build --build-arg "PYTHON_BASE=$(PYTHON_BASE)" -t "$(IMAGE_NAME)" .; else docker build -t "$(IMAGE_NAME)" .; fi; \
	fi

train-run:
	@DATA_DIR="$(DATA_DIR)" SCENARIO="$(SCENARIO)" IMAGE_NAME="$(IMAGE_NAME)" sh scripts/run_training.sh

train-score:
	@DATA_DIR="$(DATA_DIR)" SCENARIO="$(SCENARIO)" sh scripts/score_training.sh

train-test: train-run train-score

package: export-req
	@IMAGE_NAME="$(IMAGE_NAME)" TAG="$(TAG)" TARGET_PLATFORM="$(TARGET_PLATFORM)" sh scripts/package_submission.sh

clean:
	@rm -rf .local-output
