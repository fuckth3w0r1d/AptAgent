# DataCon 2026 — AptAgent

**多源异构日志数据关联发现多步攻击链** 比赛智能体代码库。

本仓库在完全兼容官方容器评测契约（Contract v2：`submission_agent.runner`）的前提下，构建了**模块化、可扩展、易于多人协作迭代**的混合检测与推理框架，支持：

- **流式按文件分组解析**（适配单场景 200k–400k 条 / 180–360 MB 日志，低内存占用）
- **插件化检测器体系**（规则检测、统计异常、噪声抑制彼此解耦）
- **跨源/跨主机时间线与实体关联**（支持 eCAR / Sysmon / Windows Security / Zeek / Syslog / Web / Bash History 统一事件模型）
- **预算与时限受控的 LLM 智能体层**（内置官方模型目录、`reasoning_effort` 合法性保护、全局费用与 60 分钟时限预算控制、无网络/无密钥自动降级）
- **免 Docker 极速本地评测与误差诊断**（一键跑完 A 榜全部 3 个场景，定位漏报步骤、误报记录与 TA 偏差）

---

## 目录结构

```text
AptAgent/
├── submission_agent/          # 比赛容器运行包（打包至 /opt/contest/submission_agent）
│   ├── runner.py              # 官方容器入口（环境变量契约、多场景容错、原子写 predict.json + done.txt）
│   ├── config.py              # 运行时与配置加载（支持 configs/profiles/*.json 与环境变量覆盖）
│   ├── schema.py              # 统一事件模型、候选命中、攻击链、预测结果数据结构
│   ├── validation.py          # 严格输出校验与清洗（对齐 score_predictions_v2.py 与 Label_Index）
│   ├── parsers/               # [模块 A] 多源日志流式解析与字段归一化
│   ├── store/                 # [模块 P0] 轻量 SQLite 取证索引与本地缓存回放
│   ├── detectors/             # [模块 B] 插件化检测器（高置信规则 + 场景稀有度异常 + 过滤）
│   ├── correlator/            # [模块 C] 进程树/跨源/网络流/登录溯源关联
│   ├── harness/               # [模块 P1/P2] 追加式 Trace、确定性 ToolResultPruner、8 个只读取证工具、Waterfall 护栏
│   ├── llm/                   # [模块 D] 官方模型目录、费用/时间预算守卫、OpenAI 兼容客户端、Prompt 管理
│   ├── pipeline/              # [模块 E] 分层调查 Agent (investigative) / 单轮 Hybrid / Legacy 可插拔策略
│   └── utils/                 # 日志与通用工具
├── configs/                   # 声明式实验配置（default.json 与 profiles/*.json）
├── scoring/                   # 官方评分器 score_predictions_v2.py（原样保留）
├── scripts/                   # 本地评测、误差诊断、Docker 验证与 tar 提交打包脚本
├── tests/                     # 单元测试与官方契约集成测试（零第三方依赖）
├── docs/                      # 赛题要点、架构设计、字段说明与实验记录
├── Dockerfile                 # 官方契约 v2 兼容镜像（默认纯标准库，按需固定 requirements.txt）
├── Makefile                   # 常用研发、评测与打包命令
└── competition-rule.md        # 官方赛题说明原文
```

---

## 快速开始

### 1. 准备训练数据

确保 A 榜训练数据位于 `./train/`（或 `./data/train/`，通过 `DATA_DIR=data/train` 指定）：

```text
train/
├── 2024-05-30-apt28/{Label.json, Label_Index.json, data/}
├── apt29-adfs/{Label.json, Label_Index.json, data/}
└── uat4356/{Label.json, Label_Index.json, data/}
```

### 2. 初始化环境与本地评测（无需 Docker）

本仓库使用 **`uv`** 统一管理 Python 依赖（[pyproject.toml](pyproject.toml) + `uv.lock`），Docker 构建前通过 `make export-req` 自动导出精确锁定的生产依赖到 `requirements.txt`，兼顾协作一致性与官方原生 Dockerfile 契约。

```bash
# 同步本地开发环境 (.venv + pytest + ruff)
make sync
# （或直接运行: uv sync）

# 运行全部单元测试、契约测试与代码检查
make test
make lint

# 运行全部训练场景并汇总评分（默认 default 配置；未配置 API Key 时自动退化为纯规则+关联）
make eval

# 使用不同配置对比（rule_only / hybrid_llm / legacy）
make eval PROFILE=legacy
make eval PROFILE=rule_only

# 评测单个场景并查看详细漏报/误报诊断
make eval-one SCENARIO=2024-05-30-apt28
make inspect-errors SCENARIO=2024-05-30-apt28
```

新增依赖时：

```bash
# 生产运行时依赖（会自动打入镜像）
uv add <package>
make export-req

# 仅本地开发/测试工具（不会打入镜像）
uv add --dev <package>
```

### 3. 本地接入 LLM 测试

复制 `.env.example` 为 `.env` 并填入本地测试模型网关信息（`.env` 已在 `.gitignore` 与 `.dockerignore` 中排除，**切勿提交密钥**）：

```bash
cp .env.example .env
# 编辑 .env 填入 OPENAI_BASE_URL / OPENAI_API_KEY / OPENAI_MODEL
set -a && . ./.env && set +a
make eval
# 也可用 PROFILE=hybrid_llm 或 --patch 做配置对比
```

### 4. Docker 验证与导出提交包

```bash
# 构建镜像（Apple Silicon / arm64 开发机提交前务必加 TARGET_PLATFORM=linux/amd64）
make build
# 或
make build TARGET_PLATFORM=linux/amd64

# 按平台契约跑单场景并评分
make train-test SCENARIO=2024-05-30-apt28

# 构建并导出符合官方命名规范的提交 tar 包：{镜像名}_{tag}.tar
make package IMAGE_NAME=apt-agent TAG=v1 TARGET_PLATFORM=linux/amd64
```

---

## 核心文档导航

- 赛题关键规则、计分数学与坑点速查：[docs/RULES_SUMMARY.md](docs/RULES_SUMMARY.md)
- 系统架构、数据模型与模块扩展指南：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- 团队协作分工、分支与 PR 规范：[CONTRIBUTING.md](CONTRIBUTING.md)
- 实验与分数追踪日志：[docs/EXPERIMENT_LOG.md](docs/EXPERIMENT_LOG.md)
- 官方 `Label_Index.json` 读取规范：[docs/Label_Index_字段说明.md](docs/Label_Index_字段说明.md)
