# 团队协作与开发规范

本仓库采用基于 Python 3.12 标准库的五层单向无环架构（`schema` → `parsers` → `detectors` → `env` → `tools` → `context` → `orchestration` → `app`），各层职责单一、边界清晰，并通过声明式配置文件与分层 `--patch` 机制支持无侵入的 A/B 对照实验。

---

## 1. 模块分工边界

| 层次与方向 | 主要目录 | 职责与核心指标影响 |
| --- | --- | --- |
| **A. 异构日志流式解析** | `submission_agent/parsers/` | 按文件分组流式解析 eCAR、Windows XML（Sysmon / Security / PowerShell 4104 / WMI / App / BITS）、10 类 Zeek JSONL、Syslog、Apache/Nginx/IIS W3C Web 日志、Linux Auditd（序列聚合与十六进制解码）、Suricata/Wazuh 告警与 Bash 历史，提取精确实体与关系键 |
| **B. 行为检测与环境底座** | `submission_agent/detectors/`、`submission_agent/env/` | 通用单事件规则、6 类有状态序列检测器（爆破后入侵、Web 扫描后利用、持久化安装、外部探测爆发、LOTL 发现爆发与勒索扩展名加密爆发）、全量无损紧凑存储（`ScenarioTelemetryStore`）、面向 21 场景尺度的跨场景基线与周期节律识别、精确实体图、基础设施 IP 反查、跨源因果桥接、核心证据/背景分离与主机连贯性守卫 |
| **C. 取证工具与上下文工程** | `submission_agent/tools/`、`submission_agent/context/` | 稳定证据别名篮（`EvidenceBasket`）、`ToolSpec`/`ToolRegistry` 与 8 个只读取证工具（含 `read_event_detail` 全文查阅与全量原始存储检索）、渐进式 DFIR 领域知识挂载、进程树（`P#`）裁决视图、64 事件分层 TA 代表矩阵与账本优先上下文压缩器 |
| **D. 编排状态机与模型接口** | `submission_agent/orchestration/`、`submission_agent/llm/` | 显式 `StateGraph` 引擎、结构化调查账本（含客观上下文隔离视图）、7 个原子状态节点（构图、3-Flash 初筛与强锚点快速通道、盲区原始日志审计、轻量工具取证调查、`2+1` 进程树终审裁决、`2+1` ATT&CK v19 战术归因与安全落盘）、官方 5 模型目录、防反向升级路由、动态预算预留客户端与 Schema 校验修复 |
| **E. 应用边界与评测工程** | `submission_agent/app/`、`scripts/`、`configs/`、`tests/` | 官方容器运行契约、3 路场景并发与预算时间分片、难例非饱和基准集、Oracle 反事实消融、层级单元测试与 `linux/amd64` 镜像打包 |

---

## 2. 扩展与实验方式

### 新增或调整检测规则
1. 单事件通用规则在 `submission_agent/detectors/universal_rules.py` 中维护；跨事件有状态模式在 `submission_agent/detectors/sequence_detectors.py` 中维护。
2. 可能在真实企业背景高频触发的规则应列入 `BG_SUPPRESSIBLE_RULES`，并配合跨场景基线与周期性节律过滤抑制背景噪音。
3. 新增规则必须在 `tests/test_env_and_detectors.py` 中补充正负例单元测试，验证召回与零误报边界。

### 新增或调整取证工具与编排节点
1. 只读取证工具通过 `submission_agent/tools/protocol.py` 中的 `ToolSpec` 统一声明参数 schema 并注册到 `ToolRegistry`。
2. 编排逻辑按原子职责拆分至 `submission_agent/orchestration/nodes/`，节点间仅通过 `InvestigationState` 与 `InvestigationLedger` 传递结构化状态，避免引入循环依赖。

### 新增实验配置（A/B 对比）
1. 保持 `configs/default.json` 仅包含经过完整验证的生产参数与赛事官方 5 模型名，探索性实验通过 `configs/profiles/` 或 `--patch` 叠加参数进行对比。
2. 每次完成全量离线/在线评测或反事实消融后，在 [docs/EXPERIMENT_LOG.md](docs/EXPERIMENT_LOG.md) 中记录各基准集得分、误报数、耗时与费用。

---

## 3. 协作铁律（防止线上翻车）

1. **严守数据集使用边界（`train/` 与 `data/` 职责分离）**：
   - `train/` 是赛事官方给出的 A 榜训练数据集，反映官方真实日志规模、信噪比与标注口径；
   - `data/` 是团队自行收集整理的高质量参考数据集（含 `data/bench_dev`、`data/bench_blind` 等），**只能作为测试集用于泛化能力观测与回归参考，严禁当作训练集使用**。
   - 严禁为了拉高 `data/` 上的本地分数，而在检测规则、核心见证过滤、图桥接、裁决阈值或提示词中引入针对自收集语料特定噪声形态的激进剪枝与特化逻辑。任何算法改动必须基于通用安全与操作系统语义成立，且需以官方真实分布及线上 B 榜指标为首要判断依据。
2. **严禁针对特定数据集硬编码过拟合**：禁止写死场景名、主机名、用户名、IP、样本文件名或特定商业软件白名单。所有过滤、关联与归因规则必须建立在通用操作系统与网络安全语义之上，以泛化到未知盲测场景。
3. **严禁泄露密钥或提交大文件**：绝不提交 `.env`、`OPENAI_API_KEY`、`train/`、`data/`、`*.zip`、`*.tar`、`.local-output/`。
4. **保持运行时零第三方依赖与 `uv` 环境管理**：
   - 运行时严格限定 Python 3.12 标准库；开发工具（如 `ruff`）通过 `uv` 管理。如确需引入运行时依赖，必须通过 `uv add` 管理并执行 `make export-req` 更新 `requirements.txt`（容器线上运行环境无公网访问）。
5. **保持官方容器契约不变**：不要改动 `Dockerfile` 的 `ENTRYPOINT ["python", "-m", "submission_agent.runner"]`、`USER root`、`contest.contract.version="2"`；不要在 `$ANSWER_PATH` 写出除 `<场景名>/predict.json` 和 0 字节 `done.txt` 之外的任何文件；不要向只读的 `$DATA_PATH` 写入数据。
6. **保持单向无环分层依赖**：严格遵守 `schema` → `parsers` → `detectors` → `env` → `tools` → `context` → `orchestration` → `app` 依赖方向，禁止跨层回环引用。
7. **合并前必跑检查**：
   ```bash
   make lint
   make test
   make eval PROFILE=rule_only
   ```
   提交镜像前必须构建 `linux/amd64` 镜像，在 `--network none` 与只读 `DATA_PATH` 模式下完成容器契约冒烟验证。
