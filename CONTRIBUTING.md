# 团队协作与开发规范

本仓库采用**按流水线阶段解耦 + 注册表插拔 + 声明式配置**设计，支持多人并行开发而尽量避免代码冲突。

---

## 1. 模块分工边界

建议团队按以下 5 条独立开发线分工，各自有清晰接口边界：

| 方向 | 主要目录 | 职责与核心指标影响 |
| --- | --- | --- |
| **A. 日志解析与特征工程** | `submission_agent/parsers/` | 补全各日志类型字段提取（Sysmon/Security EventData、eCAR properties、Zeek TLS/HTTP/DNS/Files、Syslog/Web/Bash），提升吞吐与字段覆盖 |
| **B. 检测器与噪声过滤** | `submission_agent/detectors/` | 新增 Sigma 风格高置信规则、基线频次异常检测、良性运维白名单，提升候选召回同时严控误报 |
| **C. 实体关联与攻击链** | `submission_agent/correlator/` | 跨源同事件关联（如 eCAR ↔ Sysmon ↔ Security XML ↔ Zeek）、进程树/会话/IP/时间窗聚合，重点拉高 `StepScore` 与 `F1_ID` |
| **D. LLM Agent 与 Prompt** | `submission_agent/llm/` | 优化上下文压缩、攻击链研判与剪枝（保 `P_ID`）、TA 战术证据 Top-3 排序（保 `F1_TA`）、多模型路由与费用控制 |
| **E. 评测、分析与配置** | `scripts/`, `configs/`, `tests/` | 误差分析工具、交叉实验配置、性能压测与 Docker 提交回归检查 |

---

## 2. 如何扩展一个新组件

### 新增检测器（Detector）
1. 在 `submission_agent/detectors/` 新建文件（如 `sigma_windows.py`），继承 `BaseDetector`。
2. 实现 `reset()`，并按需实现流式 `process_event(event, context) -> list[CandidateHit]` 与/或统计汇总 `finalize(context) -> list[CandidateHit]`。
3. 使用 `@DetectorRegistry.register("sigma_windows")` 注册，并在 `submission_agent/detectors/__init__.py` 导入。
4. 在 `configs/profiles/<your_exp>.json` 的 `detectors.enabled` 中启用并通过 `make eval PROFILE=<your_exp>` 对比分数。

### 新增或替换整套 Pipeline 策略
1. 在 `submission_agent/pipeline/` 继承 `BaseAnalyzer` 实现 `analyze(ctx: ScenarioRunContext) -> ScenarioPrediction`。
2. 使用 `@AnalyzerRegistry.register("my_pipeline")` 注册，并在 `submission_agent/pipeline/__init__.py` 导入。
3. 在 `configs/profiles/` 新建 profile 指定 `"analyzer": "my_pipeline"` 即可进行无侵入 A/B 评测。

### 新增实验配置（A/B 对比）
- **不要直接破坏 `configs/default.json`**，先在 `configs/profiles/` 下新建配置文件验证有效后再合入默认配置。
- 每次重要实验请在 [docs/EXPERIMENT_LOG.md](docs/EXPERIMENT_LOG.md) 追加一行指标与耗时记录。

---

## 3. 协作铁律（防止线上翻车）

1. **严禁针对 A 榜 3 个场景硬编码过拟合**：禁止写死场景名、主机名（如 `WKS-ENG-021`）、用户名、特定样本时间戳或文件路径。所有检测逻辑必须基于通用攻击行为语义（进程链、命令特征、权限变更、跨源异常、网络 IOC 模式等），以泛化到 B 榜 21 个盲测场景。
2. **严禁泄露密钥或提交大文件**：绝不提交 `.env`、`OPENAI_API_KEY`、`train/`、`data/`、`*.zip`、`*.tar`、`.local-output/`。
3. **统一用 `uv` 管理第三方依赖并同步导出**：
   - 运行时依赖使用 `uv add <pkg>`，开发工具使用 `uv add --dev <pkg>`，并提交更新后的 `pyproject.toml` 与 `uv.lock`。
   - 新增或更新运行时依赖后，务必执行 `make export-req`（即 `uv export --frozen --no-dev --no-hashes --no-emit-project -o requirements.txt`）并提交 `requirements.txt`；比赛运行容器**无公网访问**，所有包必须在 `docker build` 阶段装完。
4. **保持官方容器契约不变**：不要改动 `Dockerfile` 的 `ENTRYPOINT`、`USER root`、`contest.contract.version="2"`；不要在 `$ANSWER_PATH` 写出除 `<场景名>/predict.json` 和 `done.txt` 之外的任何调试文件；不要写入只读的 `$DATA_PATH`。
5. **合并前必跑检查**：
   ```bash
   make sync
   make lint
   make test
   make eval PROFILE=rule_only
   ```
   提交镜像前必须用 `make build TARGET_PLATFORM=linux/amd64` + `make train-test` 在容器内完整跑通。

---

## 4. 分支与提交建议

- `main`：始终保持可构建、可测试、可随时打包提交的稳定版本。
- `feat/<module>-<desc>`：功能开发分支（如 `feat/parser-sysmon-fields`、`feat/correlator-process-tree`、`feat/llm-chain-verifier`）。
- `exp/<name>`：探索性实验分支，验证有效并整理干净后通过 PR 合入 `main`。
