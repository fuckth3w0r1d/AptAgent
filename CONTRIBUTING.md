# 团队协作与开发规范

本仓库采用基于标准库的轻量化流水线设计，按职责边界解耦为日志解析、跨场景背景差分、通用规则、精确实体图与大模型裁决模块，并通过声明式配置支持无侵入实验对比。

---

## 1. 模块分工边界

| 方向 | 主要目录 | 职责与核心指标影响 |
| --- | --- | --- |
| **A. 官方日志流式解析** | `submission_agent/parsers/` | 按文件分组流式解析 6 类官方格式（eCAR、Sysmon/Security XML、Zeek JSONL、Syslog、Web 访问日志、Bash 历史），提取精确关系键 |
| **B. 跨场景差分与通用规则** | `submission_agent/novelty/`、`submission_agent/detectors/` | 模板归一化、跨场景文档频率（DF）计算与通用 ATT&CK 行为规则，过滤常规企业背景并保留未知攻击原语 |
| **C. 精确实体图与聚簇** | `submission_agent/graph/` | 基于 `objectID`/`actorID`/`ProcessGuid`/`logon_id`/`session_id`/`uid` 还原进程生命周期与跨主机因果链，防止容器与公共外部 IP 过度合并 |
| **D. 大模型裁决与 TA 校准** | `submission_agent/llm/`、`submission_agent/pipeline/` | OpenAI 兼容流式客户端、预算与超时守卫、两阶段簇分诊/事件级裁决、跨上游容灾与 ATT&CK v19 Top-3 多样化选证 |
| **E. 评测、压测与打包** | `scripts/`, `configs/`, `tests/` | 本地评测、完整背景留出集构建、误差诊断、单元测试与提交镜像打包 |

---

## 2. 扩展与实验方式

### 新增或调整通用规则
1. 在 `submission_agent/detectors/universal_rules.py` 中补充通用 ATT&CK 行为规则；若规则在真实企业背景中可能高频触发，将其加入 `BG_SUPPRESSIBLE_RULES` 或配合图层局部频次约束。
2. 在 `tests/` 补充正负例单元测试，验证零误报与召回效果。

### 新增实验配置（A/B 对比）
1. 不要直接破坏 `configs/default.json`，先在 `configs/profiles/` 下新建配置或通过 `--patch` 叠加参数进行对比评测。
2. 每次重要实验请在 [docs/EXPERIMENT_LOG.md](docs/EXPERIMENT_LOG.md) 追加指标、费用与耗时记录。

---

## 3. 协作铁律（防止线上翻车）

1. **严禁针对 A 榜或留出集硬编码过拟合**：禁止写死场景名、主机名、用户名、特定样本文件名或软件名称白名单。所有检测、关联与减噪逻辑必须基于通用安全与操作系统语义，以泛化到 B 榜 21 个盲测场景。
2. **严禁泄露密钥或提交大文件**：绝不提交 `.env`、`OPENAI_API_KEY`、`train/`、`data/`、`*.zip`、`*.tar`、`.local-output/`。
3. **保持运行时零第三方依赖与 `uv` 环境管理**：
   - 运行时优先使用 Python 3.12 标准库；如确需新增运行时依赖，使用 `uv add <pkg>` 并同步执行 `make export-req` 更新 `requirements.txt`（容器运行环境无公网访问）。
4. **保持官方容器契约不变**：不要改动 `Dockerfile` 的 `ENTRYPOINT`、`USER root`、`contest.contract.version="2"`；不要在 `$ANSWER_PATH` 写出除 `<场景名>/predict.json` 和 `done.txt` 之外的任何文件；不要写入只读的 `$DATA_PATH`。
5. **合并前必跑检查**：
   ```bash
   make lint
   make test
   make eval PROFILE=rule_only
   ```
   提交镜像前必须构建 `linux/amd64` 镜像并完成容器契约验证。
