# 赛题规则与核心优化策略速查

> 原文见 [competition-rule.md](../competition-rule.md) 与官方初始工程 README。本文提炼关键硬约束、计分数学以及已发现的文档差异。

---

## 1. 赛题规模与硬约束

| 维度 | 约束 | 工程含义 |
| --- | --- | --- |
| 场景规模 | A 榜 3 个公开场景；B 榜 **21 个独立盲测场景** | 不可写死场景名或主机名；各场景完全隔离 |
| 单场景日志量 | A 榜实测约 **20.9 万 – 40.9 万条**（181 – 357 MB），但真值攻击记录仅 **21 – 27 条**（< 0.015%） | 典型的极度不平衡“大海捞针”；必须先用确定性规则/统计过滤 >99.9% 背景噪声，绝不能直接全量喂给 LLM |
| 总运行时限 | **60 分钟**（从容器启动到写出 `done.txt` 或退出，全部 21 场景共享） | 平均每场景须控制在 **< 2.5 分钟**（建议解析+检测+关联 < 20s，LLM < 90s，留足 5 分钟安全缓冲） |
| 总模型费用限额 | **`competition-rule.md` 为 3 元**，初始 Docker README 写 5 元 | **存在文档差异，本仓库默认按更严格的 `3.0 元` 上限执行硬熔断**（B 榜 21 场景均摊约 **0.14 元/场景**） |
| 网络与权限 | 容器**无公网**，仅能访问注入的 `OPENAI_BASE_URL` 内网网关；默认 `root` 运行；`DATA_PATH` 只读 | 依赖必须在 `docker build` 时装完；不得写 `DATA_PATH`；`ANSWER_PATH` 只能放 `<场景>/predict.json` 与 `done.txt` |
| 提交格式 | `docker save -o {镜像名}_{tag}.tar ...`；镜像名仅小写字母/数字/`-`/`_`/`.`，tag 不用 `latest` | 使用 `make package` 自动校验命名与导出 |

---

## 2. 计分公式与战略洞察

单场景满分 100 分，B 榜取 21 个场景算术平均（缺失/无效按 0 分计入分母）：

$$\text{Score} = 30 \times F1_{\text{TA}} + 20 \times F1_{\text{ID}} + 50 \times \text{StepScore}$$

1. **攻击步骤调和得分 `StepScore`（50 分 — 最高权重！）**
   $$\text{StepScore} = \frac{2 \times R_{\text{step}} \times P_{\text{ID}}}{R_{\text{step}} + P_{\text{ID}}}$$
   - `R_step`：每个攻击步骤只要 `physical_id_set` 命中其**任意 1 条**真值证据即算覆盖。
   - `P_ID`：`physical_id_set` 的精确率。
   - **关键结论**：`P_ID` 直接决定 **70% 的分数**（50 分 StepScore + 20 分 F1_ID）！宁可谨慎提交高置信证据，绝不能“撒大网”引入大量误报——误报不仅不增加步骤命中，还会把 `StepScore` 和 `F1_ID` 同时拉崩！

2. **物理记录集合 `F1_ID`（20 分）**
   - A 榜观察显示，同一攻击动作往往同时出现在多个采集源（如 `ecar.json` + `windows_event_sysmon.xml` + `windows_event_security.xml`，或 `ecar.json` + `syslog.log` / `zeek`）。
   - **关键结论**：一旦确认某条高置信种子事件，通过**同主机 + 同 PID/UID + 极窄时间窗（如 ±2~5 秒）的精确跨源关联**，可以在几乎不牺牲 `P_ID` 的前提下显著拉升 `R_ID` 和 `F1_ID`！

3. **TA 阶段证据 `F1_TA`（30 分）**
   - 每个 TA 仅检查前 **3 个** 候选 ID（**重复 ID 会占用名额**，第 4 位及以后虽不计分但仍须是非空字符串）。
   - 任意一个前 3 候选命中该 TA 真值即算 TP；提交错误 TA 或前 3 全未命中均计 FP（真实 TA 未命中还同时计 FN）。
   - 注意：A 榜 `uat4356` 中出现了 `TA0112`（非传统 Enterprise `TA0001`–`TA0043` 范围），因此校验仅限制正则 `^TA\d{4}$`，不要过度收窄合法 TA 列表。
   - **关键结论**：对每个高置信识别出的 TA，按置信度倒序去重输出 **最多 3 条**最具代表性的物理 ID（尽量覆盖不同日志源或不同核心动作，提高 3 选 1 命中率）。

---

## 3. 官方模型清单与调用避坑

- `OPENAI_MODEL` 是 **JSON 数组字符串**，必须用 `json.loads` 解析，不能用 `.split(",")`。
- 思考控制统一通过请求体顶层字段 `reasoning_effort`（或 OpenAI SDK 的 `extra_body={"reasoning_effort": ...}`），**不要传 `thinking`**。
- **各模型 `reasoning_effort` 与价格差异（特别注意 `400` 报错风险）**：

| 模型名（精确小写） | 输入 (元/1M) | 输出 (元/1M) | 关闭思考 (`none`) | 推荐安全 `reasoning_effort` | 定位 |
| --- | ---: | ---: | --- | --- | --- |
| `hy4-flash` | 0.5 | 2.0 | 传 `none` 返回 200 但仍思考 | `low` / `medium` / `high` / `max` | 极低成本初筛/批量核验 |
| `glm-5.3-flash` | 0.8 | 2.8 | **不可传 `none`（返回 400）** | `low` / `medium` / `high` / `max` | 低成本快推理 |
| `deepseek-v4.1-flash` | 2.0 | 8.0 | 支持 `none` | `none` / `low` / `high` / `max`（注意 README 提示不支持 `medium`） | 性价比主力推理 |
| `hy4` | 6.0 | 18.0 | 支持 `none` | `none` / `low` / `medium` / `high` / `max` | 复杂链复核 |
| `glm-5.3` | 8.0 | 28.0 | **不可传 `none`（返回 400）** | `low` / `medium` / `high` / `max` | 复杂链复核 |
| `deepseek-v4-pro` | 9.0 | 27.0 | 传 `none` 返回 200 但仍思考 | `low` / `medium` / `high` / `max` | 高难度兜底 |

本仓库 `submission_agent/llm/catalog.py` 已内置以上校验与自动校正机制，防止因传错 `reasoning_effort` 导致 400 错误。
