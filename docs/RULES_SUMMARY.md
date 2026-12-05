# 赛题规则与计分约束说明

原文见 [competition-rule.md](../competition-rule.md)。本文汇总运行约束、计分公式与平台实测模型清单。

## 1. 运行约束

| 维度 | 约束 | 工程含义 |
| --- | --- | --- |
| 场景规模 | A 榜 3 个训练场景；B 榜 21 个独立盲测场景 | 遍历 `DATA_PATH` 下全部场景，不硬编码场景名、主机名或用户名 |
| 单场景日志量 | A 榜 20.9 万 – 40.9 万条，其中攻击记录 21 – 27 条 | 必须通过跨场景差分与实体聚合过滤 99%+ 背景噪声后再交由模型判定 |
| 总运行时限 | 全部场景共享 60 分钟（从容器启动到写出 `done.txt` 或退出） | B 榜 21 场景以 3 路场景并发处理，单场景时间切片按并发度折算；剩余时间不足时自动关闭模型调用并回退确定性路径 |
| 总费用限额 | 平台限额 A 榜 3.0 元、B 榜 21.0 元（按实际输入与输出 token 计费，含思考 token） | 未显式设置 `AGENT_BUDGET_CNY` 时，系统代码默认执行严格封顶：A 榜（`<=3` 场景）封顶 3.0 元（准入 2.76 元、硬熔断 2.925 元）；B 榜（`>3` 场景）封顶 20.0 元（准入 18.80 元、硬熔断 19.50 元）。显式设置 `AGENT_BUDGET_CNY` 时尊重显式预算配置；超时和无 usage 场景按保守口径记账 |
| 网络与权限 | 容器无公网，仅访问 `OPENAI_BASE_URL`；默认 `root` 运行；`DATA_PATH` 只读 | 运行时零在线装包；`ANSWER_PATH` 只放 `<场景名>/predict.json` 和 `done.txt` |
| 提交格式 | `docker save -o {镜像名}_{tag}.tar ...` | 镜像名仅小写字母、数字和 `-` `_` `.` |

## 2. 计分公式

单场景满分 100 分，B 榜取 21 个场景算术平均（缺失或格式无效计 0 分）：

$$\text{Score} = 30 \times F1_{\text{TA}} + 20 \times F1_{\text{ID}} + 50 \times \text{StepScore}$$

- `StepScore`（50 分）：步骤召回率 `R_step` 与物理记录精确率 `P_ID` 的调和平均。每个步骤命中任意 1 条真值证据即算覆盖，误报会同时拉低 `StepScore` 和 `F1_ID`（共占 70 分）。
- `F1_ID`（20 分）：`physical_id_set` 去重后的精确率与召回率调和平均。攻击记录通常覆盖恶意进程及会话的完整生命周期及其在 eCAR、Sysmon、Windows Security、Syslog、Zeek 中的对应事件。
- `F1_TA`（30 分）：每个 TA 仅检查前 3 个候选 ID（重复 ID 占用名额），任一命中即计一次 TP；提交错误 TA 或前 3 个均未命中计 FP。ATT&CK v19 战术编号包含 15 个战术（含 `TA0112` Defense Impairment）。

## 3. 模型清单与计价

`OPENAI_MODEL` 为 JSON 数组字符串，通过 `json.loads` 解析；思考强度通过顶层 `reasoning_effort` 字段传递。官方价目表与线上实测可用模型如下：

| 模型名称 | 输入单价 (元/1M) | 输出单价 (元/1M) | 关闭思考 (`none`) | `reasoning_effort` 取值 |
| --- | ---: | ---: | --- | --- |
| `hy4-flash` | 0.5 | 2.0 | 传 `none` 返回 200 但仍会思考 | `none`、`low`、`medium`、`high`、`max` |
| `glm-5.3-flash` | 0.8 | 2.8 | 不支持（传 `none` 返回 400） | `low`、`medium`、`high`、`max` |
| `deepseek-v4.1-flash` | 2.0 | 8.0 | 支持 | `none`、`low`、`medium`、`high`、`max`（工程路由统一使用 `none` 与 `low`：初筛 `triage` 使用 `none`，调查、盲区审计、终审裁决与战术归因统一使用 `low`，避免 `medium` 档位兼容风险与空思考截断） |
| `hy4` | 6.0 | 18.0 | 支持 | `none`、`low`、`medium`、`high`、`max` |
| `glm-5.3` | 8.0 | 28.0 | 不支持（传 `none` 返回 400） | `low`、`medium`、`high`、`max` |

`submission_agent/llm/catalog.py` 对上述模型执行价格核算、合法 `reasoning_effort` 映射以及模型选择。
