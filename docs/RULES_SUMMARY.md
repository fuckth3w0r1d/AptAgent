# 赛题规则与计分约束说明

费用按赛道最新限额公告执行。其余运行约束与计分公式见[原始赛题规则](../competition-rule.md)。

## 1. 运行约束

| 维度 | 约束 | 工程含义 |
| --- | --- | --- |
| 场景规模 | A 榜 3 个训练场景；B 榜 21 个独立盲测场景 | 遍历 `DATA_PATH` 下全部场景，不硬编码场景名、主机名或用户名 |
| 单场景日志量 | A 榜 20.9 万 – 40.9 万条，其中攻击记录 21 – 27 条 | 必须通过跨场景差分与实体聚合过滤 99%+ 背景噪声后再交由模型判定 |
| 总运行时限 | 全部场景共享 3600 秒（从容器启动到写出 `done.txt` 或退出） | 内部按 3450 秒调度，21 场均摊约 164.3 秒，包含扫描、模型调用和写盘 |
| 总费用限额 | A 榜 3.0 元，B 榜 20.0 元，输入与输出按实际 token 计费，含思考 token | 3 场运行的内部安全线为 2.85 元。21 场自动配置 19.95 元，内部安全线约 18.95 元 |
| 网络与权限 | 容器无公网，仅访问 `OPENAI_BASE_URL`；默认 `root` 运行；`DATA_PATH` 只读 | 运行时零在线装包；`ANSWER_PATH` 只放 `<场景名>/predict.json` 和 `done.txt` |
| 提交格式 | `docker save -o {镜像名}_{tag}.tar ...` | 镜像名仅小写字母、数字和 `-` `_` `.` |

启用 LLM 和 `auto_scale_budget_by_scenarios` 时，按发现的全部场景数 N 选择预算。N ≤ 3 取 3.00 元，N ≥ 4 取 `min(20.00, max(3.00, round(N × 0.95, 2)))`。显式 `AGENT_BUDGET_CNY` 优先，含零预算。两榜均保留 5% 费用余量，常规单场分配 0.90 元。前序场景的节余可滚存，A 榜每场最多 1.35 元，B 榜最多 1.80 元。每个后续场景预留 0.20 元，显式小预算下保底随可用均摊额度缩小。发起请求前按输入字节上界及完整输出上限预留费用，返回 usage 后按实结算。

常规分诊使用 `deepseek-v4.1-flash/low`（4096 tokens），常规事件裁决使用 `glm-5.3/low`（6144 tokens）。高价值争议优先交另一旗舰以 low 档复核（8192 tokens），其次尝试首裁模型的 medium 档，DeepSeek 映射为 low。全局剩余时间均摊低于 105 秒时，只走快速模型并关闭复核与续页。低于 60 秒时快速调用仍受单场截止时间限制，窗口不足则使用确定性结果。

首轮展示最多 140 条事件。若仍有至少 8 条高信号未展示事件，且单场剩余至少 90 秒、可用额度至少 0.20 元，可再审一页，最多 120 条。仅成功并入新确认事件时，运行元数据中的 `continuation_page_used` 为 true。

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
| `deepseek-v4.1-flash` | 2.0 | 8.0 | 支持 | `none`、`low`、`high`、`max` |
| `hy4` | 6.0 | 18.0 | 支持 | `none`、`low`、`medium`、`high`、`max` |
| `glm-5.3` | 8.0 | 28.0 | 不支持（传 `none` 返回 400） | `low`、`medium`、`high`、`max` |

`submission_agent/llm/catalog.py` 对上述模型执行价格核算、合法 `reasoning_effort` 映射以及模型选择。
