# AptAgent 改进方案与交接说明（v7 → v8）

本文档面向接手推进的同学，力求独立可读：先说明项目目标与约束，再说明当前代码状态和已验证结果，然后给出按优先级排序的完整改进方案，每一项都写明问题、证据、代码位置、修改方案和验收方式，最后给出评测方法与尚未完成的交付事项。

---

## 1. 项目目标与硬约束

### 1.1 赛题要点

完整规则见 [competition-rule.md](../competition-rule.md)，摘要见 [RULES_SUMMARY.md](RULES_SUMMARY.md)。

- 输入：`DATA_PATH` 下若干相互独立的场景，每个场景 20 万–40 万条多源日志（eCAR、Sysmon/Windows Security XML、Zeek、Linux Syslog、Web 访问日志、Bash 历史），其中只有 20 条左右是攻击记录。
- 输出：每个场景一个 `predict.json`（`physical_id_set` 与 `ta_physical_ids`），全部完成后写 `done.txt`。
- 计分：单场景 `Score = 30 × F1_TA + 20 × F1_ID + 50 × StepScore`。
  - `StepScore` 是“攻击步骤召回率”与“物理 ID 精确率”的调和平均，每个步骤命中任意一条真值即算覆盖。
  - `F1_TA` 中每个战术只检查前 3 个候选 ID，多报或错报战术都计 FP。
  - 存在纯良性场景：只要提交 1 条记录，该场景从 100 分变为 0 分；反过来，攻击场景整体判成良性同样是 0 分。
- 资源：全部场景共享 60 分钟；模型费用 A 榜 3 元（3 个场景）、B 榜 21 元（21 个场景）。
- 可用模型（`OPENAI_MODEL` 为 JSON 数组）：`deepseek-v4.1-flash`、`glm-5.3-flash`、`hy4-flash`、`glm-5.3`、`hy4`。**主力模型保持 `deepseek-v4.1-flash`，不再做异构强模型对比。**

### 1.2 工程约束（必须遵守）

- Python 3.12 标准库实现，运行时零第三方依赖；本地环境用 `uv` 管理（`.venv/bin/python`、`~/.local/bin/uv`）。
- 代码中不写注释和 docstring；迭代后的代码要看起来是一次写成的，不留“原来/改为”之类痕迹。
- 不硬编码场景名、主机名、IP、用户名、恶意文件名；不解析非官方日志格式（如 `audit.log`、`fast.log`、squid 代理日志）。
- 不修改锁定留出集 `data/holdout_fullbg/`，它只用于验收，不用于调参。
- 临时文件放在 `.local-output/` 下并在结束后清理，不写 `/tmp`。
- 不要执行 `git push`，推送由项目负责人执行。
- `.env` 中保存了本地联调用的 API Key，不得打印、修改或提交。

---

## 2. 当前代码状态（v7）

### 2.1 分支与工作区

- 分支 `dev`，基线提交 `c9aa941`（v6）。全部 v7 改动目前**尚未提交**，新增文件包括 `submission_agent/harness/`、`submission_agent/pipeline/id_selection.py`、`tests/test_v7_harness_and_safety.py`。
- 单元测试 39 项全部通过：`.venv/bin/python -m unittest discover -s tests`；静态检查通过：`~/.local/bin/uv run ruff check submission_agent scripts tests`。

### 2.2 架构概览

详细说明见 [ARCHITECTURE.md](ARCHITECTURE.md)，这里只列出与改进方案相关的结构：

```mermaid
flowchart TD
    A["多进程首扫：解析全部场景，提取归一化模板"] --> B["跨场景背景模型（文档频率 + A 榜良性先验）"]
    B --> C["单场景候选：新颖记录 ∪ 通用行为规则命中"]
    C --> D["精确实体图与聚簇（进程树、登录会话、Zeek uid、横向桥接）"]
    D --> T{"四级执行档位"}
    T -->|"档位 1/2"| L1["环 1 调查智能体：6 个只读取证工具"]
    T -->|"档位 3"| F3["两阶段分诊 + 事件级裁决"]
    T -->|"档位 4"| F4["确定性高置信簇"]
    L1 -->|"判攻击"| L2["环 2 独立复核者（只减不增）+ 仲裁者"]
    L1 -->|"判良性且存在强多信号簇"| BA["良性结论独立审计"]
    L1 -->|"中途失败"| F3
    L2 --> L3["环 3 战术专家 + 校准与 Top-3 选证"]
    BA --> L3
    L3 --> H["主机连贯性守卫 → 物理 ID 上限截断 → 输出"]
    F3 --> H
    F4 --> H
```

关键文件：

| 文件 | 内容 |
| --- | --- |
| [agent_loop.py](../submission_agent/harness/agent_loop.py) | 三环编排 `HarnessRunner`：调查循环、复核/仲裁、良性审计、战术专家、高思考强度配额 |
| [forensic_tools.py](../submission_agent/harness/forensic_tools.py) / [evidence_basket.py](../submission_agent/harness/evidence_basket.py) | 6 个只读取证工具、`E#` 别名与可引用白名单、查询缓存 |
| [cluster_prompts.py](../submission_agent/llm/cluster_prompts.py) | 全部系统提示词与消息构造 |
| [client.py](../submission_agent/llm/client.py) / [budget.py](../submission_agent/llm/budget.py) | 流式客户端、并发信号量、预算预占/结算 |
| [novelty_cluster.py](../submission_agent/pipeline/novelty_cluster.py) | 档位路由、两阶段降级流程、确定性输出 |
| [id_selection.py](../submission_agent/pipeline/id_selection.py) | 统一输出收口：主机连贯性守卫 + 物理 ID 上限截断 |
| [ta_calibrator.py](../submission_agent/pipeline/ta_calibrator.py) | 战术置信度过滤、语义证据池补齐 Top-3 |
| [entity_graph.py](../submission_agent/graph/entity_graph.py) | 实体图、聚簇、簇卡片、`host_cohesion_filter` |
| [baseline.py](../submission_agent/novelty/baseline.py) / [templates.py](../submission_agent/novelty/templates.py) | 跨场景背景模型与模板归一化 |
| [universal_rules.py](../submission_agent/detectors/universal_rules.py) | 通用 ATT&CK 行为规则 |
| [runner.py](../submission_agent/runner.py) | 容器入口、预算自动缩放、3 路场景并发 |

### 2.3 本轮（v7 后半段）已完成的关键修复

1. **复核者与仲裁者改为“只减不增”**：只能在主调查结论范围内保留或裁剪，不能新增簇或事件。修复前 apt29-adfs 因复核者新增 43 条事件产生 20 个 FP。
2. **主机连贯性守卫** `ScenarioEntityGraph.host_cohesion_filter`：存在强规则锚点主机（规则分 ≥ 0.85）时，其他主机必须与锚点有因果关联（结果集内的横向流量/登录、跨簇关联、共享稀有外网 IP、或攻击时间窗内的稀有主机对流量），否则整台主机的事件被剪除。没有强锚点时不做任何剪枝。在 46 个带真值的场景上验证：真值集合零误剪；apt29-adfs 两次运行的 20/42 个 FP 全部剪除且 TP 不变。
3. **调查循环“随时可用”结果**：中途失败时保留最近一次有效的攻击结论，不再整体丢弃。
4. **完整降级链**：harness 无结果且时间允许时先运行两阶段裁决，再考虑确定性输出（LOO 场景下确定性结果可能完全错误，apt28 曾因此 0 分）。
5. **良性结论独立审计**：调查智能体判良性但存在强多信号簇时，复核者在全新上下文中审一次。实测所有纯良性场景都不存在强多信号簇，因此该机制对纯良性场景无影响。
6. 打通 `harness` 与 `pipeline` 的循环导入（抽出 `id_selection.py`，`pipeline/__init__` 不再急切导入分析器）；跨簇关联提示中的簇号加入可引用白名单；中止日志带上模型响应片段；verdict 同义词归一化。

---

## 3. 已验证结果

### 3.1 离线确定性（`rule_only`，零模型调用）

| 数据集 | 均分 | 说明 |
| --- | ---: | --- |
| A 榜 `train/`（含先验） | 95.00 | apt28 100、apt29-adfs 100、uat4356 85；75/75 TP、0 FP |
| 锁定留出集 `data/holdout_fullbg/`（6 场景、176 万条） | 94.10 | 79/80 TP、0 FP；纯良性场景 100 |
| 官方格式外部场景（3 个 `ext-*`） | 97.50 | 100 / 100 / 92.50 |

### 3.2 联机（`deepseek-v4.1-flash` 主力）

| 数据集 / 配置 | 均分 | 明细 | 费用 | 墙钟 |
| --- | ---: | --- | ---: | ---: |
| 锁定留出集，`default`，3 路并发 | **97.98**（v6 为 97.61） | 100 / 100 / 95 / 100 / 92.90 / 100，0 超时，纯良性 100 | 0.587 元 | 297 s |
| A 榜严格留一法（关闭先验），最新代码 | **95.00** | 100 / 100 / 85，75/75 TP、0 FP | 0.495 元 | 233 s |
| 外部盲测 `v4_blind_sim`（4 场景，修复中期代码） | 98.93 | 18/18 TP、0 FP | 0.202 元 | 76 s |
| 官方格式外部场景（3 个，修复中期代码） | 96.39 | 13/13 TP、0 FP | 0.184 元 | 152 s |

按留出集外推 21 个场景：约 17 分钟、约 2.1 元，远低于 60 分钟 / 21 元限额。

### 3.3 已观察到的不稳定现象（改进方案的主要依据）

同一代码、同一场景多次联机运行，结果差异很大：

| 运行 | apt28 | apt29-adfs | uat4356 | 原因 |
| --- | ---: | ---: | ---: | --- |
| live2 | 100 | 100 | 84 | — |
| live3 | 100 | 多报 3 个战术 | **0** | 复核者否决整个场景 |
| live4 | 100 | 68 | 85 | 复核者新增 43 条事件（已修复） |
| live5 | 94 | 57 | 83 | 调查智能体拉入另一主机的例行管理活动（已修复） |
| live6 | 100 | 94 | 85 | 多报 1 个战术 |
| 某次运行 | **0** | 94 | **0** | apt28 调查中止后确定性输出错误；uat4356 调查判良性（均已加降级与审计） |
| live7 | 100 | 100 | 85 | uat4356 调查因 JSON 解析问题中止，被两阶段降级接住 |

结论：**真正的瓶颈是单次采样的随机性被多处“一票否决”放大**，而预算只用了约 10%–25%。下一阶段的核心思路是把闲置预算转化为多样本投票带来的稳定性。

---

## 4. 改进方案

优先级含义：P0 会直接造成整场景 0 分或整次运行失败，必须先修；P1 影响召回、精确率或稳定性，收益明确；P2 为体验、性能和代码简化。建议按“阶段 A → B → C → D → E”的顺序推进，每个阶段结束都按第 5 节做一轮回归。

### 阶段 A：正确性与稳健性（P0，改动小、收益确定）

**A1. 任一场景解析失败导致整次运行无答案**
- 位置：`runner.py:184` 调用 `CrossScenarioBaseline.build` 外层没有异常保护；`baseline.py:82` 的 `list(pool.map(...))` 只要一个 worker 抛错就整体失败；`index_loader.py:196/204/251` 遇到越界行号或不安全路径直接抛 `ValueError`。异常一路传到 `main()`，只写 `done.txt`，所有场景 0 分。`runner.py:263` 的确定性回退会重新构图并再次失败。
- 方案：基线按场景单独捕获异常，失败场景不计入文档频率；索引加载遇到越界行号时跳过并记录日志；单场景构图失败时输出空预测而不是重试同样的构图。
- 验收：构造一个 `Label_Index.json` 含越界行号的场景，其余场景仍正常输出。

**A2. 工具查询缓存吞掉结果**
- 位置：`forensic_tools.py:534-557`，结果在检查本轮字符预算之前就写入 `query_cache`；被截断或省略的输出再次查询只会得到 “DUPLICATE QUERY SKIPPED”。缓存挂在 `EvidenceBasket` 上，调查者与复核者共用，复核者唯一的一轮查询可能被浪费。被截断的事件也会注册别名并计入 `discovered_*`，进而更容易触发高思考强度。
- 方案：只缓存实际完整展示给模型的输出；复核者使用独立缓存；被截断的事件不计入 `discovered_*`。
- 验收：单元测试覆盖“第一次查询被截断、第二次同样查询能拿到完整结果”。

**A3. JSON 修复的边界情况（live7 中 uat4356 中止的直接原因）**
- 位置：`client.py:592-602`，输出被截断时会退而返回最后一个内层字典（例如工具参数或某条草稿战术），里面没有任何预期的键；此时 `raw_json` 非空，`agent_loop.py:179` 不触发修复重试，最终走到 `invalid_verdict_after_nudge`。
- 方案：只接受至少包含一个预期顶层键（`action`、`verdict`、`confirmed_clusters`、`tactics` 等）的字典，否则视为解析失败并进入修复流程。
- 验收：单元测试覆盖“截断的 finalize JSON 只剩内层 dict”的情况。

**A4. 提示词中的收益描述失真，推动模型偏向判良性**
- 位置：`cluster_prompts.py:37` 与 `:84` 写有 “P_ID controls 70% … Step Recall controls 50% … TA F1 controls 30%”，数字既加不起来也夸大了精确率权重；`:38` 只强调“纯良性场景 1 个 FP 即 0 分”，没有说明“攻击场景判良性同样 0 分”；`:51` 要求“一轮内立即判良性”。
- 方案：改为准确、对称的描述：给出真实公式；明确两类 0 分风险是对称的；良性快速通道只用于“所有候选簇都明显是例行噪声”的情况，并要求至少检查一次排名最高的规则簇。
- 验收：A 榜留一法与留出集纯良性场景均不退化。

**A5. 主机连贯性守卫的漏判**
- 位置：`entity_graph.py:431` 用 `"login" in event_type` 判断登录，而 `WinSec:4624` 和 syslog 的 sshd 登录事件类型都不含 “login”，Windows 网络登录与 SSH 横向因此不形成主机对；`:452` 对整个场景中超过 8 条记录的主机对一律视为例行流量，工作站到 DC/文件服务器的流量天然很多，导致这条路径对服务器基本失效；`:396` 只有规则分 ≥ 0.85 的主机才算锚点。
- 方案：把 4624、4648、sshd Accepted 纳入登录判定；“例行”的判断改为比较攻击时间窗内与全场景的频率比，而不是全局计数；`pair_records` 在构图时预计算一次（目前每次调用都扫描全部事件，且被调用两次：`agent_loop.py` 与 `id_selection.py`）。
- 验收：沿用 `.local-output` 中的校验思路：在全部带真值的场景上 `gold_pruned` 为空，且 apt29-adfs 的历史 FP 预测仍被剪除。校验脚本需要重新编写（本轮的临时脚本会被清理），逻辑是：构图 → 对真值集合和历史预测分别调用 `host_cohesion_filter` → 统计剪除前后的 TP/FP。

**A6. RFC3164 syslog 年份推断错误**
- 位置：`registry.py:131/137` 优先从场景目录名推断年份。A 榜目录 “2024-05-30-apt28” 的数据实际在 2023-12-30 到 2024-01-01 之间并跨年。B 榜若出现无年份的 syslog，时间会整体偏移一年或在 1 月处错位，跨源时间关联全部失效。
- 方案：年份只从同场景其他带完整时间戳的数据推断；对 12 月 → 1 月跨年按相对前一条事件 ±6 个月修正。
- 验收：单元测试覆盖跨年 syslog 序列。

**A7. Zeek ISO 时间戳被丢弃**
- 位置：`zeek.py:16` 只接受数值型 `ts`，ISO 字符串型 `ts` 被置为 `None`，所有 ±12 秒的流量匹配随之失效。
- 方案：数值解析失败时回退到 `parse_iso_timestamp`。

### 阶段 B：投票式编排，把闲置预算转化为稳定性（P0/P1，核心架构升级）

背景事实：
- `client.py:246` 只在 `reasoning_effort == "none"` 时发送 `temperature`，`low`/`high` 档实际使用网关默认采样，配置里的 `temperature: 0.0` 不生效；DeepSeek 开启思考时本来也会忽略 temperature。因此开启推理就无法得到确定性输出，只能接受随机性并用投票吸收。
- 当前有四套重叠的单样本判定机制（良性复查、良性审计、复核否决、仲裁），任意一个样本判良性都可能导致 0 分；高思考强度配额每场景 2 次，`_is_complex_attack`（`agent_loop.py:707-723`）几乎总是返回真，调查阶段常常把配额用光，仲裁者因此不可用，一个 `low` 档复核者判良性就会走 `veto_benign_conservative` 清空整个场景。

**B1. 首轮判定改为多样本投票**
- 方案：用 K 个并行的单轮调用（不带工具）独立给出 `verdict` 与候选簇。多样性来源：网关默认采样的随机性，加上簇卡片顺序扰动（前 35 张固定，其余随机）。
- 汇总规则：至少 2/K 判攻击即按攻击处理（攻击场景先验更高）；簇按 ≥ ⌈K/2⌉ 票入选为初始假设，低票簇作为“待查线索”交给后续带工具的调查智能体。全部 K 票判良性才直接判良性。
- 之后只运行一次带工具的调查智能体，以投票结果为初始假设去补全多阶段步骤。
- K 随场景剩余时间自适应：剩余 > 200 秒用 5，> 120 秒用 3，否则用 1；只汇总已完成的样本。
- 线程安全：`EvidenceBasket` 的 `_counter` 与 `query_cache` 不是线程安全的，并行样本需在主线程统一注册别名，或每个样本使用独立的只读视图。
- 成本估算：约 +0.15 元/场景，增加一个约 20 秒的串行阶段。

**B2. 复核改为 3 个低思考强度并行样本**
- 方案：按簇多数决裁剪；只有 ≥ 2/3 判良性才否决整个场景；删除“高思考强度配额用完就直接否决”的路径和单次仲裁者否决。
- 成本估算：约 +0.06 元/场景。

**B3. 战术判定改为投票 + 结构化证据表**
- 现状问题：`ta_calibrator.py:337-341` 在模型没给出有效别名时会从语义池补证据，而语义池很宽松（任意外联都进 TA0011，任意文件创建都进 TA0005，`:115-173`），凭空编出的战术永远有“证据”，这是多报 1–3 个战术的放大器；同一战术出现两次时后者覆盖前者（`:354`）；模型给出的置信度普遍在 0.85–0.95，阈值 0.60/0.72/0.78 几乎不起过滤作用。
- 方案：
  1. 消息只构建一次，并行发送 5 次；战术保留条件为 ≥ 3/5 票，或有规则锚定时 ≥ 2/5 票；证据按票数做 Borda 排序后取前 3。
  2. 部分样本不提供调查智能体的草稿战术，避免锚定。
  3. 输入改为“逐步骤证据表”：按时间与进程分桶，每行附上规则命中和语义池给出的候选战术，让模型逐行接受或拒绝，而不是自由生成。
  4. 校准器要求：非高先验战术必须至少有 1 个模型给出的有效别名或规则支撑，否则丢弃，不再由语义池凭空补证据。
- 成本估算：约 +0.12 元/场景。

**B4. 删除高思考强度配额相关的启发式**
- 涉及：`_is_complex_attack`、`high_fp_risk`、`large_uncertain`、深度复盘轮次。实测高思考强度调用并不明显更慢（5–67 秒），但自我复盘带来的增益不如独立样本投票。保留“超时后同模型降为 low 再切换备用模型”的容错逻辑。

**B5. 良性审计换成合适的角色**
- 现状：`_audit_benign_verdict` 复用复核者系统提示，而该提示要求“保护精确率、只能保留或裁剪”，现在却要它推翻良性结论，还禁止查询并要求置信度 ≥ 0.75，推翻概率天然很低；另外把复核者的 `objections` 当作攻击摘要传给了战术专家（`agent_loop.py:666`）。
- 方案：B1 落地后，良性复查、良性审计都由“首轮投票”统一承担，可以删除；若暂时保留，需要独立的、立场中性的提示词，并允许一轮查询。

**B6. 并发与时间预算配套**
- 3 个场景 worker × 5 个并行样本，峰值约 15 个在途请求；当前 `max_inflight_requests=4` 会让每个投票阶段排队约 4 轮，单场景增加 60–120 秒，重场景可能顶到 380 秒的时间片。
- 方案：先在本地确认网关限流，再把 `max_inflight_requests` 提到 8–10；修正 `client.py:298-305` 中请求截止时间在获取信号量之前就开始计算的问题（排队时间被算进请求超时，超时后还会按预期 token 记费，而请求可能根本没发出去）。
- 预算估算：每场景约 0.45–0.6 元，B 榜约 11.5 元（有效预算 19.3 元），A 榜约 1.7 元（有效预算 2.76 元）。

**B7. 预算记账一致性**
- 超时调用已在全局预算里结算，但没有扣减 `HarnessRunner.rem_budget/spent_cny`（`agent_loop.py:146-151`）；两阶段降级流程从完整的场景预算重新计算（`novelty_cluster.py:313`）；调度层 `remaining_counter` 要等场景结束才递减（`runner.py:210/281`），并发启动的 3 个场景都会拿到 1.35 元额度。目前有全局预占兜底不会超支，但单场景分配不准确，投票上线后需要修正。

### 阶段 C：改善模型看到的信息（P1）

**C1. 簇卡片去重：同模式大量近似卡片稀释注意力**
- 证据：uat4356 无先验时，75 张初始卡片中约 60 张是同一模式 `systemd → java -jar service-healthcheck.jar --target <不同域名>`，只是目标域名不同；真正的攻击簇 C001 恰好是这个模式里的“异常个体”（目标为裸 IP 且证书自签名）。大量近似卡片占满名额，也让模型难以注意到异常个体。
- 方案：在 `select_stratified_clusters` 中按“归一化签名”（去掉域名/IP/临时文件名后的进程链）分组，每组只展示 1–2 张代表卡片并注明“同模式共 N 个簇，异常成员：……”，异常成员按规则分、外网 IP 稀有度、证书异常等排在前面。释放出的名额给其他模式的簇。
- 验收：uat4356 无先验时攻击簇仍在前 10，初始卡片中不同模式的数量明显增加。

**C2. 簇卡片字段**
- 位置：`entity_graph.py:2009-2021`。规则按字母序只取前 4 个而不是按分数；没有最高规则分、新颖度和用户名（用户名是区分管理员活动和攻击者的关键字段）；摘要只取按创建时间排序的前 5 个进程，常常是无害的父 Shell；进程排序时 `create_ts` 为空被当作 0 排在最前（`:1968`）；去重合并后的卡片只更新了事件数（`:2064`），主机和规则还是旧的；整张卡片截断到 440 字符。
- 方案：规则按分数排序并附战术；加入用户、源/目的 IP、持续时间、最高规则分；摘要优先展示带规则命中或新镜像的进程；合并卡片同步更新主机与规则。

**C3. 工具输出中的事件行**
- 位置：`schema.py:117-151` 的 `to_prompt_line`，工具输出每行上限 280 字符，时间/主机/来源/事件类型/镜像/父镜像排在命令行之前，命令行实际只剩约 80 字符，目的地址与 URL 排在命令行之后也一起被截掉；有域名时隐藏目的 IP；eCAR 登录、Zeek ssl/dns/files 不显示源 IP，也不显示传输字节数（模型看不到外传数据量）。
- 方案：字段顺序改为“事件类型、短主机名、时间、命令行、目的地址/URL、字节数”，上限提到 400 字符，删除与事件类型前缀重复的来源字段。

**C4. 对话回填与上下文压缩**
- 位置：`agent_loop.py` 中 10 处把模型上一轮输出截断为 600/700 字符再回填，finalize 的 JSON（别名列表、草稿战术）常被截断；`_maybe_compact_messages(max_chars=28000)` 约 9k token 就开始压缩，压缩后只保留调用头，全部 `E#` 证据丢失，且没有告诉模型旧别名仍然有效。
- 方案：回填时保留完整 JSON（或至少完整保留 `action`/`verdict`/簇号/别名字段）；压缩阈值提高到 80k 字符以上（按 2 元/百万输入 token 计，60k 字符上下文每次调用约 0.04 元），压缩时保留带规则或新镜像标记的行，并提示“已出现的别名仍然有效”。

**C5. 带诱导性的伴生簇标签**
- 位置：`agent_loop.py:573` 的 “[COMPANION CLUSTER ON COMPROMISED HOST]” 暗示应当纳入，而 `:613` 又要求“不要遗漏次级攻击步骤”，与“拉入例行管理活动”的现象一致。
- 方案：改为中性表述，例如 “OTHER HIGH-SIGNAL CLUSTER ON SAME HOST (may be unrelated)”。

**C6. 解析器漏掉的关键字段**
- Sysmon 1：`ParentCommandLine`（只在 `CommandLine` 为空时使用）、`OriginalFileName`（识别改名二进制）、`IntegrityLevel`、`CurrentDirectory`；Sysmon 7：`Signed`/`SignatureStatus`；Sysmon 8 使用 `SourceProcessGuid`（大小写与 10 号事件不同），解析器只认 `SourceProcessGUID`（`windows_xml.py:136`），导致 object_id 为空；Sysmon 15 的 `Contents`；4104 的分片重组（`ScriptBlockId`/`MessageNumber`）；4648 的 `NetworkAddress`/`NetworkPort`（`entity_graph.py:1503` 要求 4648 有源 IP，因此这条关联永远不触发）；4624 的 `TargetLinkedLogonId`；5145 的 `ShareName`/`RelativeTargetName`。
- eCAR：`target_process_uuid`（可精确关联 lsass 等目标进程）、失败原因与状态码。
- Zeek：conn 的 `duration`/`history`/字节数、http 的请求/响应体长度、x509 的 `san.dns`/有效期。
- 方案：按需解析并放入 `extra`，在事件行与卡片中展示对判定最有用的字段。

**C7. 提示词去 A 榜化**
- 提示词中有明显来自训练集的例子（“cat /etc/shadow decoy”、C2_SELF_SIGNED_IP_CERT、“repeated implant modification”、“tampering/inspecting security appliance binaries”、“wiping crash dumps”），存在过拟合 A 榜的风险。改为通用表述，具体例子只保留 ATT&CK 官方层面的描述。

### 阶段 D：确定性层的召回与泛化（P1）

**D1. 簇去重会丢事件**
- 位置：`entity_graph.py:2029-2069`，同签名组只保留代表簇，其余成员从 `self.clusters` 中消失，`inspect_cluster` 也查不到；同一主机上重复的攻击动作（多次执行同一命令、周期性回连）会丢召回；签名只取前两台主机与前 5 个进程中的 2 段，容易误撞。
- 方案：其余成员保留为可检索的子簇（与 C1 的卡片分组配合），只降权不删除。

**D2. IP 到主机映射只用发起侧**
- 位置：`entity_graph.py:570-581`，投票只来自 eCAR 出站流量、Sysmon 3 发起方、DHCP 和 4624 工作站字段。从不主动外连的服务器 IP 得不到映射，横向目标主机为空（`:1347`）；映射不随时间变化，DHCP 换租后会出错。
- 方案：增加 eCAR 入站流量的目的 IP、Sysmon 3 被动方的目的 IP、`SourceHostname`/`DestinationHostname` 投票；映射带时间段。

**D3. 主机名规范化**
- 位置：主机名以记录内字段为准（eCAR hostname、XML Computer、syslog host），而 Bash、Web、Zeek 使用目录名；两者不一致时同一台 Linux 主机会被拆成两个，Bash/sudo/会话关联断开。
- 方案：以目录名为规范名，记录内主机名作为别名映射。

**D4. 文件桥新加入的种子进程不向下展开**
- 位置：`entity_graph.py:1222-1275` 在向下 BFS（`:1125-1140`）之后才加入新种子，被投递后执行的载荷的子进程不会被展开。
- 方案：文件桥之后对新增种子再做一次向下展开。

**D5. 跨场景背景模型在 21 个场景下的风险**
- 位置：`baseline.py:147/152`，21+3 个场景时 `high_df=9`、`mid_df=5`。同一攻击手法若在 ≥ 9 个 B 榜场景中出现且归一化后完全相同，会被判为强背景，`BG_SUPPRESSIBLE_RULES`（`universal_rules.py:109`）中的规则（含 `LATERAL_REMOTE_EXEC`、`DISCOVERY_RECON`、`CRED_SHADOW_ACCESS`）也会被抑制。
- 方案：高文档频率时还要求跨场景平均局部频次足够大；规则分 ≥ 0.86 的规则不受背景抑制。

**D6. 归一化与命名硬编码**
- `templates.py:155` 按用户名做子串替换，用户名为 “sys”/“dev”/“app” 时会改写 “system32”、“/dev/null”，产生只属于该用户的模板，形成 FP；应只替换完整路径段或完整 token。
- `is_sensor_host` 的 `startswith("sensor-")`（`entity_graph.py:370`）、`templates.py:16/18` 的主机名前缀表与 `example`/`corp.local`、`_SYSTEM_USERS` 里的 “sysstat”、`_CONTAINER_BASENAMES` 中的 postman/code/teams/slack/webex/outlook（`entity_graph.py:59-68`）都属于命名硬编码。容器进程不向下传播、外联也被忽略，而 `code tunnel`、借助 Teams 投递都是真实存在的 LOTL 手法。传感器识别只保留“只有 Zeek 日志而没有终端日志”的数据特征判断。

**D7. 规则覆盖缺口**
- Sysmon 13 与 eCAR 注册表的 Run 键、Startup 目录/systemd 单元/authorized_keys 文件写入、eCAR 对 `/etc/shadow` 的读取、4720 新建用户、SSH/4625 暴力破解聚合（“Invalid user” 未被解析，`linux_logs.py:31`）、PowerShell `-ec` 缩写（`universal_rules.py:11`）。
- 稀有外网 IP 阈值在 4 处不一致（≤15/20/30，`entity_graph.py:401/1442/1548/2095`），统一为一个常量。
- Kerberoast 阈值、连贯性时间窗等按 A 榜调出的参数，只能在留出集上验证，不能在 A 榜上调。

**D8. 先验泄漏导致 A 榜评分偏乐观**
- `a_board_bg_templates` 由 A 榜非真值事件生成，本地在 A 榜评测 `default` 配置时当前场景自己的良性模板已在先验中。所有阈值调参请以 `leave_one_out` 与留出集为准。

**D9. 非官方格式解析违反约束**
- `linux_logs.py:26` 的 `_SQUID_LOG_RE`（squid 代理日志）应删除；`registry.py:104` 对文件名 “access.log/access_log” 的匹配需确认只用于官方 Web 访问日志格式。

### 阶段 E：性能与简化（P2）

**E1. 性能**
- 每个场景完整解析两遍（基线进程一遍、构图一遍），`Label_Index.json` 每个场景被加载 3 次以上（`index_loader.py:63/82`）。可在基线阶段缓存解析结果或只缓存构图需要的字段。
- 3 路场景并发使用线程（`runner.py:284`），构图是纯 CPU 计算，受 GIL 限制实际串行；21 个场景构图约 7–9 分钟，评测机较慢时会翻倍。可改为进程池构图（需要考虑图对象的传递成本），或至少保证投票阶段的网络等待与构图重叠。
- 每个场景保留约 77% 的事件对象，3 路并发内存约 1 GB 以上；可只保留种子、可关联索引需要的事件以及登录/终止事件。
- 可能退化为平方级的循环：`entity_graph.py:1311-1328`（种子进程 × Web 命中 × Zeek uid，扫描类场景会爆）、`:1355`（每条横向流量扫描全部登录）、`:1390/1509/1607`（每次遍历全部种子进程）、`:1222-1233`（全部进程 × 本主机文件生产者的子串匹配）。按主机建立种子索引并按时间排序后二分查找。
- 基线构建没有截止时间（`baseline.py:82`），worker 数取 `min(cpu, 4)`；需要加时间守卫。

**E2. 简化与删除**
- 两阶段降级流程（`novelty_cluster.py:188-644`）重复实现了模型调用、簇解析、伴生簇与修复提示，并维护两份系统提示词。B1 落地后可改为“用新样本重跑一次 harness，失败再走确定性输出”，删除整套两阶段流程。
- 6 个角色的模型列表完全相同，`routine_models` 与 `models` 一致，`escalate` 参数实际无作用；思考强度几乎处处被 `effort_override` 覆盖，配置中各角色的 `reasoning_effort` 不生效。可简化为“全局模型列表 + 每个调用点显式指定思考强度”。
- 客户端 `chat_completion` → `chat_completion_outcome` 加线程局部 `last_outcome`/`last_call_timed_out` 的层层包装，可合并为一个直接返回 `CallOutcome` 的函数。
- 未使用的代码：`BudgetTracker.can_spend/record_usage`、`InvestigationProposal.used_high_effort/was_triaged`、`ToolBatchResult.new_clusters/new_events`、`max_events_in_prompt`、`schema.AttackChain`、`action_bucket`、`runner.load_indexed_records`、`ParserRegistry.register/_custom_matchers`、`UniversalRule` 的 `fields/sources/match_all`、`entity_graph.py:525/563/647` 中走不到的分支、`ZEEK_STREAMS` 中官方 10 类之外的条目。
- 重复实现：`_short_user` 有两份（`entity_graph.py:232`、`templates.py:133`）；`_DROP_BACKGROUND_EVENT_TYPES` 与 `_SKIP_NOVELTY_EVENT_TYPES` 基本重叠；`_mark_process_signals` 中四段几乎相同的循环可合并。
- 别名解析：`evidence_basket.py:70` 用 `search` 匹配，`"pr-07f1…623e5bc"` 会被解析为 `E5`，应改为完整匹配并允许外层括号或空格；`ta_calibrator.py:296` 只做精确查找，与 basket 的归一化不一致（`"E012"` 一边能解析另一边不能）。工具去重键使用原始参数 JSON，`"C1"` 与 `"C001"` 不被视为重复。

---

## 5. 评测方法与验收标准

### 5.1 常用命令

离线命令在普通环境即可运行；联机命令需要网络访问模型网关。本地网关（SiliconFlow）要求模型名带组织前缀，运行时通过 `OPENAI_MODEL` 覆盖，**不要修改 `.env`**：

```bash
.venv/bin/python -m unittest discover -s tests
~/.local/bin/uv run ruff check submission_agent scripts tests

.venv/bin/python scripts/evaluate_all.py --data-dir train --output-dir .local-output/eval-train-rule --profile rule_only
.venv/bin/python scripts/evaluate_all.py --data-dir data/holdout_fullbg --output-dir .local-output/eval-holdout-rule --profile rule_only

bash -c 'set -a; source .env; set +a; unset AGENT_BUDGET_CNY; export OPENAI_MODEL='\''["deepseek-ai/DeepSeek-V4.1-Flash","zai-org/GLM-5.3-Flash","tencent/Hy4-preview"]'\''; .venv/bin/python scripts/evaluate_all.py --data-dir train --output-dir .local-output/eval-train-loo --profile leave_one_out'
bash -c 'set -a; source .env; set +a; unset AGENT_BUDGET_CNY; export OPENAI_MODEL='\''["deepseek-ai/DeepSeek-V4.1-Flash","zai-org/GLM-5.3-Flash","tencent/Hy4-preview"]'\''; .venv/bin/python scripts/evaluate_all.py --data-dir data/holdout_fullbg --output-dir .local-output/eval-holdout-live --profile default'
```

外部场景：`data/external/v4_blind_sim/`（4 个盲测场景）、`data/external/adapted_b_sim/` 中的 `ext-benign-zero-attack`、`ext-webshell-zeek-exfil`、`ext-multihost-winrm-sam`（官方格式）。`adapted_b_sim` 中的 `ext-cc*` 系列使用 auditd 等非官方格式，不作为评测依据。`data/external/scenarios/` 下的 cyberclear/dapt 样本同样混有非官方格式，只用于“真值不被误剪”之类的结构性校验。

### 5.2 验收标准

由于联机结果存在随机性，**任何联机结论都至少要重复 3 次运行**，报告均值和最差值，而不是单次最好值。

| 项目 | 要求 |
| --- | --- |
| 单元测试与静态检查 | 全部通过；每个修复都有对应单元测试 |
| A 榜 `rule_only` | 不低于 95.00 |
| 留出集 `rule_only` | 不低于 94.10，纯良性场景 100 |
| A 榜严格留一法联机，3 次 | 均值 ≥ 95，**任一场景任一次不出现 0 分** |
| 留出集联机，3 次 | 均值 ≥ 97.98，纯良性场景 3 次均为 100，0 超时 |
| 外部盲测与官方格式外部场景 | 均值不低于 98.93 / 96.39 |
| 资源外推（按留出集折算到 21 个场景） | 墙钟 ≤ 40 分钟，费用 ≤ 15 元 |

---

## 6. 尚未完成的交付事项

1. **提交代码**：v7 全部改动尚未提交，需要在 `dev` 分支整理提交（不要 `git push`，由负责人推送）。
2. **更新 [EXPERIMENT_LOG.md](EXPERIMENT_LOG.md)**：补充第 3 节中的 v7 离线与联机结果表。`ARCHITECTURE.md`、`RULES_SUMMARY.md`、`README.md` 已同步到 v7。
3. **镜像构建与离线契约验证**：
   - `IMAGE_NAME=apt-agent TAG=v7 TARGET_PLATFORM=linux/amd64 sh scripts/package_submission.sh`（或 `make package IMAGE_NAME=apt-agent TAG=v7 TARGET_PLATFORM=linux/amd64`）。
   - 检查镜像元数据：`linux/amd64`、`USER root`、`ENTRYPOINT ["python", "-m", "submission_agent.runner"]`、`LABEL contest.contract.version="2"`。
   - 用 `--network none` 与只读挂载在 `train/` 上做冒烟测试，确认生成 `predict.json` 与 `done.txt`，并用 `scoring/score_predictions_v2.py` 评分返回 `status=ok`。
4. **清理**：本轮产生的临时评测目录与脚本已从 `.local-output/` 删除，现存的 `local`、`submissions`、`sqlite-cache`、`v5-*` 为此前已有目录。后续推进中产生的临时文件同样放在 `.local-output/` 下，结束后清理。

---

## 7. 推荐推进顺序

```mermaid
flowchart LR
    A["阶段 A：P0 稳健性修复"] --> R1["回归：单测 + rule_only + 联机各 1 次"]
    R1 --> B["阶段 B：投票式编排"]
    B --> R2["回归：A 榜 LOO 与留出集各 3 次"]
    R2 --> C["阶段 C：模型输入质量"]
    C --> D["阶段 D：确定性层召回与泛化"]
    D --> R3["完整回归 + 资源外推"]
    R3 --> E["阶段 E：性能与简化"]
    E --> P["打包 v8 镜像并做离线契约验证"]
```

阶段 B 是收益最大的一步：它直接针对“单样本随机性被一票否决放大”这一主要失分原因，并且能在不更换主力模型的前提下利用当前闲置的约 75% 预算。阶段 A 中的 A1（解析失败导致全盘 0 分）虽然在本地从未触发，但在 21 个未知场景上一旦触发损失最大，应最先修复。
