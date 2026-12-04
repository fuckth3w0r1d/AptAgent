# AptAgent 系统架构说明

AptAgent 是一个完全基于 Python 3.12 标准库构建的多源异构日志多步攻击链发现智能体。系统遵循单向无环的五层解耦架构（`schema` → `parsers` → `detectors` → `env` → `tools` → `context` → `orchestration` → `app`），将确定性遥测处理环境与上层多角色大模型编排彻底分离。底层环境能够在零模型调用条件下独立生成合规且高精度的确定性检查点；上层显式状态机编排则在预算与时间允许时调用跨家族模型协同完成初筛、盲区原始日志审计、自主取证调查、红蓝对抗挑战、多模型终审裁决与 ATT&CK v19 战术归因。

## 1. 五层架构与核心数据流

```mermaid
flowchart TD
    A["应用边界层 app/：发现全部场景、清理残留产物、按 A/B 榜计算预算与时间分片"] --> B["多进程跨场景首扫：parsers/ 流式解析异构日志，env/baseline.py 建立模态归一化跨场景基线与实体稀缺度统计"]
    B --> C["build_env 节点：单遍流式入库全量无损 ScenarioTelemetryStore + 单事件/序列检测器 + 精确实体图与 5 类因果桥接"]
    C --> D["核心证据分离（Core Witness vs Ambient）+ 确定性检查点预生成 + 分层抽样 75 张候选簇卡片"]
    D --> T{"执行档位与模型可用性"}
    T -->|"离线 / 档位 4 / 预算或时间不足"| FIN["finalize 节点：4 级优先物理准入裁剪（≤260）、v19 战术清洗、原子写入与落盘回读校验"]
    T -->|"在线（档位 1–3）且无候选簇"| BS["blindspot_audit 节点：面向全量原始存储的高门槛盲区审计（捕获零规则纯 LOTL）"]
    T -->|"在线（档位 1–3）且存在候选簇"| TR["triage 节点：配置驱动跨家族 3 票初筛（DeepSeek none 主力 + HY4 辅助，前 35 卡固定、后段扰动）"]
    TR -->|"全票良性且无全图强信号"| BS
    TR -->|"攻击共识 / 强信号复核"| INV["investigate 节点：自主调查智能体（8 个只读取证工具 + 渐进式 DFIR 技能 + 账本压缩）"]
    BS -->|"确认为良性"| FIN
    BS -->|"检出跨事件实证 LOTL"| INV
    INV -->|"良性且未审计且无强信号"| BS
    INV -->|"攻击提案或存在强规则争议"| CH["challenge 节点：条件触发独立蓝队红蓝对抗（高风险案优先跨家族强模型，向终审透传建议剔除簇与别名）"]
    CH --> ADJ["adjudicate 节点：多模型终审投票 + 事件组批量排除（G1..Gk）+ 强规则与多规则传感器阶段防遗弃 + 会话生命周期保护 + 软审计主机连贯性守卫"]
    ADJ -->|"终审确认良性"| FIN
    ADJ -->|"终审确认攻击事件集"| TA["ta_attribute 节点：全量语义 TA 池 + 3 路跨家族 Borda 投票与步骤/信源多样化 Top-3 选证"]
    TA --> FIN
```

## 2. 底层确定性环境与检测底座

### 2.1 异构流式解析层（`submission_agent/parsers/`）

解析层采用“先按文件路径分组、再按单文件顺序流式读取”的方式处理每个场景的 `Label_Index.json`，在保证单条记录解析异常完全隔离的前提下，支持 8 大类企业遥测源：

- **eCAR JSONL**（`ecar.py`）：解析进程创建/终止、文件读写删、模块加载、网络连接、注册表与用户会话登录，保留精确 `objectID`、`actorID`、`logon_id`、`session_id`；
- **Windows Event XML**（`windows_xml.py`）：支持 Sysmon、Security、System、PowerShell Operational（含 `WinPS:4104` 多分片有界重组与仅头部打分）、WMI-Activity（`WinWMI:5861`）、Application/MsiInstaller（`WinApp:1040/1042` 并自动从远程安装 URL 中提取裸 IP 与域名）、BITS-Client（`WinBits:59`）、Defender、TaskScheduler 与 WinRM，同时支持 `<UserData>` 与无名 `<Data>` 回退解析；
- **Zeek JSONL**（`zeek.py`）：覆盖 `conn`、`dns`、`http`、`ssl`、`files`、`x509`、`smtp`、`smb_files`、`smb_mapping`、`dce_rpc`、`dhcp` 等 10 余类网络协议日志，保留 `uid`、`fuid`、`conn_uids` 与证书链引用；
- **Linux Auditd**（`auditd.py`）：内置 `AuditdSequenceAssembler`，按 `(host, audit_seq)` 将同一次系统调用拆分的 `SYSCALL`、`EXECVE`、`PROCTITLE`、`CWD`、`PATH`、`SOCKADDR` 行聚合并解码十六进制命令行与 IPv4 `saddr`；
- **Web 与结构化安全日志**（`structured_logs.py`、`linux_logs.py`）：通过内容格式嗅探自动识别 Apache/Nginx CLF 访问日志、IIS W3C（支持 `#Fields:` 动态列头解析并自动过滤注释头）、Apache/Nginx 错误日志、Suricata Fast 告警、Wazuh JSON 告警、通用 JSONL、键值日志、RFC5424/RFC3164/ISO Syslog 与 Bash 历史记录。

### 2.2 全量无损紧凑遥测存储（`submission_agent/env/telemetry_store.py`）

为消除“事件未进实体图即对上层智能体彻底不可见”的盲区，`ScenarioTelemetryStore` 在构图首遍流式扫描时将场景全部原始记录以字符串驻留表与紧凑元组形式全量索引，并建立按主机时间排序数组、倒排实体 Token 索引与源文件行号偏移表：

- 40 万条量级场景（如 `uat4356` 的 409,495 条记录）常驻内存增量实测仅约 **126 MB**；
- 支持毫秒级全场景指示器检索、主机时间窗回溯、高频/稀有实体排行统计，以及按 `physical_id` 按需回读原始日志全文。

### 2.3 跨场景基线与双层行为检测（`submission_agent/env/baseline.py`、`submission_agent/detectors/`）

- **跨场景软先验与实体稀缺度**：在在线场景数达到 5 个及以上时，对仅在 A 榜先验中出现而在当前测试批次中从未出现（`b_other == 0`）的模板启用软降权而非一票硬杀；对跨 A/B 两榜均得到印证的背景模板则直接判定为强背景。同时引入实体级稀缺度统计（外部 IP、非常规域名、自签证书主体、外部发件人，排除公共云/CDN/CA 基础设施域与 OCSP/CRL）和 `PERIODIC_BG` 定时节律分类器（基于时间间隔中位数与变异系数识别周期性运维任务）。
- **单事件通用规则 + 语义战术池 + 有状态序列检测**：`universal_rules.py` 按领域拆分为进程访问/远线程、Windows 遥测、注册表、文件与模块、网络与 Web、Syslog、进程创建与命令行 8 个扁平评估器，覆盖 PowerShell 编码解码与 4104 恶意脚本块（严格区分纯执行 `TA0002` 与独立规避原语 `TA0005`）、LOLBin 代理执行、LSASS 掩码读取、跨进程远线程注入、UAC 绕过注册表劫持与执行链、WMI/WinRM/PsExec 远程执行、服务/计划任务/注册表/Cron/Systemd/SSH 公钥持久化、双层 URL 解码 Web 利用与 Webshell 落盘、裸 IP 远程 MSI 安装、裸 IP 自签 TLS 证书与高危反向 Shell 端口 C2、日志清除与审计策略破坏（`TA0112`）、网卡混杂模式嗅探、敏感归档与命令行外传及勒索批量加密（`TA0040`）；`ta_semantics.py` 位于检测层统一产出语义战术候选池并区分规则主/次战术，确保 `context/` 层无须反向依赖 `orchestration/`；`sequence_detectors.py` 以有状态滑动窗口捕获“认证爆破转成功登录”、“Web 扫描转漏洞利用”、“可疑文件落盘转持久化注册”与“因果锚定的外部高频端口探测/垂直扫描（`ZeekReconBurstDetector`）”四类多事件攻击序列。

### 2.4 精确实体图、五类因果桥接与核心证据分离（`submission_agent/env/`）

- **实体图与分阶段簇构建**（`models.py`、`graph_builder.py`、`cluster_builder.py`、`cluster_ranking.py`、`causal_bridges.py`）：`models.py` 沉淀 `ProcessNode`、`EntityCluster`、`DisjointSet` 与共享实体归一化原语；`graph_builder.py` 负责单遍流式建图、时间感知 IP→主机映射与事件挂载；`cluster_builder.py` 以分阶段无嵌套流程串联 Zeek 绑定、种子进程树展开、Bash/Sudo 关联、文件生产消费桥、Web 子进程桥、横向移动桥与共享稀缺外部 IP 聚合，并调用 `causal_bridges.py` 挂接 5 类跨源因果桥（`<Execution ProcessID>` 宿主进程桥、持久化与安全审计配置反向桥、SMTP 投递桥、SMB/AD/慢速会话桥与同主机 Web/Auditd 内容桥）；`cluster_ranking.py` 负责簇物化、摘要卡片渲染（含完整 PowerShell 解码预览）、去重排序、跨簇关联边生成与分层 75 卡抽样。
- **核心证据与背景分离**（`witness_extractor.py`）：每个候选簇显式维护 `core_witness_ids` 与 `ambient_ids`。非安全敏感的常规注册表变更、无规则命中的句柄/管道/归档删除事件、`conhost.exe` 辅助进程、Windows Update/Defender 常规系统目录、同一安装目录厂商软件对其自身非可执行缓存文件的读写删、静态资源 `zeek:files`、无规则 `Sysmon:7` 自镜像与核心 OS 加载器/CLR AOT 预编译镜像（同时保留 `mscoreei.dll` 与 `eCAR:MODULE:LOAD` 关键记录）、无规则非可执行编译/临时文件写入（`.cs`/`.cmdline`/`.tmp`/`.pdb`/`.etl`/`.log`）、无规则本机/内网基础设施端口（53/88/123/135/137/138/389/636/3268/3269）与动态高端口（`>=49152`）连接、以及非稀缺域名 `Sysmon:22` 查询均自动路由至 `ambient_ids`。超限截断（`cap_physical_ids`）优先保全规则命中与敏感共享 `WinSec:5145`，并完整保留攻击进程生命周期事件（含进程终止记录）。
- **软审计主机连贯性守卫**（`cohesion_guard.py`）：结合高置信规则锚点、跨源族互证、显式横向连接、慢速因果桥与共享稀有外联实体评估主机间因果连通性，同时融合智能体账本记录的跨主机因果边（`extra_causal_host_pairs`），仅剪除无因果证据支撑的旁观噪音主机。

## 3. 取证工具、上下文工程与多角色编排层

### 3.1 统一工具契约与 8 个只读取证工具（`submission_agent/tools/`）

所有工具通过 `ToolSpec` 与 `ToolRegistry` 统一声明接口、校验参数并记录调用统计，`EvidenceBasket` 负责维护稳定的事件短别名（`E1..En`）、结构化可见性白名单与截断回滚保护：

| 工具名称 | 功能说明 |
| --- | --- |
| `inspect_cluster` | 查看任意候选簇的 `core_witness`（或按需包含 `ambient`）事件明细，并将该簇纳入可引用白名单 |
| `list_clusters` | 按主机、遥测源或关键词在全场景所有簇中进行全量检索 |
| `search_indicator` | 同时检索实体图与全量无损 `ScenarioTelemetryStore`，超长时输出主机/源类型/时间跨度分面 |
| `search_host_timeline` | 按主机与中心时间戳检索全量原始存储与图事件的时序上下文（最大窗口 ±1800s） |
| `trace_lateral_links` | 追踪跨主机横向端口连接、登录事件与慢速 AD/SMB 因果桥 |
| `expand_event_context` | 将任意 `E#` 展开为完整进程树、会话登录、关联 Zeek 流与非系统文件写入溯源 |
| `get_entity_baseline` | 统计镜像、文件路径、外联 IP 或域名的场景内主机/用户分布、时间节律（`PERIODIC_BG` vs 突发）及跨场景频率 |
| `read_event_detail` | 按 `E#` 从原始日志文件中回读未截断的原始记录正文（适用于长 4104 脚本块、计划任务 XML、Auditd 与 JSON 告警） |

### 3.2 上下文工程（`submission_agent/context/`）

- **渐进式 DFIR 领域技能挂载**（`skills.py`）：依据当前场景实际出现的遥测模态与触发信号，动态按需注入对应的取证检验清单（含无规则纯 LOTL 审计、Web/Auditd 联查、Windows 持久化/Kerberos/SMB、Linux 主机与 Zeek 网络跨源联查 `linux_zeek_cross_source` 以及良性运维与扫描器辨别），避免向无关场景塞入冗长提示词。
- **账本优先上下文压缩与分组证据视图**（`compactor.py`、`assembler.py`）：`compactor.py` 通过结构化协议接口读取调查账本，保持 `context/` 层对 `orchestration/` 零运行时依赖，在多轮调查对话接近字符预算上限时保留系统提示、首轮总览、账本摘要及全部已引用 `E#` 事件行；`assembler.py` 为终审阶段自动生成 100% 覆盖重复无规则事件的分组摘要（`G1..Gk`），支持多模型按组批量排除伴生噪声。

### 3.3 显式状态机编排与跨家族模型路由（`submission_agent/orchestration/`、`submission_agent/llm/`）

`StateGraph[InvestigationState]` 串联 8 个原子节点，共享 `cluster_selection.py` 的确定性选簇、伴随簇检索、跨阶段保护与并行槽位调度原语，支持节点前硬预算/剩余时间中止检查并随时回退至构图检查点：

1. **`build_env`**：构图、建库、保存确定性高危簇清单并预生成确定性检查点，按剩余预算与时间决定执行档位（1–4）；
2. **`triage`**：严格遵循角色配置的 3 票初筛（主力 `deepseek-v4.1-flash` 走 `effort=none` 极速路径，赛场可用时自动混编 `hy4-flash`，避免高延迟慢模型阻塞初筛），仅在全票良性且全图无强信号簇时跳过调查直接进入盲区审计；
3. **`blindspot_audit`**：在任何场景以“良性”结案前执行高门槛原始遥测审计，基于全量存储的稀有实体、罕见命令与非标准通道线索捕获零规则纯 LOTL 攻击；若确认为常规运维则安全输出空预测；
4. **`investigate`**：多轮工具取证调查智能体（支持每轮 1–4 路并行工具调用、良性早退前自动展开强信号簇核验、遵循直接因果收敛原则防止无关常规簇膨胀），将已验证假设与跨主机因果边写入 `InvestigationLedger`；
5. **`challenge`**：针对零强规则攻击提案、分歧初筛、盲区升级、多主机提案或高背景占比提案，条件触发独立上下文的蓝队对抗审查（高风险误报边界案优先由跨家族 `glm-5.3` 执行，并显式识别 WinRM/Ansible 包装器、`Add-Type` 编译与常规更新器等零强规则运维模式），向终审透传建议剔除簇与具体排除别名；
6. **`adjudicate`**：独立多模型终审投票（3 票跨家族组合），支持按事件别名与事件分组（`exclude_group_ids`）双重精准减噪；在主提案与伴生簇上统一施加同主机时间重叠 `NEW_BIN` 二阶段保护与多规则高危传感器簇（`is_corroborated_deterministic_stage`）防遗弃保护，并对 Linux 交互会话登录与祖先链提供生命周期保护；当提案簇数过多时自动提高无锚点低分簇留存门槛；最后执行软审计主机连贯性过滤与物理准入裁剪（上限 260 条）；
7. **`ta_attribute`**：针对已完成物理准入的最终确认事件集，先由 `detectors/ta_semantics.py` 提取全量语义候选池与规则主/次战术，再由 3 路跨家族 ATT&CK v19 战术专家（`deepseek-v4.1-flash` + `glm-5.3` + `hy4`）结合主规则锚点校准、三档对称门控与 Borda 排名选出跨步骤、跨采集源多样化的 Top-3 证据；
8. **`finalize`**：执行官方 v2 格式清洗、战术白名单校验与兜底保护。

### 3.4 模型路由、预算与容错边界（`submission_agent/llm/`、`submission_agent/app/`）

- **官方 5 模型严格契约**：`configs/default.json` 与 `MODEL_CATALOG` 严格限定赛事官方支持的 5 个模型（`deepseek-v4.1-flash`、`glm-5.3-flash`、`glm-5.3`、`hy4-flash`、`hy4`），支持运行时按平台注入的 `OPENAI_MODEL` 自动路由与跨家族面板编排。
- **空内容防护与 Schema 修复**：各思考角色统一将 `reasoning_effort` 校准在稳定低思考区间（`low` 配合 `4096–6144` `max_tokens`）或极速无思考（`none`）；若偶发思考截断返回空正文，路由器当次自动向 `effort=none` 降档重试，并按 `(role, model)` 独立统计空内容次数（仅对初筛/调查角色连续触发后局部降级，不影响终审与 TA 专家的推理深度）；若返回 JSON 缺失关键字段或包含越界别名，路由器附带精确错误反馈触发一次轻量修复调用。
- **自适应并发与预算硬熔断**：`OpenAICompatClient` 内置可自适应缩容的并发槽位控制（遇 HTTP 429 并发限流自动收缩并发度）、单模型独立异常冷却与不支持模型即时拉黑机制；`BudgetTracker` 按 A 榜 3.00 元（准入 2.76 元）/ B 榜 20.00 元（准入 18.80 元，硬熔断 19.50 元）严格计费并在硬熔断或时限逼近时安全回落至检查点；主线程最终对全部场景执行落盘回读校验修复后写出 0 字节 `done.txt`。
