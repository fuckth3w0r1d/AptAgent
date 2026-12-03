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
    T -->|"在线（档位 1–3）且存在候选簇"| TR["triage 节点：跨家族多票初筛（DeepSeek 主力 + GLM 辅助，前 35 卡固定、后段扰动）"]
    TR -->|"全票良性且无全图强信号"| BS
    TR -->|"攻击共识 / 强信号复核"| INV["investigate 节点：自主调查智能体（8 个只读取证工具 + 渐进式 DFIR 技能 + 账本压缩）"]
    BS -->|"确认为良性"| FIN
    BS -->|"检出跨事件实证 LOTL"| INV
    INV -->|"良性且未审计且无强信号"| BS
    INV -->|"攻击提案或存在强规则争议"| CH["challenge 节点：条件触发独立蓝队红蓝对抗（零强规则攻击 / 多主机 / 高背景占比 / 盲区升级）"]
    CH --> ADJ["adjudicate 节点：多模型终审投票 + 强规则防免审枪毙 + 同主机时间重叠新二进制伴随保护 + 软审计主机连贯性守卫"]
    ADJ -->|"终审确认良性"| FIN
    ADJ -->|"终审确认攻击事件集"| TA["ta_attribute 节点：全量语义 TA 池 + 多模型 Borda 投票与步骤/信源多样化 Top-3 选证"]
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
- **单事件通用规则 + 有状态跨事件序列检测**：`universal_rules.py` 覆盖 PowerShell 编码解码与 4104 恶意脚本块、LOLBin 代理执行、LSASS 掩码读取、跨进程远线程注入、UAC 绕过注册表劫持与执行链、WMI/WinRM/PsExec 远程执行、服务/计划任务/注册表/Cron/Systemd/SSH 公钥持久化、双层 URL 解码 Web 利用与 Webshell 落盘、裸 IP 远程 MSI 安装、裸 IP 自签 TLS 证书与高危反向 Shell 端口 C2、日志清除与审计策略破坏（`TA0112`）、网卡混杂模式嗅探、敏感归档与命令行外传及勒索批量加密（`TA0040`）；`sequence_detectors.py` 以有状态滑动窗口捕获“认证爆破转成功登录”、“Web 扫描转漏洞利用”、“可疑文件落盘转持久化注册”与“因果锚定的外部高频端口探测/垂直扫描（`ZeekReconBurstDetector`）”四类多事件攻击序列。

### 2.4 精确实体图、五类因果桥接与核心证据分离（`submission_agent/env/`）

- **实体图与因果桥接**（`graph_builder.py`、`causal_bridges.py`）：围绕进程生命周期、时间感知 IP→主机映射与 Zeek `uid`/`fuid` 建图，并显式挂接 5 类跨源因果桥：`<Execution ProcessID>` 宿主进程桥（关联 4104/WMI/MSI/BITS）、持久化与安全审计配置（含敏感注册表、`WinSec:4719`/`1102`）反向文件/进程桥、SMTP 附件与独立外部邮件投递桥、SMB 共享/AD 敏感操作/跨数小时慢速横向会话桥、以及同主机 Web 利用命令与 Auditd/进程执行内容桥；对共享同一失陷内网 IP 的高危 Zeek 簇按时间窗自动聚合。
- **核心证据与背景分离**（`witness_extractor.py`）：每个候选簇显式维护 `core_witness_ids` 与 `ambient_ids`。非安全敏感的常规注册表变更（`Sysmon:12/13/14`、`eCAR:REGISTRY:*`）、无规则命中的句柄/管道/归档删除事件（`Sysmon:9/10/17/18/23`、`eCAR:PROCESS:OPEN`）、`conhost.exe` 辅助进程、Windows Update/Defender 常规系统目录、同一安装目录厂商软件对其自身非可执行缓存文件的读写删、常规系统库大批量加载及静态资源 `zeek:files` 均自动划归 `ambient_ids`，避免真实主机背景噪音拖垮事件精准率（`P_ID`）与步骤分（`StepScore`）。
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

- **渐进式 DFIR 领域技能挂载**（`skills.py`）：依据当前场景实际出现的遥测模态与触发信号，动态按需注入对应的取证检验清单（如无规则纯 LOTL 审计、Web/Auditd 联查、Windows 持久化/Kerberos/SMB、良性运维与扫描器辨别），避免向无关场景塞入冗长提示词。
- **账本优先上下文压缩**（`compactor.py`）：在多轮调查对话接近字符预算上限时，保留系统提示、首轮总览、结构化调查账本摘要（`InvestigationLedger`）以及所有被模型引用过的关键 `E#` 事件行，将陈旧长工具输出折叠为摘要，防止关键线索被滑动窗口截断。

### 3.3 显式状态机编排与跨家族模型路由（`submission_agent/orchestration/`、`submission_agent/llm/`）

`StateGraph[InvestigationState]` 串联 8 个原子节点，支持节点前硬预算/剩余时间中止检查并随时回退至构图检查点：

1. **`build_env`**：构图、建库、预生成确定性检查点，按剩余预算与时间决定执行档位（1–4）；
2. **`triage`**：跨家族多票初筛（主力 `deepseek-v4.1-flash` 组合 `low` 思考槽位与 `none` 极速槽位，辅助 `glm-5.3-flash` / `glm-5.3` / `hy4-flash`），仅在全票良性且全图无强信号簇时跳过调查直接进入盲区审计；
3. **`blindspot_audit`**：在任何场景以“良性”结案前执行高门槛原始遥测审计，基于全量存储的稀有实体、罕见命令与非标准通道线索捕获零规则纯 LOTL 攻击；若确认为常规运维则安全输出空预测；
4. **`investigate`**：多轮工具取证调查智能体（支持每轮 1–4 路并行工具调用、良性早退前自动展开强信号簇核验、同主机伴随簇自动扩展），将已验证假设与跨主机因果边写入 `InvestigationLedger`；
5. **`challenge`**：针对零强规则攻击提案、多主机提案、高背景占比提案或盲区升级案例，条件触发独立上下文的蓝队对抗审查（优先由跨家族 `glm-5.3` 执行），识别旁观主机或例行运维误报；
6. **`adjudicate`**：独立多模型终审投票（3 票跨家族组合），采用“只减不增”原则精修簇与事件集；对命中 `max_rule_score >= 0.90` 的非周期强规则簇强制执行多模型终审以防单一调查员误枪毙；对同一被攻陷主机上时间窗重叠的多进程高分 `NEW_BIN` 阶段簇予以伴随保护；最后执行软审计主机连贯性过滤与 4 级优先物理准入裁剪（上限 260 条）；
7. **`ta_attribute`**：针对已完成物理准入的最终确认事件集，先由全量确定性语义池提取各战术候选证据与规则主/次战术区分，再由跨家族多票 ATT&CK v19 战术专家结合三档对称门控与 Borda 排名选出跨步骤、跨采集源多样化的 Top-3 证据；
8. **`finalize`**：执行官方 v2 格式清洗、战术白名单校验与兜底保护。

### 3.4 模型路由、预算与容错边界（`submission_agent/llm/`、`submission_agent/app/`）

- **官方 5 模型严格契约**：`configs/default.json` 与 `MODEL_CATALOG` 严格限定赛事官方支持的 5 个模型（`deepseek-v4.1-flash`、`glm-5.3-flash`、`glm-5.3`、`hy4-flash`、`hy4`），支持运行时按平台注入的 `OPENAI_MODEL` 自动路由与跨家族面板编排。
- **空内容防护与 Schema 修复**：各思考角色统一将 `reasoning_effort` 校准在稳定低思考区间（`low` 配合 `4096–6144` `max_tokens`）或极速无思考（`none`）；若偶发思考截断返回空正文，路由器当次自动向 `effort=none` 降档重试，并按 `(role, model)` 独立统计空内容次数（仅对初筛/调查角色连续触发后局部降级，不影响终审与 TA 专家的推理深度）；若返回 JSON 缺失关键字段或包含越界别名，路由器附带精确错误反馈触发一次轻量修复调用。
- **自适应并发与预算硬熔断**：`OpenAICompatClient` 内置可自适应缩容的并发槽位控制（遇 HTTP 429 并发限流自动收缩并发度）、单模型独立异常冷却与不支持模型即时拉黑机制；`BudgetTracker` 按 A 榜 3.00 元（准入 2.76 元）/ B 榜 20.00 元（准入 18.80 元，硬熔断 19.50 元）严格计费并在硬熔断或时限逼近时安全回落至检查点；主线程最终对全部场景执行落盘回读校验修复后写出 0 字节 `done.txt`。
