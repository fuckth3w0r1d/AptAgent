# AptAgent 系统架构说明

AptAgent 是一个完全基于 Python 3.12 标准库构建的多源异构日志多步攻击链发现智能体。系统遵循单向无环的五层解耦架构（`schema` → `parsers` → `detectors` → `env` → `tools` → `context` → `orchestration` → `app`），将确定性遥测处理环境与上层多角色大模型编排彻底分离。底层环境能够在零模型调用条件下独立生成合规且高精度的确定性检查点；上层显式状态机编排则在预算与时间允许时调用跨家族模型协同完成初筛、盲区原始日志审计、自主取证调查、红蓝对抗挑战、多模型终审裁决与 ATT&CK v19 战术归因。

## 1. 五层架构与核心数据流

```mermaid
flowchart TD
    A["应用边界层 app/：发现全部场景、清理残留产物、先并行构图再按图复杂度加权分配预算与时间分片"] --> B["多进程跨场景首扫：parsers/ 流式解析异构日志，env/baseline.py 建立模态细化与抗自抑制跨场景基线"]
    B --> C["build_env 节点：单遍流式入库全量无损 ScenarioTelemetryStore + 通用/序列检测器 + 精确实体图与跨源因果桥接"]
    C --> D["核心证据分离（Core Witness vs Ambient）+ 确定性检查点预生成 + 分层抽样 75 张候选簇卡片"]
    D --> T{"执行档位与模型可用性"}
    T -->|"离线 / 档位 4 / 预算或时间不足"| FIN["finalize 节点：4 级优先物理准入裁剪（≤260）、v19 战术清洗、原子写入与落盘回读校验"]
    T -->|"在线（档位 1–3）且无候选簇"| BS["blindspot_audit 节点：面向全量原始存储的高门槛盲区审计（捕获零规则纯 LOTL）"]
    T -->|"在线（档位 1–3）且存在候选簇"| TR["triage 节点：三家族 4 票并行初筛（前 2 路 DeepSeek 共享卡片顺序以命中前缀缓存 + hy4-flash + glm-5.3-flash）"]
    TR -->|"全票良性且无全图强信号"| BS
    TR -->|"攻击共识 / 强信号复核"| INV["investigate 节点：自主调查智能体（Turn-0 预展开 + 8 个只读取证工具 + 多行基线/中间假设实时入账）"]
    BS -->|"确认为良性"| FIN
    BS -->|"检出跨事件实证 LOTL"| INV
    INV -->|"良性且未审计且无强信号"| BS
    INV -->|"攻击提案或存在强规则争议"| CH["challenge 节点：条件触发独立蓝队红蓝对抗（GLM / HY4 跨家族审查，输出异议、零规则旁观簇与建议排除别名）"]
    CH --> ADJ["adjudicate 节点：三家族 3 票终审裁决 + 条件触发精确度外科精修（Precision Refiner）+ 生命周期与主机连贯性守卫"]
    ADJ -->|"终审确认良性"| FIN
    ADJ -->|"终审确认攻击事件集"| TA["ta_attribute 节点：前缀缓存对齐的 5 路均衡三家族 ATT&CK v19 投票 + 锚点优先 Top-3 多样化选证"]
    TA --> FIN
```

## 2. 底层确定性环境与检测底座

### 2.1 异构流式解析层（`submission_agent/parsers/`）

解析层采用“先按文件路径分组、再按单文件顺序流式读取”的方式处理每个场景的 `Label_Index.json`，在保证单条记录解析异常完全隔离的前提下，支持 8 大类企业遥测源：

- **eCAR JSONL**（`ecar.py`）：解析进程创建/终止、文件读写删、模块加载、网络连接、注册表与用户会话登录，保留精确 `objectID`、`actorID`、`logon_id`、`session_id`，并完整提取 `original_file_name`、`bytes_sent`/`bytes_received`、`new_file_path`、`pipe_name`、`parent_command_line`、`signature_status` 与 `cwd`；
- **Windows Event XML**（`windows_xml.py`）：支持 Sysmon、Security、System、PowerShell Operational（含 `WinPS:4104` 多分片有界重组与仅头部打分）、WMI-Activity（`WinWMI:5861`）、Application/MsiInstaller（`WinApp:1040/1042` 并自动从远程安装 URL 中提取裸 IP 与域名）、BITS-Client（`WinBits:59`）、Defender、TaskScheduler 与 WinRM，同时支持 `<UserData>` 与无名 `<Data>` 回退解析，并额外提取命名管道（`PipeName`）、对象/注册表访问掩码（`AccessMask`/`AccessList`）、AD 属性修改（`AttributeLDAPDisplayName`/`AttributeValue`）、组成员变更（`MemberName`/`MemberSid`）、Kerberos 服务委派（`TransmittedServices`）与恶意软件告警名（`ThreatName`），且不再将 `ParentCommandLine` 误填为空 `command_line`。对于 Sysmon 与 Security 事件，系统严格隔离 `<Execution ProcessID>`（记录于 `extra["exec_pid"]`）与事件主体进程号，避免日志服务进程号污染攻击进程的实体归属。
- **Zeek JSONL**（`zeek.py`）：覆盖 `conn`、`dns`、`http`、`ssl`、`files`、`x509`、`smtp`、`smb_files`、`smb_mapping`、`dce_rpc`、`dhcp`、`ntlm`、`ssh` 等 10 余类网络协议日志，保留 `uid`、`fuid`、`conn_uids`、`orig_fuids`/`resp_fuids`、`fuids`、`hostname`/`server_dns_computer_name`、`referrer`、`validation_status`、`issuer`、`auth_success`、`hassh` 与证书链引用；
- **Linux Auditd**（`auditd.py`）：内置 `AuditdSequenceAssembler`，按 `(host, audit_seq)` 将同一次系统调用拆分的 `SYSCALL`、`EXECVE`、`PROCTITLE`、`CWD`、`PATH`、`SOCKADDR` 行聚合并解码十六进制命令行与 IPv4 `saddr`；
- **Web 与结构化安全日志**（`structured_logs.py`、`linux_logs.py`）：通过内容格式嗅探自动识别 Apache/Nginx CLF 访问日志、IIS W3C（支持 `#Fields:` 动态列头解析并自动过滤注释头）、Apache/Nginx 错误日志、Suricata Fast 告警、Wazuh JSON 告警、通用 JSONL、键值日志、RFC5424/RFC3164/ISO Syslog 与 Bash 历史记录。

### 2.2 全量无损紧凑遥测存储（`submission_agent/env/telemetry_store.py`）

为消除“事件未进实体图即对上层智能体彻底不可见”的盲区，`ScenarioTelemetryStore` 在构图首遍流式扫描时将场景全部原始记录以字符串驻留表与紧凑元组形式全量索引，并建立按主机时间排序数组、倒排实体 Token 索引与源文件行号偏移表：

- 40 万条量级场景（如 `uat4356` 的 409,495 条记录）常驻内存增量实测仅约 **126 MB**；
- 稀有外联与持久化实体统计基于 `ip_class` 精确区分公网与 RFC1918/保留网段，同时覆盖出站公网 `dst_ip` 与入站公网 `src_ip`（`in:<ip>` 标记，覆盖 `zeek:conn`、`syslog`、`WinSec:4624/4625`），并将 `WinSec:4719`（审计策略清除）、`WinBits:59`（BITS 传输）与 `syslog:sudo/su/useradd/usermod` 纳入持久化/防御规避稀有实体池，通过按 `(event_type, host)` 配额上限与类型多样化抽取防止单一高频类型挤占盲区视野；
- 支持毫秒级全场景指示器检索、主机时间窗回溯、高频/稀有实体排行统计，以及按 `physical_id` 按需回读原始日志全文。

### 2.3 跨场景基线与双层行为检测（`submission_agent/env/baseline.py`、`submission_agent/detectors/`）

- **抗自抑制跨场景基线与实体稀缺度**：在 `baseline.py` 中将 `auditd` 与 `syslog`、`ids_alert` 与 `other` 独立拆分为细粒度 `source_family`；当同批测试集包含多例同类攻击链时，通过按同模态其他场景占比自适应收紧的软先验容差（`allowed_b_other = min(4, max(1, int(0.18 * fam_other)))`、`other_avg` 背景均值校验与爆发容忍）防止同一批次内的重复攻击模式互相压制，同时对 `zeek:x509` 裸 IP 自签证书模板保留证书主体特征以防止不同 C2 证书模板碰撞；对空模板哈希跳过模板新颖度加分。结合实体级稀缺度统计与 `PERIODIC_BG` 定时节律分类器识别周期性运维任务，并对含裸 IP/自签 TLS 证书或稀有公网 IP 的 C2 心跳流量免除周期背景压制。
- **单事件通用规则 + 语义战术池 + 有状态序列检测**：`universal_rules.py` 按领域拆分为 8 个扁平评估器，覆盖 PowerShell 编码解码与 4104 恶意脚本块、LOLBin 代理执行、LSASS 掩码读取、跨进程远线程注入、UAC 绕过注册表劫持与执行链、WMI/WinRM/PsExec/SC/Schtasks 远程执行、服务/计划任务/注册表自启项/Cron/Systemd/SSH 公钥持久化、Linux 提权远程载荷拉取、双层 URL 解码 Web 利用与 Webshell 落盘、裸 IP 远程 MSI 安装、裸 IP 自签 TLS 证书与高危反向 Shell 端口及 C2 命名管道（`C2_SUSPICIOUS_NAMED_PIPE`）、高危 IDS 告警映射（`IDS_HIGH_SEVERITY_ALERT`）、Windows/Linux 防御与日志清除（`IMPAIR_DEFENSES_OR_LOGGING`，覆盖 Defender 排除、关闭安全服务/防火墙、清空日志与 `auditctl -D` / `fltmc unload`）、大体积 HTTP POST 外传（`EXFIL_HTTP_POST_UPLOAD`，列入可背景抑制规则）、网卡混杂模式嗅探、敏感归档与备份破坏（`IMPACT_RECOVERY_INHIBIT`）。`ta_semantics.py` 位于检测层统一产出证据锚定的语义战术候选池，收紧 `TA0005` 侧加载与 `TA0011` 常规安装器边界，并补充外网失败扫描（`TA0043`）、Windows UAC/令牌提权（`TA0004`）与 C2 命名管道（`TA0011`）语义映射。`sequence_detectors.py` 以 6 类有状态滑动窗口捕获“认证爆破转成功登录”、“Web 扫描转漏洞利用”、“可疑文件落盘转持久化注册”、“外部网络探测爆发（`ZeekReconBurstDetector`）”、“90 秒内跨 4 类新颖 LOTL 发现爆发（`LotlDiscoveryBurstDetector`）”与“勒索扩展名/多扩展名批量加密破坏爆发（`RansomwareFileBurstDetector`）”。

### 2.4 精确实体图、五类因果桥接与核心证据分离（`submission_agent/env/`）

- **实体图与分阶段簇构建**（`models.py`、`graph_builder.py`、`cluster_builder.py`、`cluster_ranking.py`、`causal_bridges.py`）：`models.py` 沉淀 `ProcessNode`、`EntityCluster`、`DisjointSet`、共享实体归一化原语以及统一的 `cluster_core_ids` 核心见证读取契约；`graph_builder.py` 负责单遍流式建图、时间感知 IP→主机映射（融合 `zeek_ntlm` 主机名与 `web_access` `server_ip` 投票）、长连接持续时长感知的 Zeek 流关联（`zts - 12 <= ts <= zts + duration + 12`）、`auditd` 活跃 PID 30 秒窗复用及 `SOCKADDR` 网络流挂载；`cluster_builder.py` 以分阶段无嵌套流程串联 Zeek 绑定、种子进程树展开、真实远线程注入桥接（`_bridge_process_injections`，仅对 `Sysmon:8`/`eCAR:THREAD:REMOTE_CREATE` 建边并隔离后台安全软件与系统容器宿主进程）、Bash/Sudo 关联、文件生产消费桥、Web 子进程桥、横向移动桥与共享稀缺外部 IP 聚合，并调用 `causal_bridges.py` 挂接 5 类跨源因果桥（含时间感知 `resolve_ip_host(src_ip, ts)` 精确解析）；`cluster_ranking.py` 负责簇物化、C2 心跳免除 `PERIODIC_BG` 压制、空核心簇降权、摘要卡片渲染、去重排序、跨簇关联边生成与包含 `lotl_proc` 桶的分层 75 卡抽样。
- **核心证据与背景分离**（`witness_extractor.py`）：每个候选簇显式维护 `core_witness_ids` 与 `ambient_ids`。非安全敏感的常规注册表变更、无规则命中的句柄/管道/归档删除事件、`conhost.exe` 辅助进程、Windows Update/Defender 常规系统目录与 PowerShell 模块分析缓存、同一安装目录厂商软件对其自身非可执行缓存文件的读写删以及静态资源 `zeek:files` 均自动路由至 `ambient_ids`。同时在核心见证中完整保留跨进程远线程（`Sysmon:8`、`eCAR:THREAD:REMOTE_CREATE`）、非容器进程关键 `Sysmon:22` 与启动期 `Sysmon:7`/`eCAR:MODULE:LOAD`、含 RPC `135` / SMB `445` / WinRM `5985/5986` / SSH `22` / RDP `3389` 在内的横向端口连接、非繁忙核心种子进程的网络连接，以及全部具备行为规则命中的事件。超限截断（`cap_physical_ids`）优先保全规则命中与敏感共享 `WinSec:5145`，其次保留非退出核心骨架事件，在预算允许时完整保留攻击进程终止记录。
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
| `trace_lateral_links` | 追踪跨主机横向端口连接、登录事件与慢速 AD/SMB 因果桥，并客观标注目标主机是否存在告警簇（`dst_host=<h>[has_alert\|no_alert]`） |
| `expand_event_context` | 将任意 `E#` 展开为完整进程树、会话登录、关联 Zeek 流与非系统文件写入溯源 |
| `get_entity_baseline` | 统计镜像、文件路径、外联 IP 或域名的场景内主机/用户分布、时间节律（`PERIODIC_BG` vs 突发）及跨场景频率 |
| `read_event_detail` | 按 `E#` 从原始日志文件中回读未截断的原始记录正文（适用于长 4104 脚本块、计划任务 XML、Auditd 与 JSON 告警） |

### 3.2 上下文工程（`submission_agent/context/`）

- **渐进式 DFIR 领域技能挂载**（`skills.py`）：依据当前场景实际出现的遥测模态与触发信号，动态按需注入对应的取证检验清单（含无规则纯 LOTL 审计、Web/Auditd 联查、Windows 持久化/Kerberos/SMB、Linux 主机与 Zeek 网络跨源联查 `linux_zeek_cross_source` 以及良性运维与扫描器辨别），避免向无关场景塞入冗长提示词。
- **账本优先上下文压缩与高容量证据拼装**（`compactor.py`、`assembler.py`）：`compactor.py` 通过结构化协议接口读取调查账本，保持 `context/` 层对 `orchestration/` 零运行时依赖，在多轮调查对话接近字符预算上限时保留系统提示、首轮总览、账本摘要及全部已引用 `E#` 事件行。`assembler.py` 为红蓝挑战（上限 150 条）与终审裁决（上限 180 条）提供按簇均衡分层、核心见证优先的事件视图，直接聚焦簇级因果核查与逐条旁观事件排除，避免激进的整组批量剔除伤及真实攻击步骤。

### 3.3 显式状态机编排与跨家族模型路由（`submission_agent/orchestration/`、`submission_agent/llm/`）

`StateGraph[InvestigationState]` 串联 8 个原子节点，共享 `cluster_selection.py` 的确定性选簇、伴随簇检索、跨阶段保护与并行槽位调度原语，支持节点前硬预算/剩余时间中止检查并随时回退至构图检查点：

1. **`build_env`**：构图、建库、保存确定性高危簇清单并预生成确定性检查点，将紧凑模式判定与 `max_events` 解耦（上限 120 触发），按剩余预算与时间决定执行档位（1–4）；
2. **`triage`**：采用 DeepSeek、HY4 与 GLM 三家族 4 票并行初筛（前两路 DeepSeek 槽位共享完全一致的卡片排序以命中网关前缀缓存，`slot_idx >= 1` 的 DeepSeek 槽位采用 `effort=none`，`slot 0` 推理上限提升至 `5120` 避免空截断），在有效票不少于 2 票时达到 2 票攻击即进入调查流程，仅在全票良性且全图无强信号簇时跳过调查直接进入盲区审计；
3. **`blindspot_audit`**：在任何场景以“良性”结案前执行高门槛原始遥测审计，基于全量存储的稀有实体、罕见命令与非标准通道线索捕获零规则纯 LOTL 攻击；若确认为常规运维则安全输出空预测；
4. **`investigate`**：多轮工具取证调查智能体。在非紧凑模式下 Turn-0 预展开 Top-3 优先簇；完整捕获 `get_entity_baseline` 多行基线输出块（含 `PERIODIC_BG`、主机分布与跨场景 DF）并在工具中间轮实时将假设与引用别名沉淀至 `InvestigationLedger` 供压缩器保留；在启动第 3/4 轮工具查询前保留至少 `0.25 元` 下游蓝队/终审预算，仅在剩余预算充足（`>= 0.55 元`）时于复杂场景终轮按需路由至 `glm-5.3`，并对 Turn-0 偶发 JSON 解析异常提供一次 `effort=none` 快速重试；
5. **`challenge`**：针对零强规则攻击提案（阈值 `0.85`）、分歧初筛、盲区升级、多主机提案或周期/低规则高背景提案，条件触发独立上下文的跨家族蓝队对抗审查，输出异议、建议排除事件别名及结构化的零规则无新镜像旁观簇清单（`dropped_cluster_ids`）；
6. **`adjudicate`**：独立三家族 3 票终审投票（`DS + glm-5.3 + hy4`，并发槽位通过原子化 `reserve_scenario_budget` 防止超支），完整透传 `<INVESTIGATION_LEDGER>` 与 `<BASELINE_STATS>`，对蓝队剔除的零规则无新镜像旁观簇执行更严格多数决，同时保持争议良性一致推翻、三家族一致否决禁回插、关键生命周期保护与软审计主机连贯性过滤；当终审后确认事件超过 `35` 条且零规则占比超过 `55%` 时，条件触发轻量外科精确度精修（`Precision Refiner`），硬锁定全部规则命中、攻击进程完整生命周期（创建/终止/落盘/外联/加载）、登录与敏感注册表事件，仅对零规则旁观簇、零规则旁观进程或单类型 `>=12` 条极端刷屏组执行保守剔除；
7. **`ta_attribute`**：针对已完成物理准入的最终确认事件集，提取全量证据锚定语义候选池与动作指纹去重后的 160 条事件视图，将 `<INVESTIGATION_FINDINGS>` 放入共享前缀并将 `draft_line` 移至 `</TELEMETRY_DATA>` 之后以实现 5 路投票 100% 前缀缓存命中；短中链（`<= 85` 事件且预算充裕）启用 `2×DS + 2×GLM-5.3 + 1×HY4`，超长链（`> 85` 事件）自动切至 `2×DS + 1×GLM-5.3 + 2×HY4`（保持最大单家族 `2/5` 无垄断并显著降低超长链成本）；Top-3 选证采用主规则/语义锚点优先加权与温和多样性调节，防止高噪声旁观事件挤占主规则金标证据；
8. **`finalize`**：执行官方 v2 格式清洗、战术白名单校验与兜底保护。

### 3.4 模型路由、预算与容错边界（`submission_agent/llm/`、`submission_agent/app/`）

- **全量五模型三家族按需分层路由与后置图复杂度加权预算**：`app/runner.py` 先通过进程池并行构建场景实体图，再依据非周期强规则簇数量、跨主机数与核心见证规模计算复杂度权重（`0.65 / 0.85 / 0.90 / 1.00 / 1.20`），为复杂多主机长链分配更高预算的同时确保零强规则升级场景不被饿死，并配套离线 5 模型 B 榜预算模拟器（`scripts/simulate_platform_budget.py`）用于交付前校验 21 场景平台费用裕度。
- **流式客户端容错、前缀缓存与解析稳健性**：`OpenAICompatClient` 内置保留 `POST` 方法与请求头的 HTTP `301/302/307/308` 重定向处理器、按模型独立跟踪超时连击的冷却机制（`_model_timeout_streak`）、区分瞬态渠道拥塞与永久缺失渠道的 `HTTP 500 get_channel_failed` 熔断器、基于 ASCII 比例校准的输入 Token 估算器、自适应并发缩容与远程配额全局熔断；JSON 解析支持未双转义 Windows 反斜杠路径自动容错与完整 Schema 键校验（含 `exclude_group_ids`）。`BudgetTracker` 按 A 榜 3.00 元（准入 2.76 元）/ B 榜 20.00 元（准入 18.80 元，硬熔断 19.50 元）严格计费，主线程最终对全部场景执行落盘回读校验修复后写出 0 字节 `done.txt`。
