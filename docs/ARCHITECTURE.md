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
    T -->|"在线（档位 1–3）且存在候选簇"| TR["triage 节点：三家族 4 票并行初筛（DeepSeek + hy4-flash + glm-5.3-flash，前 35 卡固定、后段扰动）"]
    TR -->|"全票良性且无全图强信号"| BS
    TR -->|"攻击共识 / 强信号复核"| INV["investigate 节点：自主调查智能体（Turn-0 线索预展开 + 8 个只读取证工具 + 账本基线沉淀 + 复杂场景终轮 GLM-5.3 收敛）"]
    BS -->|"确认为良性"| FIN
    BS -->|"检出跨事件实证 LOTL"| INV
    INV -->|"良性且未审计且无强信号"| BS
    INV -->|"攻击提案或存在强规则争议"| CH["challenge 节点：条件触发独立蓝队红蓝对抗（GLM / HY4 跨家族审查，提供误报异议与建议排除别名）"]
    CH --> ADJ["adjudicate 节点：三家族 3 票终审裁决（DeepSeek + GLM-5.3 + HY4）+ 确定性高危阶段与关键生命周期保护 + 软审计主机连贯性守卫"]
    ADJ -->|"终审确认良性"| FIN
    ADJ -->|"终审确认攻击事件集"| TA["ta_attribute 节点：全量语义 TA 池 + 160 事件指纹去重 + 5 路均衡三家族投票（2×DS + 2×GLM-5.3 + 1×HY4）与主规则锚定 Top-3 选证"]
    TA --> FIN
```

## 2. 底层确定性环境与检测底座

### 2.1 异构流式解析层（`submission_agent/parsers/`）

解析层采用“先按文件路径分组、再按单文件顺序流式读取”的方式处理每个场景的 `Label_Index.json`，在保证单条记录解析异常完全隔离的前提下，支持 8 大类企业遥测源：

- **eCAR JSONL**（`ecar.py`）：解析进程创建/终止、文件读写删、模块加载、网络连接、注册表与用户会话登录，保留精确 `objectID`、`actorID`、`logon_id`、`session_id`；
- **Windows Event XML**（`windows_xml.py`）：支持 Sysmon、Security、System、PowerShell Operational（含 `WinPS:4104` 多分片有界重组与仅头部打分）、WMI-Activity（`WinWMI:5861`）、Application/MsiInstaller（`WinApp:1040/1042` 并自动从远程安装 URL 中提取裸 IP 与域名）、BITS-Client（`WinBits:59`）、Defender、TaskScheduler 与 WinRM，同时支持 `<UserData>` 与无名 `<Data>` 回退解析。对于 Sysmon 与 Security 事件，系统严格隔离 `<Execution ProcessID>`（记录于 `extra["exec_pid"]`）与事件主体进程号，避免日志服务进程号污染攻击进程的实体归属。
- **Zeek JSONL**（`zeek.py`）：覆盖 `conn`、`dns`、`http`、`ssl`、`files`、`x509`、`smtp`、`smb_files`、`smb_mapping`、`dce_rpc`、`dhcp` 等 10 余类网络协议日志，保留 `uid`、`fuid`、`conn_uids` 与证书链引用；
- **Linux Auditd**（`auditd.py`）：内置 `AuditdSequenceAssembler`，按 `(host, audit_seq)` 将同一次系统调用拆分的 `SYSCALL`、`EXECVE`、`PROCTITLE`、`CWD`、`PATH`、`SOCKADDR` 行聚合并解码十六进制命令行与 IPv4 `saddr`；
- **Web 与结构化安全日志**（`structured_logs.py`、`linux_logs.py`）：通过内容格式嗅探自动识别 Apache/Nginx CLF 访问日志、IIS W3C（支持 `#Fields:` 动态列头解析并自动过滤注释头）、Apache/Nginx 错误日志、Suricata Fast 告警、Wazuh JSON 告警、通用 JSONL、键值日志、RFC5424/RFC3164/ISO Syslog 与 Bash 历史记录。

### 2.2 全量无损紧凑遥测存储（`submission_agent/env/telemetry_store.py`）

为消除“事件未进实体图即对上层智能体彻底不可见”的盲区，`ScenarioTelemetryStore` 在构图首遍流式扫描时将场景全部原始记录以字符串驻留表与紧凑元组形式全量索引，并建立按主机时间排序数组、倒排实体 Token 索引与源文件行号偏移表：

- 40 万条量级场景（如 `uat4356` 的 409,495 条记录）常驻内存增量实测仅约 **126 MB**；
- 稀有外联与持久化实体统计基于 `ip_class` 精确区分公网与 RFC1918/保留网段，同时覆盖出站公网 `dst_ip` 与入站公网 `src_ip`（`in:<ip>` 标记，覆盖 `zeek:conn`、`syslog`、`WinSec:4624/4625`），并将 `WinSec:4719`（审计策略清除）、`WinBits:59`（BITS 传输）与 `syslog:sudo/su/useradd/usermod` 纳入持久化/防御规避稀有实体池，通过按 `(event_type, host)` 配额上限与类型多样化抽取防止单一高频类型挤占盲区视野；
- 支持毫秒级全场景指示器检索、主机时间窗回溯、高频/稀有实体排行统计，以及按 `physical_id` 按需回读原始日志全文。

### 2.3 跨场景基线与双层行为检测（`submission_agent/env/baseline.py`、`submission_agent/detectors/`）

- **跨场景软先验与实体稀缺度**：在在线同家族其他场景达到 5 个及以上时，对仅在 A 榜先验中出现而在当前测试批次中从未出现（`b_other == 0`）的模板与进程镜像（`is_novel_image`）统一启用软先验语义而非一票硬杀（仅当 A 榜全部先验场景均出现且本地频次较高时才抑制新镜像标记）；对跨 A/B 两榜均得到印证（`a_df >= 1` 且 `b_other >= 1`）的背景模板与镜像则直接判定为背景，同时对空模板哈希跳过模板新颖度加分。结合实体级稀缺度统计（外部 IP、非常规域名、自签证书主体、外部发件人，排除公共云/CDN/CA 基础设施域与 OCSP/CRL）与 `PERIODIC_BG` 定时节律分类器识别周期性运维任务。
- **单事件通用规则 + 语义战术池 + 有状态序列检测**：`universal_rules.py` 按领域拆分为进程访问/远线程、Windows 遥测、注册表、文件与模块、网络与 Web、Syslog、进程创建与命令行 8 个扁平评估器，覆盖 PowerShell 编码解码与 4104 恶意脚本块（对非 WinRM/Ansible 运维包装壳的编码/隐藏/混淆执行同步标注次级战术 `TA0005`）、LOLBin 代理执行、LSASS 掩码读取、跨进程远线程注入、UAC 绕过注册表劫持与执行链、WMI/WinRM/PsExec 远程执行、服务/计划任务/注册表自启项（含高风险 LOLBin 载荷覆盖与厂商目录自更新排除）/Cron/Systemd/SSH 公钥持久化、Linux 提权远程载荷拉取（`EXEC_LINUX_SUDO_REMOTE_FETCH`）、双层 URL 解码 Web 利用与 Webshell 落盘、裸 IP 远程 MSI 安装、裸 IP 自签 TLS 证书与高危反向 Shell 端口 C2、日志清除与审计策略破坏（`TA0112`）、网卡混杂模式嗅探、敏感归档与命令行外传及勒索批量加密（`TA0040`）。`ta_semantics.py` 位于检测层统一产出语义战术候选池并区分规则主/次战术，与规则层共享 `is_benign_ops_ps_wrapper` 运维包装壳识别逻辑，并完整保留跨进程远线程注入（`Sysmon:8`、`eCAR:THREAD:REMOTE_CREATE`）语义信号。`sequence_detectors.py` 以有状态滑动窗口捕获“认证爆破转成功登录”、“Web 扫描转漏洞利用”、“可疑文件落盘转持久化注册”与“因果锚定的外部高频端口探测、垂直扫描及低端口/DNS 爆发（`ZeekReconBurstDetector`）”四类多事件攻击序列，支持按主机 IP 映射与高置信无 IP 终端锚点双路对齐。

### 2.4 精确实体图、五类因果桥接与核心证据分离（`submission_agent/env/`）

- **实体图与分阶段簇构建**（`models.py`、`graph_builder.py`、`cluster_builder.py`、`cluster_ranking.py`、`causal_bridges.py`）：`models.py` 沉淀 `ProcessNode`、`EntityCluster`、`DisjointSet`、共享实体归一化原语以及统一的 `cluster_core_ids` 核心见证读取契约（当簇核心见证为空且仅余背景事件时严格返回空集，杜绝背景事件回流）；`graph_builder.py` 负责单遍流式建图、时间感知 IP→主机映射与事件挂载，优先按 Sysmon `ProcessGuid` 精确归属并拒绝跨 GUID 或不同可执行文件名之间的误合并；`cluster_builder.py` 以分阶段无嵌套流程串联 Zeek 绑定、种子进程树展开、Bash/Sudo 关联、文件生产消费桥、Web 子进程桥、横向移动桥（支持 `logon_id` 4 小时会话窗精确匹配、限制单对主机附加登录数量以防登录风暴膨胀，并保留服务控制管理器与高权限系统远程执行子进程连通性）与共享稀缺外部 IP 聚合（3600 秒跨阶段桥接窗口），并调用 `causal_bridges.py` 挂接 5 类跨源因果桥（`<Execution ProcessID>` 宿主进程桥、持久化与安全审计配置反向桥、SMTP 投递桥、SMB/AD/慢速会话桥与同主机 Web/Auditd 内容桥）；`cluster_ranking.py` 负责簇物化、空核心簇降权、摘要卡片渲染（含完整 PowerShell 解码预览）、去重排序、跨簇关联边生成与分层 75 卡抽样。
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
| `trace_lateral_links` | 追踪跨主机横向端口连接、登录事件与慢速 AD/SMB 因果桥 |
| `expand_event_context` | 将任意 `E#` 展开为完整进程树、会话登录、关联 Zeek 流与非系统文件写入溯源 |
| `get_entity_baseline` | 统计镜像、文件路径、外联 IP 或域名的场景内主机/用户分布、时间节律（`PERIODIC_BG` vs 突发）及跨场景频率 |
| `read_event_detail` | 按 `E#` 从原始日志文件中回读未截断的原始记录正文（适用于长 4104 脚本块、计划任务 XML、Auditd 与 JSON 告警） |

### 3.2 上下文工程（`submission_agent/context/`）

- **渐进式 DFIR 领域技能挂载**（`skills.py`）：依据当前场景实际出现的遥测模态与触发信号，动态按需注入对应的取证检验清单（含无规则纯 LOTL 审计、Web/Auditd 联查、Windows 持久化/Kerberos/SMB、Linux 主机与 Zeek 网络跨源联查 `linux_zeek_cross_source` 以及良性运维与扫描器辨别），避免向无关场景塞入冗长提示词。
- **账本优先上下文压缩与高容量证据拼装**（`compactor.py`、`assembler.py`）：`compactor.py` 通过结构化协议接口读取调查账本，保持 `context/` 层对 `orchestration/` 零运行时依赖，在多轮调查对话接近字符预算上限时保留系统提示、首轮总览、账本摘要及全部已引用 `E#` 事件行。`assembler.py` 为红蓝挑战（上限 150 条）与终审裁决（上限 180 条）提供按簇均衡分层、核心见证优先的事件视图，直接聚焦簇级因果核查与逐条旁观事件排除，避免激进的整组批量剔除伤及真实攻击步骤。

### 3.3 显式状态机编排与跨家族模型路由（`submission_agent/orchestration/`、`submission_agent/llm/`）

`StateGraph[InvestigationState]` 串联 8 个原子节点，共享 `cluster_selection.py` 的确定性选簇、伴随簇检索、跨阶段保护与并行槽位调度原语，支持节点前硬预算/剩余时间中止检查并随时回退至构图检查点：

1. **`build_env`**：构图、建库、保存确定性高危簇清单并预生成确定性检查点，按剩余预算与时间决定执行档位（1–4）；
2. **`triage`**：采用 DeepSeek、HY4 与 GLM 三家族 4 票并行初筛（档位 1 为 `deepseek-v4.1-flash(low)` + `deepseek-v4.1-flash(none)` + `hy4-flash(low)` + `glm-5.3-flash(low)`，避免在高频初筛环节消耗高价强模型，并严格控制 `glm-5.3-flash` 等待与思考上限），在有效票不少于 2 票时达到 2 票攻击即进入调查流程，并采用半数向上取整的簇共识门槛，仅在全票良性且全图无强信号簇时跳过调查直接进入盲区审计；
3. **`blindspot_audit`**：在任何场景以“良性”结案前执行高门槛原始遥测审计，基于全量存储的稀有实体、罕见命令与非标准通道线索捕获零规则纯 LOTL 攻击；若确认为常规运维则安全输出空预测；
4. **`investigate`**：多轮工具取证调查智能体。在非紧凑模式下，Turn-0 即把最优先的 1–3 个共识/线索簇（至多 60 条核心事件及关联跨簇边）以 `<INITIAL_LEAD_EVIDENCE>` 直接预展开注入首轮上下文，消除盲转空耗；档位 1 且预算时间充裕时支持至多 4 轮工具取证（每轮 1–4 路并行工具调用），自动将 `get_entity_baseline` 的基线统计与跨主机因果边沉淀至 `InvestigationLedger`，支持良性早退前强信号复核、同主机伴生簇自动补查与稀疏攻击链跨源补查；在多主机/盲区升级/初筛分歧/多簇取证等复杂场景的最终收敛轮次，于预算时间充裕时按需切换至 `glm-5.3` 执行跨主机边界与噪声收敛；若调查因配额或网络中断未能产出有效结论，则将回退提案显式标记为未经核查的初筛回退（`from_triage_fallback`）；
5. **`challenge`**：针对零强规则攻击提案、分歧初筛、盲区升级、多主机提案或高背景占比提案，条件触发独立上下文的跨家族蓝队对抗审查（档位 1 依次优先 `glm-5.3`、`hy4`、`deepseek-v4.1-flash`），结合 `<BASELINE_STATS>` 检验周期性自动化、常规诊断、授权补丁与运维包装器；当审查对象为争议良性提案时，同时完整透传调查员良性论证与 `InvestigationLedger` 摘要（含已核查的实体基线），向终审提供具体异议与建议排除事件别名；
6. **`adjudicate`**：独立三家族 3 票终审投票（档位 1 为 `deepseek-v4.1-flash` + `glm-5.3` + `hy4`，低预算档位自动切至三家族轻量模型），按簇共识多数决与逐条别名投票精准剪除无关主机及旁观事件；对争议良性提案完整透传调查员良性结论与取证账本，并在调查员已执行工具取证且无非周期强规则（`>= 0.90`）候选簇时要求终审全票一致同意才可推翻良性结论；在确定性阶段保底分支中尊重三家族一致否决（`v_valid >= 2` 且 `0` 票支持时不强行回插确定性锚点簇，`v_valid >= 3` 且 `0` 票且规则分 `< 0.85` 时不强行回插同主机新镜像阶段），同时保留获得至少 1 票支持的同主机/锚定二阶段保护与攻击进程关键生命周期保护，并在精确血缘展开（`expand_exact_lineage`）中同步覆盖非容器进程高信号行为事件（规则命中、远线程注入、服务/任务创建、敏感注册表写入）；若终审因外部配额或超时未能获得任何有效投票且输入仅为未核查的初筛回退提案，则仅保留具备强确定性规则锚点的簇（无确定性锚点时安全落盘良性），防止中途断连放大良性误报；最后执行软审计主机连贯性过滤与物理准入裁剪（上限 260 条）；
7. **`ta_attribute`**：针对已完成物理准入的最终确认事件集，先由 `detectors/ta_semantics.py` 提取全量语义候选池与规则主/次战术，再按动作指纹去重后构建最多 160 条事件的平衡上下文视图（防止早期高频同类动作挤占后期战术视野），交由 5 路均衡三家族 ATT&CK v19 战术专家（档位 1 预算充裕时为 `2 × deepseek-v4.1-flash + 2 × glm-5.3 + 1 × hy4`，确保任何单一家族均无法独占 3/5 门槛，单场景剩余预算低于 `0.22 元` 时自动降档为单 `glm-5.3`）结合强单战术主规则防漏回填、平滑票数阈值、Borda 排名与主规则锚定优先的多样化 Top-3 选证（确保已确认战术存在主规则命中时至少有一条主规则核心证据进入 Top-3，并避免进程终止事件占据首位）；
8. **`finalize`**：执行官方 v2 格式清洗、战术白名单校验与兜底保护。

### 3.4 模型路由、预算与容错边界（`submission_agent/llm/`、`submission_agent/app/`）

- **全量五模型三家族按需分层路由**：`configs/default.json` 与 `ModelRouter` 启用平台全部三大家族五款模型（`deepseek-v4.1-flash`、`hy4-flash`、`glm-5.3-flash`、`glm-5.3`、`hy4`）：高频宽上下文初筛环节专配高性价比轻量三家族（零强模型开销），蓝队挑战、终审裁决与战术归因环节再按需启用 `glm-5.3` 与 `hy4` 与 `deepseek-v4.1-flash` 形成真正跨家族三元校验，在 21 场景大规模 B 榜任务下确保全量场景稳定停留在档位 1、杜绝尾部预算枯竭。
- **分级思考预算、空内容防护与 Schema 修复**：`low` 推理档位按调用角色执行 `max_tokens >= 3072` 下限（初筛 `low` 使用 `4096`、`medium` 维持 `6144`），同时在预算预留计算中按 `low` 档位实际输出上界（`min(max_tokens, 2400)`）进行成本预估，避免强模型因虚高预留被误拦截；配合分模型 SSE 空正文思考长度截断保护（非 `glm-5.3-flash` 模型 `low` 档位收敛至 `12000–24000` 字符），偶发截断或超时当次即时降档至 `effort=none` 重试，并按 `(role, model)` 独立统计空内容次数；若返回 JSON 缺失关键字段或包含越界别名，路由器附带精确错误反馈触发一次轻量修复调用。
- **自适应并发、远程配额熔断与预算硬边界**：`OpenAICompatClient` 内置可自适应缩容的并发槽位控制（遇 HTTP 429 并发限流自动收缩并发度）、单模型独立异常冷却与不支持模型即时拉黑机制；一旦上游接口返回 HTTP 402/422/429 配额耗尽信号（`budget_exceeded` / `insufficient_quota`），立即触发 `BudgetTracker.mark_remote_budget_exhausted()` 全局熔断，使剩余场景零等待切换至离线检查点；`BudgetTracker` 按 A 榜 3.00 元（准入 2.76 元）/ B 榜 20.00 元（准入 18.80 元，硬熔断 19.50 元）严格计费，主线程最终对全部场景执行落盘回读校验修复后写出 0 字节 `done.txt`。
