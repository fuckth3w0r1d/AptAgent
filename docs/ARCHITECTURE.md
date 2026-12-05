# AptAgent 系统架构说明

AptAgent 是一个完全基于 Python 3.12 标准库构建的多源异构日志多步攻击链发现智能体（当前版本 `aptagent_v20`）。系统遵循单向无环的五层解耦架构（`schema` → `parsers` → `detectors` → `env` → `tools` → `context` → `orchestration` → `app`），将高召回确定性遥测处理环境与上层三家族并行大模型编排清晰解耦。底层环境能够在零模型调用条件下独立生成合规且高召回的确定性检查点；上层显式状态机编排则在预算与时间允许时驱动 7 个原子节点，通过 75 簇动态分层视野四票纯 Flash 初筛、盲区原始日志审计、3 轮纯 Flash 工具取证调查、常驻三家族三票并行无损进程树（`P#`）终审裁决与常驻三家族三票并行 ATT&CK v19 战术归因，实现精准度、步骤覆盖度与五模型成本的稳健平衡。

## 1. 五层架构与核心数据流

```mermaid
flowchart TD
    A["应用边界层 app/：发现全部场景、清理残留产物、先并行构图并预落盘检查点，再按平滑复杂度权重分配预算与时间分片"] --> B["多进程跨场景首扫：parsers/ 流式解析异构日志，env/baseline.py 建立 21 场景抗自抑制软先验基线与精细端口/路径模板"]
    B --> C["build_env 节点：单遍流式入库全量无损 ScenarioTelemetryStore + 通用/序列检测器 + 精确实体图、心跳免疫稀缺外联与慢速因果桥接"]
    C --> D["核心证据分离（Core Witness vs Ambient）+ 确定性检查点复用 + 动态按比例分层抽样 75 张候选簇卡片"]
    D --> T{"执行档位与候选簇判定"}
    T -->|"离线 / 档位 4 / 预算或时间不足"| FIN["finalize 节点：4 级优先物理准入裁剪（≤260，跨簇轮询）、v19 战术清洗、原子写入与落盘回读校验"]
    T -->|"在线（档位 1–3）且无候选簇"| BS["blindspot_audit 节点：面向全量原始存储的高门槛纯 Flash 盲区审计（捕获零规则纯 LOTL）"]
    T -->|"在线（档位 1–3）且存在候选簇"| TR["triage 节点：三家族 4 票纯 Flash 并行初筛（双 DS none 共享前缀 + hy4-flash low + glm-5.3-flash low 后段乱序）"]
    TR -->|"全票良性且无全图强信号"| BS
    TR -->|"攻击共识 / 强信号复核"| INV["investigate 节点：3 轮轻量取证调查（全程 deepseek-v4.1-flash，纯 user 内联预展开 48 条，默认 600s 时序窗口）"]
    BS -->|"确认为良性"| FIN
    BS -->|"检出跨事件实证 LOTL"| INV
    INV -->|"良性且未审计且无强信号"| BS
    INV -->|"攻击提案或存在强规则争议"| ADJ["adjudicate 节点：常驻三家族 3 票并行进程树 P# 终审裁决（DS low + glm-5.3 low + hy4 low，180 事件全量非进程可见）+ 主机连贯性守卫"]
    ADJ -->|"终审确认良性"| FIN
    ADJ -->|"终审确认攻击事件集"| TA["ta_attribute 节点：140 事件分层代表矩阵 + 客观账本隔离 + 常驻三家族 3 票并行投票（DS low + glm-5.3 low + hy4 low）与主规则锚定正交 Top-3 选证"]
    TA --> FIN
```

## 2. 底层确定性环境与检测底座

### 2.1 异构流式解析层（`submission_agent/parsers/`）

解析层采用“先按文件路径分组、再按单文件顺序流式读取”的方式处理每个场景的 `Label_Index.json`，在保证单条记录解析异常完全隔离的前提下，支持 8 大类企业遥测源：

- **eCAR JSONL**（`ecar.py`）：解析进程创建/终止、文件读写删、模块加载、网络连接、注册表与用户会话登录，保留精确 `objectID`、`actorID`、`logon_id`、`session_id`，并完整提取 `original_file_name`、`bytes_sent`/`bytes_received`、`new_file_path`、`pipe_name`、`parent_command_line`、`signature_status` 与 `cwd`；
- **Windows Event XML**（`windows_xml.py`）：支持 Sysmon、Security、System、PowerShell Operational（含 `WinPS:4104` 多分片有界重组与仅头部打分）、WMI-Activity（`WinWMI:5861`）、Application/MsiInstaller（`WinApp:1040/1042`，使用 `ip_class` 准确区分 URL 中的远程 IP 与域名并分别写入 `dst_ip`/`domain`）、BITS-Client（`WinBits:59`）、Defender（`WinDef:1116/1117/5001/5007`，兼容带空格与无空格键名并提取 `ThreatName`/`Old Value`/`New Value`）、TaskScheduler 与 WinRM，支持 `<UserData>` 与无名 `<Data>` 回退解析；完整提取 `Sysmon:4` `State`、`Sysmon:16` `Configuration`/`ConfigurationFileHash`、`Sysmon:17/18` `PipeName`（同步写入 `target_path`）、`WinSec:4946–4950` 防火墙规则上下文（`RuleName`/`SettingType`/`SettingValue`，仅供取证查阅而不作全量规则告警）、`WinSec:5136` `ObjectDN`/`OperationType`、`AccessMask`/`AccessList`、`AttributeLDAPDisplayName`/`AttributeValue`、`MemberName`/`MemberSid`、`TransmittedServices`、`TargetLinkedLogonId`（经 `normalize_logon_id` 归一化）与 `Hashes`，同时保持 `command_line` 与 `parent_command_line` 字段语义严格独立。对于 Sysmon 与 Security 事件，严格隔离 `<Execution ProcessID>`（记录于 `extra["exec_pid"]`）与事件主体进程号，避免日志服务进程号污染实体归属。
- **Zeek JSONL**（`zeek.py`）：覆盖 `conn`、`dns`、`http`、`ssl`、`files`、`x509`、`smtp`、`smb_files`、`smb_mapping`、`dce_rpc`、`dhcp`、`ntlm`、`ssh`、`rdp` 等十余类网络协议日志，保留 `uid`、`fuid`、`conn_uids`、`orig_fuids`/`resp_fuids`、`fuids`、`hostname`/`server_dns_computer_name`、`referrer`、`validation_status`、`issuer`、`auth_success`、`hassh` 与证书链引用；
- **Linux Auditd**（`auditd.py`）：内置 `AuditdSequenceAssembler`，按 `(host, audit_seq)` 将同一次系统调用拆分的 `SYSCALL`、`EXECVE`、`PROCTITLE`、`CWD`、`PATH`、`SOCKADDR` 行聚合并解码 IPv4 `saddr` 与未加引号的十六进制参数（保留带引号的明文参数如端口 `"4444"`，并拒绝含 `\ufffd` 的无效 UTF-8 解码）；
- **Web 与结构化安全日志**（`structured_logs.py`、`linux_logs.py`、`index_loader.py`）：全量文本与索引读取统一使用 `utf-8-sig` 兼容 BOM；通过内容格式嗅探自动识别 Apache/Nginx CLF 访问日志（兼容未编码空格 URI）、IIS W3C（支持 `#Fields:` 动态列头解析并自动过滤注释头）、Apache/Nginx 错误日志、Suricata Fast 告警、Wazuh JSON 告警（兼容列表与字典形态的 `mitre` 字段）、通用 JSONL、键值日志、RFC5424/RFC3164/ISO Syslog 与 Bash 历史记录（严格对齐官方 `linenumber` 行号与时间戳边界语义）。

### 2.2 全量无损紧凑遥测存储（`submission_agent/env/telemetry_store.py`）

为消除“事件未进实体图即对上层智能体彻底不可见”的盲区，`ScenarioTelemetryStore` 在构图首遍流式扫描时将场景全部原始记录以字符串驻留表与紧凑元组形式全量索引，并建立按主机时间排序数组、倒排实体 Token 索引与源文件行号偏移表：

- 40 万条量级场景（如 `uat4356` 的 409,495 条记录）常驻内存增量实测约 **126 MB**；紧凑检索文本同步索引 `OriginalFileName`/`original_file_name`、`mailfrom`、`ServiceName`、`TaskName` 且分词正则兼容 `@`，指示器检索排序将无时间戳事件后置，字符串驻留表内置溢出槽位保护；
- 稀有外联与持久化实体统计基于 `ip_class` 精确区分公网与 RFC1918/保留网段，同时覆盖出站公网 `dst_ip` 与入站公网 `src_ip`（`in:<ip>` 标记，覆盖 `zeek:conn`、`syslog`、`WinSec:4624/4625`），并将 `WinSec:4719`、`WinBits:59` 与 `syslog:sudo/su/useradd/usermod` 纳入持久化/防御规避稀有实体池，通过按 `(event_type, host)` 配额上限与类型多样化抽取防止单一高频类型挤占盲区视野；
- 支持毫秒级全场景指示器检索、主机时间窗回溯、高频/稀有实体排行统计，以及按 `physical_id` 按需回读原始日志全文。

### 2.3 跨场景基线与双层行为检测（`submission_agent/env/baseline.py`、`templates.py`、`submission_agent/detectors/`）

- **面向 21 场景尺度的单调跨场景基线与路径模板归一化**：
  - `models.py` 维护全仓唯一共享的 `BENIGN_INFRA_DOMAIN_SUFFIXES` 与 `is_benign_infra_domain`（排除裸 IP、公开代码托管域名及租户可控公有云/CDN 后缀），以及零填充安全的 `normalize_logon_id` 与 `SYSTEM_LOGON_IDS`。
  - `templates.py` 在 UNC 主机归一化之前统一折叠多重斜杠（涵盖盘符路径、环境变量路径如 `%SystemRoot%\\System32\\cmd.exe`、管理共享与 `\\?\UNC\` 路径，同时保护 Linux 根路径如 `///etc/...` 与 `https://` 协议前缀）；区分非安全通道事件前缀（`WinDef:`、`WinSys:`、`WinPS:`、`WinBits:`）并在模板中纳入管道名、防火墙规则名、LDAP 属性与 `Sysmon:13` 载荷特征，对 `/etc/shadow` 等特权凭据读取追加独立后缀；对高上传（`orig_b >= 1_000_000`）内网 `zeek_conn` 保留横向大流量标记并对 `1024..49151` 保留具体端口桶（`hi:{num}`），对 `zeek:x509` 裸 IP 自签证书模板保留证书主体特征，并对空模板哈希跳过模板新颖度加分。
  - `baseline.py` 独立拆分 `auditd` 与 `syslog`、`ids_alert` 与 `other` 模态家族，在 21 场景尺度下启用抗自抑制软先验（`soft_prior`）：统一对 `novelty_score` 施加单调先验衰减系数确保在 `(a_df, b_other, lcnt)` 三维严格单调非增且 `b_other == 0` 的在线独有事件永不归零；强背景下对跨场景零出现实体在 `ent_lcnt <= 16` 内分级保留实体稀缺度加分（`<=4` 为 `0.78`，`5..16` 为 `0.64`）；`should_suppress_rule` 与 `is_strong_background` 对 `a_df >= 2` 要求 `b_other >= max(2, int(0.15 * online_other + 0.5))` 且 `other_avg >= 2.0`，对 `a_df >= 1` 要求 `b_other >= max(3, int(0.20 * online_other + 0.5))` 且 `other_avg >= 2.5`；`is_novel_image` 采用进程类模态合并场景数 `_proc` 作为分母（`a_df >= 3` 返回 `False`，`a_df ∈ {1,2}` 软先验放行低频在线独有镜像，在线容差 `min(4, max(1, int(0.20 * proc_online_other)))`），并对非常规用户/临时目录路径（`/tmp/`、`/dev/shm/`、`/users/public/`、`/appdata/local/temp/`、`/windows/temp/`）给予高容差保护。
- **单事件通用规则 + 证据锚定语义战术池 + 6 类有状态序列检测**：
  - `universal_rules.py` 按领域拆分为扁平评估器，所有规则基于通用系统与网络安全语义，区分不可抑制高置信硬锚点与可背景抑制规则（`BG_SUPPRESSIBLE_RULES`）：覆盖 PowerShell 编码与 4104 恶意脚本块（仅在命中显式规避原语 `_PS_EVASION_RE` 时附带次级 `TA0005`）、带交互 Shell 或网络反弹语义的 `EXEC_PYTHON_PTY_SHELL`、LOLBin 代理执行、LSASS 掩码读取、跨进程远线程注入、UAC 绕过与服务路径提权（`PRIV_SERVICE_BINPATH`）、WMI（`LATERAL_WMI_CHILD`）/DCOM（`LATERAL_DCOM_CHILD`）/WMI 持久化（`PERSIST_WMI_CONSUMER_CHILD`）/WinRM/PsExec/SC/Schtasks/DCE-RPC 横向与持久化检测、高置信 C2 命名管道（`C2_SUSPICIOUS_NAMED_PIPE`）与可抑制横向命名管道（`LATERAL_NAMED_PIPE`，兼容 `remcom_communicat` 与 eCAR `pipe_name`）、双层 URL 解码 Web 利用与 Webshell 落盘、裸 IP 远程 MSI 与自签 TLS 证书、外网校验外泄规则（`EXFIL_HTTP_POST_UPLOAD`、`EXFIL_WEBDAV_OR_PS_UPLOAD`、`EXFIL_HIGH_RATIO_EXT_UPLOAD` 阈值 `>= 1_000_000` 并排除已知基础设施域名）、防御削弱与日志清除（`WinDef:5001` 实时保护关闭为 `0.90` 高置信、`Sysmon:4` 仅在 `State == "Stopped"` 时触发 `0.92`、`WinSec:1100` 与 `Sysmon:16` 维持 `0.78` 可抑制弱信号、Defender 注册表排除规则 `IMPAIR_DEFENDER_REG_EXCLUSION` 跳过 `Sysmon:12` 与系统/Defender 进程且为可抑制 `0.85`、`WinDef:1116/1117/5007` 与 `WinSec:5136` 关键属性保持可抑制 `0.82–0.85`、`EVASION_TOOL_CLEANUP` 精准聚焦可执行/脚本/转储/归档清理），以及备份破坏（`IMPACT_RECOVERY_INHIBIT`）。
  - `ta_semantics.py` 位于检测层统一产出证据锚定的语义战术候选池：将伪装检测 `is_masq` 严格限定于 `Sysmon:1` / `eCAR:PROCESS:CREATE` 并排除 `?`、`.mui` 与合法架构/版本后缀，在 `is_sideload_mod` 中折叠多重斜杠并覆盖标准系统目录与同厂商目录排除，对齐 `Sysmon:4 Stopped`、外网 PowerShell 上传与 `wsmprovhost.exe` 合法包装壳豁免，坚持零二进制名 CTI 臆测。
  - `sequence_detectors.py` 以 6 类有状态滑动窗口捕获“认证爆破转成功登录”、“Web 扫描转漏洞利用”、“可疑文件落盘转持久化注册”、“外部网络探测爆发（`ZeekReconBurstDetector`）”、“90 秒内跨 4 类新颖 LOTL 发现爆发（`LotlDiscoveryBurstDetector`）”与“6 类及以上不同勒索扩展名批量加密破坏爆发（`RansomwareFileBurstDetector`）”。

### 2.4 精确实体图、基础设施反查、因果桥接与核心证据分离（`submission_agent/env/`）

- **实体图与分阶段簇构建**（`models.py`、`graph_builder.py`、`cluster_builder.py`、`cluster_ranking.py`、`causal_bridges.py`）：
  - `graph_builder.py` 单遍流式建图并建立 DNS/SSL/Sysmon:22 外联 IP→合法域名反向索引（排除裸 IPv4/IPv6 与无点号主机名，记录裸 IP 异常访问，仅当该 IP 关联域名全部属于基础设施后缀且无裸 IP 异常访问时才标记为 `known_infra_ext_ips`）；`is_rare_ext_ip` 保持心跳免疫（`h_cnt <= 2 and p_cnt <= 2`，仅普遍跨场景公共服务排除）；规则背景抑制满足 `h.score >= 0.86` 全局豁免并遵从 `BG_SUPPRESSIBLE_RULES`；`_match_proc_by_pid_time` 在 `is_create=False` 时以 `image_hint` 作优先消歧而不硬拒，`WinPS:4104` 挂载不硬编码宿主镜像名；`proc_injection_edges` 仅纳入注入/凭据规则或高危访问掩码事件；`auditd` 非 `EXECVE` 进程匹配以同 `(host, pid)` 下一次 `EXECVE` 作为存活上界以保护长生命周期反向 Shell；扩展 Zeek `orig_fuids`/`resp_fuids`/`fuids` 与双向三元组回退匹配；Kerberoasting 精化过滤在非 `http/` SPN 上要求 `host_cnt >= 3 or svc_tot >= 6`；`winsec_linked_logon` 经 `normalize_logon_id` 归一化后关联 UAC 提权前后会话；`web_access` 主机 IP 投票兼容 `dst_ip`。
  - `cluster_builder.py` 与 `cluster_ranking.py` 平衡跨阶段连贯与低噪声：共享稀有外联 IP 桥接窗为 `3600s`（按去重后的节点标识计数 `2..12`），登录回溯窗为 `14400s`（精确 `logon_id`/`session_id` 匹配并展开 `winsec_linked_logon`）；容器远线程注入后种子在合并后归入源簇并展开非容器子进程后代；`is_c2_beacon_like` 在同签名簇合并之前计算并为稀有外联与裸 IP/自签 TLS 保留心跳豁免；`select_stratified_clusters` 采用基于 `limit` 按比例动态分配的 6 级分桶并输出分层 Top-75 卡片，确保 `entity`/`rare_ext`/`low_rule` 后三桶永不饿死。
- **核心证据与背景分离**（`witness_extractor.py`）：
  - 每个候选簇显式维护 `core_witness_ids` 与 `ambient_ids`。噪声缓存过滤（含 `__PSScriptPolicyTest_` 与 `/temporary asp.net files/`）优先执行于容器落盘提权之前，单个容器进程可执行落盘上限 10 条且排除非 WebRoot `.js` 缓存；对命中规则或具有 `has_novel_image` 的攻击进程保留普通文件写入完整召回，仅在零规则普通进程超过 40 条非可执行写入时按新颖度兜底截断；高信号落盘涵盖可执行/脚本/归档/转储/凭据文件与敏感路径；在 `Sysmon:7` / `eCAR:MODULE:LOAD` 中剔除常见进程自加载与大批量系统库噪声的同时，保留高安全信号系统 DLL（如 `amsi.dll`、`comsvcs.dll`、`clr.dll`、`dbghelp.dll` 等）、选择性系统库加载（`0 < sysmon7_sys_count <= 8 and total_sys_mods <= 12`）与启动期前 4 条系统库保底，且对新镜像进程保留主程序自加载。
  - 超限截断（`cap_physical_ids`）优先保全规则命中与敏感共享 `WinSec:5145`，其次通过跨簇轮询（round-robin）保留非退出核心骨架事件，并在限额内跨簇轮询保留攻击进程终止记录。
- **软审计主机连贯性守卫与因果桥**（`causal_bridges.py`、`cohesion_guard.py`）：`causal_bridges.py` 纳入 `WinDef:5001` 等高置信安全状态事件到本地防御规避桥并标记 Zeek SMB/DCE-RPC 已认领连接；`cohesion_guard.py` 入口统一使用 `resolve_host_name` 建键，通过 `_cohesion_signal_domain` 将多套终端采集器统一折叠至 `"endpoint"` 域以防止单主机单命令跨采集器误自我提权，将 `slow_causal_host_links` 与多跳 BFS 扩展均严格限定在 `candidates` 集合内，并完整纳入 WMI/DCOM/DCE-RPC 横向规则。

## 3. 取证工具、上下文工程与精简三阶段编排层

### 3.1 统一工具契约与 8 个只读取证工具（`submission_agent/tools/`）

所有工具通过 `ToolSpec` 与 `ToolRegistry` 统一声明接口、校验参数并记录调用统计，`EvidenceBasket` 维护稳定的事件短别名（`E1..En`）、结构化可见性白名单与截断回滚保护（识别 `\bC0*(\d+)\b` 并校验簇存在性，且工具执行异常不写入查询缓存）：

| 工具名称 | 功能说明 |
| --- | --- |
| `inspect_cluster` | 查看任意候选簇的 `core_witness`（或按需包含 `ambient`）事件明细，并将该簇纳入可引用白名单 |
| `list_clusters` | 按主机、遥测源或关键词在全场景所有簇中进行全量检索 |
| `search_indicator` | 同时检索实体图与全量无损 `ScenarioTelemetryStore`，超长时输出主机/源类型/时间跨度分面 |
| `search_host_timeline` | 按主机与中心时间戳检索全量原始存储与图事件的时序上下文（默认窗口 `±600s`、上限 `35` 条，最大支持 `±1800s`） |
| `trace_lateral_links` | 追踪跨主机横向端口连接、登录事件与慢速 AD/SMB 因果桥，并客观标注目标主机告警状态（`dst_host=<h>[has_alert\|no_alert]`） |
| `expand_event_context` | 按基名精确隔离容器边界，将任意 `E#` 展开为完整进程树、会话登录、关联 Zeek 流与非系统文件写入溯源 |
| `get_entity_baseline` | 统计镜像、文件路径、外联 IP 或域名的跨场景先验频率，并合并全量存储的时间跨度、主机分布与数据源分布（当入参含完整路径分隔符时逐条比对紧凑记录确保完整路径隔离，识别 `PERIODIC_BG` vs 突发） |
| `read_event_detail` | 按 `E#` 从原始日志文件中回读未截断的原始记录正文（适用于长 4104 脚本块、计划任务 XML、Auditd 与 JSON 告警） |

### 3.2 上下文工程（`submission_agent/context/`）

- **渐进式 DFIR 领域技能挂载**（`skills.py`）：依据当前场景实际出现的遥测模态与触发信号按需注入对应检验清单，避免无关提示词膨胀。
- **可压缩预展开与严格角色交替压缩**（`compactor.py`、`assembler.py`）：调查初始化将 `<INITIAL_LEAD_EVIDENCE>`（默认上限 56 条，调查节点传入 48 条，覆盖至多 4 个优先簇）直接内联至首轮 `user` 消息中并仅对完整展示的簇标记已检视，0 簇盲区升级场景自动从 `ScenarioTelemetryStore` 补全并展开原始线索事件；`compactor.py` 在压缩前剥离旧 `<LEDGER_MEMORY>` 块并将最新账本合并进现有 `user` 消息以严格保持 `system -> (user -> assistant)* -> user` 角色交替，按实际中段 `user` 轮数分配字符预算并在高优行之后顺次填充普通事件行，将整体上下文控制在 `36000` 字符以内。
- **无损进程树裁决视图与紧凑分层 TA 矩阵**（`assembler.py`、`prompts.py`）：
  - `build_adjudicator_process_tree_bundle`（上限 180 条事件）自动补全 `extra_pids` 并按簇分配保底事件配额与按风险优先级的动态进程配额；无进程事件簇（Zeek/Web/Syslog/WinSec/Bash）可占满簇配额全量渲染；将候选事件按进程归组编号为 `P1, P2, ...` 并标注同簇父子拓扑 `parent=P#`，将高置信锚点标为 `[LOCKED_ANCHOR]`、将规则分 `>= 0.72`/携带 `aux_ids`/稀有外联/远程执行祖先/锚点直系父子孙或未完整渲染进程标为 `[ATTACK_CONTEXT_LOCKED]`、无强锚点簇进程标为 `[CLUSTER_PROCESS]`（均纳入 `locked_proc_ids` 禁止剔除），仅在已含锁定锚点的混合簇中将无关联旁观进程标为 `[PRUNABLE_BYSTANDER_CANDIDATE]`；弱锚点场景完整保留调查摘要与账本并附中性核实提示，同主机伴随簇附带 `[COMPANION_CANDIDATE]` 对称中性审查说明。
  - `build_ta_specialist_messages` 采用 **140 事件分层代表矩阵**：第一层为每个候选战术选取最多 3 条在 `(host, image, rule)` 维度正交的高信号代表事件，第二层优先保障每个主机与每个 `(source_type, cluster)` 组合至少覆盖 1 条代表事件，第三层按主机/簇轮询填充去重高信号与骨架事件并限制高频噪声类型（`Sysmon:7/11/22`）每进程最多 4 条，且仅注入客观账本视图 `<OBJECTIVE_CONTEXT>`。

### 3.3 显式状态机编排与 7 个原子节点（`submission_agent/orchestration/`）

`StateGraph[InvestigationState]` 串联 7 个原子节点，通过 `InvestigationState.reserve_up_to` 实现并发槽位原子预算预留，共享 `cluster_selection.py` 的确定性选簇、伴随簇检索、跨阶段保护与并行槽位调度原语，支持节点前硬预算/剩余时间中止检查并随时回退至构图检查点：

1. **`build_env`**：构图、建库、按强锚点优先级排序保存确定性高危簇清单并复用或生成确定性检查点（图已构好时绝不因时间保护输出空预测），按剩余预算与时间决定执行档位（1–4），有候选簇且可用 LLM 时统一进入初筛阶段；
2. **`triage`**：启用带原子预算预留的三家族 4 票纯 Flash 并行初筛（双 `deepseek-v4.1-flash (none, 2048)` 共享固定 75 卡前缀 + `hy4-flash (low, 4096)` + `glm-5.3-flash (low, 4096)` 启用温和后段乱序 `fixed_head=35`），`min_valid_fast = min(k, 3)`，仅在全票良性、有效票达标且无全图强信号簇时跳过调查进入盲区审计；
3. **`blindspot_audit`**：在任何场景以“良性”结案前执行高门槛纯 Flash 原始遥测审计（`max_tokens=4096` 配置驱动，支持 `expand_event_context` 与 `trace_lateral_links`，满轮查询时追加强制结案轮次），基于全量存储的稀有实体、罕见命令与非标准通道线索捕获零规则纯 LOTL 攻击；若确认为常规运维则安全输出空预测；
4. **`investigate`**：轻量工具取证调查智能体。全程使用主力轻量模型 `deepseek-v4.1-flash`（tier 1 工具上限 `3` 轮、内联预展开 `48` 条，查询 `4096` / 终轮 `6144` tokens，默认 `search_host_timeline` 窗口 `600s` / `35` 条）；聚焦客观事实取证与攻击链还原，仅将思考摘要中显式提及的簇与事件别名记入 `InvestigationLedger`；
5. **`adjudicate`**：常驻三家族 3 票并行无损进程树（`P#`）终审裁决节点（并行调度 `deepseek-v4.1-flash (low)`、`glm-5.3 (low)` 与 `hy4 (low)`，传入 `strong_tier` 与 `exclude_families` 避免回退退化为弱 Flash 或同家族），仅有效票不足 2 票或同家族退化分歧（且存在未用异家族）时触发单次跨家族 `adjudicator_rescue`；恢复 `require_unanimous_attack` 保护已调用工具核实的良性判定，三家族一致否决（`v_valid >= 3 and c_votes == 0`）才禁止回插确定性二阶段；支持严格多数决 `exclude_processes` 剔除混合簇旁观进程，同时对 `exclude_processes` 与 `exclude_event_aliases` 均硬性保护全部 `locked_proc_ids` 对应事件，配合主机连贯性守卫收敛多主机结果；
6. **`ta_attribute`**：针对已完成物理准入的最终确认事件集，基于 140 事件分层代表矩阵与 `ledger.render_objective_summary()` 客观上下文执行常驻三家族 3 票并行战术归因（`deepseek-v4.1-flash (low)`、`glm-5.3 (low)` 与 `hy4 (low)`，按需在有效返回不足或单家族退化时补发 1 票）；`ta_calibrator.py` 对一般无锚点战术执行跨家族高置信非终止证据共识，对严格无锚点战术（`TA0011`/`TA0005`/`TA0040`）支持等价动作或同簇共识及三家族全票通过；Top-3 选证结合主规则优先加权（`+1.20` / 首次锚点 `+3.5`）、双传感器同动作重罚（`-3.5`）与跨主机/跨簇/跨源互补奖励；
7. **`finalize`**：执行官方 v2 格式清洗（校验去重与列表长度 `<= 3`）、战术白名单校验与兜底保护并原子写盘。

### 3.4 模型路由、动态预算与角色级仿真边界（`submission_agent/llm/`、`submission_agent/app/`、`scripts/`）

- **Flash 隔离、防碰撞与安全修复路由**（`llm/router.py`、`llm/structured.py`）：`_active_models(flash_only=True)` 在全部 Flash 冷却时也只在 Flash 子集中选择，彻底杜绝 `triage`/`blindspot_audit`/`investigator` 及低预算面板穿透至 `glm-5.3`/`hy4`；主面板与 Tiebreak 通过 `exclude_families` 避免双槽位退化为同一模型家族；空回截断时由 `medium`/`high`/`max` 逐级降档为 `low`；`*_repair` 语法修复按模型能力收敛至 `none`（`2048`）或 `low`（`3072`）；`structured.py` 兼容前导零与逗号分隔 `P#` 列表、0 簇盲审升级裁决与字典形态 `tactics` 校验。
- **网关协议加固、动态预算池与容错落盘**（`llm/client.py`、`llm/budget.py`、`app/runner.py`）：
  - `client.py` 将 HTTP 402/422 明确账单耗尽熔断置于所有兼容降级之前并读取 1024 字节完整错误体，单渠道 429 限流走模型冷却；SSE 解析与流读取跳过空 `data:` 心跳行、为 `low` 思考非 `glm-5.3-flash` 模型配置 `16k–24k` 字符空思考保护上限，并在每轮读取前动态缩减底层 socket timeout；`effort="none"` 遭遇 HTTP 400/422 仅降级至 `"low"` 而不永久拉黑模型；`get_channel_failed` 触发 180 秒长冷却；JSON 容错解析兼容混合双反斜杠 Windows 路径并绕过前置未闭合 `{` 日志片段，同时对外层未闭合对象防误提内层字典。
  - `budget.py` 通过 `compute_uncommitted_pool` 在单锁内原子计算未承诺预算池，消除对在飞 `reserved_cny` 的双重扣减并为尾部场景提供公平保底；默认配置按 A 榜 3.00 元（准入 2.76 元、硬熔断 2.925 元）/ B 榜 20.00 元（准入 18.80 元、硬熔断 19.50 元）严格守卫边界，同时在显式设置 `AGENT_BUDGET_CNY` 时尊重显式值。
  - `app/runner.py` 对构图进程池加超时与 `BrokenProcessPool` 线程内降级保护、对单场景执行全链路兜底，并在 `build_env` 生成确定性检查点后先通过原子写入预落盘一份合法 `predict.json`（最终完成后原子覆盖），确保极端墙钟到达时活跃场景仍保有高质量预测。
- **角色级五模型平台预算仿真器**（`scripts/simulate_platform_budget.py`）：剥离 `_repair` 后缀后按五模型真实 B 榜角色路由（固定 `blindspot_audit` 至 `deepseek-v4.1-flash`、为 `triage` 的 `hy4-flash` 施加 `1200` 思考输出地板、按目标模型单价比例折算超时扣费并叠加 `+8%` 冗余缓冲）输出分角色成本明细与 21 场景整场预算预测。
