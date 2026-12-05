# AptAgent 系统架构说明

AptAgent 是一个完全基于 Python 3.12 标准库构建的多源异构日志多步攻击链发现智能体（当前版本 `aptagent_v19`）。系统遵循单向无环的五层解耦架构（`schema` → `parsers` → `detectors` → `env` → `tools` → `context` → `orchestration` → `app`），将确定性遥测处理环境与上层无损进程树三阶段大模型编排清晰解耦。底层环境能够在零模型调用条件下独立生成合规且高信噪比的确定性检查点；上层显式状态机编排则在预算与时间允许时驱动 7 个原子节点，通过明确锚点快速通道、三家族纯 Flash 初筛、盲区原始日志审计、轻量工具取证调查、无损进程树（`P#`）`2+1` 跨家族级联终审裁决与 `2+1` 证据锚定 ATT&CK v19 战术归因，实现精准度、步骤覆盖度与五模型成本的稳定收敛。

## 1. 五层架构与核心数据流

```mermaid
flowchart TD
    A["应用边界层 app/：发现全部场景、清理残留产物、先并行构图并预落盘检查点，再按平滑复杂度权重分配预算与时间分片"] --> B["多进程跨场景首扫：parsers/ 流式解析异构日志，env/baseline.py 建立 21 场景尺度单调跨场景基线与路径斜杠归一化"]
    B --> C["build_env 节点：单遍流式入库全量无损 ScenarioTelemetryStore + 通用/序列检测器 + 精确实体图、基础设施 IP 反查与因果桥接"]
    C --> D["核心证据分离（Core Witness vs Ambient）+ 确定性检查点预生成 + 分层抽样 45 张候选簇卡片"]
    D --> T{"执行档位与非周期强锚点判定"}
    T -->|"离线 / 档位 4 / 预算或时间不足"| FIN["finalize 节点：4 级优先物理准入裁剪（≤260）、v19 战术清洗、原子写入与落盘回读校验"]
    T -->|"在线（档位 1–3）且无候选簇"| BS["blindspot_audit 节点：面向全量原始存储的高门槛纯 Flash 盲区审计（捕获零规则纯 LOTL）"]
    T -->|"在线（档位 1–3）且存在非周期明确强锚点（跳过初筛）"| INV["investigate 节点：轻量取证调查（全程 deepseek-v4.1-flash，最多 3 轮工具查询，可压缩预展开证据）"]
    T -->|"在线（档位 1–3）且无直接强锚点"| TR["triage 节点：三家族 3 票纯 Flash 并行初筛（共享固定 Top-45 卡片顺序以命中前缀缓存）"]
    TR -->|"全票良性且无全图强信号"| BS
    TR -->|"攻击共识 / 强信号复核"| INV
    BS -->|"确认为良性"| FIN
    BS -->|"检出跨事件实证 LOTL"| INV
    INV -->|"良性且未审计且无强信号"| BS
    INV -->|"攻击提案或存在强规则争议"| ADJ["adjudicate 节点：2+1 级联进程树 P# 终审裁决（DS low + glm-5.3 low，分歧或同家族退化时触发 hy4 low）+ 零锚点盲审 + 锚点/上下文进程锁定与主机连贯性守卫"]
    ADJ -->|"终审确认良性"| FIN
    ADJ -->|"终审确认攻击事件集"| TA["ta_attribute 节点：64 事件分层代表矩阵 + 客观账本隔离 + 2+1 级联跨家族投票（DS low + glm-5.3 low，按需触发 hy4 low）与正交 Top-3 组合选证"]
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
  - `models.py` 维护全仓唯一共享的 `BENIGN_INFRA_DOMAIN_SUFFIXES` 与 `is_benign_infra_domain`（排除裸 IP 与公开代码托管域名），以及零填充安全的 `normalize_logon_id` 与 `SYSTEM_LOGON_IDS`。
  - `templates.py` 在 UNC 主机归一化之前统一折叠多重斜杠（涵盖盘符路径、环境变量路径如 `%SystemRoot%\\System32\\cmd.exe`、管理共享与 `\\?\UNC\` 路径，同时保护 Linux 根路径如 `///etc/...` 与 `https://` 协议前缀）；区分非安全通道事件前缀（`WinDef:`、`WinSys:`、`WinPS:`、`WinBits:`）并在模板中纳入管道名、防火墙规则名、LDAP 属性与配置值；对高上传（`orig_b >= 1_000_000`）内网 `zeek_conn` 保留横向大流量标记并归桶普通高端口，对 `zeek:x509` 裸 IP 自签证书模板保留证书主体特征，并对空模板哈希跳过模板新颖度加分。
  - `baseline.py` 独立拆分 `auditd` 与 `syslog`、`ids_alert` 与 `other` 模态家族，统一 `novelty_score` 的分子与分母口径确保在 `(a_df, b_other, lcnt)` 三维严格单调非增；强背景下对跨场景零出现实体在 `ent_lcnt <= 16` 内分级保留实体稀缺度加分（`<=4` 为 `0.78`，`5..16` 为 `0.64`）；`should_suppress_rule` 与 `is_strong_background` 对 `a_df == 1` 维持 `other_avg >= 2.0` 的防自抑制门槛且要求在线跨场景实证；`is_novel_image` 采用进程类模态合并场景数 `_proc` 作为分母（在线容差 `min(3, max(1, int(0.18 * proc_online_other)))`），并对非常规用户/临时目录路径（`/tmp/`、`/dev/shm/`、`/users/public/`、`/appdata/local/temp/`、`/windows/temp/`）给予高容差保护。
- **单事件通用规则 + 证据锚定语义战术池 + 6 类有状态序列检测**：
  - `universal_rules.py` 按领域拆分为扁平评估器，所有规则基于通用系统与网络安全语义，区分不可抑制高置信硬锚点与可背景抑制规则（`BG_SUPPRESSIBLE_RULES`）：覆盖 PowerShell 编码与 4104 恶意脚本块（仅在命中显式规避原语 `_PS_EVASION_RE` 时附带次级 `TA0005`）、带交互 Shell 或网络反弹语义的 `EXEC_PYTHON_PTY_SHELL`、LOLBin 代理执行、LSASS 掩码读取、跨进程远线程注入、UAC 绕过与服务路径提权（`PRIV_SERVICE_BINPATH`）、WMI（`LATERAL_WMI_CHILD`）/DCOM（`LATERAL_DCOM_CHILD`）/WMI 持久化（`PERSIST_WMI_CONSUMER_CHILD`）/WinRM/PsExec/SC/Schtasks/DCE-RPC 横向与持久化检测、高置信 C2 命名管道（`C2_SUSPICIOUS_NAMED_PIPE`）与可抑制横向命名管道（`LATERAL_NAMED_PIPE`，兼容 `remcom_communicat` 与 eCAR `pipe_name`）、双层 URL 解码 Web 利用与 Webshell 落盘、裸 IP 远程 MSI 与自签 TLS 证书、外网校验外泄规则（`EXFIL_HTTP_POST_UPLOAD`、`EXFIL_WEBDAV_OR_PS_UPLOAD`、`EXFIL_HIGH_RATIO_EXT_UPLOAD` 阈值 `>= 1_000_000` 并排除已知基础设施域名）、防御削弱与日志清除（`WinDef:5001` 实时保护关闭为 `0.90` 高置信、`Sysmon:4` 仅在 `State == "Stopped"` 时触发 `0.92`、`WinSec:1100` 与 `Sysmon:16` 维持 `0.78` 可抑制弱信号、Defender 注册表排除规则 `IMPAIR_DEFENDER_REG_EXCLUSION` 跳过 `Sysmon:12` 与系统/Defender 进程且为可抑制 `0.85`、`WinDef:1116/1117/5007` 与 `WinSec:5136` 关键属性保持可抑制 `0.82–0.85`、`EVASION_TOOL_CLEANUP` 精准聚焦可执行/脚本/转储/归档清理），以及备份破坏（`IMPACT_RECOVERY_INHIBIT`）。
  - `ta_semantics.py` 位于检测层统一产出证据锚定的语义战术候选池：将伪装检测 `is_masq` 严格限定于 `Sysmon:1` / `eCAR:PROCESS:CREATE` 并排除 `?`、`.mui` 与合法架构/版本后缀，在 `is_sideload_mod` 中折叠多重斜杠并覆盖标准系统目录与同厂商目录排除，对齐 `Sysmon:4 Stopped`、外网 PowerShell 上传与 `wsmprovhost.exe` 合法包装壳豁免，坚持零二进制名 CTI 臆测。
  - `sequence_detectors.py` 以 6 类有状态滑动窗口捕获“认证爆破转成功登录”、“Web 扫描转漏洞利用”、“可疑文件落盘转持久化注册”、“外部网络探测爆发（`ZeekReconBurstDetector`）”、“90 秒内跨 4 类新颖 LOTL 发现爆发（`LotlDiscoveryBurstDetector`）”与“6 类及以上不同勒索扩展名批量加密破坏爆发（`RansomwareFileBurstDetector`）”。

### 2.4 精确实体图、基础设施反查、因果桥接与核心证据分离（`submission_agent/env/`）

- **实体图与分阶段簇构建**（`models.py`、`graph_builder.py`、`cluster_builder.py`、`cluster_ranking.py`、`causal_bridges.py`）：
  - `graph_builder.py` 单遍流式建图并建立 DNS/SSL/Sysmon:22 外联 IP→合法域名反向索引（排除裸 IPv4/IPv6 与无点号主机名，仅当该 IP 关联域名全部属于基础设施后缀时才标记为 `known_infra_ext_ips` 并自动清理关联高上传误报）；`ext_ip_total_hits` 按 `(host_or_src, ip, 2s_bucket)` 去重跨源重复计数，并在跨场景零出现实体下将稀缺上限放宽至 `<= 120`；规则背景抑制严格遵从 `BG_SUPPRESSIBLE_RULES` 集合；`auditd` 非 `EXECVE` 进程匹配以同 `(host, pid)` 下一次 `EXECVE` 作为存活上界以保护长生命周期反向 Shell；扩展 Zeek `orig_fuids`/`resp_fuids`/`fuids` 与双向三元组回退匹配；Kerberoasting 精化过滤在非 `http/` SPN 上要求 `host_cnt >= 3 or svc_tot >= 6`；`winsec_linked_logon` 经 `normalize_logon_id` 归一化后关联 UAC 提权前后会话；`web_access` 主机 IP 投票兼容 `dst_ip`。
  - `cluster_builder.py` 与 `cluster_ranking.py` 平衡跨阶段连贯与低噪声：共享稀有外联 IP 默认桥接窗为 `900s`（强规则或裸 IP TLS 放宽至 `1800s`），交互登录回溯窗对新颖镜像或规则锚点进程放宽至 `7200s`（精确 `logon_id`/`session_id` 匹配，网络/远程登录 `3600s`）并展开 `winsec_linked_logon`；对拥有 `>= 4` 个子进程的容器远线程注入目标禁止 DSU 吞并，但当源进程具强锚点时独立登记目标在注入后的异常流与子进程；`is_c2_beacon_like` 为跨场景零出现且非基础设施的稀缺外联保留适度豁免；`select_stratified_clusters` 通过 `lotl_proc` 分桶（`has_novel_image or (max_novelty >= 0.75 and score >= 2.0)`）保护零规则高新颖度 LOTL 簇并输出分层 Top-45 卡片。
- **核心证据与背景分离**（`witness_extractor.py`）：
  - 每个候选簇显式维护 `core_witness_ids` 与 `ambient_ids`。噪声缓存过滤（含 `__PSScriptPolicyTest_` 与 `/temporary asp.net files/`）优先执行于容器落盘提权之前，单个容器进程可执行落盘上限 10 条且排除非 WebRoot `.js` 缓存；对新颖普通文件写入保留完整召回，仅在单进程非可执行普通写入超过 25 条且无规则命中时按新颖度与相对锚点时间距离兜底截断；高信号落盘涵盖可执行/脚本/归档/转储/凭据文件与敏感路径；在 `Sysmon:7` / `eCAR:MODULE:LOAD` 中剔除自加载与大批量系统库噪声的同时，对高安全信号系统 DLL（如 `amsi.dll`、`comsvcs.dll`、`clr.dll`、`dbghelp.dll` 等）及攻击进程的小批量选择性系统库加载（`<= 8` Sysmon:7 且总系统库 `<= 12`）给予核心证人保护。
  - 超限截断（`cap_physical_ids`）优先保全规则命中与敏感共享 `WinSec:5145`，其次保留非退出核心骨架事件，并在限额内完整保留攻击进程终止记录。
- **软审计主机连贯性守卫与因果桥**（`causal_bridges.py`、`cohesion_guard.py`）：`causal_bridges.py` 纳入 `WinDef:5001` 等高置信安全状态事件到本地防御规避桥；`cohesion_guard.py` 将 `cross_cluster_links` 接触检查限定在 `cluster_core_ids` 且通过 `resolve_host_name` 过滤传感器主机，为 `slow_causal_host_links` 施加双端锚点或时间窗重叠约束，并完整纳入 WMI/DCOM/DCE-RPC 横向规则。

## 3. 取证工具、上下文工程与精简三阶段编排层

### 3.1 统一工具契约与 8 个只读取证工具（`submission_agent/tools/`）

所有工具通过 `ToolSpec` 与 `ToolRegistry` 统一声明接口、校验参数并记录调用统计，`EvidenceBasket` 维护稳定的事件短别名（`E1..En`）、结构化可见性白名单与截断回滚保护（识别 `\bC0*(\d+)\b` 并校验簇存在性，且工具执行异常不写入查询缓存）：

| 工具名称 | 功能说明 |
| --- | --- |
| `inspect_cluster` | 查看任意候选簇的 `core_witness`（或按需包含 `ambient`）事件明细，并将该簇纳入可引用白名单 |
| `list_clusters` | 按主机、遥测源或关键词在全场景所有簇中进行全量检索 |
| `search_indicator` | 同时检索实体图与全量无损 `ScenarioTelemetryStore`，超长时输出主机/源类型/时间跨度分面 |
| `search_host_timeline` | 按主机与中心时间戳检索全量原始存储与图事件的时序上下文（默认窗口 `±180s`、上限 `25` 条，最大支持 `±1800s`） |
| `trace_lateral_links` | 追踪跨主机横向端口连接、登录事件与慢速 AD/SMB 因果桥，并客观标注目标主机告警状态（`dst_host=<h>[has_alert\|no_alert]`） |
| `expand_event_context` | 按基名精确隔离容器边界，将任意 `E#` 展开为完整进程树、会话登录、关联 Zeek 流与非系统文件写入溯源 |
| `get_entity_baseline` | 统计镜像、文件路径、外联 IP 或域名的跨场景先验频率，并合并全量存储的时间跨度、主机分布与数据源分布（当入参含完整路径分隔符时逐条比对紧凑记录确保完整路径隔离，识别 `PERIODIC_BG` vs 突发） |
| `read_event_detail` | 按 `E#` 从原始日志文件中回读未截断的原始记录正文（适用于长 4104 脚本块、计划任务 XML、Auditd 与 JSON 告警） |

### 3.2 上下文工程（`submission_agent/context/`）

- **渐进式 DFIR 领域技能挂载**（`skills.py`）：依据当前场景实际出现的遥测模态与触发信号按需注入对应检验清单，避免无关提示词膨胀。
- **可压缩预展开与严格角色交替压缩**（`compactor.py`、`assembler.py`）：调查初始化将 `<INITIAL_LEAD_EVIDENCE>`（上限 36 条事件）放入带合法 `inspect_cluster` 调用列表的预展开回合 `messages[2..3]`，0 簇盲区升级场景自动从 `ScenarioTelemetryStore` 补全并展开原始线索事件；`compactor.py` 在压缩前剥离旧 `<LEDGER_MEMORY>` 块并将最新账本合并进现有 `user` 消息以严格保持 `system -> (user -> assistant)* -> user` 角色交替，按实际中段 `user` 轮数分配字符预算并在高优行之后顺次填充普通事件行，将整体上下文控制在 `32000` 字符以内。
- **无损进程树裁决视图与紧凑分层 TA 矩阵**（`assembler.py`、`prompts.py`）：
  - `build_adjudicator_process_tree_bundle`（上限 120 条事件）自动补全 `extra_pids` 并按簇分配保底事件配额与动态进程配额；将候选事件按进程归组编号为 `P1, P2, ...` 并标注同簇父子拓扑 `parent=P#`，将高置信锚点标为 `[LOCKED_ANCHOR]`、将规则分 `>= 0.72`/携带 `aux_ids`/锚点直系非容器父子孙进程标为 `[ATTACK_CONTEXT_LOCKED]`（均纳入 `locked_proc_ids` 禁止剔除），仅将无关联进程标为 `[PRUNABLE_BYSTANDER_CANDIDATE]`；基于原提案簇在零锚点场景下启用盲审门控省略调查主观摘要。
  - `build_ta_specialist_messages` 采用 **64 事件紧凑分层代表矩阵**：第一层为每个候选战术选取最多 3 条在 `(host, image, rule)` 维度正交的高信号代表事件，第二层优先保障每个主机与每个 `(source_type, cluster)` 组合至少覆盖 1 条代表事件，第三层按主机/簇轮询填充去重高信号与骨架事件并限制高频噪声类型（`Sysmon:7/11/22`）每进程最多 4 条，且仅注入客观账本视图 `<OBJECTIVE_CONTEXT>`。

### 3.3 显式状态机编排与 7 个原子节点（`submission_agent/orchestration/`）

`StateGraph[InvestigationState]` 串联 7 个原子节点，通过 `InvestigationState.reserve_up_to` 实现并发槽位原子预算预留，共享 `cluster_selection.py` 的确定性选簇、伴随簇检索、跨阶段保护与并行槽位调度原语，支持节点前硬预算/剩余时间中止检查并随时回退至构图检查点：

1. **`build_env`**：构图、建库、按强锚点优先级排序保存确定性高危簇清单并预生成确定性检查点（图已构好时绝不因时间保护输出空预测），按剩余预算与时间决定执行档位（1–4）；同时由 `workflow.py` 的 `_has_fast_path_anchor` 判定是否存在非周期明确强锚点（`cadence_tag != "PERIODIC_BG"` 且 `max_rule_score >= 0.90`，或 `>= 0.85` 且具备新颖镜像、多模态、跨主机或因果关联边之一），命中则置 `triage_fast_skipped=True` 直接进入调查阶段；
2. **`triage`**：未触发快速通道时启用带原子预算预留的三家族 3 票纯 Flash 并行初筛（`deepseek-v4.1-flash (none)` + `hy4-flash (low)` + `glm-5.3-flash (low)`），三路共享固定顺序 Top-45 簇卡片以最大化前缀缓存命中率，仅在全票良性且无全图强信号簇时跳过调查进入盲区审计；
3. **`blindspot_audit`**：在任何场景以“良性”结案前执行高门槛纯 Flash 原始遥测审计（`max_tokens=3072` 配置驱动，满轮查询时追加强制结案轮次），基于全量存储的稀有实体、罕见命令与非标准通道线索捕获零规则纯 LOTL 攻击；若确认为常规运维则安全输出空预测；
4. **`investigate`**：轻量工具取证调查智能体。全程使用主力轻量模型 `deepseek-v4.1-flash`，工具调用上限为 `3` 轮；聚焦客观事实取证与攻击链还原，仅将思考摘要中显式提及的簇与事件别名记入 `InvestigationLedger`；
5. **`adjudicate`**：统一蓝队核查与进程树（`P#`）裁剪的 `2+1` 级联终审节点。首轮并行调用 `deepseek-v4.1-flash (low)` 与 `glm-5.3 (low)` 并互传 `exclude_families` 防止回退碰撞；当两票在良/恶性、确认簇、排除进程上分歧，或发生同家族退化、有效返回不足 2 票时，以独立截止时间与未参选家族优先顺序触发第 3 票 `hy4 (low)`（记账角色 `adjudicator_tiebreak`）；支持通过 `exclude_processes` 按旁观进程精准剔除例行进程，但代码层硬性保护 `[LOCKED_ANCHOR]` 与 `[ATTACK_CONTEXT_LOCKED]`；单簇快速跳过（`is_trivial_high_conf`）严格禁止在快路径跳过初筛、初筛回退、周期背景或初筛存在反对票时触发；配合零锚点盲审门控、三家族一致否决禁回插、生命周期保护与主机连贯性守卫确保高精准与高召回平衡；
6. **`ta_attribute`**：针对已完成物理准入的最终确认事件集，基于 64 事件紧凑分层代表矩阵与 `ledger.render_objective_summary()` 客观上下文执行 `2+1` 级联战术归因——先并行运行 `deepseek-v4.1-flash (low)` 与 `glm-5.3 (low)`（互避 `exclude_families`），在提名战术集合存在分歧、发生同家族退化、无锚点战术非终止证据无等价交集或有效样本不足 2 份时，以独立截止时间触发 `hy4 (low)`（角色 `ta_tiebreak`）；`ta_calibrator.py` 支持 `n_samples=3` 时无锚点战术 `2/3` 跨家族通过、按 `_action_equiv_key` 归并 `Sysmon:1 ↔ WinSec:4688` 双传感器等价证据、在多家族投票池中严格拦截单家族无锚点幻觉，并在单样本（`n=1`）时同样对 `TA0011`/`TA0005`/`TA0040` 执行 `>= 0.84` 与非终止事件校验；Top-3 选证采用组合正交排序（按当前战术选取最高分规则机制键、对双传感器同动作重复施加重罚 `-3.5`、对重复机制惩罚 `-2.0` 并奖励跨主机/跨簇/跨步骤/跨源互补证据）；
7. **`finalize`**：执行官方 v2 格式清洗（校验去重与列表长度 `<= 3`）、战术白名单校验与兜底保护，快路径场景在元数据中清晰标注 `"triage": "fast_skipped"`。

### 3.4 模型路由、动态预算与角色级仿真边界（`submission_agent/llm/`、`submission_agent/app/`、`scripts/`）

- **Flash 隔离、防碰撞与安全修复路由**（`llm/router.py`、`llm/structured.py`）：`_active_models(flash_only=True)` 在全部 Flash 冷却时也只在 Flash 子集中选择，彻底杜绝 `triage`/`blindspot_audit`/`investigator` 及低预算面板穿透至 `glm-5.3`/`hy4`；主面板与 Tiebreak 通过 `exclude_families` 避免双槽位退化为同一模型家族；空回截断时由 `medium`/`high`/`max` 逐级降档为 `low`；`*_repair` 语法修复按模型能力收敛至 `none`（`2048`）或 `low`（`3072`）；`structured.py` 兼容前导零与逗号分隔 `P#` 列表、0 簇盲审升级裁决与字典形态 `tactics` 校验。
- **网关协议加固、动态预算池与容错落盘**（`llm/client.py`、`llm/budget.py`、`app/runner.py`）：
  - `client.py` 将 HTTP 402/422/429 远程配额熔断置于所有兼容降级之前并读取 1024 字节完整错误体；SSE 解析与流读取跳过空 `data:` 心跳行并在每轮读取前动态缩减底层 socket timeout；`get_channel_failed` 触发 180 秒长冷却而非整场永久拉黑；JSON 容错解析兼容小写 Windows 路径（如 `c:\users\...`）并在外层对象未闭合时禁止误提内层字典。
  - `budget.py` 通过 `compute_uncommitted_pool` 在单锁内原子计算未承诺预算池，消除对在飞 `reserved_cny` 的双重扣减并为尾部场景提供公平保底；默认配置按 A 榜 3.00 元（准入 2.76 元、硬熔断 2.925 元）/ B 榜 20.00 元（准入 18.80 元、硬熔断 19.50 元）严格守卫边界，同时在显式设置 `AGENT_BUDGET_CNY` 时尊重显式值。
  - `app/runner.py` 对构图进程池加超时与 `BrokenProcessPool` 线程内降级保护、对单场景执行全链路兜底，并在 `build_env` 生成确定性检查点后先通过原子写入预落盘一份合法 `predict.json`（最终完成后原子覆盖），确保极端墙钟到达时活跃场景仍保有高质量预测。
- **角色级五模型平台预算仿真器**（`scripts/simulate_platform_budget.py`）：剥离 `_repair` 后缀后按五模型真实 B 榜角色路由（固定 `blindspot_audit` 至 `deepseek-v4.1-flash`、为 `triage` 的 `hy4-flash` 施加 `1200` 思考输出地板、按目标模型单价比例折算超时扣费并叠加 `+8%` 冗余缓冲）输出分角色成本明细与 21 场景整场预算预测。
