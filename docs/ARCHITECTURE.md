# AptAgent 系统架构说明

AptAgent 是完全基于 Python 3.12 标准库实现的多源异构安全日志多步攻击链发现智能体（引擎版本 `aptagent_v22`，运行时零第三方依赖）。系统按照严格单向无环的分层边界组织代码（`schema` / `utils` → `config` → `parsers` / `llm` → `detectors` → `env` → `tools` → `context` → `orchestration` → `app`），将确定性遥测解析与图谱构建环境同上层多模型智能体编排完全解耦。底层环境可以在不调用任何大模型的情况下独立生成合法、高召回的确定性检查点；上层状态机编排则在预算与墙钟时间允许时调度 8 个原子节点，串联跨家族并发初筛、盲区原始日志审计、带伴生扩展的工具取证调查、独立中性蓝军质询（Challenge）、结合进程树（`P#`）与事件（`E#`）的终审裁决以及未折叠多传感器 ATT&CK v19 战术归因。

## 1. 整体数据流与八节点状态机

```mermaid
flowchart TD
    A["应用边界层 app/：发现全部场景、清理残留产物、并发构图并预落盘确定性检查点，按复杂度平滑权重分配预算与时间片"] --> B["跨场景首扫与解析：parsers/registry.py 流式解析多源日志，env/baseline.py 构建平滑 IDF 与家族分层基线"]
    B --> C["build_env 节点：流式入库全量无损 ScenarioTelemetryStore（两级 persist_slots），执行通用/序列检测并构建实体图"]
    C --> D["核心证据分离（Core Witness vs Ambient，180s 启动期 DLL vs >300s 延迟 DLL）+ 动态分层抽样至多 75 张候选簇卡片"]
    D --> T{"执行档位与候选簇判定"}
    T -->|"离线 / 档位 4 / 预算或时间不足"| FIN["finalize 节点：优先准入裁剪（<=260）、v19 战术清洗、原子写入与落盘核验"]
    T -->|"在线（档位 1–3）且无候选簇"| BS["blindspot_audit 节点：面向全量原始存储的高门槛纯 Flash 盲区审计"]
    T -->|"在线（档位 1–3）且存在候选簇"| TR["triage 节点：三家族并发初筛（共享前缀缓存；deepseek/hy4 使用 none，其余 Flash 使用 low）"]
    TR -->|"全票良性且无全图强信号"| BS
    TR -->|"攻击共识 / 强信号复核"| INV["investigate 节点：DS(low) 轻量多轮取证调查（44 条内联预展开 + did_companion_expand + 8 个只读工具）"]
    BS -->|"确认为良性"| FIN
    BS -->|"检出跨事件实证 LOTL"| INV
    INV -->|"良性且未审计且无强信号"| BS
    INV -->|"攻击提案或存在争议"| CH["challenge 节点：独立中性蓝军质询（仅输出 suspect_benign_clusters 线索，不强制触发 tiebreak）"]
    CH --> ADJ["adjudicate 节点：三家族强面板 [DS(low), glm-5.3(low), hy4(none)] 进程树 P# + 事件 E# 终审裁决 + 主机连贯性守卫"]
    ADJ -->|"终审确认良性"| FIN
    ADJ -->|"终审确认攻击事件集"| TA["ta_attribute 节点：5票均衡强面板（未折叠 150 事件矩阵 + 前缀缓存）+ 多模型投票与校准"]
    TA --> FIN
```

## 2. 底层确定性环境与检测底座

### 2.1 异构流式解析与注册表（`submission_agent/parsers/`）

解析层通过 `ParserRegistry`（`parsers/registry.py`）统一注册并分发全部遥测解析器，在保证单条坏记录异常隔离的前提下按场景 `Label_Index.json` 流式扫描读取：

- **eCAR JSONL**（`ecar.py`）：提取进程生命周期（创建/终止）、文件操作、模块加载、网络连接、注册表与用户会话登录，完整保留 `objectID`、`actorID`、`logon_id`、`session_id`、`original_file_name`、`bytes_sent`/`bytes_received`、`new_file_path`、`pipe_name`、`parent_command_line`、`signature_status` 与 `cwd`。
- **Windows Event XML**（`windows_xml.py`）：覆盖 Sysmon、Security、System、PowerShell Operational（含 `WinPS:4104` 多分片重组）、WMI-Activity（`WinWMI:5861`）、Application/MsiInstaller、BITS-Client、Defender（`WinDef:1116/1117/5001/5007`）、TaskScheduler 与 WinRM；严格隔离日志服务进程号 `<Execution ProcessID>`（写入 `extra["exec_pid"]`）与事件主体进程，独立保留 `command_line` 与 `parent_command_line` 语义，并解析远程 IP、域名、命名管道、防火墙上下文、LDAP 属性与访问掩码。
- **Zeek 日志**（`zeek.py`、`registry.py`）：同时兼容 Zeek JSONL 与带 `#fields` 协议头的 Zeek TSV 流式日志，覆盖 `conn`、`dns`、`http`、`ssl`、`files`、`x509`、`smtp`、`smb_files`、`smb_mapping`、`dce_rpc`、`dhcp`、`ntlm`、`ssh`、`rdp` 等协议记录，保留 `uid`、`fuid`、`conn_uids`、`orig_fuids`/`resp_fuids`、`validation_status`、`issuer` 与证书链标识。
- **Linux Auditd**（`auditd.py`）：通过 `AuditdSequenceAssembler` 按 `(host, audit_seq)` 聚合 `SYSCALL`、`EXECVE`、`PROCTITLE`、`CWD`、`PATH`、`SOCKADDR` 行，精确解码 IPv4/IPv6 `saddr` 结构体与未加引号的十六进制参数，同时原样保留引号包裹的明文参数。
- **Web、IDS 与系统日志**（`structured_logs.py`、`linux_logs.py`、`index_loader.py`）：统一采用 `utf-8-sig` 兼容 BOM 索引与文件读取，支持 Apache/Nginx CLF 访问日志与错误日志、IIS W3C（支持 `#Fields:` 动态列头）、Suricata EVE (`ids_alert`) 与 Fast 告警、Wazuh JSON 告警（`execve` 及多元 `mitre` 结构）、RFC5424/RFC3164 Syslog 与 Bash 历史记录。

### 2.2 全量无损紧凑遥测存储（`submission_agent/env/telemetry_store.py`）

`ScenarioTelemetryStore` 在首遍流式构图期间为每个场景的原始记录建立字符串驻留表、紧凑检索元组、按主机时间排序数组与倒排实体 Token 索引：

- 支持全场景零丢弃的指示器检索、主机时间窗前后回溯、跨源高频/稀有实体分布统计与按 `physical_id` 原文全文回读；
- 通过 `ip_class` 准确区分公网与内网保留地址，同时追踪出站公网 `dst_ip` 与入站公网 `src_ip`（`in:<ip>`），并将 `WinSec:4719`、`WinBits:59` 与认证切权类 Syslog 纳入稀有持久化/规避审计池，保障盲区场景与深挖工具的数据可见性。

### 2.3 跨场景基线、双层检测与多源实体图（`submission_agent/env/`、`detectors/`、`schema.py`）

- **平滑 IDF 基线与模板归一化**（`baseline.py`、`templates.py`、`schema.py`）：
  - `schema.py` 维护全局统一的 `BENIGN_INFRA_DOMAIN_SUFFIXES` 与 `is_benign_infra_domain`（排除裸 IP、公共代码托管及租户可控云存储/CDN 后缀）以及零填充安全的 `normalize_logon_id`。
  - `templates.py` 对 Windows/Linux 路径实施统一多斜杠折叠与环境变量归一化，将外部入站实体键（`ent:src_ip|`）排在内网横向统计之前，并在事件模板中区分特权凭据读取、管道名、防火墙规则名与 `1024..49151` 端口桶；基于官方训练集构建内置先验表 `a_board_bg_templates.json.gz`。
  - `baseline.py` 按遥测模态家族拆分场景计数，在在线批处理模式下应用抗自抑制的平滑 IDF 软先验系数与家族分层先验，确保在线低频独有行为与临时目录可执行镜像不会因自身规模或跨场景统计被错误抑制。
- **通用规则、语义战术池与有状态序列检测**（`detectors/`）：
  - `universal_rules.py` 提供基于系统与网络通用原语的单事件行为评估器，区分不可背景抑制的高置信硬锚点与常规可抑制告警；
  - `ta_semantics.py` 结合 `Sysmon:1` / `eCAR:PROCESS:CREATE` 进程伪装特征与安全敏感 DLL 侧加载语义生成证据锚定的战术候选池；
  - `sequence_detectors.py` 以滑动时间窗检测认证爆破转成功登录、Web 扫描转漏洞利用、落盘转持久化注册、C2 周期性信标（`C2BeaconDetector`）、外部探测爆发、短窗 LOTL 发现爆发以及勒索扩展名文件爆发（`RansomwareFileBurstDetector`）。
- **全场景实体图与见证分离（`graph_builder.py`、`cluster_builder.py`、`cluster_ranking.py`、`witness_extractor.py`、`causal_bridges.py`、`cohesion_guard.py`）**：
  - `graph_builder.py` 单遍建图并构建外联 IP 到合法域名的反向索引及 `rare_ext_ips`，结合 `ext_ip_bare_access` 与 `ext_ip_c2_rule_ips` 精准隔离已知常规基础设施 IP 与裸 IP / 自签证书可疑通道；
  - `cluster_builder.py` 执行进程树聚合、交互式 Shell 高危/外联信号同伴归并、稀有外联 IP（`3600s`）、兼容 `SYSTEM`/`root` 目标的登录会话（`14400s`）及高信噪文件生产-消费因果桥接（`43200s`）；
  - `witness_extractor.py` 区分攻击进程 `ordinary_actions`、`<=180s` 启动期 DLL 侧加载与 `>300s` 延迟例行 `System32` 模块（移入 `ambient`），在超限截断时采用 `cluster_core_ids()` 跨簇轮询保留多步攻击核心骨架；
  - `cohesion_guard.py` 通过将多套终端采集来源折叠为统一 `"endpoint"` 域并约束慢速因果桥范围在候选主机集内，精准剔除无真实因果连接的跨主机例行后台噪声。

## 3. 取证工具、上下文工程与八节点编排层

### 3.1 只读取证工具契约（`submission_agent/tools/`）

全部工具均以无写入副作用的只读契约注册至 `ToolRegistry`，并由 `EvidenceBasket` 维护稳定的短别名映射（`E1..En`）、结构化可见性白名单与异常隔离缓存：

| 工具名称 | 功能说明 |
| --- | --- |
| `inspect_cluster` | 查看指定候选簇的核心证据（或按需包含 `ambient`）事件明细并将簇纳入可引用范围 |
| `list_clusters` | 按主机、数据源或关键词检索当前场景全部候选簇 |
| `search_indicator` | 在实体图与全量无损 `ScenarioTelemetryStore` 中检索任意 IP、域名、路径、哈希或关键词 |
| `search_host_timeline` | 按主机与中心时间戳检索全量存储与图事件的时序上下文（默认 `±600s`、上限 `35` 条） |
| `trace_lateral_links` | 追踪跨主机横向端口连接、登录事件与慢速因果桥，客观标注目标主机告警状态 |
| `expand_event_context` | 按严格容器边界将指定 `E#` 展开为进程树、登录会话、关联 Zeek 流与文件生产来源 |
| `get_entity_baseline` | 查询镜像、文件路径、外联 IP 或域名的跨场景分布与全量存储时间密度特征 |
| `read_event_detail` | 按 `E#` 回读原始日志文件中的完整未截断正文 |

### 3.2 上下文工程（`submission_agent/context/`）

- **渐进式领域知识与账本优先压缩**（`skills.py`、`compactor.py`）：按场景模态按需注入检查清单；`compactor.py` 在剥离历史账本块的同时严格维持 `system -> (user -> assistant)* -> user` 对话结构与字符预算上限。
- **统一 `C#/P#/E#` 终审视图**（`assembler.py`、`prompts.py`）：`build_adjudicator_bundle` 以中性客观提示组织集群（`C#`）、进程树（`P#`，将进程绑定的 `zeek_uids` 镜像完整归入对应 `P#`）与 Core Witness 事件（`E#`），通过本地 `_LedgerSummaryView` Protocol 读取 `InvestigationLedger` 摘要，保持 `context -> tools -> ...` 的单向分层约束。
- **未折叠 150 事件分层 TA 矩阵**（`assembler.py`）：在全部确认事件上构建 `build_semantic_ta_pool`，按正交战术覆盖、全主机及 `(source_type, cluster)` 筛选最多 150 条代表证据并生成 `[STEP XX]` 与逐行 `CAND:` 标签。

### 3.3 八节点编排与状态恢复（`submission_agent/orchestration/`）

1. **`build_env`**：构图并生成独立可用的确定性检查点，按当前场景剩余预算与时间计算执行档位（1–4）。
2. **`triage`**：调度三家族 3 票并发初筛，共享 `<TELEMETRY_DATA>` 前缀缓存；对 `deepseek` 与非 Flash `hy4` 固定 `effort="none"`，其余 Flash 槽位使用 `effort="low"`。
3. **`blindspot_audit`**：对初步判良或零候选簇场景执行针对全量存储的纯 Flash 盲区复查，捕获零规则活体利用行为。
4. **`investigate`**：在配置限额与动态墙钟守卫下开展工具取证调查，首轮即启用 `effort="low"`，配合 `44` 条内联预展开与 `did_companion_expand` 伴生簇复查以及 `did_sparse_followup`。
5. **`challenge`**：当触发 `zero_strong_anchor`、`triage_dissent`、`periodic_or_repeat` 或 `unlinked_multi_host` 时，调度独立中性蓝军质询节点提出集群级线索（`suspect_benign_clusters`）。
6. **`adjudicate`**：结合质询意见开展三家族强模型并行终审（`[DS(low), glm-5.3(low), hy4(none)]`），严格防 Flash 降级穿透，仅在裁决结论或核心簇无交集分歧时触发 `adjudicator_tiebreak`，同时通过受 `challenged_benign` 门控的 `auto_newbin_companion` 保护同主机高危多新二进制伴生簇并联动 `cohesion_guard` 剔除无因果旁观噪声。
7. **`ta_attribute`**：调度 5 票跨家族强均衡面板，结合 `ta_calibrator.py` 的规则主锚点优先加权、双传感器同动作去重、对称高共识通道与 `TA0002` 真实进程执行校准，遴选至多 3 条正交高价值物理记录。
8. **`finalize`**：执行官方 v2 格式规范化清洗、原子写盘与校验落盘。

### 3.4 模型路由、AIMD 并发控制与预算仿真（`submission_agent/llm/`、`scripts/`）

- **流式网关与 AIMD 动态并发调节**（`client.py`、`budget.py`）：内置线程安全的 AIMD 并发调节器，仅在 HTTP 429/503/并发限流时按信号收缩并在连续成功时恢复并发度（避免单模型慢超时误杀全局并发）；具备 HTTP 402/422 余额前置熔断、SSE 空心跳跳过与断流截断 JSON 容错提取。
- **Flash 隔离、努力档位保持与跨家族路由**（`router.py`、`structured.py`）：严格封堵 Flash 面板向非 Flash 强模型穿透，在跨模型故障回退时若新模型支持 `supports_none_off` 则保持 `effort_override="none"`；支持单锁原子预算池 `BudgetTracker.compute_uncommitted_pool` 避免并发预留双重扣减。
- **状态化五模型平台预算仿真**（`scripts/simulate_platform_budget.py`）：支持按 21 场景 3 路并发状态机回放（`stateful_mixed_17_4` 与 `stateful_stress21`）测算含 `+8%` 缓冲的整场预期费用、降档次数与准入余量。
