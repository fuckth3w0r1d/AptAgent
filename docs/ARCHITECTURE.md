# AptAgent 系统架构说明

AptAgent 是完全基于 Python 3.12 标准库实现的多源异构安全日志多步攻击链发现智能体（引擎版本 `aptagent_v25`，运行时零第三方依赖）。系统按照严格单向无环的分层边界组织代码（`schema` / `utils` → `config` → `parsers` / `llm` → `detectors` → `env` → `tools` → `context` → `orchestration` → `app`），将确定性遥测解析与图谱构建环境同上层多模型智能体编排完全解耦。底层环境可以在不调用任何大模型的情况下独立生成合法、高信噪比的确定性检查点；上层状态机编排则在预算与墙钟时间允许时调度 8 个原子节点，依次串联三家族 4 票并发初筛、盲区原始日志审计、多轮工具取证调查、按不确定性分级的独立蓝军质询（Challenge）、扁平时间线三家族终审裁决以及 5 票跨家族 ATT&CK v19 战术归因。

## 1. 整体数据流与八节点状态机

```mermaid
flowchart TD
    A["应用边界层 app/：发现全部场景、清理残留产物、并发构图并预落盘确定性检查点，按复杂度平滑权重分配预算与时间片"] --> B["跨场景首扫与解析：parsers/registry.py 流式解析多源日志，env/baseline.py 构建平滑 IDF 与家族分层基线"]
    B --> C["build_env 节点：流式入库全量无损 ScenarioTelemetryStore（两级 persist_slots），执行通用/序列检测并构建实体图"]
    C --> D["核心证据分离（Core Witness vs Ambient，5s 启动期模块加载筛选 + 安全敏感 DLL 保护）+ 动态分层抽样至多 75 张候选簇卡片"]
    D --> T{"执行档位与候选簇判定"}
    T -->|"离线 / 档位 4 / 预算或时间不足"| FIN["finalize 节点：优先准入裁剪（<=260）、v19 战术清洗、原子写入与落盘核验"]
    T -->|"在线（档位 1–3）且无候选簇"| BS["blindspot_audit 节点：面向全量原始存储的高门槛纯 Flash 盲区审计"]
    T -->|"在线（档位 1–3）且存在候选簇"| TR["triage 节点：三家族 4 票并发初筛（2 票 DS(none) + hy4-flash(low) + glm-5.3-flash(low)，共享前缀缓存）"]
    TR -->|"全票良性且无全图强信号"| BS
    TR -->|"攻击共识 / 强信号复核"| INV["investigate 节点：DS 首轮 none / 后续 low 轻量多轮取证调查（保留首轮预展开证据 + 8 个只读工具 + 可选 draft_tactics）"]
    BS -->|"确认为良性"| FIN
    BS -->|"检出跨事件实证 LOTL"| INV
    INV -->|"良性且未审计且无强信号"| BS
    INV -->|"攻击提案或存在争议"| CH["challenge 节点：分级蓝军质询（高不确定性含全票良性覆写用 glm-5.3，常规降噪用 DS-flash，共享 180 事件扁平时间线，输出 conflict 与 exclude_pids）"]
    CH --> ADJ["adjudicate 节点：三家族强面板 [DS(low), glm-5.3(low), hy4(none)] 扁平时间线（<=180 事件）终审 + 级联旁观排噪 + 启动期 DLL 保护 + 主机连贯性守卫"]
    ADJ -->|"终审确认良性"| FIN
    ADJ -->|"终审确认攻击事件集"| TA["ta_attribute 节点：5 票均衡跨家族面板（150 事件矩阵 + 前缀缓存 + 交替草案）与正交 Top-3 选证校准"]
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

- **跨场景基线与模板归一化**（`baseline.py`、`templates.py`、`schema.py`）：
  - `schema.py` 维护分层的 `STRICT_BENIGN_INFRA_DOMAIN_SUFFIXES`（系统更新、遥测与 OCSP/CRL 等严格基础设施域名）与 `MULTI_TENANT_CLOUD_DOMAIN_SUFFIXES`（多租户云存储与 CDN 后缀），对外联与外传规则仅放行严格基础设施域名；`ip_class` 采用 `lru_cache` 加速高频解析，并提供零填充安全的 `normalize_logon_id`。
  - `templates.py` 对 Windows/Linux 路径实施统一多斜杠折叠与环境变量归一化并缓存结果，提取外部入站、非常规域名与稀有外联 IP 等实体键，并在事件模板中区分特权凭据读取、命名管道、防火墙规则名与非常规端口桶；基于官方训练集构建内置先验表 `a_board_bg_templates.json.gz`（`10,099` 条模板、`161` 个镜像、`7` 个模态家族）。
  - `baseline.py` 按遥测模态家族与操作系统分别维护场景基线计数，综合使用平滑 IDF、`0.35` 软先验权重、`a_df >= 1` 跨场景强背景抑制、面向 21 场景共享攻击模式的单调新颖度衰减以及收紧后的单场景长周期守护进程过滤（豁免外联模板与稀有实体），在高背景重叠的企业环境中兼顾低误报与新颖攻击检出。
- **通用规则、语义战术池与有状态序列检测**（`detectors/`）：
  - `universal_rules.py` 提供基于系统与网络通用原语的单事件行为评估器，严格区分不可背景抑制的高置信攻击硬锚点与可受跨场景背景抑制的常规运维/持久化/防火墙变更/内网异常端口规则，将 HTTP POST 数据外传阈值设为 `500,000` 字节；
  - `ta_semantics.py` 结合进程执行、安全敏感模块侧加载、已证实横向移动与稀有公网外联等通用原语生成证据锚定的战术候选池；
  - `sequence_detectors.py` 以滑动时间窗检测认证爆破转成功登录、Web 扫描转漏洞利用、落盘转持久化注册、按源主机 IP 分桶的 C2 周期性信标（`C2BeaconDetector`）、外部探测爆发、短窗 LOTL 发现爆发以及勒索文件加密爆发（`RansomwareFileBurstDetector`），其常规置信度命中同样纳入背景抑制体系。
- **全场景实体图与见证分离（`graph_builder.py`、`cluster_builder.py`、`cluster_ranking.py`、`witness_extractor.py`、`causal_bridges.py`、`cohesion_guard.py`）**：
  - `graph_builder.py` 单遍建图并构建外联 IP 到合法基础设施域名的反向索引及 `rare_ext_ips`，结合 `ext_ip_bare_access` 与 `ext_ip_c2_rule_ips` 精准隔离常规基础设施 IP 与裸 IP / 自签证书可疑通道；
  - `cluster_builder.py` 执行进程树聚合、交互式 Shell 高危/外联信号同伴归并、共享稀有外联 IP（`1800s`）、严格账户校验并兼容 `services.exe`/`psexesvc.exe` 服务型横向执行的登录会话桥接（`14400s`）以及高危目录文件生产-消费因果桥接（`3600s`）；
  - `witness_extractor.py` 以 `5s` 启动期窗口结合安全敏感模块与高危规则过滤模块加载事件，严格筛选核心 DNS、文件读取、进程常规操作与关联网络流，其余背景活动归入 `ambient`；超限截断时通过跨簇轮询保留多步攻击核心骨架；
  - `cluster_ranking.py` 与 `cohesion_guard.py` 将多类终端采集来源折叠为统一 `"endpoint"` 域，优先展示包含真实外联流量的候选簇，并剔除缺乏真实因果连接的跨主机旁观噪声。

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

- **渐进式领域知识与账本优先压缩**（`skills.py`、`compactor.py`）：按场景模态按需注入检查清单；`compactor.py` 在压缩历史对话以控制字符预算的同时，保留首轮预展开的 `<INITIAL_LEAD_EVIDENCE>` 核心证据块，并严格维持 `system -> (user -> assistant)* -> user` 对话交替结构。
- **扁平时间线终审与蓝军视图**（`assembler.py`、`prompts.py`）：`build_adjudicator_bundle_with_visibility` 与 `build_challenge_messages` 以中性客观提示按时间顺序直接展示全部候选集群（`C#`）与核心事件（`E#`，统一上限 `180` 条并记录可见集合），通过内联 `(pid=... proc=... parent=...)` 保留完整进程血缘而无截断折叠，透传初筛多数良性上下文，并通过本地 `_LedgerSummaryView` Protocol 读取 `InvestigationLedger` 摘要，保持 `context -> tools -> ...` 的单向分层约束。
- **跨源步骤对齐的 150 事件 TA 矩阵**（`assembler.py`）：在全部确认事件上按正交战术覆盖、全主机及 `(source_type, cluster)` 筛选最多 `150` 条代表证据，按进程号统一多传感器 `[STEP XX]` 编号，移除次级语义诱导标签并过滤已被终审剔除的草案失效别名，同时支持在共享前缀之后交替注入 `draft_tactics` 保持前缀缓存命中率。

### 3.3 八节点编排与状态恢复（`submission_agent/orchestration/`）

1. **`build_env`**：构图并生成独立可用的确定性检查点，按实时剩余场景数、剩余预算与时间计算执行档位（1–4），强信号簇筛选对齐重复与超大规模过滤门控。
2. **`triage`**：调度三家族 4 票并发初筛（2 票 `deepseek-v4.1-flash(none)` 共享完全一致的 `<TELEMETRY_DATA>` 前缀缓存 + 1 票 `hy4-flash(low)` + 1 票 `glm-5.3-flash(low)`），以有效返回票数为基准计算攻良共识与 `max(2, ceil(attack_votes / 2))` 簇入选门槛；当全票良性且无确定性锚点时直接进入盲区审计。
3. **`blindspot_audit`**：对初步判良或零候选簇场景执行基于跨场景基线与安全权重排序的纯 Flash 盲区复查，捕获零规则活体利用行为。
4. **`investigate`**：在配置限额与动态墙钟守卫下开展工具取证调查，首轮采用 `deepseek-v4.1-flash(none)` 快速展开并内联预展开最多 3 个高优候选簇（上限 `40` 事件），后续轮次切换至 `effort="low"`，将工具高价值发现写入调查账本并在收尾时输出可选战术草案 `draft_tactics`。
5. **`challenge`**：当触发高不确定性条件（`blindspot_escalated`、`disputed_triage`、`triage_benign_override`、`zero_strong_rule_attack`）时调度 `glm-5.3` 进行深度蓝军质询，当触发常规降噪条件（`multi_host_proposal`、`periodic_bg`、`large_noisy_proposal`）时由 `deepseek-v4.1-flash` 快速核查，在共享的 180 事件扁平时间线与缓存基线统计上输出实质性冲突标志 `conflict` 与待排除事件清单 `exclude_pids`。
6. **`adjudicate`**：先通过 `fit_panel_to_budget` 按单场景剩余预算完成前置缩编，再以三家族强面板（`[DS(low), glm-5.3(low), hy4(none)]`）在 180 事件扁平时间线上并行终审；执行“两把钥匙”误报剔除与非容器旁观进程 `CREATE` 级联排除，同时保护已确认攻击进程 `<2s` 启动期系统 DLL 加载与未进入 180 视野的骨架过滤；当初筛多数或全票良性被覆写时自动收紧多数/全票攻击门槛；尊重 `0/3` 全票否决并联动 `cohesion_guard` 剔除无因果旁观噪声。
7. **`ta_attribute`**：先执行 `fit_panel_to_budget` 再调度 5 票跨家族均衡面板（`glm-5.3` 上限 `1` 票，确保三家族覆盖与成本稳定），交替注入清洗后的 `draft_tactics` 草案，结合 `ta_calibrator.py` 的投票主导正交 Top-3 选证（零票规则隔离至回退池）、双传感器同动作去重与收紧后的强锚点回填，生成最终战术与证据映射。
8. **`finalize`**：执行官方 v2 格式规范化清洗、原子写盘与校验落盘。

### 3.4 模型路由、预算一致性与五模型仿真（`submission_agent/llm/`、`scripts/`）

- **统一费用估算与前置缩编**（`catalog.py`、`budget.py`、`router.py`）：由 `catalog.py` 中的 `estimate_request_cost_cny` 提供单一权威的请求费用估算口径，客户端预留与路由决策共享一致参数；`router.py` 的 `fit_panel_to_budget` 在高价面板并发发起前按单场景与全局剩余预算较小值主动将重型槽位降级为 Flash，全局预算紧张时允许无损降级至 Flash 继续完成推理；格式校验失败触发修复重试时保留完整系统提示词与最大 `16,000` 字符上下文。
- **流式网关与按提供商独立 AIMD 并发调节**（`client.py`）：内置线程安全的按提供商独立 AIMD 并发调节器（全局最大并发 `12`、单提供商上限 `6`，先获取并发槽位再锁定预算，仅在 HTTP 429/503/并发限流时按 `0.7x` 收缩受影响提供商并在连续 `4` 次成功后逐步恢复）；针对各模型档位设置经实证校准的空正文推理上限保护，具备 HTTP 402/422 余额前置熔断、SSE 空心跳跳过与断流截断 JSON 容错提取，并在日志中稳定输出 `scen=<场景名>` 归属标识。
- **状态化五模型平台预算仿真**（`scripts/simulate_platform_budget.py`）：按 `scen=` 精确归因并发交错日志中的每一次模型调用与超时成本，支持 21 场景 3 路并发状态机回放（`stateful_mixed_17_4` 与 `stateful_stress21`）测算含 `+8%` 缓冲的整场预期费用、档位分布与准入余量。
