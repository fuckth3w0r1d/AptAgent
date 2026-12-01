# AptAgent 系统架构与扩展指南

## 1. 端到端数据流

```mermaid
flowchart LR
    A["Label_Index.json + data/"] --> B["Parsers (按文件分组流式加载)"]
    B --> C["ForensicStore (SQLite v6 索引 + 1场景异步预索引)"]
    B --> D["Detectors (规则 + 59条离线 Sigma-SQLite + 稀有度异常)"]
    C --> E["ProvenanceCorrelator (进程树 / 双向文件与横向 / 隐式因果 / 跨窗强IOC缝合)"]
    D --> E
    E --> F["AgentHarness (Waterfall 预算与分级模型路由 + 11个只读取证工具 + ToolResultPruner)"]
    C --> F
    F --> G["分级 Investigator (实体级提交) -> 辩证式压缩终审 Verifier (先压缩后截断/基线对照) -> 确定性跨源与生命周期补全 -> 独立 TA Mapper (ATT&CK v19 Top-3)"]
    G --> H["Validation & 原子写出 predict.json + done.txt"]
```

---

## 2. 关键工程设计

### 2.1 轻量取证索引、流式解析与预索引 (`parsers/`、`store/forensic_store.py`、`runner.py`)
- 按文件分组流式加载原始日志，Windows EVTX XML 采用分块流式 `<Event>...</Event>` 扫描（避免大 XML 整文件常驻内存），单次扫描写入 SQLite v6（容器内自动清理，本地开发通过 `--cache-dir .local-output/sqlite-cache` 持久化复用）；多场景联机运行自动开启 1 场景前置后台线程预索引（`ForensicStore.prepare_db` 独立建库并关闭句柄后移交主线程），将下一场景的冷解析与建索引耗时重叠在当前场景的 LLM 网络等待期间。
- 解析器覆盖 eCAR（含注册表键值/进程访问掩码/登录类型及连接方向 `OUTBOUND`/`INBOUND`）、Windows EVTX XML（兼容单双引号属性、无名 `<Data>`、`<Channel>` 动态分流至 `Sysmon`/`WinSec`/`WinPS:4104` 脚本块/`WinSys:7045`，完整提取 `LogonProcessName` 并自动规整 `::ffff:` 地址）、Linux Syslog 与 `auditd`（解析 `audit(epoch:serial)` 时间戳/关联号及 `EXECVE` 十六进制编码参数）、Web/Squid 访问日志以及全量 Zeek JSON 流（内置 27 种常见流及按字段特征自动识别未知 Zeek 流，提取 `smb_files`/`smb_mapping` 共享路径、`dce_rpc` 接口与操作、`kerberos` 加密算法及 `ntlm` 账号字段）。
- 对 `(host, pid, ts)`、`(host, ppid, ts)`、`(host, ts)`、`(host, user, ts)`、`(uid)`、`(dst_ip, dst_port, ts)`、`(src_ip, ts)`、`image_path`、`target_path`、`event_type`、`source_type`、`domain` 建索引，内置 `logon_type`/`granted_access`/`details` 结构化列、只读 `REGEXP` 支持、8 秒 Sigma SQL 超时保护与严格按出站/入站方向构建的场景级 1 对 1 `Host ↔ IP` 映射表。

### 2.2 场景稀有度与行为检测 (`detectors/`、`rules/sigma/`)
- `RuleBasedDetector`：高置信通用 ATT&CK v19 行为规则，支持 Base64 PowerShell 解码、纯只读 WinRM 巡检命令排除与规范化命令模板的高频管理脚本抑制。
- `SigmaSQLiteDetector`：基于 `pySigma` + `pySigma-backend-sqlite` 离线加载并进程级缓存编译 `submission_agent/rules/sigma/*.yml` 中的 59 条标准 Sigma YAML 规则，覆盖进程注入与 LSASS 访问（Sysmon 8/10）、PowerShell 4104 内存 Shellcode/AMSI 绕过、Pass-the-Hash（4624 Type 9 `seclogo`）、Kerberoasting/AS-REP/DCSync(4662)/4648/凭据库访问、AD 特权组与账号创建（4728/4732/4756）、WMI 永久订阅（Sysmon 19–21）、C2/PsExec 命名管道（Sysmon 17–18）、UAC 绕过、Webshell 落盘（Sysmon 11）与派生 Shell、Office 宏派生、IFEO/注册表持久化与防御削弱、Windows 服务安装(7045/4697)/审计日志清除(104/1102)、勒索破坏、Linux 持久化（含子串预过滤加速）/提权/容器逃逸/反连 Shell/SSH 密钥与云凭据窃取/隧道/归档/防御削弱、Web 漏洞扫描、Zeek SMB 管理共享落盘/DCE-RPC 远程服务与 DCSync/Kerberos RC4 弱加密以及云盘 Webhook 外泄；内置多主机噪声抑制、模板频次降权与单/双主机突发攻击代表采样（`aptagent.allow_burst`）。
- `RarityAnomalyDetector`：两阶段统计稀有度与行为异常检测，覆盖用户/临时目录稀有可执行文件、非 System32 DLL 侧加载/劫持与落盘、敏感父子进程（含 Office/Web/PHP-FPM/数据库）、无 DNS/SNI 解析的外部直连 IP 与自签 IP 证书、可疑脚本/用户目录进程连接稀有外部域名 C2、高熵长子域/扇出 DNS 隧道与 NXDOMAIN 突发、大流量不对称外泄、登录爆破后成功、Linux 交互 Shell 启动稀有自定义二进制（自动放行常见系统运维、网络诊断及研发数据库 CLI 工具）。

### 2.3 溯源关联 (`correlator/provenance.py`)
- 围绕高置信种子，沿 SQLite 索引执行：
  1. **进程树扩展**（1 跳父进程 + 3 跳子进程 + 完整生命周期 `CREATE/MODULE/FILE/FLOW/TERMINATE`，单种子上限 60 条）；
  2. **双向文件因果边**（正向落盘可执行文件/DLL 到消费者进程，以及反向消费者进程活跃窗 `FILE:READ` 到上游 `FILE:CREATE/WRITE` 写入进程）；
  3. **双向跨主机横向与传感器反连**（利用精准的 1 对 1 `Host ↔ IP` 映射，正向串联种子进程出站横向端口连接到目标主机的入站认证与远程执行进程树；对 `>= 0.90` 高置信攻击链执行反向横向溯源，从目标主机入站 `WinSec:4624`(Type 3/10) 或 `sshd Accepted` 回溯源主机出站跳板进程树；并将 Zeek 传感器高置信种子锚定回受害主机对应网络连接及进程树，合并形成跨主机攻击链 `AttackChain.hosts`）；
  4. **跨时间窗强 IOC 实体缝合**（当两条 `>= 0.85` 高置信攻击链相隔超过常规时间窗，但共享同一非内网外部 C2 IP 或同一主机落地可执行文件/DLL 路径时自动合并）；
  5. **隐式因果桥接**（串联 `Sysmon:8`/`10`/`eCAR:PROCESS:OPEN` 目标 `target_pid` 进程树，追踪注册表/服务/计划任务载荷落地路径消费者，关联同 `audit:<serial>` 的 Linux `auditd` 记录，并通过 Windows `TargetLogonId` 与用户近邻窗口联合锚定登录会话）；
  6. **跨源镜像关联**（`eCAR` ↔ `Sysmon` ↔ `WinSec` ↔ `Syslog` 同 PID 窄时间窗，以及 `eCAR:FLOW:CONNECT` ↔ `Zeek conn/ssl/files/x509` 证书链）。

### 2.4 轻量 Harness 护栏与流式容错 (`harness/`、`llm/`)
- **`TraceRecorder` (`trace.py`)**：追加式 `trace.jsonl` 记录每个阶段、工具调用、Token 与费用，便于误差归因（生产容器关闭，绝不写入 `ANSWER_PATH`）。
- **`ToolResultPruner` (`pruner.py`)**：无模型开销的确定性裁剪器，按去重 + 首尾字符预算均衡（Head+Tail）严格约束每次工具返回行数与字符数，确保头尾锚点在长输出下均完整保留。
- **`ForensicToolRegistry` (`tools.py`)**：暴露 11 个只读取证工具（`get_scenario_overview`、`inspect_modality`、`query_file_activity`、`query_process_tree`、`query_cross_source_siblings`、`query_host_timeline`、`query_network_flow`、`get_entity_baseline`、`query_lateral_links`、`search_events`、`run_sql`）。
  - `get_scenario_overview` 提供全场景多模态取证仪表盘（主机及 IP 映射、时间跨度、高价值安全事件计数、非系统路径优先且跨主机均衡的稀有进程镜像、稀有落盘可执行文件、稀有外联 IP/域名、外部优先的可疑 Web 请求、SMTP 邮件摘要、外部来源登录）；
  - `inspect_modality` 支持按 `web` / `smtp` / `security` / `persistence` / `auth` / `network` / `bash` 七大安全模态一键定向检索，其中 `network` 模态自动按主机 IP 反查关联 Zeek 传感器流量并覆盖稀有 443/80 外联；
  - `query_lateral_links` 过滤 Windows 内核常规 `System (pid=4)` 445 文件共享噪声，聚焦非内核横向进程与 `4648`/`4624`/`sshd` 跳板线索；
  - `get_entity_baseline` 与卷宗基线统计排除被动 Zeek 传感器主机干扰，准确统计真实受影响终端数与周期性。
- **`OpenAICompatClient` (`llm/client.py`)**：零外部依赖标准库客户端，默认开启 SSE 流式读取（`stream: true` + `stream_options.include_usage`）避免长思考链触发假死超时，若网关返回 400/422 拒绝流式参数或返回非标准 `Content-Type` 时自动记住并切换至非流式/文本 SSE 兼容解析；遇到 `TimeoutError` 不做同参数无效重试，交由上层流水线降档兜底。
- **`AgentHarness` (`middleware.py`) & `BudgetTracker` (`budget.py`)**：纯 Python `Waterfall` 中间件链，托管 21 场景全局平滑预算分配（`min(rem_cny, default*1.45, fair_share*1.25)`）与单场景时间片保护、精确名与无前缀 basename 兼容模型匹配（同时适配官方小写模型名与第三方带组织前缀名称）、不可用模型会话级跳过与 `reasoning_effort` 合法性保护。

### 2.5 主力 + 辅助分级路由与实体驱动调查流水线 (`pipeline/investigative.py`)
- **模型分级策略（`deepseek-v4.1-flash` 主力 + `glm-5.3-flash` 辅助）**：
  - **`glm-5.3-flash`（0.8 / 2.8 元）**：负责无强 P0 线索场景的初始筛查（纯良性场景 1 步零误报快速交空）、无强 P0 场景的多步工具狩猎探索、简单小型攻击链的轻量校验与映射，以及预算偏紧时承接主力模型的优雅降级（避免触发全局 3 元熔断或跌落至弱模型/纯规则）。
  - **`deepseek-v4.1-flash`（2.0 / 8.0 元）**：负责存在高置信 P0 链（`>= 0.90`）时的精简聚焦调查（`<= 2` 步）、零线索发现攻击后的最终归纳、全量复杂/高置信场景的独立终审 `verifier` 与 ATT&CK v19 `ta_mapper`。
- **Stage 1 · `investigator`（实体级提交）**：支持输出语义锚点 `confirmed_pids`、`confirmed_uids`、`excluded_pids` 及非 PID 事件 `confirmed_physical_ids`。引擎确定性调用 `query_pid_lifecycle` 与 `query_network_flow` 自动补全每个已确认进程完整生命周期与 Zeek 关联流，过滤未命中的常规内核 `pid in {0,1,4}` SMB 噪声，且 `excluded_pids` 仅用于剔除低置信 P0 噪声，绝不屏蔽 `>= 0.90` 高置信 P0 证据链进入终审。
- **Stage 2 · 辩证式压缩终审 `verifier`（`low`，`max_tokens=6144`，上限 45 动作块）**：先按高相关链、4 小时时间窗内的同失陷主机次链与草案锚点收束候选事件，再执行先压缩后截断——按 `Host+PID` 与 `Zeek` 流聚类为短编号动作块 `B1..Bk`，附带前端检测 `signal=...` 与无歧义终端基线 `base=...`，在 `<TELEMETRY_DATA>` 隔离围栏内平衡裁决真实入侵（H1）与常规运维噪声（H0）；严格为 `ta_mapper` 预留独立预算，若主调用异常或无有效 JSON，自动以 `reasoning_effort="none"` 兜底重试一次。
- **Stage 2.5 · 确定性精确跨源与生命周期补全**：针对已确认恶意事件（上限 160 条），补充同 `uid`/`fuid` 的 Zeek 关联流记录、非内核进程外联流对应的 Zeek 镜像、同主机同用户 `±4s` 跨源登录镜像、低频 PID（`<= 30`）在 `±2.5s` 内同动作桶的跨源精确镜像，以及已确认低频非守护进程（事件数 `<= 25`）缺失的 `PROC_CREATE`/`PROC_TERM` 生命周期端点事件。
- **Stage 3 · 短编号独立战术映射 `ta_mapper`（`low`，`max_tokens=4096`，最多 80 条代表事件）**：为已确认恶意事件分配短编号 `E1..Ek`，附带高置信 `signal=...`、ATT&CK v19 企业矩阵 15 战术（含 `TA0005` 与 `TA0112` 区分）及 `submission_agent/knowledge/attack_v19.py` 动态检索的映射指导，要求为每个战术给出 3–6 词直接证据依据并严格限定在已确认 ID 集合内。
