# AptAgent 系统架构与扩展指南

## 1. 端到端数据流

```mermaid
flowchart LR
    A["Label_Index.json + data/"] --> B["Parsers (按文件分组流式加载)"]
    B --> C["ForensicStore (SQLite 索引 + 本地缓存回放)"]
    B --> D["Detectors (规则 + Sigma-SQLite + 稀有度异常)"]
    C --> E["ProvenanceCorrelator (进程树 / 隐式因果 / 跨主机横向 / 登录)"]
    D --> E
    E --> F["AgentHarness (Waterfall 预算/降级/Trace + 10个只读取证工具 + ToolResultPruner)"]
    C --> F
    F --> G["Investigator (受控<=3步) -> 辩证式压缩终审 Verifier (先压缩后截断/基线对照) -> 确定性跨源补全 -> TA Mapper (ATT&CK v19 Top-3)"]
    G --> H["Validation & 原子写出 predict.json + done.txt"]
```

---

## 2. 关键工程设计

### 2.1 轻量取证索引与本地缓存回放 (`store/forensic_store.py`)
- 单次流式扫描写入 SQLite v3（容器内自动清理，本地开发通过 `--cache-dir .local-output/sqlite-cache` 持久化复用）；解析器覆盖 eCAR（含注册表键值/进程访问掩码/登录类型）、Windows EVTX XML（兼容单双引号属性、无名 `<Data>`、`<Channel>` 动态分流至 `Sysmon`/`WinSec`/`WinPS:4104` 脚本块/`WinSys:7045` 并自动规整 `::ffff:` 地址）、Linux Syslog 与 `auditd`（解析 `audit(epoch:serial)` 时间戳/关联号及 `EXECVE` 十六进制编码参数）、Web/Squid 访问日志以及全量 Zeek JSON 流（内置 27 种常见流及按字段特征自动识别未知 Zeek 流）。
- 对 `(host, pid, ts)`、`(host, ppid, ts)`、`(host, ts)`、`(host, user, ts)`、`(uid)`、`(dst_ip, dst_port, ts)`、`(src_ip, ts)`、`image_path`、`target_path`、`event_type`、`source_type`、`domain` 建索引，内置 `logon_type`/`granted_access`/`details` 结构化列、只读 `REGEXP` 支持与场景级 `Host ↔ IP` 映射表，支撑毫秒级 Sigma SQLite 扫描、进程树追踪及只读 SQL 查询（`PRAGMA query_only = ON` + 3 秒进度超时保护）。

### 2.2 场景稀有度与行为检测 (`detectors/`、`rules/sigma/`)
- `RuleBasedDetector`：高置信通用 ATT&CK v19 行为规则，支持 Base64 PowerShell 解码、纯只读 WinRM 巡检命令排除与规范化命令模板的高频管理脚本抑制。
- `SigmaSQLiteDetector`：基于 `pySigma` + `pySigma-backend-sqlite` 离线加载并进程级缓存编译 `submission_agent/rules/sigma/*.yml` 中的 35 条标准 Sigma YAML 规则，覆盖进程注入与 LSASS 访问（Sysmon 8/10）、PowerShell 4104 内存 Shellcode/AMSI 绕过、Kerberoasting/AS-REP/DCSync(4662)/4648、Office 宏派生、注册表持久化与防御削弱、Windows 服务安装(7045/4697)/日志清除(104)、勒索破坏、Linux 持久化/提权/隧道/归档/防御削弱、Web 漏洞扫描与 Webshell 派生 Shell 及外部 HTTP/PE 载荷传输；内置多主机噪声抑制、模板频次降权与单/双主机突发攻击代表采样（`aptagent.allow_burst`）。
- `RarityAnomalyDetector`：两阶段统计稀有度与行为异常检测，覆盖用户/临时目录稀有可执行文件、非 System32 DLL 侧加载/劫持与落盘、敏感父子进程（含 Office/Web/PHP-FPM/数据库）、无 DNS/SNI 解析的外部直连 IP 与自签 IP 证书、可疑脚本/用户目录进程连接稀有外部域名 C2、高熵长子域/扇出 DNS 隧道与 NXDOMAIN 突发、大流量不对称外泄、登录爆破后成功、Linux 交互 Shell 启动稀有自定义二进制（自动放行常规研发与数据库 CLI 工具）。

### 2.3 溯源关联 (`correlator/provenance.py`)
- 围绕高置信种子，沿 SQLite 索引执行：
  1. **进程树扩展**（1 跳父进程 + 3 跳子进程 + 完整生命周期 `CREATE/MODULE/FILE/FLOW/TERMINATE`，单种子上限 60 条）；
  2. **双向文件因果边**（正向落盘可执行文件/DLL 到消费者进程，以及反向消费者进程活跃窗 `FILE:READ` 到上游 `FILE:CREATE/WRITE` 写入进程）；
  3. **跨主机横向与传感器反连**（利用场景 `Host ↔ IP` 映射，正向串联种子进程横向端口连接到目标主机的入站认证与远程执行进程树；反向将 Zeek 传感器高置信种子锚定回受害主机对应网络连接及进程树，合并形成跨主机攻击链 `AttackChain.hosts`）；
  4. **隐式因果桥接**（串联 `Sysmon:8`/`10`/`eCAR:PROCESS:OPEN` 目标 `target_pid` 进程树，追踪注册表/服务/计划任务载荷落地路径消费者，关联同 `audit:<serial>` 的 Linux `auditd` 记录，并通过 Windows `TargetLogonId` 与用户近邻窗口联合锚定登录会话）；
  5. **跨源镜像关联**（`eCAR` ↔ `Sysmon` ↔ `WinSec` ↔ `Syslog` 同 PID 窄时间窗，以及 `eCAR:FLOW:CONNECT` ↔ `Zeek conn/ssl/files/x509` 证书链）。

### 2.4 轻量 Harness 护栏 (`harness/`)
- **`TraceRecorder` (`trace.py`)**：追加式 `trace.jsonl` 记录每个阶段、工具调用、Token 与费用，便于快速误差归因（生产容器关闭，绝不写入 `ANSWER_PATH`）。
- **`ToolResultPruner` (`pruner.py`)**：无模型开销的确定性裁剪器，按去重 + 首尾字符预算均衡（Head+Tail）严格约束每次工具返回行数与字符数，确保头尾锚点在长输出下均完整保留。
- **`ForensicToolRegistry` (`tools.py`)**：暴露 10 个只读取证工具（`get_scenario_overview`、`query_file_activity`、`query_process_tree`、`query_cross_source_siblings`、`query_host_timeline`、`query_network_flow`、`get_entity_baseline`、`query_lateral_links`、`search_events`、`run_sql`）。所有主机名自动规范化，时间参数直接兼容 ISO-8601 字符串与 Unix/毫秒时间戳；`get_entity_baseline` 返回实体全场景出现次数、波及主机数、时间跨度、周期性估计与外联 IP 的 DNS/SNI 解析情况；`query_lateral_links` 聚焦横向端口（22/135/445/3389/5985/5986）与非系统账号的跨主机跳板线索；当 `query_file_activity`/`query_host_timeline`/`query_network_flow`/`search_events` 命中为空时，自动尝试去域名用户名、文件名 basename、时间窗放宽并提供有效范围与活跃主机诊断提示。
- **`AgentHarness` (`middleware.py`)**：纯 Python `Waterfall` 中间件链，统一托管全局动态滚动与单场景费用/时限熔断、不可用模型会话级跳过、按思考档位预估输出费用（余额偏紧时优先在主力模型上 `high → low` 平滑降档，不因单步预算偏紧静默回落至未列入偏好的弱模型）、`reasoning_effort` 安全校正与轨迹录制。

### 2.5 分层调查与职责解耦流水线 (`pipeline/investigative.py`)
- **Stage 1 · `investigator`（`low`，`max_tokens=4096`）**：基于场景稀有度概览（含 `Host ↔ IP` 映射）与按主机和跨主机优先排序的 Top-6 溯源链，执行受控 `<= 3` 步只读工具取证（零线索场景自动启用 1 步快通道并将节余预算滚动留给复杂场景），补全消费者进程树、实体基线对照、跨主机跳板、前置登录与外部网络流；内置预算感知交卷保护。
- **Stage 2 · 辩证式压缩终审 `verifier`（`high`，`max_tokens=8192`，预算偏紧时自动降档至 `low`）**：先按高相关链、同失陷主机次链与草案锚点收束候选事件，再执行**先压缩后截断**——按 `Host+PID` 与 `Zeek` 流聚类，将同秒跨源镜像与同 PID 下 `>= 4` 次重复同类行为折叠为带 `span=...s` 跨度的单行动作块并映射为 1-token 短编号 `B1..Bk`，随后按信号与草案优先级截断至块预算内。每个动作块保留完整命令行（至 360 字符）、前端检测 `signal=...` 证据标签与无歧义全场景实体基线 `base=img=N_total(Mhost)`（自动跳过高频系统 shell/运行时以防误导），并将全部日志包裹在 `<TELEMETRY_DATA>` 隔离围栏内以防提示注入。验证器对每个候选进程树平衡评估“真实入侵（H1）”与“常规运维噪声（H0）”，保留攻击活跃窗完整生命周期、受控登录会话链及同主机多阶段/跨主机横向链，排除延迟背景 DLL 与纯良性运维噪声；调用前严格为 `ta_mapper` 预留独立预算，若高思考档位输出被截断，自动在剩余预算与时间允许时以 `low` 档位（`max_tokens=6144`）重试一次。
- **Stage 2.5 · 确定性精确跨源补全**：仅针对已确认的恶意事件（上限 160 条），补充同 `uid`/`fuid` 的 Zeek 关联流记录、同主机同用户 `±4s` 的跨源登录镜像以及低频 PID（`<= 30`）在 `±2.5s` 内同动作桶的不同日志源精确镜像。
- **Stage 3 · 短编号独立战术映射 `ta_mapper`（`low`，`max_tokens=4096`，最多 80 条代表事件）**：为已确认的恶意事件分配短编号 `E1..Ek`（超限时优先跨全时段均匀采样非 `TERMINATE` 主动作记录，避免截断中后段战术），附带前端高置信 `signal=...` 线索、标准 MITRE ATT&CK v19 企业矩阵 15 战术参考及 `submission_agent/knowledge/attack_v19.py` 动态检索的相关映射指导完成高精度 `ta_physical_ids` Top-3 映射，本地确定性还原并严格限定在已确认 ID 集合内，不污染 `P_ID`。
- 默认模型偏好 `["deepseek-v4.1-flash", "deepseek-flash"]`，预算/时间片耗尽或无 API Key 时自动无报错降级到确定性 P0 溯源输出；支持 `default.json → profile → --config → --patch → 环境变量` 分层覆盖。
