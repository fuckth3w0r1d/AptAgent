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

### 2.4 轻量 Harness 护栏 (`harness/`)
- **`TraceRecorder` (`trace.py`)**：追加式 `trace.jsonl` 记录每个阶段、工具调用、Token 与费用，便于快速误差归因（生产容器关闭，绝不写入 `ANSWER_PATH`）。
- **`ToolResultPruner` (`pruner.py`)**：无模型开销的确定性裁剪器，按去重 + 首尾字符预算均衡（Head+Tail）严格约束每次工具返回行数与字符数，确保头尾锚点在长输出下均完整保留。
- **`ForensicToolRegistry` (`tools.py`)**：暴露 10 个只读取证工具（`get_scenario_overview`、`query_file_activity`、`query_process_tree`、`query_cross_source_siblings`、`query_host_timeline`、`query_network_flow`、`get_entity_baseline`、`query_lateral_links`、`search_events`、`run_sql`）。`get_scenario_overview` 除主机/日志源/稀有进程/稀有外联 IP 外，直接暴露全场景稀有外部域名、稀有落盘可执行脚本与外部来源登录以辅助零线索主动狩猎；所有主机名自动规范化，时间参数直接兼容 ISO-8601 字符串与 Unix/毫秒时间戳；`get_entity_baseline` 返回实体全场景出现次数、波及主机数、时间跨度、周期性估计与外联 IP 的 DNS/SNI 解析情况；`query_lateral_links` 聚焦出站横向端口（22/135/445/3389/5985/5986）与非系统账号的跨主机跳板线索；当查询命中为空时自动执行参数宽松重试并提供诊断提示。
- **`AgentHarness` (`middleware.py`)**：纯 Python `Waterfall` 中间件链，统一托管全局动态滚动与单场景费用/时限熔断、不可用模型会话级跳过、按思考档位预估输出费用（余额偏紧时优先在主力模型上 `high → low` 平滑降档，不因单步预算偏紧静默回落至未列入偏好的弱模型）、`reasoning_effort` 安全校正与轨迹录制。

### 2.5 分层调查与职责解耦流水线 (`pipeline/investigative.py`)
- **Stage 1 · `investigator`（`low`，`max_tokens=4096`）**：基于增强场景稀有度概览与按主链完整保序、次链按置信度配额展示的 Top-6 溯源链，执行受控 `<= 3` 步只读工具取证（零线索场景限制在 `<= 2` 步：概览无异常时 1 步快速交空，发现稀有可疑落盘/外联时最多 2 步核查），补全消费者进程树、实体基线对照、跨主机跳板、前置登录与外部网络流；内置预算感知交卷保护。
- **Stage 2 · 辩证式压缩终审 `verifier`（`high`，`max_tokens=8192`，预算偏紧时自动降档至 `low`）**：先按高相关链、同失陷主机次链与草案锚点收束候选事件，再执行**先压缩后截断**——按 `Host+PID` 与 `Zeek` 流聚类，将同秒跨源镜像与同 PID 下 `>= 4` 次重复同类行为折叠为带 `span=...s` 跨度的单行动作块并映射为 1-token 短编号 `B1..Bk`，随后按信号与草案优先级截断至块预算内。每个动作块保留完整命令行（至 360 字符）、前端检测 `signal=...` 证据标签与无歧义全场景实体基线 `base=img=N_total(Mhost)`（自动跳过高频系统 shell/运行时以防误导），并将全部日志包裹在 `<TELEMETRY_DATA>` 隔离围栏内以防提示注入。验证器对每个候选进程树平衡评估“真实入侵（H1）”与“常规运维噪声（H0）”，保留攻击活跃窗完整生命周期、受控登录会话链及同主机多阶段/跨主机横向链，排除延迟背景 DLL 与纯良性运维噪声；调用前严格为 `ta_mapper` 预留独立预算，若高思考档位输出被截断，自动在剩余预算与时间允许时以 `low` 档位（`max_tokens=6144`）重试一次。
- **Stage 2.5 · 确定性精确跨源与生命周期补全**：仅针对已确认的恶意事件（上限 160 条），补充同 `uid`/`fuid` 的 Zeek 关联流记录、同主机同用户 `±4s` 的跨源登录镜像、低频 PID（`<= 30`）在 `±2.5s` 内同动作桶的不同日志源精确镜像，以及已确认低频非守护进程（事件数 `<= 25`）缺失的 `PROC_CREATE`/`PROC_TERM` 进程生命周期端点事件。
- **Stage 3 · 短编号独立战术映射 `ta_mapper`（`low`，`max_tokens=4096`，最多 80 条代表事件）**：为已确认的恶意事件分配短编号 `E1..Ek`（超限时优先跨全时段均匀采样非 `TERMINATE` 主动作记录，避免截断中后段战术），附带前端高置信 `signal=...` 线索、标准 MITRE ATT&CK v19 企业矩阵 15 战术参考及 `submission_agent/knowledge/attack_v19.py` 动态检索的相关映射指导，要求为每个战术提供 3–6 词直接证据依据（`{"ids":[...],"why":"..."}`）以抑制过度映射，本地确定性还原并严格限定在已确认 ID 集合内，不污染 `P_ID`。
- 默认模型偏好 `["deepseek-v4.1-flash", "deepseek-flash"]`，预算/时间片耗尽或无 API Key 时自动无报错降级到确定性 P0 溯源输出；支持 `default.json → profile → --config → --patch → 环境变量` 分层覆盖。
