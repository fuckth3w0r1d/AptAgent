# AptAgent 系统架构与扩展指南

## 1. 端到端数据流

```mermaid
flowchart LR
    A["Label_Index.json + data/"] --> B["Parsers (按文件分组流式加载)"]
    B --> C["ForensicStore (SQLite 索引 + 本地缓存回放)"]
    B --> D["Detectors (规则 + 场景稀有度异常)"]
    C --> E["ProvenanceCorrelator (进程树 / 跨源 / 网络流 / 登录)"]
    D --> E
    E --> F["AgentHarness (Waterfall 预算/降级/Trace + 8个只读取证工具 + ToolResultPruner)"]
    C --> F
    F --> G["Investigator (受控<=3步) -> Compressed Verifier (精准去噪/截断降级) -> 确定性跨源补全 -> TA Mapper (ATT&CK Top-3)"]
    G --> H["Validation & 原子写出 predict.json + done.txt"]
```

---

## 2. 关键工程设计

### 2.1 轻量取证索引与本地缓存回放 (`store/forensic_store.py`)
- 单次流式扫描写入 SQLite v3（容器内自动清理，本地开发通过 `--cache-dir .local-output/sqlite-cache` 持久化复用）；解析器完整提取 eCAR 注册表键值/进程访问掩码/登录类型、Windows Security/Sysmon 认证与注入字段（自动规整 `::ffff:` IPv4 映射地址）、Linux Syslog 用户/源 IP/会话与 RFC3164 时间戳、Zeek DHCP 主机-IP 映射。
- 对 `(host, pid, ts)`、`(host, ppid, ts)`、`(host, ts)`、`(host, user, ts)`、`(uid)`、`(dst_ip, dst_port, ts)`、`(src_ip, ts)`、`image_path`、`target_path`、`event_type`、`source_type`、`domain` 建索引，内置 `logon_type`/`granted_access`/`details` 结构化列、只读 `REGEXP` 支持与场景级 `Host ↔ IP` 映射表，支撑毫秒级 Sigma SQLite 扫描、进程树追踪及只读 SQL 查询（`PRAGMA query_only = ON` + 3 秒进度超时保护）。

### 2.2 场景稀有度与行为检测 (`detectors/`、`rules/sigma/`)
- `RuleBasedDetector`：高置信通用 ATT&CK v19 行为规则，支持 Base64 PowerShell 解码、纯只读 WinRM 巡检命令排除与规范化命令模板的高频管理脚本抑制。
- `SigmaSQLiteDetector`：基于 `pySigma` + `pySigma-backend-sqlite` 离线加载并进程级缓存编译 `submission_agent/rules/sigma/*.yml` 中的 26 条标准 Sigma YAML 规则，覆盖进程注入与 LSASS 访问（Sysmon 8/10）、Kerberoasting/AS-REP Roasting/4648、注册表持久化与防御削弱（Sysmon 12-14 / eCAR Registry）、服务/计划任务创建、Linux 持久化/提权/隧道/防御削弱、Web 漏洞利用/Webshell 与外部 HTTP/PE 载荷传输，并内置单规则命中上限与跨主机/模板频次噪声抑制。
- `RarityAnomalyDetector`：两阶段统计稀有度与行为异常检测，覆盖用户/临时目录稀有可执行文件、非 System32 DLL 侧加载/劫持与落盘、敏感父子进程、无 DNS/SNI 解析的外部直连 IP 与自签 IP 证书、可疑脚本/用户目录进程连接稀有外部域名 C2、高熵长子域/扇出 DNS 隧道与 NXDOMAIN 突发、大流量不对称外泄、登录爆破后成功、Linux 交互 Shell 启动稀有自定义二进制。

### 2.3 溯源关联 (`correlator/provenance.py`)
- 围绕高置信种子，沿 SQLite 索引执行：
  1. **进程树扩展**（1 跳父进程 + 3 跳子进程 + 完整生命周期 `CREATE/MODULE/FILE/FLOW/TERMINATE`）；
  2. **双向文件因果边**（正向落盘可执行文件/DLL 到消费者进程，以及反向消费者进程活跃窗 `FILE:READ` 到上游 `FILE:CREATE/WRITE` 写入进程）；
  3. **跨源镜像关联**（`eCAR` ↔ `Sysmon` ↔ `WinSec` ↔ `Syslog` 同 PID 窄时间窗，以及 `eCAR:FLOW:CONNECT` ↔ `Zeek conn/ssl/files/x509` 证书链）；
  4. **前置交互登录锚定**（同一主机、同一用户在攻击链开始前窗口内的登录事件）。

### 2.4 轻量 Harness 护栏 (`harness/`)
- **`TraceRecorder` (`trace.py`)**：追加式 `trace.jsonl` 记录每个阶段、工具调用、Token 与费用，便于快速误差归因（生产容器关闭，绝不写入 `ANSWER_PATH`）。
- **`ToolResultPruner` (`pruner.py`)**：无模型开销的确定性裁剪器，按去重 + 首尾字符预算均衡（Head+Tail）严格约束每次工具返回行数与字符数，确保头尾锚点在长输出下均完整保留。
- **`ForensicToolRegistry` (`tools.py`)**：暴露 8 个只读取证工具（`get_scenario_overview`、`query_file_activity`、`query_process_tree`、`query_cross_source_siblings`、`query_host_timeline`、`query_network_flow`、`search_events`、`run_sql`）。所有时间参数直接兼容 ISO-8601 字符串与 Unix/毫秒时间戳，`query_network_flow` 支持零结果时间窗自动放宽与 Zeek `uid`/`fuid` 关联展开。
- **`AgentHarness` (`middleware.py`)**：纯 Python `Waterfall` 中间件链，统一托管全局与单场景费用/时限熔断、不可用模型会话级跳过、成本排序自动降级、`reasoning_effort` 安全校正与轨迹录制。

### 2.5 分层调查与职责解耦流水线 (`pipeline/investigative.py`)
- **Stage 1 · `investigator`（`low`，`max_tokens=4096`）**：基于场景稀有度概览与按主机多样的 Top-6 溯源链，执行受控 `<= 3` 步只读工具取证，补全消费者进程树、前置登录与外部网络流；内置预算感知交卷保护，避免多步取证后在最终总结步被预算上限截断。
- **Stage 2 · 短编号压缩终审 `verifier`（`high`，`max_tokens=12288`）**：将候选档案按 `Host+PID` 与 `Zeek` 流聚类，把同秒跨源镜像折叠为单行语义动作块并映射为 1-token 短编号 `B1..Bk`（保留完整命令行至 360 字符并附带前端规则/Sigma/异常 `signal` 证据标签），使验证器专注真假链判别、保留攻击活跃窗完整生命周期及受控登录会话链（包括 Linux `systemd-logind`/`systemd --user` 与存在显式失陷特征的伪装服务进程）、排除延迟背景 DLL 与纯良性运维噪声；若高思考档位输出被截断，自动在剩余预算与时间允许时以 `low` 档位（`max_tokens=6144`）重试一次。
- **Stage 2.5 · 确定性精确跨源补全**：仅针对已确认的恶意事件，补充同 `uid`/`fuid` 的 Zeek 关联流记录、同主机同用户 `±4s` 的跨源登录镜像以及低频 PID（`<= 30`）在 `±2.5s` 内同动作桶的不同日志源精确镜像。
- **Stage 3 · 短编号独立战术映射 `ta_mapper`（`low`，`max_tokens=4096`）**：为已确认的恶意事件分配短编号 `E1..Ek`，结合标准 MITRE ATT&CK v19 企业矩阵 15 战术参考（区分 `TA0005` Stealth 与 `TA0112` Defense Impairment）及 `submission_agent/knowledge/attack_v19.py` 动态检索的相关映射指导完成高精度 `ta_physical_ids` Top-3 映射，本地确定性还原并严格限定在已确认 ID 集合内，不污染 `P_ID`。
- 默认模型偏好 `["deepseek-v4.1-flash", "deepseek-flash"]`，预算/时间片耗尽或无 API Key 时自动无报错降级到确定性 P0 溯源输出；支持 `default.json → profile → --config → --patch → 环境变量` 分层覆盖。
