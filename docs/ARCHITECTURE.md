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
- 单次流式扫描写入 SQLite（容器内位于 `/tmp`，退出自动清理，零第三方依赖；本地开发通过 `--cache-dir .local-output/sqlite-cache` 持久化复用，二次调 Prompt/规则/Agent 时跳过全量解析）。
- 对 `(host, pid, ts)`、`(host, ppid, ts)`、`(host, ts)`、`(host, user, ts)`、`(uid)`、`(dst_ip, dst_port, ts)`、`(src_ip, ts)`、`image_path`、`target_path` 建索引，支撑毫秒级进程树追踪、网络流关联及只读 SQL 查询（`PRAGMA query_only = ON` + 3 秒进度超时保护）。

### 2.2 场景稀有度与行为检测 (`detectors/`)
- `RuleBasedDetector`：高置信通用 ATT&CK 规则，支持 Base64 PowerShell 解码、纯只读 WinRM 巡检命令排除与规范化命令模板的高频管理脚本抑制。
- `RarityAnomalyDetector`：两阶段统计稀有度异常检测，覆盖用户/临时目录稀有可执行文件、非 System32 DLL 侧加载/劫持与落盘、敏感父子进程、无 DNS/SNI 解析的外部直连 IP 与自签 IP 证书、Linux 交互 Shell 启动稀有自定义二进制。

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
- **Stage 2 · 短编号压缩终审 `verifier`（`high`，`max_tokens=12288`）**：将候选档案按 `Host+PID` 与 `Zeek` 流聚类，把同秒跨源镜像折叠为单行语义动作块并映射为 1-token 短编号 `B1..Bk`（保留完整命令行至 360 字符并消除长随机哈希 ID 对输入与思考链的膨胀），使验证器专注真假链判别、按攻击活跃窗保留完整生命周期并排除延迟背景 DLL 与无关用户登录，本地确定性展开全部跨源镜像 ID；若高思考档位输出被截断，自动在剩余预算与时间允许时以 `low` 档位（`max_tokens=6144`）重试一次。
- **Stage 2.5 · 确定性精确跨源补全**：仅针对已确认的恶意事件，补充同 `uid`/`fuid` 的 Zeek 关联流记录以及低频 PID（`<= 30`）在 `±2.5s` 内同动作桶的不同日志源精确镜像。
- **Stage 3 · 短编号独立战术映射 `ta_mapper`（`low`，`max_tokens=4096`）**：为已确认的恶意事件分配短编号 `E1..Ek`，结合标准 MITRE ATT&CK 战术参考表完成高精度 `ta_physical_ids` Top-3 映射，本地确定性还原并严格限定在已确认 ID 集合内，不污染 `P_ID`。
- 默认模型偏好 `["deepseek-v4.1-flash", "deepseek-flash"]`，预算/时间片耗尽或无 API Key 时自动无报错降级到确定性 P0 溯源输出；支持 `default.json → profile → --config → --patch → 环境变量` 分层覆盖。
