# AptAgent 系统架构与扩展指南

## 1. 端到端数据流

```mermaid
flowchart LR
    A["Label_Index.json + data/"] --> B["Parsers (按文件分组流式加载)"]
    B --> C["ForensicStore (SQLite 索引 + 本地缓存回放)"]
    B --> D["Detectors (规则 + 场景稀有度异常)"]
    C --> E["ProvenanceCorrelator (进程树 / 跨源 / 网络流 / 登录)"]
    D --> E
    E --> F["AgentHarness (Waterfall 预算/降级/Trace + 6个取证Tool + ToolResultPruner)"]
    C --> F
    F --> G["Fast Investigator (受控<=4步) -> Strong Verifier (P_ID剪枝 + TA Top-3)"]
    G --> H["Validation & 原子写出 predict.json + done.txt"]
```

---

## 2. 关键工程设计

### 2.1 轻量取证索引与本地缓存回放 (`store/forensic_store.py`)
- 单次流式扫描写入 SQLite（容器内位于 `/tmp`，退出自动清理，零第三方依赖；本地开发通过 `--cache-dir .local-output/sqlite-cache` 持久化复用，二次调 Prompt/规则/Agent 时跳过全量解析）。
- 对 `(host, pid, ts)`、`(host, ppid, ts)`、`(host, ts)`、`(host, user, ts)`、`(uid)`、`(dst_ip, dst_port, ts)`、`image_path`、`target_path` 建索引，支撑毫秒级进程树追踪与跨源查询。

### 2.2 场景稀有度与行为检测 (`detectors/`)
- `RuleBasedDetector`：高置信通用 ATT&CK 规则（降低常见管理 PowerShell 误报权重）。
- `RarityAnomalyDetector`：两阶段统计稀有度异常检测，覆盖用户/临时目录稀有可执行文件、非 System32 DLL 侧加载/劫持与落盘、敏感父子进程、非浏览器进程稀有外部 IP 外联、Shell 启动稀有自定义二进制。

### 2.3 溯源关联 (`correlator/provenance.py`)
- 围绕高置信种子，沿 SQLite 索引执行：
  1. **进程树扩展**（1 跳父进程 + 3 跳子进程 + 完整生命周期 `CREATE/MODULE/FILE/FLOW/TERMINATE`）；
  2. **跨源镜像关联**（`eCAR` ↔ `Sysmon` ↔ `WinSec` ↔ `Syslog` 同 PID 窄时间窗，以及 `eCAR:FLOW:CONNECT` ↔ `Zeek conn/ssl/files/x509`）；
  3. **前置交互登录锚定**（同一主机、同一用户在攻击链开始前 120s 内的登录事件）。

### 2.4 轻量 Harness 护栏 (`harness/`，借鉴 DeepSeek Harness 核心模式)
- **`TraceRecorder` (`trace.py`)**：追加式 `trace.jsonl` 记录每个阶段、工具调用、Token 与费用，便于快速误差归因（生产容器关闭，绝不写入 `ANSWER_PATH`）。
- **`ToolResultPruner` (`pruner.py`)**：无模型开销的确定性裁剪器，按去重 + 首尾保留（Head+Tail）严格约束每次工具返回行数与字符数，保护 3 元预算。
- **`ForensicToolRegistry` (`tools.py`)**：暴露 6 个只读取证工具（`get_scenario_overview`、`query_process_tree`、`query_cross_source_siblings`、`query_host_timeline`、`query_network_flow`、`search_events`）。
- **`AgentHarness` (`middleware.py`)**：约 100 行纯 Python `Waterfall` 中间件链，统一托管全局费用/时限熔断、多模型自动降级、`reasoning_effort` 安全校正与轨迹录制。

### 2.5 分层多模型调查流水线 (`pipeline/investigative.py`) 与按角色配置
- 通过 `configs/default.json` 中的 `llm.roles.<角色>`（内置 `investigator`、`verifier`，新增模块直接调用 `config.resolve_llm_role("<角色>")`）为每个任务阶段独立配置模型优先级列表、默认与逐模型 `reasoning_effort`、`max_tokens` 及提示词事件上限，全局 `llm.*` 自动作为公共基线继承。
- **快模型受控调查**（`investigator`，最多 4 步，预留 35% 预算给终审）→ **强模型精度审校与 TA Top-3 排序**（`verifier`）→ 无 API Key / 预算或时间片耗尽时自动无报错降级到确定性 P0 溯源输出。
- 支持 `default.json → profile → --config → --patch (可叠加多个) → 环境变量` 分层覆盖配置。
