# AptAgent 系统架构说明

AptAgent 是一个基于 Python 3.12 标准库构建的多源异构日志攻击链发现系统，采用两阶段流水线架构，在低内存占用和低 token 消耗下完成全部隔离场景的自动化检测与取证。

## 1. 核心数据流

```mermaid
flowchart TD
    A["多进程首扫全部场景：流式解析 6 类官方日志并提取归一化模板与镜像频次"] --> B["跨场景背景模型：内置 A 榜良性模板先验 + 在线多场景文档频率 (DF)"]
    B --> C["单场景候选提取：跨场景新颖记录 ∪ 通用行为规则命中（高背景模板抑制弱规则）"]
    C --> D["精确实体图构建：objectID/actorID 进程树、ProcessGuid、logon_id/session_id、文件读写桥接、Zeek uid/fuid、横向登录"]
    D --> E["实体聚簇与压缩：排除共享容器向下扩散与延迟背景 DLL，生成紧凑簇卡片"]
    E --> F{"候选簇规模判断"}
    F -->|"簇数 <= 4 且事件 <= 120"| H["单次事件级验证与 ATT&CK v19 战术判定"]
    F -->|"簇数较多"| G["第 1 次调用：簇卡片全场景分诊（含可选场景名弱先验）"]
    G -->|"良性高置信"| I["输出空预测"]
    G -->|"存在可疑或边界簇"| H
    H --> J["TA 决策阈值校准与跨步骤/跨源 Top-3 多样化选证"]
    J --> K["格式清洗、Schema 校验与原子写入 predict.json / done.txt"]
```

## 2. 模块职责

| 模块路径 | 职责 |
| --- | --- |
| `submission_agent/parsers/` | 按文件分组流式解析官方支持的 6 类日志格式：eCAR JSONL、Windows Sysmon/Security XML、Zeek JSONL、Linux Syslog、Web 访问日志与 Bash 命令历史，完整提取 `object_id`、`actor_id`、`logon_id`、`session_id`、`uid` 等精确关系键 |
| `submission_agent/novelty/` | 对主机名、用户名、内网/外网 IP（区分 `<int_ip>` 与 `<ext_ip>`）、GUID、随机十六进制、路径与长 URL 片段做统一归一化，结合内置 A 榜良性背景库（`a_board_bg_templates.json.gz`）和运行时跨场景文档频率，计算模板新颖度与未知可执行镜像标记 |
| `submission_agent/detectors/universal_rules.py` | 仅包含通用 ATT&CK 行为规则（PowerShell Base64/下载执行、LOLBin 代理执行、LSASS/ntdsutil/Kerberoasting、安全控制/日志破坏、持久化机制、横向执行、反向 Shell/自签名 IP 证书/大流量外传、Web 利用），低特异性规则自动受跨场景背景频率约束 |
| `submission_agent/graph/entity_graph.py` | 基于精确标识构建进程树与多源关联图：绑定 eCAR `objectID`/`actorID` 与 Sysmon `ProcessGuid` 及 Security 4688/4689、精确还原 12 小时以上延迟进程退出、支持多生产者文件落盘到执行/加载/读取的因果桥接、隔离交互式 Shell 与系统容器防止良性兄弟进程扩散、过滤长生命周期进程延迟加载的常规 `System32` DLL，并压缩输出按风险排序的簇卡片 |
| `submission_agent/llm/` | 零第三方依赖的 OpenAI 兼容客户端（支持 SSE 流式读取、思考内容长度估算与超时保守记账）、模型定价与 `reasoning_effort` 安全校验、以及簇分诊与事件级裁决提示词 |
| `submission_agent/pipeline/` | `novelty_cluster` 主分析器负责编排小簇单次直通、标准两阶段分诊复核与异常确定性降级；`ta_calibrator.py` 按置信度阈值过滤战术，并为每个战术挑选跨步骤、跨采集源的前 3 条去重证据 |
| `submission_agent/runner.py` | 平台容器入口，执行多进程首扫、逐场景预算与时间切片分配、单场景异常回退确定性结果、原子写入 `predict.json` 和最终 `done.txt` |

## 3. 容错与预算控制

- **预算安全**：`BudgetTracker` 以 95% 安全余量限制总花费（默认 3.0 元上限）。SSE 与非流式响应均统计思考 token，网关缺失 `usage` 或请求超时时按保守估算记账。
- **时限安全**：多进程首扫与无 SQLite 内存构图将 21 场景冷解析时间控制在数分钟内；全局剩余时间不足每剩余场景 8 秒时自动关闭模型调用并回退确定性路径。
- **单场景故障隔离**：任一场景模型不可用、超时或解析异常时，自动尝试其他可用模型或回退至高置信确定性簇结果，不中断其余场景且保证输出符合评分器 Schema 契约。
