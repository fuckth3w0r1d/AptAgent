# AptAgent 系统架构说明

AptAgent 是一个基于 Python 3.12 标准库构建的多源异构日志攻击链发现系统，采用两阶段流水线架构，在低内存占用和低 token 消耗下完成全部隔离场景的自动化检测与取证。

## 1. 核心数据流

```mermaid
flowchart TD
    A["多进程首扫全部场景：流式解析 6 类官方日志并提取归一化模板与镜像频次"] --> B["跨场景背景模型：内置 A 榜良性模板先验 + 在线多场景文档频率 (DF)"]
    B --> C["单场景候选提取：跨场景新颖记录 ∪ 通用行为规则命中（含路径同源与场景内局部频次抑制）"]
    C --> D["精确实体图构建：objectID/actorID 进程树、ProcessGuid、logon_id/session_id、单跳文件桥、稀有外联 IP、Zeek uid/fuid、横向登录"]
    D --> E["实体聚簇与压缩：容器与交互式 Shell 隔离、高信号重复簇合并，生成紧凑簇卡片"]
    E --> F{"候选簇规模判断"}
    F -->|"簇数 <= 4 且事件 <= 120"| H["单次事件级验证与 ATT&CK v19 战术判定"]
    F -->|"簇数较多"| G["第 1 次调用：簇卡片全场景分诊（含 JSON 容错重试与空簇兜底）"]
    G -->|"良性高置信"| I["输出空预测"]
    G -->|"存在可疑或边界簇"| H
    H -->|"疑难或强多信号冲突"| H2["提高思考强度复核"]
    H --> J["TA 决策阈值校准、同语义 Top-3 补齐与均衡配额截断"]
    H2 --> J
    J --> K["格式清洗、Schema 校验与原子写入 predict.json / done.txt"]
```

## 2. 模块职责

| 模块路径 | 职责 |
| --- | --- |
| `submission_agent/parsers/` | 按文件分组流式解析官方支持的 6 类日志格式：eCAR JSONL、Windows Sysmon/Security XML、Zeek JSONL、Linux Syslog（支持带结构化数据的 RFC5424 与自动推断年份的 RFC3164）、Web 访问日志与 Bash 命令历史，完整提取 `object_id`、`actor_id`、`logon_id`、`session_id`、`uid` 等精确关系键 |
| `submission_agent/novelty/` | 对主机名、用户名、内网/外网 IP（区分 `<int_ip>` 与 `<ext_ip>`）、GUID、随机十六进制、路径与长 URL 片段做统一归一化，结合内置 A 榜良性背景库（`a_board_bg_templates.json.gz`）和运行时跨场景文档频率，计算模板新颖度（对跨场景独有的高频行为保留衰减信号）与未知可执行镜像标记 |
| `submission_agent/detectors/universal_rules.py` | 仅包含通用 ATT&CK 行为规则（PowerShell Base64/下载执行、LOLBin 代理执行、LSASS/ntdsutil/Kerberoasting、安全控制/日志破坏、持久化机制、分级横向执行、反向 Shell/自签名 IP 证书/大流量外传、Web 利用），通过路径同源判断排除用户态程序加载自身目录 DLL，排除原生系统宿主合法远程线程，低特异性规则自动受跨场景背景频率与场景内局部频次约束 |
| `submission_agent/graph/entity_graph.py` | 基于精确标识构建进程树与多源关联图：绑定 eCAR `objectID`/`actorID` 与 Sysmon `ProcessGuid` 及 Security 4688/4689、精确还原 12 小时以上延迟进程退出、区分强文件执行/加载与单跳文件读桥接、对外部 IP 关联强制端口/时间窗与稀有性约束、隔离系统容器与 Linux/Windows 交互式 Shell 防止良性兄弟进程扩散、对容器进程限制 DNS/流量展开、对 Kerberos 4769 执行场景内局部频次抑制与同用户绑定、合并高信号重复攻击簇并过滤延迟 `System32` 背景 DLL |
| `submission_agent/llm/` | 零第三方依赖的 OpenAI 兼容客户端（支持 SSE 流式读取、思考内容长度估算、超时保守记账、平衡括号与尾逗号容错 JSON 提取、以及按上游线路隔离的 5xx 短冷却容灾）、模型定价与 `reasoning_effort` 安全校验、以及簇分诊与事件级裁决提示词 |
| `submission_agent/pipeline/` | `novelty_cluster` 主分析器负责编排小簇单次直通、标准两阶段分诊复核、JSON 语法纠错重试、疑难与冲突场景高思考强度复核、按步骤均衡配额截断与确定性降级；`ta_calibrator.py` 按置信度阈值过滤战术，并结合轻量事件语义池为每个确认战术补满跨步骤、跨采集源的前 3 条去重证据 |
| `submission_agent/runner.py` | 平台容器入口，执行多进程首扫、逐场景预算与时间切片分配、构图与全局时限守卫、单场景异常回退确定性结果、带失败清理的原子写入 `predict.json` 和最终 `done.txt` |

## 3. 容错与预算控制

- **预算安全**：`BudgetTracker` 以 95% 安全余量限制总花费（默认 3.0 元上限）。常规场景使用 `deepseek-v4.1-flash` 低思考档位，疑难或强多信号冲突场景在预算与时间充裕时自动提高思考强度复核。SSE 与非流式响应均统计思考 token，网关缺失 `usage` 或请求超时时按保守估算记账。
- **跨上游容灾与 JSON 纠错**：模型调用对 5xx/429/网络抖动执行指数退避重试，并在单家上游连续异常时短时冷却优先切换备用上游线路；返回非合法 JSON 时自动追加纠错提示重试，避免单次格式错误导致整场景降级。
- **时限安全**：多进程首扫与无 SQLite 内存构图将 21 场景冷解析时间控制在数分钟内；构图阶段与主循环均内置截止时间守卫，全局剩余时间紧张时自动关闭模型调用并优先确保写出全部答案与 `done.txt`。
- **单场景故障隔离**：任一场景模型不可用、超时或解析异常时，自动尝试其他可用模型或回退至高置信确定性簇结果，不中断其余场景且保证输出符合评分器 Schema 契约。
