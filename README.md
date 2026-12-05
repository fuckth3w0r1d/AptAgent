# DataCon 2026 AptAgent

AptAgent 是面向多源异构企业安全日志的多步攻击链发现智能体（当前引擎 `aptagent_v22`），完全基于 Python 3.12 标准库实现（运行时零第三方依赖）。系统采用严格单向无环的分层架构：底层由异构流式解析注册表（支持 Zeek TSV `#types` 向量与流式 XML 边界防护）、通用与有状态检测器、平滑 IDF 软先验与家族分层跨场景基线、两级无损遥测存储以及多源实体图共同构成确定性环境底座，能够将单个场景数十万条原始日志收敛为高信噪比候选簇并清晰区分核心攻击证据（Core Witness）与延迟背景活动（Ambient）；上层由显式状态机编排引擎驱动 8 个原子节点，通过 75 簇动态分层视野并发初筛、盲区原始日志审计、伴生扩展工具调查、中性蓝军质询（Challenge）、跨家族强模型进程树（`P#`）与事件（`E#`）终审裁决以及基于未折叠 150 事件矩阵的 ATT&CK v19 战术归因，在 60 分钟与 A 榜 3.0 元 / B 榜 20.0 元预算约束内完成高精度归因与合规交付。

## 目录结构

```text
AptAgent/
├── configs/
│   ├── default.json                 # 默认生产配置（官方 5 模型路由、跨场景基线与 3 路并发）
│   └── profiles/
│       ├── leave_one_out.json       # 去先验留一法评测配置（关闭 A 榜背景先验）
│       └── rule_only.json           # 离线确定性评测配置（不调用大模型）
├── submission_agent/
│   ├── runner.py                    # 官方容器入口（薄封装，调用 app.runner）
│   ├── config.py                    # 分层配置与环境变量解析
│   ├── schema.py                    # 统一事件模型、候选命中与预测契约结构
│   ├── validation.py                # 官方评分器 v2 契约清洗与校验
│   ├── app/                         # 应用边界层：场景发现、预算分片、并发调度与落盘核验
│   ├── parsers/                     # 异构流式解析与注册表层：ParserRegistry 统一调度 eCAR、Windows XML、Zeek（TSV/JSONL）、Syslog、Web/IIS、Auditd、Suricata/Wazuh 与 Bash 历史
│   ├── detectors/                   # 行为检测层：通用 ATT&CK 行为规则、证据锚定语义战术池与有状态跨事件序列检测器
│   ├── env/                         # 环境底座层：两级无损遥测存储、平滑 IDF 与家族分层基线、因果桥接、实体图与主机连贯性守卫
│   ├── tools/                       # 工具契约层：证据别名篮、ToolSpec/ToolRegistry 与 8 个只读取证工具
│   ├── llm/                         # 模型接口层：官方 5 模型目录、线程安全预算池、AIMD 自适应并发流式客户端、Schema 校验与三家族防碰撞路由
│   ├── context/                     # 上下文工程层：提示词、统一 C#/P#/E# 终审视图与未折叠 TA 矩阵拼装、渐进式 DFIR 领域知识与账本优先压缩器
│   └── orchestration/               # 编排控制层：显式 StateGraph 引擎、调查账本、8 个原子状态节点与 ATT&CK v19 战术校准器
├── scripts/                         # 本地评测、参考基准构建、Oracle 消融、5 模型预算模拟、错误诊断与镜像打包脚本
├── scoring/                         # 官方 v2 本地评分脚本
├── tests/                           # 按架构层级划分的单元测试与契约测试
├── Dockerfile                       # 官方提交镜像构建文件
└── Makefile                         # 常用开发、评测与打包命令
```

## 数据集定位与使用边界

本仓库本地存在两类数据目录，二者在研发与评测中的职责必须严格区分：

- **`train/`（官方 A 榜训练数据集）**：赛事主办方提供的标准训练场景集，完整体现官方平台真实的多源日志分布、场景体量（单场景约 20 万–40 万条日志）、背景噪声结构以及 `Label.json` 标注口径（包括进程完整生命周期事件与跨源协同记录），是算法设计与对齐官方契约的核心依据。
- **`data/`（自收集高质量参考测试集）**：基于公开真实攻防语料自行整理构建的多场景参考测试集（包含 `data/bench_dev` 与 `data/bench_blind`），**仅作为泛化检验与横向回归测试参考使用，严禁将其当作训练集**。迭代过程中不得围绕 `data/` 中的特定采集环境、噪声模式或误报个例进行针对性调参、特化剪枝、规则特判或提示词堆砌；由于自收集语料在采集环境、日志噪点密度和标注粒度上与官方 B 榜存在客观分布差异，针对 `data/` 过度优化会直接损伤真实线上 B 榜的召回与得分。

## 快速开始

```bash
# 同步本地开发工具（ruff 等）
make sync

# 静态检查与单元测试
make lint
make test

# 运行官方 A 榜离线确定性基线（零大模型调用）
make eval PROFILE=rule_only

# 运行官方 A 榜去先验留一法在线评测（通过 .env 提供 API 凭据）
uv run --env-file .env python scripts/evaluate_all.py \
  --data-dir train --output-dir .local-output/train_online \
  --profile default --patch configs/profiles/leave_one_out.json

# 构建并校验 22 场景自收集参考测试集（authoritative-v3，仅作测试参考，不作为训练集）
uv run python scripts/build_authoritative_bench.py
make eval DATA_DIR=data/bench_dev PROFILE=rule_only
make eval DATA_DIR=data/bench_blind PROFILE=rule_only

# 运行 Oracle 反事实消融，定量拆分检出率、误报与 TA 归因瓶颈（仅作诊断参考）
uv run python scripts/oracle_ablation.py \
  --data-dir data/bench_blind --pred-dir .local-output/bench_blind_rule_only

# 构建并导出线上提交镜像（{IMAGE_NAME}_{TAG}.tar）
make package IMAGE_NAME=apt-agent TAG=v22 TARGET_PLATFORM=linux/amd64
```

详细文档：
- [赛题规则与计分说明](docs/RULES_SUMMARY.md)
- [系统架构说明](docs/ARCHITECTURE.md)
- [实验与分数记录](docs/EXPERIMENT_LOG.md)
- [Label_Index 字段说明](docs/Label_Index_字段说明.md)
- [团队协作与开发规范](CONTRIBUTING.md)
