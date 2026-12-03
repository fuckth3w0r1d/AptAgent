# DataCon 2026 AptAgent

AptAgent 是面向多源异构企业安全日志的多步攻击链发现智能体，完全基于 Python 3.12 标准库实现（运行时零第三方依赖）。系统采用清晰的五层单向无环架构：底层由异构流式解析器、通用与有状态检测器、跨场景基线差分、全量无损遥测存储与实体图构成确定性环境底座，能够将单个场景数十万条原始日志压缩为高信噪比候选簇并区分核心证据（Core Witness）与背景活动（Ambient）；上层由显式状态机编排引擎驱动 8 个原子节点，借助 8 个只读取证工具、渐进式领域知识挂载、结构化证据账本与跨家族多模型投票，在 60 分钟与 A 榜 3 元 / B 榜 20 元预算约束内完成高精度归因与合规交付。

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
│   ├── parsers/                     # 异构流式解析层：eCAR、Windows XML、Zeek、Syslog、Web/IIS、Auditd、Suricata/Wazuh、Bash 历史
│   ├── detectors/                   # 行为检测层：通用 ATT&CK 行为规则与有状态跨事件序列检测器
│   ├── env/                         # 环境底座层：全量无损遥测存储、跨场景基线、因果桥接、实体图、核心证据分离与主机连贯性守卫
│   ├── tools/                       # 工具契约层：证据别名篮、ToolSpec/ToolRegistry 与 8 个只读取证工具
│   ├── llm/                         # 模型接口层：官方 5 模型目录、线程安全预算、自适应并发流式客户端、Schema 校验与三家族路由
│   ├── context/                     # 上下文工程层：提示词、证据视图拼装、渐进式 DFIR 领域知识与账本优先压缩器
│   └── orchestration/               # 编排控制层：显式 StateGraph 引擎、调查账本、8 个原子状态节点与 ATT&CK v19 战术校准器
├── scripts/                         # 本地评测、难例基准构建、Oracle 反事实消融、错误诊断与镜像打包脚本
├── scoring/                         # 官方 v2 本地评分脚本
├── tests/                           # 按架构层级划分的单元测试与契约测试
├── Dockerfile                       # 官方提交镜像构建文件
└── Makefile                         # 常用开发、评测与打包命令
```

## 快速开始

```bash
# 同步本地开发工具（ruff 等）
make sync

# 静态检查与单元测试
make lint
make test

# 运行 A 榜离线确定性基线（零大模型调用）
make eval PROFILE=rule_only

# 运行 A 榜去先验留一法在线评测（通过 .env 提供 API 凭据）
uv run --env-file .env python scripts/evaluate_all.py \
  --data-dir train --output-dir .local-output/train_online \
  --profile default --patch configs/profiles/leave_one_out.json

# 构建并校验 21 场景权威基准（严格官方 6 类日志格式、零 A 榜背景重叠）
# 拆分为 data/bench_dev（14 场景调试集）与 data/bench_blind（7 场景黑盒锁死验收集）
uv run python scripts/build_authoritative_bench.py
make eval DATA_DIR=data/bench_dev PROFILE=rule_only
make eval DATA_DIR=data/bench_blind PROFILE=rule_only

# 运行 Oracle 反事实消融，定量拆分检出率、误报与 TA 归因瓶颈
uv run python scripts/oracle_ablation.py \
  --data-dir data/bench_dev --pred-dir .local-output/bench_dev_rule_only

# 构建并导出线上提交镜像（{IMAGE_NAME}_{TAG}.tar）
make package IMAGE_NAME=apt-agent TAG=v11 TARGET_PLATFORM=linux/amd64
```

详细文档：
- [赛题规则与计分说明](docs/RULES_SUMMARY.md)
- [系统架构说明](docs/ARCHITECTURE.md)
- [实验与分数记录](docs/EXPERIMENT_LOG.md)
- [Label_Index 字段说明](docs/Label_Index_字段说明.md)
- [团队协作与开发规范](CONTRIBUTING.md)
