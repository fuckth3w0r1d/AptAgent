# DataCon 2026 AptAgent

多源异构日志多步攻击链发现智能体，基于 Python 3.12 标准库实现（运行时零第三方依赖）。底层通过跨场景背景差分与精确实体图把几十万条日志压缩为少量候选簇，上层由调查智能体、独立对抗复核者和 ATT&CK 战术专家组成的三环编排完成判定与取证，并按剩余预算与时间四级降级，在 60 分钟与 A 榜 3 元 / B 榜 21 元费用约束内完成全部场景分析。

## 目录结构

```text
AptAgent/
├── configs/
│   ├── default.json                 # 默认生产配置（启用 A 榜背景先验、三环编排与 3 路场景并发）
│   └── profiles/
│       ├── leave_one_out.json       # A 榜严格留一法评测配置（关闭内置背景先验）
│       └── rule_only.json           # 离线确定性配置（不调用 LLM）
├── submission_agent/
│   ├── runner.py                    # 平台容器入口（DATA_PATH / ANSWER_PATH / done.txt）
│   ├── config.py                    # 配置与环境变量加载
│   ├── schema.py                    # 统一事件与预测结构
│   ├── validation.py                # 评分器 v2 契约清洗与校验
│   ├── parsers/                     # 6 类官方日志格式流式解析器
│   ├── novelty/                     # 跨场景模板归一化、多进程首扫基线与内置良性先验
│   ├── detectors/                   # 通用 ATT&CK 行为规则
│   ├── graph/                       # 基于 objectID/actorID/ProcessGuid/uid 的精确实体图与聚簇
│   ├── harness/                     # 三环编排：证据别名篮、6 个只读取证工具、调查/复核/仲裁/战术专家循环
│   ├── llm/                         # OpenAI 兼容流式客户端、线程安全预算与各角色提示词
│   └── pipeline/                    # novelty_cluster 主流水线（档位路由与降级）与 TA 校准选证器
├── scripts/                         # 本地运行、评测、留出集构建、错误诊断与镜像打包脚本
├── scoring/                         # 官方 v2 本地评分脚本
├── tests/                           # 单元测试与端到端契约测试
├── Dockerfile                       # 提交镜像构建文件
└── Makefile                         # 常用开发、评测与打包命令
```

## 快速开始

```bash
# 同步本地开发工具（pytest / ruff）
make sync

# 静态检查与单元测试
make lint
make test

# 在 A 榜上运行离线确定性基线
make eval PROFILE=rule_only

# 在 A 榜上运行严格留一法联机评测（需先加载 .env）
make eval PROFILE=leave_one_out

# 构建并评测完整背景留出集（6 场景，约 176 万条记录）
uv run python scripts/build_holdout_eval.py
make eval DATA_DIR=data/holdout_fullbg PROFILE=default

# 打包线上提交镜像（{IMAGE_NAME}_{TAG}.tar）
make package IMAGE_NAME=apt-agent TAG=v7 TARGET_PLATFORM=linux/amd64
```

详细文档：
- [赛题规则与计分说明](docs/RULES_SUMMARY.md)
- [系统架构说明](docs/ARCHITECTURE.md)
- [实验与分数记录](docs/EXPERIMENT_LOG.md)
- [Label_Index 字段说明](docs/Label_Index_字段说明.md)
