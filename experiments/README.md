# 实验与测试数据归档（experiments/）

本目录用于长期保存受 Git 跟踪的各版本正式测试数据归档，按版本号分目录存放（例如 `experiments/v22/`）。将其独立于 `.local-output/` 之外，可避免执行 `make clean` 时被误删，同时确保评测依据与版本代码在 Git 历史中一一对应。

## 目录分工

- `experiments/v<N>/`：各冻结版本的正式测试归档（受 Git 跟踪，且已在 `.dockerignore` 中排除，不会打入竞赛提交镜像）。典型结构如下：
  - `archive_index.json`：该版本评测产物、预算仿真与 Docker 冒烟结果的结构化索引。
  - `logs/`：关键离线与在线评测终端日志。
  - `budget_sim/`：五模型 B 榜 21 场景预算仿真输出 JSON。
  - `bench_*_rule_only/`：确定性离线基准的逐场景 `predict.json`、`evaluation.json` 与 `benchmark_summary.json`。
  - `docker_smoke_train/`：断网只读容器在 `train/` 上跑出的 `predict.json` 与官方评分器 `evaluation.json`。
- `experiments/runs/`：临时联调与单次试验运行目录（已被 `.gitignore` 忽略，请勿将临时大体积产物直接放在版本归档目录下）。

## 安全与体积约束

- 严禁向本目录提交 `.env`、API 密钥、网关 URL 或宿主机个人路径信息。
- 严禁向本目录提交原始评测数据集（`train/`、`data/`）及导出镜像包（`*.tar`、`*.zip`、`*.tar.gz`）。
