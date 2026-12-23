# APT-Jev Harness ｜ 面向未知 APT 威胁发现的多源证据关联与研判框架

**APT-Jev Harness · Multi-Source Evidence Correlation for Advanced Persistent Threat Hunting**  
V1.0 · 海量日志筛选 · 跨源行为关联 · 隔离网络部署

[APT-Jev](https://huggingface.co/plutoyo-o/APT-Jev) · [APT-Jev Harness](https://github.com/plutoyow/APT-Jev-Harness) · [ALM-V1.0](https://huggingface.co/axuhongbo/ALM-V1.0)

[框架概览](#框架概览) · [English Overview](#english-overview) · [核心技术突破](#核心技术突破) · [基准评测](#基准评测) · [快速使用](#快速使用) · [适用场景](#适用场景) · [引用](#引用)

## 框架概览

**[APT-Jev Harness](https://github.com/plutoyow/APT-Jev-Harness)** 是面向关键信息基础设施防护、安全运营中心（SOC）与高级持续性威胁（APT）狩猎的多源日志研判框架。它与 **[APT-Jev](https://huggingface.co/plutoyo-o/APT-Jev)** 安全决策大模型协同工作，将散落在主机、审计系统与网络设备中的日志组织成可回查的调查证据。

在大规模网络环境中，从海量遥测数据中发现持续潜伏的入侵活动，通常面临三项相互关联的难题。

- **日志增长快于模型处理能力。** 重复的系统任务、周期性连接和例行审计占据大量计算资源，少量有调查价值的变化容易被延迟处理。
- **关键事件跨越多个数据源。** 一次操作可能在主机上留下进程记录，在审计系统中留下身份与权限变化，在网络侧留下连接与域名解析。单独查看任一条记录都可能遗漏关键关系。
- **调查结论难以回到原始证据。** 经过多轮过滤与聚合，分析人员仍需知道哪些事件支持判断、它们何时发生，以及哪些关联记录尚未取得。

依托多年积累的**国家级 APT 攻防演练数据**，结合公开威胁报告复现、复杂跨主机演练及大规模异构日志分析需求，研发团队在 [JevHarness](https://github.com/TianyuCodings/JevHarness) 的决策图与执行机制上构建了 APT-Jev Harness。框架负责行为筛选、实体历史维护和多源证据复核，APT-Jev 负责判断单条日志的攻击相关性。整套流程可在隔离网络内运行，证据组可供分析人员复核，也可按需交给 [ALM-V1.0](https://huggingface.co/axuhongbo/ALM-V1.0) 深度研判。

## English Overview

**[APT-Jev Harness](https://github.com/plutoyow/APT-Jev-Harness)** is a multi-source log analysis framework for critical infrastructure protection, security operations centers (SOCs) and advanced persistent threat (APT) hunting. It works with the **[APT-Jev](https://huggingface.co/plutoyo-o/APT-Jev)** security decision model to organize records from endpoints, audit systems and network devices into traceable evidence for investigations.

Three related challenges arise when searching large volumes of telemetry for persistent intrusions.

- **Log volume grows faster than inference capacity.** Repeated system tasks, periodic connections and routine audit activity consume resources and can delay analysis of rare changes.
- **Key events span multiple sources.** One operation may leave a process record on an endpoint, an identity or privilege change in an audit trail, and connection or DNS records on the network. Examining any one record in isolation can obscure important relationships.
- **Findings can lose their connection to the original evidence.** After several rounds of filtering and aggregation, investigators still need to know which events support a finding, when they occurred and which related records remain unavailable.

Drawing on years of data from national-level APT defense exercises, reconstructions of publicly reported threats, complex multi-host exercises and the demands of large-scale log analysis, the team built APT-Jev Harness on the decision graph and execution mechanisms of [JevHarness](https://github.com/TianyuCodings/JevHarness). The framework screens events, maintains entity histories and reviews evidence across sources. APT-Jev assesses the relevance of individual records to an attack. The workflow runs in isolated networks and delivers evidence groups to analysts or, optionally, to [ALM-V1.0](https://huggingface.co/axuhongbo/ALM-V1.0) for deeper analysis.

## 核心技术突破

### 1. 全量行为历史与选择性模型推理

框架在读取日志时持续更新实体的行为历史，用行为模板识别重复活动，用历史基线区分常见与罕见操作，再结合事件序列判断一次变化是否值得进一步分析。即使某条常规日志无需模型评分，它仍能为后续事件提供历史参照。在 18 个场景中，模型处理量减少 **75.92%**，同时保留了全部标注恶意日志进入评分环节。

### 2. 从单条风险信号到多源事务复核

框架将进程生命周期、审计事务、网络连接和域名解析中的关联证据放回同一观察域，按事件时间复核模型判断。相关记录可以补充单条日志中缺失的行为背景，重复出现的例行活动也能结合历史重新判断。在相同模型输入上，关联复核将恶意日志召回率从 **96.926%** 提升至 **99.576%**，将误报率从 **9.571%** 降至 **4.894%**，覆盖了全部标注攻击步骤。

### 3. 跨批次的证据追溯与调查交接

框架以稳定的事件标识串联来源、时间、模型分数、入选理由和关联记录。跨批次的证据通过引用保持联系，调查人员能够定位原始事件，也能识别当前证据组尚未包含的引用。分批交付与完整性校验支持中断恢复，便于安全运营平台和深度研判模型使用相同的证据。

![APT-Jev Harness 日志研判流程，从日志预筛、模型决策与多源证据复核到分组交付，可按需接入 ALM-V1.0](docs/architecture.svg)

## 基准评测

### 评测数据

端到端评测覆盖 **18 个复杂攻击场景**，从原始日志接入、行为筛选、模型决策到多源证据交付，检验框架在大规模异构日志中的线索保留与数据压缩能力。

- **APT 威胁复现**　围绕公开威胁报告还原 15 个多阶段攻击场景，考察进程、身份、权限与通信证据能否在筛选和复核后得到保留。
- **Ludus 跨主机对抗**　选取独立靶场的 3 个跨主机攻防演练场景，检验多源证据关联在不同网络与业务环境中的表现。

### 模型处理量与证据压缩

| 评测环境 | 模型处理量降幅 ↑ | 日志压缩率 ↑ |
|---|---:|---:|
| APT | 80.61% | 97.17% |
| Ludus | 70.95% | 92.80% |
| **合计** | 75.92% | 95.05% |

### 端到端检测表现

| 评测环境 | 恶意日志召回率 ↑ | 误报率 ↓ | 攻击步骤覆盖率 ↑ |
|---|---:|---:|---:|
| APT | 99.243% | 2.789% | 100.00% |
| Ludus | 99.744% | 7.125% | 100.00% |
| **合计** | 99.576% | 4.894% | 100.00% |

### 同一输入下的关联复核效果

| 框架处理阶段 | 恶意日志召回率 ↑ | 误报率 ↓ | 攻击步骤覆盖率 ↑ |
|---|---:|---:|---:|
| 关联复核前 | 96.926% | 9.571% | 98.51% |
| **关联复核后** | 99.576% | 4.894% | 100.00% |

### 指标定义

| 指标 | 含义 |
|---|---|
| 评测范围 | [历史回放统计](docs/benchmark.csv)覆盖从原始输入到证据交付的完整流程。策略选择曾参考这些场景。 |
| 模型处理量降幅 | 1 − 进入模型的日志数 ÷ 原始日志数。 |
| 日志压缩率 | 1 − 最终保留的日志数 ÷ 原始日志数。同一证据组内的多条日志分别计数。 |
| 恶意日志召回率 | 保留的恶意日志占原始日志中全部标注恶意日志的比例。 |
| 误报率 | 保留的良性日志占原始日志中全部良性日志的比例。 |
| 攻击步骤覆盖率 | 至少保留一条对应恶意日志的步骤占全部标注攻击步骤的比例。 |
| 关联复核前后 | 使用同一批模型分数，分别统计框架初次选入和多源复核后的结果。两行均按原始日志统计。 |
| ↑、↓ | ↑ 表示越高越好，↓ 表示越低越好。 |

## 快速使用

### 1. 验证仓库与证据格式

在 [APT-Jev Harness](https://github.com/plutoyow/APT-Jev-Harness) 仓库根目录使用 Python 3.10 及以上版本执行以下命令。第一条校验随仓库交付的运行文件，第二条用合成数据生成研判输入。两步均无需模型权重、GPU 或外网。

```bash
python3 scripts/check_runtime.py --source-only
python3 examples/alm_input.py --demo
```

### 2. 准备日志

[输入](docs/input.md) 支持 JSONL 和 Zstandard 压缩的 JSONL，每个文件代表一个独立观察域。采集端按时间或容量完成文件分卷后提交，相关日志流应在同一文件内用 `stream` 区分。每次新任务独立维护历史，跨任务连续性由采集与调度层规划。

```json
{"source":"linux.syslog","log":"2025-01-01T00:00:03Z node-a scheduler[40]: health check complete"}
```

### 3. 部署与批量运行

[APT-Jev Harness](https://github.com/plutoyow/APT-Jev-Harness) 提供日志预筛、模型调用和证据关联代码。[GHCR 运行镜像](https://github.com/users/plutoyow/packages/container/package/apt-jev-runtime) 提供匹配的运行环境。启动脚本将本地代码、模型和日志挂载到容器，按[镜像清单](docker/inventory.json)校验镜像 ID。处理日志时容器禁用网络，启动脚本不会自动下载依赖。

| 组件 | 部署要求 |
|---|---|
| 主机 | Linux x86-64、Bash、Python 3.10 及以上版本、Docker Engine、NVIDIA Container Toolkit 和兼容 CUDA 13.0 的 NVIDIA 驱动 |
| 推理资源 | 一张支持 BF16 的独占空闲显卡，至少 20,000 MiB 可用显存。另行预留输入、临时文件与输出空间 |
| 决策模型 | 从 Hugging Face 下载完整的 [APT-Jev](https://huggingface.co/plutoyo-o/APT-Jev/tree/main) 模型仓库，包含权重、分词器、校验清单和示例 |
| JevHarness 运行时 | 按[组件说明](NOTICE.md)取得指定版本的 4 个上游文件，保留 `auto_jev/` 目录结构 |

模型权重和上述 4 个文件均需单独准备。镜像随附的 NVIDIA 运行库仅供本应用在 NVIDIA GPU 系统上使用，具体许可和对应源码信息见[第三方组件说明](docker/THIRD_PARTY_NOTICES.md)。

#### 3.1 获取运行镜像

首次部署时，在联网的 Linux 主机上执行以下命令。已获取源码时可直接进入仓库根目录，从设置 `IMAGE` 开始执行。

```bash
set -eu
git clone https://github.com/plutoyow/APT-Jev-Harness.git
cd APT-Jev-Harness
IMAGE=ghcr.io/plutoyow/apt-jev-runtime:1.0.0
docker pull --platform linux/amd64 "$IMAGE"
EXPECTED="$(python3 -c 'import json; print(json.load(open("docker/inventory.json"))["id"])')"
test "$(docker image inspect --format '{{.Id}}' "$IMAGE")" = "$EXPECTED"
docker run --rm --pull never --network none "$IMAGE"
```

最后一条命令显示命令行帮助，无需 GPU。联网主机直接运行时可跳至 3.3。

#### 3.2 转入离线环境

在联网主机的仓库根目录导出镜像和校验文件。请将归档保存在仓库目录之外。

```bash
set -eu
docker save -o ../apt-jev-runtime-1.0.0.tar ghcr.io/plutoyow/apt-jev-runtime:1.0.0
(cd .. && sha256sum apt-jev-runtime-1.0.0.tar > apt-jev-runtime-1.0.0.tar.sha256)
```

将归档、校验文件、Harness 源码、完整模型目录和授权依赖分别转入内网。在存放归档的目录执行以下命令。

```bash
set -eu
sha256sum -c apt-jev-runtime-1.0.0.tar.sha256
docker load -i apt-jev-runtime-1.0.0.tar
```

#### 3.3 校验与运行

从 Harness 仓库根目录执行。将示例路径替换为本机目录，`JEVHARNESS_DIR` 指向包含 `auto_jev/` 的父目录。前五项检查无需 GPU。

```bash
set -eu
export APT_JEV_MODEL=/srv/models/APT-Jev
export JEVHARNESS_DIR=/srv/deps/JevHarness
python3 scripts/check_runtime.py --upstream "$JEVHARNESS_DIR"
python3 "$APT_JEV_MODEL/examples/local_inference.py" --verify-only
OUT="$(mktemp -d)"
./deploy/apt-jev selftest --output "$OUT"
./deploy/apt-jev preflight --output "$OUT"
./deploy/apt-jev validate --input "$PWD/examples" --output "$OUT"
```

在同一终端中确认 GPU 0 已分配且空闲，然后对[合成日志](examples/events.jsonl)运行推理并校验交付结果。

```bash
set -eu
./deploy/apt-jev run --input "$PWD/examples" --output "$OUT" --run-id demo --workers 1 --gpu 0
./deploy/apt-jev verify --output "$OUT" --run-id demo
cat "$OUT/work/demo/complete.json"
```

校验成功后，按[输出协议](docs/output.md)读取 `work/demo/events.jsonl`。每行对应一组关联事件或其中一个分段，`hits` 包含事件标识、脱敏正文、模型分数、保留原因和关联引用。零命中时结果文件可以为空。

### 4. 接入深度研判模型

如需进一步分析攻击路径，可将核验后的证据组交给独立部署的 **[ALM-V1.0](https://huggingface.co/axuhongbo/ALM-V1.0)**。在上一步的同一终端中，以下命令从非空结果中选取第一段，在本地生成带事件引用的研判输入。默认省略日志正文，不发起网络请求。

```bash
python3 examples/alm_input.py --run-dir "$OUT/work/demo" --line 1
```

请在同一观察域内补齐跨分段引用，核实脱敏范围，并要求下游结论注明证据来源。

## 适用场景

- **关键基础设施内网旁路监测**　采集端按观察域分卷，框架在本地处理主机与网络日志，为内网调查留存证据。
- **SOC 多源告警复核**　按进程、审计事务和通信关系聚合线索，帮助分析人员判断多条记录是否描述同一次活动。
- **应急响应与数字取证**　对历史日志按时间回放，利用事件标识与关联引用核对原始记录，查找缺失证据。
- **安全智能体协同研判**　将带事件引用的证据组交给下游分析系统，支持人工复核与深度推理。

## 免责声明与合规声明

本框架面向合法授权的防御性安全运营、日志审计、威胁研究与应急响应。请在受控环境内处理输入、中间状态与交付结果。内置脱敏仅覆盖已知模式，请勿在公开问题区提交业务原文或凭据。

部署前请结合本地采集质量、数据规模和复核能力验证适用性。事件入选代表调查价值，涉及封禁、归因或其他业务处置的决定应经人工复核。

[依赖与使用条件](NOTICE.md) · [版本说明](CHANGELOG.md) · [运行配置](configs/release.json)

## 引用

如在科研或工程项目中使用 [APT-Jev Harness](https://github.com/plutoyow/APT-Jev-Harness)，请注明框架修订号及配套的 [APT-Jev](https://huggingface.co/plutoyo-o/APT-Jev) 模型版本。

```bibtex
@misc{aptjevharness2026,
  title        = {{APT-Jev Harness}: Multi-Source Evidence Correlation for Advanced Persistent Threat Hunting},
  year         = {2026},
  version      = {1.0},
  publisher    = {GitHub},
  url          = {https://github.com/plutoyow/APT-Jev-Harness},
  howpublished = {\url{https://github.com/plutoyow/APT-Jev-Harness}}
}
```
