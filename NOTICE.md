# 组件来源与使用条件

APT-Jev Harness 的使用与再分发范围以权利人授权为准。本仓库未为整体工程指定开源许可证。独立提供的 APT-Jev 模型遵循模型仓库中的 `NOTICE` 与 `LICENSE`，模型许可不延伸至框架、运行镜像或其他组件。

## JevHarness

本项目采用 [JevHarness](https://github.com/TianyuCodings/JevHarness) 的 V2 决策图规范和执行机制。以下文件来自[对应上游版本](https://github.com/TianyuCodings/JevHarness/tree/d7676033c34c0e5636829b769d3641a2e61580f1)，需从获授权的本地副本提供，未包含在本仓库中。

| 上游文件 | 运行位置 |
|---|---|
| `auto_jev/__init__.py` | `src/upstream/auto_jev/__init__.py` |
| `auto_jev/flow.py` | `src/upstream/auto_jev/flow.py` |
| `auto_jev/spec.py` | `src/upstream/auto_jev/spec.py` |
| `auto_jev/runtime.py` | `src/upstream/auto_jev/runtime.py` |

通过 `python3 scripts/check_runtime.py --upstream /path/to/JevHarness` 校验并装配依赖。工具按 [RUNTIME.sha256](RUNTIME.sha256) 核对文件，不会覆盖已有的不同版本。本地依赖目录已由 `.gitignore` 排除，请勿随项目重新打包分发。

## 其他组件

- [镜像清单](docker/inventory.json) 标明运行环境。镜像与 [Flide](https://github.com/OmniJev/Flide) 等组件分别适用各自许可。请仅加载可信且经校验的模型文件和运行制品。
- [ALM-V1.0](https://huggingface.co/axuhongbo/ALM-V1.0) 可用于下游研判。示例仅在本地构造输入，不包含模型权重或远程调用。
