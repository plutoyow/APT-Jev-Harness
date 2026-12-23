# JSONL 日志输入

每个文件代表一个独立场景。日志可以乱序，同一场景内的不同物理日志流用 `stream` 区分。将 `APT_JEV_INPUT` 设为单个 `.jsonl`、`.jsonl.zst` 文件或包含这些文件的目录。目录扫描只读取直接子文件，拒绝匹配扩展名的符号链接。输入目录应只放本次需要处理的日志。压缩文件使用 Zstandard，允许连续的完整帧。

## 最小输入

下例可以直接保存成 `office.jsonl`，其作用域为 `local/office`。更多乱序与多源示例见 [events.jsonl](../examples/events.jsonl)。

```json
{"source":"linux.syslog","log":"2025-01-01T00:00:03Z node-a scheduler[40]: health check complete"}
```

每行必须是一个 UTF-8 JSON 对象，换行符前最多 16 MiB。保留日志正文中的空格。嵌入的换行、引号和反斜线按 JSON 字符串规则转义。若原始记录本身是 JSON，例如 Zeek 日志，也将整条原文放入字符串 `log`。

| 字段 | 要求 | 说明 |
| --- | --- | --- |
| `source` | 必填字符串 | 精确匹配下方来源名称 |
| `log` | 必填字符串 | 一条原始日志，不能为空或仅有空白 |
| `stream` | 可选整数 | 默认 1，范围 1 到 2147483647。同一场景中为每个独立日志流分配固定编号 |
| `sid` | 可选字符串 | 场景内唯一，1 至 40 个可见 ASCII 字符，范围从 `!` 到 `~`，不含空格 |
| `scene` | 可选字符串 | 默认取文件名去掉完整的 `.jsonl` 或 `.jsonl.zst` 后缀 |
| `dataset` | 可选字符串 | 默认 `local` |

`scene`、`dataset` 必须符合 `[A-Za-z0-9][A-Za-z0-9_.-]{0,127}`。各行独立应用默认值，整个文件中解析后的两个字段必须一致。一次运行中，每个场景名只能出现于一个文件，即使数据集不同也应使用不同场景名。场景边界由可信的上游指定，不能将多个租户的日志合并成一个场景。对于 Linux audit，同一事务的各条记录应保留同一 `stream`，不同主机即使事务号相同也应使用不同的流编号。

缺失 `sid` 时，程序对紧凑 UTF-8 JSON 数组 `["v1", dataset, scene, 从零开始的物理行号, source, stream, log]` 计算 SHA-256，取前 40 个小写十六进制字符。编码采用 `orjson.dumps` 默认选项。相同文本出现在两行会产生两个不同 ID。需要跨文件移动、插行或调整输入顺序后仍使用原 ID 时，请由上游显式提供 `sid`。ID 和作用域会进入元数据，请勿放入凭据、个人身份信息等敏感内容。

## 支持的来源

- Linux 支持 `linux.audit`、`linux.syslog`、`linux.bash_history`。
- Windows 支持 `windows.ecar`、`windows.security`、`windows.sysmon`。
- Web 访问日志使用 `web.access`。
- Zeek 使用 `zeek.` 前缀，后缀可选 `conn`、`dns`、`http`、`files`、`ssl`、`x509`、`dhcp`、`ocsp`、`smtp`、`pe`、`dce_rpc`、`redis`、`capture_loss`、`ntp`、`ldap_search`、`ldap`、`kerberos`、`ssh`、`smb_mapping`、`weird`、`smb_files`、`quic`、`mysql`、`ntlm`。
- 无专用解析器的记录可显式指定 `other`。拼写错误的来源会被拒绝。

## 校验与回放

1. `catalog(path)` 校验字段、作用域、每场景 ID 唯一性、文件完整性，并按数据集和场景名排序。重复键、空行、无效编码和未声明字段均会导致校验失败。标签、分数、外部时间戳和历史特征不能作为顶层输入。错误信息给出文件名，逐行格式错误另带从 1 开始的行号。
2. `batches(spec, stats)` 重新读取日志，按原顺序计算文件 SHA-256 和 ID 摘要。ID 摘要对每个 ID 右侧补零字节至 40 字节后依次拼接，再计算 SHA-256。校验通过后才产出该文件的第一批事件。运行期间请保持输入文件不变。
3. 每条日志先经 `clean_text` 处理已知凭据模式，并为部分主机名生成别名，再经 `shorten` 生成不超过 2150 字节的判定文本。保留的长文本同样经过清洗。主机名识别采用通用格式，部分标识可能保留或被误替换。采集端须先按本地规则完成必要的去标识化。内置规则只能覆盖已知模式，输入文件、临时文件和输出均应限制访问。统计中的 `raw_bytes` 是所有原始 `log` 字符串的 UTF-8 字节总数，不含外层 JSON 和分隔换行。
4. 时间由对应来源的解析器从判定文本中提取。未能解析的时间沿用门控层的零时钟，可能形成大批次。临时归并文件位于运行目录的 `tmp/`，正常结束或关闭迭代器后清理。排序键依次为事件毫秒和从零开始的物理行号，默认每 75,000 条写出一个有序片段，至多同时归并 32 个片段。默认批目标为 16,384 条，同一毫秒永不跨批。

## 只检查输入

在已配置项目 Python 依赖的环境下，从项目根目录运行以下示例。它只验证并排序合成日志，不加载判定模型。

```bash
export PYTHONPATH="$PWD/src:$PWD/src/upstream:$PWD/artifacts/gate${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONHASHSEED=42
export APT_JEV_INPUT="$PWD/examples/events.jsonl"
export SHADOW_HOME="$(mktemp -d)"
python3 -B - <<'PY'
from collections import Counter
from apt_jev.online.source import batches, catalog

for spec in catalog():
    stats = Counter()
    sizes = [len(events) for events, texts in batches(spec, stats, target=1)]
    print(spec["dataset"], spec["scene"], stats["rows"], sizes)
PY
```

样例应输出 `local events 6 [1, 2, 1, 1, 1]`。第二批的两条 Linux audit 记录属于同一毫秒。

