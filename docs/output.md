# 交付协议

输出根目录下，每次运行占用独立的 `work/<run-id>/`。作用域由可信采集端提供的 dataset 和 scene 共同决定。输出根目录仅供本用户写入，不能跨租户共用。

| 相对路径 | 用途 |
|---|---|
| identity.json | 输入文件摘要、模型配置、运行代码及文本输出开关的绑定 |
| input_seal.json | 预筛完成，记录原始行数、准入行数和各域的计时 |
| progress.json | 已签收批次、累计评分行数和输出行数，通常每 5 批更新 |
| delivery/域/场景/批次/r1/ | 分批输出，包含 events.jsonl 和 manifest.ready.json，开启 --txt 时另有 events.txt |
| events.jsonl | 校验全部分批结果后原子发布的汇总文件，每行一个关联组或其分段 |
| complete.json | 整体交付成功标记，含行数、分组数、汇总文件 SHA-256 和计时 |

## 下游只选一种消费方式

1. 批量读者等 complete.json 出现，运行 apt-jev verify，成功后再读取汇总文件。空文件也可能是有效的零命中结果。
2. 需要逐批处理的读者只在 manifest.ready.json 出现后读取同目录列出的文件，核对 SHA-256、长度及计数。以 run-id、scope、batch_id、revision、group_id、segment 组合去重。不要再次消费汇总文件。

每行 schema 为 apt.evidence.v1。scope 为 dataset/scene，hit_count 为本段 hits 数。一个关联组可分段。hits 中的 event_id 是原事件标识，source 是日志来源，event_time_us 是事件微秒时间（无法提取时可为空），score_visible_us 是本次打分完成时间。redacted_log 为经过内置规则清洗的日志，attack_score 为模型攻击相关性分数，base 是直接判定，selected 是本次最终入选标志。reasons 给出判定依据，witnesses 列出关联事件标识，可能引用往批或未出现在最终结果中的记录。**输出代表复核线索，不应自动据此封禁。**

内置规则只覆盖已知模式。输出仍可能含主机、IP、业务内容等敏感信息。临时排序、spool、scores、commits 用于重放和校验，必须留在受控存储中，禁止作为交付包再次分发。下游读者只授予所需结果的只读权限。停机并完成验收归档后按单位保留策略清理运行目录。

## 计数与时间

rows 是物理输入行数，admitted 是送入 APT-Jev 的行数，base 是直接命中行数，alerts 是复核后最终行数，groups 为聚合组数。压缩率用 1 − alerts / rows 计算。score_s 和 review_s 是分阶段累计服务时间，两者有重叠。session_s 只计当前调用。分段准备或断点恢复时不要将单次会话耗时作为端到端耗时。现场没有标注时，仅统计处理量、入选量和运行时间等可直接观测的指标。
