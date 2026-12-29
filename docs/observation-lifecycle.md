# SWTele 观测生命周期

## 一、先确定数据归属

一次采集回答“这次实际尝试了哪台设备、哪些能力、拿到了什么”。一次台账发布还会继承其他设备和维度的已有证据。比较、巡检、回填都要分清这两个范围。预览、普通查询、任务进度无需增加业务表。

| 对象 | 归属与关联 | 何时可清理 |
| --- | --- | --- |
| 采集 | 环境内 `data/environment.sqlite` 的 `collections`、成员、覆盖、原始命令与去重正文。按 `collection_id` 固定，到 `device_key` 和观测 ID 查证 | 由公共环境库按整批轮替，受引用保护 |
| 台账 | `data/collections/swtele/` 的不可变文件批次和 `latest`。清单保留 `collection_id`、父批、实际刷新范围、来源与回执 | 经历史库验证后可轮替，默认保留最近 30 批文件 |
| 历史 | 同一环境库的 `hist_batch`、设备、地址表版本、路由、指标、判断和 `asset_*`。文件和历史明细以批号与清单摘要相互核验 | 明细、样本、日汇总、终端轨迹独立计时 |
| 终端 | `data/observations/swtele/` 的轨迹缓存和历史位置投影 | 按最后实际出现时间清理。设备其他指标刷新不延长轨迹寿命 |
| 外部证据 | 本轮来源回执保留生产方批次、核验过的设备键、来源状态和冻结的观测摘要 | 在引用它的台账和历史明细失效前保留 |

## 二、逐项执行和核验

### S01 选择设备与运行维度

```sh
swtele collect --dry-run --json
swtele collect --select id=edge-a --select id=edge-b --dimension cpu --dimension memory --dry-run --json
swtele collect --select id=edge-a --dimension cpu --dimension memory --max-age 5m --json
swtele collect --all --exclude site=maintenance --native-only --json
swtele watch --select site=hq --dimension cpu --every '@every 1m' --rounds 3 --json
```

- 原生命令 `collect --dry-run --json` 的操作名改为 `swtele.collect.preview`，结果版本保持 1。有效选择器没有命中设备时返回 `ok` 和空的 `result.devices`。调用方应检查设备数量，不能以空计划启动采集。
- 部分维度需要补采时，预览会从本地逐台核对父批次原始输入。找不到相符的正文就把原请求内需要合并的维度一起列为待采。执行时再次核验，证据发生变化或过期后请重新预览。
- 实际采集和巡检使用明确设备、位置选择器或 `--all`。仅有 `--exclude` 不启动采集。预览允许省略选择器。托管补采需要正向 `select` 数组，保留设备授权、实际范围和数量限制。
- 指定 `--dimension` 时只运行驱动公开的原生运行命令，跳过配置备份和跨模块生产方，不能同时指定 `--configs`。完整采集仍按各平台默认配置运行。空值或未知维度会报错。
- 接口速率、计数、光功率和链路抖动依赖接口信息。重复依赖去重。预览在 `result.devices[].device` 下列出身份，另列 `commands`、`pending`、`reused` 和 `unsupported`。原生操作参数 `dimension` 接受字符串数组。
- 运行查询核对设备、管理地址、平台和逻辑视图。已标明设备键的缓存、回执和解码结果不能跨视图复用，即使管理地址相同。
- 旧台账可继续离线读取。使用 `--max-age` 时，命令回执缺少命令、来源、有效摘要或采样时间时，该维度需重新采集。旧式纯文件导入若没有逐命令回执，查询可按原始输入摘要、覆盖与采样时间复用模型。新采集发布仍需逐命令证明。复用批次 ID 要核对同一设备与维度下每条命令的顺序、身份、来源批次、摘要和时间。只有时间一致无法确认来源，不能据此关联批次。
- 有效期按每台设备每项实际采样时间检查。共用同一命令的维度一起刷新。仅在原始正文和父批证据可核对时组合新旧结果。全部命中时复用台账，避免生成空批次。

托管补采前用 `swtele.collect.preview` 传入相同的 `select`、`exclude`、`dimension` 和 `native-only=true`，不要设置复用时长。预览从本地清单读取，省略维度时包含平台默认运行命令和配置读取。指定维度时只列出所需运行命令。比较 `result.devices` 的长度与筛选前的 `result.inventory_size`。同步补采上限为 50 台，多台设备的清单禁止一次覆盖全部成员。超限时交由运维人员预览并分批执行。托管调用取请求、配置和宿主并发限制中的最小值。

本轮已核验的外部回执覆盖全部原生命令、条件探针和配置时，复用保留原始观测时间，不再拨号，不推进设备尝试、成功时间和退避。只补读配置也记一次真实尝试。混合执行时以每条命令的 `source` 核对来源。未请求且没有命令的维度不降低设备身份可信度，缺证和冲突仍须复核。

### S02–S03 提交采集与发布台账

导入与回放产生的台账可能只有外部观测。即使没有本轮原生采集 ID，也应按台账批号保护已核验设备键的外部批次，直至文件和历史明细均已过期。

校验设备、回执、命令和摘要后，先以事务写入环境库。再发布文件台账，最后投影到历史库和轨迹。文件与 SQLite 各自原子提交，中断可能留下可恢复的前一阶段。回执分别给出 `collection_id`、`ledger_batch` 和 `projection_status`。

| 状态 | 运维动作 |
| --- | --- |
| `not_published` | 没有提交标识。检查作用域、参数、凭据、存储与错误码 |
| `unavailable` | 已保留采集尝试，未产生台账。先按采集 ID 查看成员、失败和命令。不要把旧台账当成本轮结果 |
| `incomplete` | 台账已发布，后续处理失败。核对文件批次，再执行 `swtele ledger backfill --json` |
| `complete` | 投影完成。仍需检查失败成员、部分覆盖及外部来源缺口 |
| `reused` | 未新采集。查看原观测时间和复用回执 |

有派生台账的采集及经核验的上游引用先受 `swtele_pending` 保护，随后先取得 `swtele_ledger` 再释放临时引用。文件发布前中断时，保留采集记录和暂存引用供核查。回填只能从已发布文件恢复明细，不自动生成缺失的文件台账，也不访问设备。

### S04–S06 版本、时间窗口与回填

新环境使用设备和指标 schema 5、历史 schema 8、端点投影修订 9。未请求的 ARP 和 MAC 表允许空引用，保持缺证状态。成功采集的空表仍有版本与时间。单采 CPU 不生成地址、路由或软件资产观测。资产批次标记保留，防止回填把已处理的零行批次当成未完成。

修订 8 按来源、控制器和 AP 区分无线关联。同名 AP 来自不同控制器时保留歧义，切换控制器后重新计算持续时间，不推定漫游。Fabric 的重复或冻结标志同样适用于仅含 MAC 的本地转发表项。每条转发路径独立核验租户映射、VTEP、邻接和端口的完整时间跨度。

文件轨迹和 SQLite 投影使用同一修订号。修订 9 按聚合成员核对邻居，并按默认 VRF 归并等价地址。修订 8 及更早的旧轨迹仅从对应批次的冻结证据重放。执行 `swtele ledger backfill --json` 可更新可核验的投影。已按策略删除明细的批次不使用最新数据补足。

历史 schema 7 按原有强制外键原地读写，旧引用不动。更早且无法核验的历史格式拒绝自动打开。切换到新格式时，停写后同时备份整个环境库及伴随文件、台账、原始证据、配置和任务目录。在隔离副本中按时间重放可核验的原始快照，核对首尾明细、风险、轨迹和引用，保留只读旧库。禁止直接修改版本号或删除旧表。

```yaml
history_retention:
  detail_days: 30
  sample_days: 30
  daily_days: 365
  endpoint_days: 90
```

`endpoint_days` 优先于旧的 `history_days`。轨迹缓存与历史重放共用此配置。文件按批数轮替，历史按天保留。常态轮替按保留文件 ID 查询历史检查点，只对即将移除的文件验证完整明细与摘要。发现缺失批次时恢复按发布顺序补录。旧端点投影另按待修复批次回放。执行 `swtele ledger prune --dry-run --json` 后核对范围，实际清理只释放文件和详细历史均已移除的台账引用。公共环境库的整批回收另行执行。

### S07–S09 判断、外部来源和巡检

1. 先用 `swtele.current` 查看最近尝试和最近有效证据，按 `swtele.members`、`swtele.model` 固定批次核实单机事实。台账比较以 `comparison_batch` 为准，已知时同时给出 `comparison_collection_id`。缺证、换设备、计数器清零和重复采样不能算作恢复或持续增长。
2. Fabric 与 Wireless 交接只接受实际选中且身份匹配的成员。仅有相同管理地址不足以继承设备证据。后续读取按冻结来源回放。
3. 分维度巡检只使用本轮结果触发判断，通知携带台账与采集标识。有限轮次串行运行，JSON 最多返回最近 200 条回执。定时巡检需要运维入口，MCP 同步补采不可扩展到整网。

首次读取 `swtele.current` 省略偏移。续页使用同一组条件及上页的 `result.next_offset`、`result.revision`。遇到 `revision_changed` 时清空已拼接的页并从头读取。回放出现 `limit_exceeded` 时检查该批输入的行数或字节上限。`timeout` 表示超时，`cancelled` 表示取消，均不能据此认定设备状态正常。

## 三、发布前核验

在隔离工作区运行 `go test ./...`。用 `SWTELE_SOAK_BATCHES=12 go test -count=1 -run '^TestPublicationRecoverySoak$' ./internal/bootstrap` 演练多轮恢复，按所需时长增加批数。重点核对 `TestSelectiveDimensionsReuseAndReplay`、`TestCollectionBeforeLedgerProjection`、`TestUnrequestedTablesLegacyV7` 和 `TestUnrequestedTablesRemainAbsent`。配置迁移和保留策略变更先做副本试恢复。多次回填应无重复索引，也不会产生新设备会话。
