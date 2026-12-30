# 全网态势与遥测查询

## 值班先看什么

使用已经初始化的 Gatework 环境。空目录会提示先完成环境初始化，查询不会自行创建配置。

在有常规巡检回执的环境运行 `swtele situation`。先看选中的批次、紧急问题和盲区，再按站点或端口查看证据。所有示例只读已发布数据，既不登录设备，也不修改静默、通知、历史索引或配置。

| 值班问题 | CLI | 紧凑目录中的 MCP 操作 |
| --- | --- | --- |
| 哪些核心链路有新问题，影响多大 | `swtele situation` | `swtele.situation` |
| 哪些站点最需要复核 | `swtele situation --section sites` | `swtele.situation`，`section=sites` |
| 是否有连续劣化 | `swtele situation --section observations` | `swtele.situation`，`section=observations` |
| 哪些证据可查询，指标是什么单位 | `swtele telemetry catalog` | `swtele.telemetry.catalog` |
| 哪些设备缺少邻居观测 | `swtele telemetry coverage --dimension neighbors` | `swtele.telemetry.coverage` |
| 核心端口的 CRC 增量如何分布 | `swtele telemetry summary --role core --metric crc --compare "$OLD" --batch "$NEW"` | `swtele.telemetry.summary` |

展开目录把操作名的点替换成下划线。CLI 加 `--json` 读取同一份结构化结果。已有客户端可直接调用 `netops_operation_read`，无需额外模型服务或 API 密钥。

~~~json
{"operation":"swtele.situation","arguments":{"limit":10}}
~~~

1. 检查 `result.source`、`batch`、`compare`、`comparable` 和 `gaps`。`runtime` 表示从常规运行态回执中选取。`explicit` 表示手工指定两批。缺少可验证回执时显示 `unverified` 和可用台账的覆盖，不能把它当作全网巡检。空台账、批次明细过期或回执与发布不一致时保留缺口。
2. 从 `sites` 取 `site_key` 作为 `site-key` 继续查。站点键由去首尾空白、统一小写的清单站点生成，未标记时为 `unknown`。该键用于分组，不能据此推断地理位置。普通结果只返回规范角色、可识别端口和设备稳定键。站点、设备名、地址、描述、命令正文和静默原因均不作为显示文本。
3. 优先处理 `items` 中的紧急发现。`new` 和 `worse` 才表示确认新增和升级。`persistent`、`improved`、`resolved` 和 `incomparable` 分别表示持续、改善、复核恢复及不可比。设备更换、时钟不推进、历史策略不明、未执行规则或证据不全时，不根据问题消失推断恢复。当前优先级来自角色、拓扑和配置覆盖。冻结规则结论来自各自发布。显式历史查询不套用今天的静默。
4. 使用 `items[].next_actions` 查原始测量、依赖、冗余或配置偏差。操作参数沿用固定批次和 `device-key`，无需交换管理地址。非绑定入口保留选定环境，托管入口沿用宿主绑定。台账文件轮转后只读取同一批次留存的 SQLite 明细。请求的明细也过期时停止下钻。
5. `devices_with_findings` 按当前可见问题涉及的设备去重。`impact` 只估算问题端口直连的潜在下游。拓扑或 MAC 证据缺失时先读 `impact.gaps`。跨问题的下游设备可能重合，不能直接相加。MAC 数不等于中断人数，单端发现也不能确认业务根因。

### 选批和判读

- 主结论使用最近两轮同范围常规运行态巡检，核对计划范围、实际成员与维度、采集 ID、台账及观测时钟。中途失败可以保留上两轮可比的结论，并列出缺口。手工复核使用 `swtele situation --compare "$OLD" --batch "$NEW"`，两个参数必须同时出现。
- 常规巡检之后最多单列最近五次发布到 `recent`，包括局部补采。只统计比基线发布时间更新且时效合格的观测，详情缺失或超出上限会给出提示。用返回的批次继续查 `telemetry coverage`。这组数据不替换主结论，也不会把补采以外的设备视作刚刚采集成功。
- `trend_batches` 按新到旧列出最多五轮连续巡检。`trend_status` 为 `explicit_pair`、`insufficient_rounds` 或 `evaluated`。至少三轮连续增长的错包、丢弃、CRC、资源占用或同窗口利用率，以及同一模块持续下降的收光、聚合活动成员持续减少才列入观察。只取截至本轮的连续区间。计数清零、窗口改变、成员状态不明、样本复用和中间缺口都会截断对应趋势。观察没有告警等级，不产生通知。流量增大本身不推定为故障。
- `summary.blind_devices` 以目标设备去重。检查接口、邻居和已有聚合的成员证据。`sites[].blind_spots` 按原因计数，一台设备可缺多项。全量维度核对由 `telemetry coverage` 提供。失败或不支持的目标仍在分母内，局部补采不把继承的其他设备加入分母。
- `section=all` 默认混合排序，`findings` 仅列问题，`observations` 仅列观察。首页最多显示五个站点，可用 `sites` 对全部站点分页。`limit` 默认 20，范围 1 至 100。续页保持原筛选和选批方式，将 `evidence.page.next_offset` 与 `result.cursor` 分别传为 `offset` 和 `cursor`。批次、可见项或证据状态变化时重新获取首页。自动选批的续页不要改成手工指定批次。

### 如何读遥测摘要

目录中的 33 个维度、15 张模型表和 14 个指标描述系统能力。设备是否有对应证据，取决于实际采集与解析。查看某一批的覆盖时用 `batch`，可叠加 `site-key`、`role`、`device-key` 或 `dimension`。`fresh` 按读取时的维度有效期计算。未请求、继承、复用、过期、部分解析、设备不支持与失败分列。查询全部维度时，未请求的可选数据也会造成 `partial`，不自动推断设备故障。

摘要按设备或物理口和聚合口统计。`targets` 是目标设备数，`candidates` 是候选观测数，`observed` 和 `fresh` 分别是有实测值和时效合格的观测数。`total` 是进入排名的行数。未指定 `compare` 时按实测值排序，累计计数不表示近期增量。比较时只纳入可比端点。历史有效值可参与统计，过期或复用时检查 `freshness_gaps`。分位数按全部入选行的最近秩计算，收光从低到高，其余指标从高到低。大计数优先取 `counter_text`、`delta_text` 和 `distribution.exact`。无可用值时省略分布。

## 兼容与回退

- 旧版 v5 快照可直接读，缺少的新字段保持未知。SQLite 写入时增加可选的 `hist_rate_window` 表。只读查询不升级旧库，缺少窗口时无法证实速率可比。
- 回退前停止新写入并保留库与台账的完整副本。旧版本严格解析指标 JSON，可能拒绝新字段。核实对应批次的 `ledger/<batch>/devices/*.json` 完整后，把该批次的 `metrics.json` 和 `metrics-index.json` 一同移到备份目录，旧版可从设备台账派生指标。若只留指标缓存，保留新版读取环境，勿删除唯一副本。
- 四项新操作仅允许环境级 `read`。设备范围授权不能取得全网统计。宿主升级时重新审核权限清单，按[验收记录](../qa/situation.md)验证。回退客户端可继续使用原有的 `patrol`、`duty`、`trend` 和指定 `target` 的原子查询。
