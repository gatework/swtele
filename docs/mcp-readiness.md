# SWTele 的 MCP 能力与验收

需要核实某台设备在一次采集中实际报告的接口状态时，先查批次和成员，再读取 `swtele.model`。需要根据多台设备推断终端位置或路径时，使用 `locate`、`path` 或 `path.access`。台账查询使用 `batch`，设备证据使用 `collection_id`，两者分别由台账和采集存储生成。

## 全网态势与遥测

使用 `swtele.situation` 自动选择两轮常规运行态巡检，把恶化、潜在影响、观察、局部新证据与覆盖缺口分开。`swtele.telemetry.catalog` 可查指标和维度定义，`swtele.telemetry.coverage` 核实某批的实际覆盖，`swtele.telemetry.summary` 提供单项指标分布、分位数和固定批次下钻。四项均需要环境级只读权限。参见[判读、分页、授权与回退](situation.md)。

## 检修影响

使用环境级只读操作 `swtele.impact`，传 `maintenance=true`，可指定 `port`、`vlan`、`compare` 和 `detail`。缺省 `port` 表示整台设备，指定聚合组默认撤掉整组。用户只想知道拔其中一根的影响时，先检查工具参数中是否有 `each-member`。旧版工具缺少该参数时需询问具体物理端口。

```json
{"operation":"swtele.impact","arguments":{"target":"edge01","maintenance":true,"port":"Po1","each-member":true,"vlan":10}}
```

逐根结果在 `result.maintenance.member_scenarios`，总计取最严重的一次。缺证或有未核实成员时保留 `partial`。同名设备由用户在 `result.candidates` 中选择。后续按 `next_actions` 保留原批次和设备键，翻页或下钻到物理成员。两批实测的 `observed_changes` 与检修推演各自判读，不能据此确认业务恢复。见[分页和结果判读](maintenance.md)。

## 从用户报障到复核

`swtele.triage` 和 `swtele.diagnose` 需要环境级只读授权。接入本版模块的宿主可在紧凑目录用 `netops_operation_search` 检索意图，将下面的对象交给 `netops_operation_read`。展开目录的工具名为 `swtele_triage` 和 `swtele_diagnose`，只传 `arguments` 内的对象。托管环境由服务端绑定。上线前需要宿主审核新增操作，见[本地验收与接入清单](../qa/intent.md)。

### 今天先处理什么

```json
{"operation":"swtele.triage","arguments":{"changes":true,"limit":10}}
```

- 先读 `result.batch`、`summary` 和观测缺口，再读 `items`。用 `priority`、`role`、`reasons` 解释处置顺序，用 `evidence` 报告有依据的实测值。把 `pending` 和 `unverified` 作为待核实项。有待复核项或整台未观测时，当前评估的所有分页均标为 `partial`。独立的高优先级故障要分别列出。
- 刚建账且尚无前批时省略 `changes`。要回答“当时为什么没提醒”，改用 `{"decisions":true}` 读实际巡检决策。两种模式互斥。可用 `select`、`priority`、`port`、`rule` 等筛选，`detail` 展开折叠项。当前静默另用 `silenced` 或 `include-silenced`。
- 每个问题的 `action` 是固定批次、管理地址和端口的结构化后续查询。默认 `next_actions` 只针对首页首个待查问题。端口配置告警可同时给出诊断、偏差核对和配置查询。客户端可以直接按操作与参数继续查询，保留用户选择的环境和范围。

### 有人报丢包，昨天的问题恢复了吗

没有指定对象的恢复问题先用 `netops.review` 查看跨模块复核。已明确为交换机故障复核时用 `swtele.review`。已知终端或具体端口的丢包问题可用 `swtele.diagnose` 对照原批次与后续观测。

```json
{"operation":"swtele.diagnose","arguments":{"target":"192.0.2.10","symptom":"loss"}}
```

```json
{"operation":"swtele.diagnose","arguments":{"target":"192.0.2.1","device":true,"port":"GE1/0/1","symptom":"loss","compare":"2026-12-28_20-20-00","batch":"2026-12-29_08-00-00"}}
```

1. IP 和 MAC 默认定位终端，管理地址需设 `device:true`。终端路径增加 `to`，跨范围冲突时用 `site`、`scope`、`vrf` 或 `vlan` 消歧。同一范围内一个 IP 有多个 MAC 时，可按 `next_actions` 调用一次 `swtele.locate`，分别核对学习位置。不得据此选定 IP 所有者。症状支持 `auto`、`offline`、`slow`、`loss`、`intermittent`。
2. 向用户说明观测范围和时间，分开报告 `checks`、`issues`、`hypotheses` 和 `gaps`。优先级相同时，优先展示最能解释当前症状的证据。引用 `impact` 时注明直连设备和本口学习的 MAC，不能据此推算停机人数。
3. 复核时把示例中的 `compare` 换成原故障台账批次，`batch` 换成后来发布的批次，省略后者则使用最新台账。按[复核状态表](duty.md#修复后怎样复核)解读 `review.status` 和逐项变化。即使原问题已确认清除，仍要保留其他维度的 `partial`，不能宣称业务已经恢复。
4. 继续排查使用 `next_actions` 的 `operation` 和 `arguments`，无需解析终端文字。未固定批次且唯一目标通过清单核验时，证据不足可给出单设备、缺失维度的 `swtele.collect.preview` 只读预览。定位冲突、全选、历史回放或对比查询均不自动建议补采。
5. 预览后仅在用户明确授权且具备采集权限时，另行调用 `swtele.refresh`，沿用核对过的 `select` 和 `dimension`。该操作强制使用原生设备采集。核对回执 `collection_id` 和新台账 `ledger_batch`，再用新旧台账复核。两项排障查询都不会触发采集、静默、通知或配置变更。`doctor` 和静默管理只在本地 CLI 提供。

### 单独核实一条证据

这六项操作需要环境级 `read` 权限，只查询已发布台账，不能触发采集。`target` 是唯一的设备 ID、名称或管理地址。也可只提供 `batch` 和 `device-key` 定位设备，这条路径隐藏管理地址，保留受控角色和端口。接续排查时沿用 `batch`。把结果中的 `device_key` 放入参数 `device-key`，设备代际不符时终止。`port` 是精确接口名，支持接口缩写。原问题有额外选择器时，不自动转到不能保留该范围的操作。

| 操作 | 想弄清的问题 | 参数与输出 |
| --- | --- | --- |
| `swtele.intent` | 端口配置了什么，最近两批改了什么 | 必填 `port`。可传早期批次 `compare`，两侧均提供来源、权限允许的字段和观测时间 |
| `swtele.drift` | 当前运行状态是否与配置一致 | 必填 `port`。单批核对管理状态、端口模式、PVID、允许 VLAN 与聚合归属 |
| `swtele.measurement` | 上次至今 CRC 增长了多少 | 必填 `metric`。不传 `compare` 只看单次值，传入较早批次则返回两个端点、间隔和可用的 `delta` 或 `change` |
| `swtele.dependencies` | 上游是谁，用哪两个端口互连 | `direction` 可选 `both`、`upstream`、`downstream`。`from` 和 `to` 分别记录双方邻居观测。方向由设备角色推断，不证明流量经此转发 |
| `swtele.redundancy` | 聚合口还剩几条活动链路，堆叠是否退化 | 可按聚合口、成员口、堆叠口查询。`active` 和 `capacity_bps` 未提供时不可按零处理。`upstream_peers` 只统计已确认且不同的直连上游 |
| `swtele.impact` | 哪些设备可能受影响 | `direct` 是直连下游，`inferred` 为多跳推断。`devices` 和 `ports` 分别去重。`potential_macs` 只表示本地学习到的不同 MAC，不能计算受影响人数 |

```json
{"operation":"swtele.measurement","arguments":{"target":"192.0.2.1","port":"GE1/0/1","metric":"crc","batch":"2026-12-29_08-00-00","compare":"2026-12-28_20-20-00"}}
```

- 设备指标 `cpu`、`mem`、`temp` 禁用 `port`。端口指标 `crc`、`errors`、`output_errors`、`discards`、`in_discards`、`giants`、`runts`、`in_bps`、`out_bps`、`util`、`rx` 必须给出 `port`。`errors` 为入方向错误总数，`discards` 为出方向丢弃。不要将 CRC 和可能包含 CRC 的错误总数相加。
- `current` 和可选的 `previous` 各有自己的维度、覆盖度、来源和观测时间。只在能证明对应关系时给出 `collection_id`，用它和 `device_key` 查 `swtele.model`。缺少该字段时保留台账依据。`swtele.port` 的 `observations` 区分接口和计数器的时钟。
- 上层 `status=partial` 时检查 `result.status` 和 `gaps`。计数回退、明确清零、新样本复用旧值、采样时间未推进、速率窗口不同、对象更换均不能形成有效增量。实测零保留。大整数有 `counter_text` 或 `delta_text` 时优先使用十进制字符串。
- `comparison=endpoints` 限定在两次观测。判断中间有无缺口时看 `swtele.trend` 的逐点 `comparison`，取值为 `baseline`、`comparable`、`gap`、`reset` 或 `incomplete`。日汇总保留原有 `interrupted` 语义。
- `swtele.triage` 中 `items[].measurements` 可与同一批次的单项查询交叉核对。`candidates` 给出最多八个共同上游线索，每组最多八个告警键。限同类、不同设备、相关端口双向邻接及五分钟以内的共同观测窗口，台账时间容差更小时服从该容差。候选不确认根因，也不改变静默和投递。
- `swtele.diagnose` 的 `hypotheses[].code`、`support_ref`、`counter_refs` 区分假设、支持依据和实际观测到的反证。`counterevidence` 提醒尚需排除的可能性。`action_indexes` 从零开始引用本次信封的 `next_actions`。使用返回的操作及参数，不解析中文描述生成命令。
- 三个网络查询默认每页 20 条，`limit` 取 1 至 100。续页固定 `batch`，沿用全部参数并传入 `evidence.page.next_offset`。依赖和影响默认一跳，`depth` 最大三跳。`traversal_limit`、`restricted_topology` 或邻居缺口表示只得到局部结果。

### 核实端口配置与告警

先用 `swtele.triage` 或 `swtele.diagnose` 确定目标，优先复用返回的 `next_actions`。也可直接用精确设备名和接口名查询。

```json
{"operation":"swtele.intent","arguments":{"target":"core01","port":"GE1/0/24","batch":"2026-12-28_20-30-00","compare":"2026-12-28_20-20-00"}}
```

```json
{"operation":"swtele.drift","arguments":{"target":"core01","port":"GE1/0/24","batch":"2026-12-28_20-30-00"}}
```

- 两个操作的 `current` 记录本批 `batch`、设备代际 `device_key`、规范接口名 `port`、来源和观测时间。可用 `batch` 和 `device-key` 继续查询，不必重复 `target`。设备代际发生变化时停止沿用原对象。
- `backup_coverage` 与 `backup_at` 描述原生备份，`coverage` 与 `observed_at` 描述配置语义。保护命令中最早的时间仍保留在回执。只有经过核实且可关联的采集才提供 `collection_id`。文件修改、批次生成、复用或继承均不能证明有新采样。
- 目前 Comware 和 NX-OS 支持配置意图。其他平台可能备份成功但语义为 `unsupported`。配置失败或不完整时使用 `gap` 与 `gaps` 解释缺口。只有 `values` 中的非缺失字段可用。`defaulted` 列出采用平台默认值的字段，`none` 表示确认的空集合或无聚合归属。
- `drift.fields` 分别给出 `matched`、`drifted`、`unknown`、`not_applicable`。同时有确证偏差和缺口时，结果仍报告偏差，外层状态为 `partial`。缺少聚合证据不能证明端口未加入聚合。PVID 仅参加比较。
- `intent.changes` 只比较所选两次配置观测。VLAN 集合以紧凑范围给出 `added` 和 `removed`。只有 `status=compared` 且无变化项，才可说明所比较的字段未见变化。两次样本之间发生过的短时变化可能不可见。
- `diagnose --compare` 的 `review.changes[].config_change` 仅关联同设备、同端口、同字段的同期变化。还需核实业务路径、观测时间和维护窗口。不能据此认定故障根因。
- 查询本身不补采。缺少配置时请有权限的运维人员明确选定设备并使用 `swtele collect --select id=core01 --kind both --max-age 0 --native-only` 取得同批证据，再用返回的新批次复核。仅需备份时用 `--kind running-config`。在线原生采集不会用 `--configs` 替代本轮失败的读取。离线配对使用 `ledger build --snapshot` 和 `--config-snapshot`。

### 配置查询迁移与回退

1. 普通 MCP 查询 `swtele.device`、`device.live`、`device.collect` 的 `result_version` 升为 2。以 `device_key` 标识设备，返回时间、模型覆盖度和接口摘要。原始模型覆盖度不能代表当前批次可比，配置判断应使用 `intent` 和 `drift`。
2. 原先读取 `result[].config` 或依赖描述、地址的客户端，在授权后改用 `swtele.device.detail`，提供 `target` 和可选的固定 `batch`。此操作只读取已发布的结构化模型，不返回备份正文。普通读取权限不能调用。宿主须通过权限注册表分派，不能直接把内部 Go 回调作为外部接口。该操作的效果为 `read`，宿主须复核环境范围的 `sensitive_read`。NetOps 注册表还会在调用前独立检查显式授权，未授权时不调用提供方。
3. MCP `port` 与 `errors` 的摘要省略设备名称、地址、端口描述及对端自由文本。配置变化以规范端口和设备键关联。旧描述及 VLAN 名称的差异仅保留变化类别和 `redacted` 标记。本地 CLI 的结构化设备详情继续可用。
4. 原库无需迁移。以往缺少字段级归档的批次不会重写，空历史列表不代表未变更。两端明细均保留时可用 `ledger diff` 复核，并检查 `ledger changes --kind config_port --gaps`。回退前先限制旧版完整设备及历史查询的可见范围，停用新增操作，再回退模块与宿主依赖，保留批次和历史库。旧版无法解释新类别。

### 分页和失败处理

诊断分页使用固定台账的证据，维护窗口的当前命中情况以 `swtele.triage` 为准。两项操作的 `limit` 默认 20，可选 1 至 100。续页保留其余参数，将 `evidence.page.next_offset` 传入 `offset`，固定首个响应的 `result.batch`。值班查询另传 `result.cursor`。没有下一页时停止。

|信号|客户端如何处理|
|---|---|
|`status=partial`|保留已确认的证据，并指出缺口和下一步|
|`revision_changed`|批次或可见问题变化，从首页重读|
|`decisions_unavailable`|没有该批巡检记录。只能给出台账评估，不能推断当时没有提醒|
|`comparison_unavailable`|相邻批次不足，暂时只看当前问题|
|`batch_unavailable`|检查环境和可用台账批次，保留原来的查询目标|

## 从采集到操作目录

1. `internal/cli/collect.go` 的 `collectOnce` 接收采集事件，临时保存命令输出。`internal/cli/collection_store.go` 的 `publishCollection` 通过设备回执将本轮输出写入环境私库。台账继承的旧数据保留原归属。采集进度、巡检事件、终端日志和完成时间都不能代替本轮回执。
2. `operator/operator.go` 先装配 `routes.go` 声明的业务操作，再追加四个独立的原生操作。后者可通过套件的 `netops evidence` 命令调用，无需创建工件工作区。共享包 `netops/operator/replay` 管理输入校验、环境解析、证据读取、分页及返回信封。
3. `operator/model.go` 只允许选择下列运行态表。已登记的设备平台决定可用解码器，目标维度的回执决定命令集合。所有入选命令还要属于对应平台和维度。解码前剔除失败、时间无效和证据不明确的响应。接口主表和补充表遵守原厂商解码器的优先级。
4. 两个目录入口都包含这四项操作。`Operations()` 允许指定 `environment`。`OperationsForEnvironment` 锁定服务环境，输入不得再带该字段。托管权限由 `operator/managed_access.go` 声明。四项均需环境范围授权，不能用局部设备授权替代。

## 可独立调用的操作

| 操作 | 输入 | 结果与边界 |
| --- | --- | --- |
| `swtele.current` | 可选 `device_key`、`dimension` 数组 | 分开读取最近尝试和最近有效观测，不访问设备 |
| `swtele.collections` | 可选 `limit`、`before` | 读取本环境、本模块的批次和失败计数。续页使用 `next_before` |
| `swtele.members` | 必填 `collection_id` | 列出设备键、平台、来源、失败码和观测数，保留采集失败的设备 |
| `swtele.model` | 必填 `collection_id`、`device_key`，可选 `table` | 固定单台设备和一张表。只返回选定的公开字段，绝不主动补采 |
| `swtele.refresh` | 必填非空 `select` 数组，可选 `exclude` 和 `dimension` 数组 | 需要 `collect` 权限，调用已有采集器并强制 `native-only`，跳过 Fabric 和 Wireless 外部来源。按 `collection_id` 查询成员。台账提交后可用 `ledger_batch` 固定业务查询 |

例如，调用 `swtele.refresh` 并传入 `{"select":["id=edge-a"],"dimension":["cpu","memory"]}`。返回 `collection_id` 后先核实覆盖情况，若没有 `ledger_batch` 则先检查发布结果。采集与台账的保留和修复步骤见[观测生命周期](observation-lifecycle.md)。

以上四项证据读取每页默认 50，范围 1 到 100。成员和模型可用 `offset` 从零开始分页。保持批次、设备、表名不变，把 `next_offset` 传入下一页。模型的 `total` 为筛选后有效行总数。补采会访问设备并写入新批次，只允许按明确选择器调用。执行前按实际清单成员检查范围，最多 50 台。多台设备的清单不能一次全选。整网采集、后台巡检、建账和回填使用运维 CLI。MCP 的展开目录、紧凑目录和托管 HTTP 都不提供这些操作或查询的实时采集变体。`swtele.collect.preview` 只读预览。

| `table` | 公开信息 | 解释 |
| --- | --- | --- |
| `interfaces`（默认） | 接口名、类型、管理与运行状态、协议、速率和 MTU | `speed_bps` 单位为 bit/s。缺失字段表示未观测到 |
| `counters` | CRC、收发错误、丢弃、包数、giants、runts | 只输出有计数观测的端口，零和缺失分开。已知时保留清零信息 |
| `rates` | 收发 bit/s 和包速率 | `window_seconds` 表示速率统计窗口，不能当作两批观测的间隔 |
| `aggregates` | 聚合接口、协议、成员数、选中数 | 选中数为零与字段缺失含义不同 |
| `mac` | MAC、VLAN、学习类型、本地端口或远端 VTEP | 远端记录不当作本地终端接入证据 |
| `arp` | IP、MAC、VLAN、接口、未解析标志 | `incomplete=true` 的记录不能证明绑定成功 |
| `system` | 平台、版本、运行秒数及内存容量 | 版本与运行时间分别检查覆盖 |
| `clock` | 设备报告的时钟 | 仅保留规范时间字段 |
| `ntp` | 同步状态、层级、偏移和对端统计 | 不返回对端地址，不能只凭选中对端判定同步 |
| `environment` | 温度、门限、风扇与电源状态 | 部件只给类型和序号，缺失状态不能认定正常 |
| `resources` | CPU 和内存利用率 | 有效维度保留，失败维度单独说明 |
| `optics` | 模块在位、DOM、温度和通道功率 | 不支持 DOM 时保留明确状态 |
| `neighbors` | 邻接端口及对端证据 | 同名设备不能确认唯一邻接 |
| `routes` | 目的前缀、协议、出口和下一跳 | 使用范围标识区分路由域 |
| `routing_peers` | 协议、邻居和会话状态 | 用 `scope_id`、`process_id` 区分上下文 |

`observations` 中的 `identity` 是命令回执所记录的身份状态。明确冲突的证据不进入模型。未提供身份佐证时不能向用户声称已验证身份。

## 模型表回归

在模块目录执行 `go test ./operator -run TestModelTables`。下列子测试通过开放与绑定的注册表分别调用 `swtele.model`，核对首行、批次、设备键、观测 ID、总数和末页后的空页。

| 表 | 子测试 | 关键断言 |
| --- | --- | --- |
| `interfaces` | `TestModelTables/interfaces` | 25 Gb/s 按每秒比特数输出，隐藏描述 |
| `counters` | `TestModelTables/counters` | 零 CRC 保留，同条回显中的速率不会混入 |
| `rates` | `TestModelTables/rates` | 31,895,880 bit/s 和 300 秒窗口，未观测字段留空 |
| `aggregates` | `TestModelTables/aggregates` | 只计入已选中成员 |
| `mac` | `TestModelTables/mac` | 保留学习到的 VLAN 171 |
| `arp` | `TestModelTables/arp` | 明确保留 `incomplete=false` |

端口聚合按物理接口身份去重，缩写与全称冲突时覆盖不完整。固定批次路径的同名命令只使用末次回显的位置和时间。末次失败后，旧成功不会进入路径证据。解码期间取消会中止回放。显式路由采集在同一会话中单独请求可选 OSPF、BGP 证据，保留必需路由表的独立状态。

## 可复现的调用

以下是紧凑目录中传给 `netops_operation_read` 的三个独立参数对象。展开目录中也可按服务实际暴露的工具名调用，例如将第三个对象的 `arguments` 交给 `swtele_model`。数据来自 `operator/model_test.go` 中的临时环境 `lab`，在其他环境请用前两次响应中的标识替换示例值。

```json
{"operation":"swtele.collections","arguments":{"limit":1}}
```

```json
{"operation":"swtele.members","arguments":{"collection_id":"swtele-audit-run","limit":1}}
```

```json
{"operation":"swtele.model","arguments":{"collection_id":"swtele-audit-run","device_key":"9d41c07a7307860d5e75e1bbd7257e6ed705ef47eca84629734292162b6caaf9","offset":1,"limit":1}}
```

`TestModelPinnedRegistryCall` 实际写入合成回执并通过 Go 注册表调用上述操作。第三次返回 `status=ok`、`total=2`。第二个接口管理状态为启用，运行状态为关闭。

```json
{"interface":"Ethernet1/2","kind":"physical","admin":"up","oper":"down"}
```

## 覆盖缺口与判读

- `result.observations` 逐条标记来源和实际观测时刻。单命令维度的来源与时间必须和对应命令回执一致。
- `evidence` 包含批次和实际入选响应的观测 ID。即使只读取一张表，观测 ID 也按原始采集序号生成。分页不会改变证据指向。
- `partial` 时读取 `issues`。例如 `table_unavailable` 表示缺少可信维度，`table_partial` 表示采集或解码不完整，`invalid_table_row` 表示已过滤不安全或不合法的数据行。缺证时不能推断端口不存在或链路正常。不存在的批次和成员不会回退到最新台账。
- 固定模型目前不含配置、自由文本、日志、厂商原文、VRF 名称或凭据。不同 VRF 内可能存在重复地址。涉及作用域时要在台账定位查询中显式指定 VRF。未知厂商不会依据零散命令猜测，未识别的端口拼写也会标记缺口。
- 六个平台均有合成 MAC 表用例，新增两张表以 NX-OS 为主。厂商能力和实际采集计划可能不同，见[解析覆盖](vendor-coverage.md)。本轮验收未连接设备，未读取私有样本。

## 操作与权限全表

SWTele 的开放与环境绑定注册入口各有 142 项声明。下表省略 `swtele.` 前缀。宿主还会按目录和权限过滤，实际可用操作以本次会话返回的目录为准。`operator_cli` 仅给出人工操作路径。

MCP 可用 `cache.import.preview` 核对本地导入范围和快照 ID。导入、整网采集、后台巡检、建账和回填在本地 CLI 执行。操作声明中带 `.live` 或 `.collect` 后缀的查询需要采集权限，当前 MCP 服务不提供这些变体。核准范围内的补采通过 `refresh`，权限作用域为 `observation`。导出会写入工件。

### 63 项 · 权限 `read` · 效果 `read` · 范围 `environment`

- `assets.hardware`、`assets.history`、`assets.optics`、`assets.software`、`cache.status`、`capacity`、`collect.preview`
- `collections`、`current`、`dependencies`、`device`、`devices`、`diagnose`、`discover`、`drift`
- `endpoints`、`errors`、`flap`、`health`、`history`、`impact`、`intent`、`inventory.list`
- `ledger.arp`、`ledger.changes`、`ledger.diff`、`ledger.evpn`、`ledger.fdb`、`ledger.list`、`ledger.prune.preview`
- `locate`、`measurement`、`members`、`model`、`network.scope.list`、`network.scope.show`、`network.subnet.list`
- `network.subnet.show`、`optics`、`path`、`path.access`、`patrol`、`port`、`redundancy`、`report`
- `review`、`risk`、`risk.history`、`route`、`snapshot.list`、`topology`、`topology.link.list`、`topology.link.show`
- `situation`、`telemetry.catalog`、`telemetry.coverage`、`telemetry.summary`
- `topology.map`、`topology.node.list`、`topology.node.show`、`topology.peers`、`trend`、`triage`

### 7 项 · 权限 `sensitive_read` · 效果 `read` · 范围 `environment`

- `cache.import.preview`、`device.detail`、`inventory.show`、`settings.import.preview`、`settings.show`、`settings.validate`、`snapshot.show`

### 1 项 · 权限 `collect` · 效果 `collect` · 范围 `observation`

- `refresh`

### 48 项 · 权限 `collect` · 效果 `collect` · 范围 `environment`

- `assets.hardware.collect`、`assets.hardware.live`、`assets.optics.collect`、`assets.optics.live`、`assets.software.collect`、`assets.software.live`、`cache.import`
- `capacity.collect`、`capacity.live`、`collect`、`device.collect`、`device.live`、`devices.collect`、`devices.live`
- `discover.collect`、`discover.live`、`endpoints.collect`、`endpoints.live`、`errors.collect`、`errors.live`、`flap.collect`
- `flap.live`、`health.collect`、`health.live`、`ledger.backfill`、`ledger.build`、`locate.collect`、`locate.live`
- `optics.collect`、`optics.live`、`path.access.collect`、`path.access.live`、`path.collect`、`path.live`、`port.collect`
- `port.live`、`report.collect`、`report.live`、`risk.collect`、`risk.live`、`route.collect`、`route.live`
- `topology.collect`、`topology.live`、`topology.map.collect`、`topology.map.live`、`topology.peers.collect`、`topology.peers.live`

### 1 项 · 权限 `watch+collect` · 效果 `watch` · 范围 `environment`

- `watch`

### 3 项 · 权限 `plan+save` · 效果 `plan` · 范围 `environment`

- `discover.export`、`report.export`、`topology.export`

### 19 项 · 权限 `operator_cli` · 效果 `operator_cli` · 范围 `environment`

- `inventory.add`、`inventory.remove`、`inventory.restore`、`inventory.sync`、`inventory.update`、`ledger.prune`、`network.scope.add`
- `network.scope.remove`、`network.scope.update`、`network.subnet.add`、`network.subnet.remove`、`network.subnet.update`、`settings.import`、`topology.link.add`
- `topology.link.remove`、`topology.link.update`、`topology.node.add`、`topology.node.remove`、`topology.node.update`

## 离线验收

开发版先按[本地联调说明](../qa/situation.md)验证两仓。发布门禁使用发行依赖。第一条命令检查合成证据、固定批次、后续动作和两种注册方式的权限。第二条命令运行仓库门禁。宿主联调步骤见[原子查询验收](../qa/atomic.md)。

~~~sh
GOWORK=off go test ./operator -run 'Test(Model|ReviewedCatalog|Inspection|Diagnosis|Atomic|Telemetry)' -count=1
GOWORK=off make check
~~~
