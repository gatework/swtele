# SWTele 的 MCP 能力与验收

需要核实某台设备在一次采集中实际报告的接口状态时，先查批次和成员，再读取 `swtele.model`。需要根据多台设备推断终端位置或路径时，使用 `locate`、`path` 或 `path.access`。台账查询使用 `batch`，设备证据使用 `collection_id`，两者分别由台账和采集存储生成。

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

各项读取每页默认 50，范围 1 到 100。成员和模型可用 `offset` 从零开始分页。保持批次、设备、表名不变，把 `next_offset` 传入下一页。模型的 `total` 为筛选后有效行总数。补采会访问设备并写入新批次，只允许按明确选择器调用。执行前按实际清单成员检查范围，最多 50 台。多台设备的清单不能一次全选。整网采集、后台巡检、建账和回填使用运维 CLI。MCP 的展开目录、紧凑目录和托管 HTTP 都不提供这些操作或查询的实时采集变体。`swtele.collect.preview` 只读预览。

| `table` | 公开信息 | 解释 |
| --- | --- | --- |
| `interfaces`（默认） | 接口名、类型、管理与运行状态、协议、速率和 MTU | `speed_bps` 单位为 bit/s。缺失字段表示未观测到 |
| `aggregates` | 聚合接口、协议、成员数、选中数 | 选中数为零与字段缺失含义不同 |
| `mac` | MAC、VLAN、学习类型、本地端口或远端 VTEP | 远端记录不当作本地终端接入证据 |
| `arp` | IP、MAC、VLAN、接口、未解析标志 | `incomplete=true` 的记录不能证明绑定成功 |
| `system` | 平台、版本、运行秒数及内存容量 | 版本与运行时间分别检查覆盖 |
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
- 六个平台均有合成 MAC 表用例，其他三张表以 NX-OS 为主。厂商能力和实际采集计划可能不同，见[解析覆盖](vendor-coverage.md)。本轮验收未连接设备，未读取私有样本。

## 操作与权限全表

SWTele 的两个注册入口各有 126 项声明。Net MCP v2 展开目录最多提供 125 项，其中有 70 项对应原生 CLI 操作。`cache.import` 只允许从本地 CLI 执行。MCP 可通过 `cache.import.preview` 核对导入范围和快照 ID。下表省略每个操作的 `swtele.` 前缀。实际可调用范围由服务目录和授权决定，`operator_cli` 项只给出人工操作路径。

设备、资产、容量、定位、发现、路由、健康、报表和拓扑等查询可按已有声明选择在线读取或采集。带 `.live` 或 `.collect` 后缀的操作都需采集权限。清单和拓扑维护、台账清理、设置导入由人工完成。巡检可能发布事件，导出会写入工件。

### 48 项 · 权限 `read` · 效果 `read` · 范围 `environment`

- `assets.hardware`、`assets.history`、`assets.optics`、`assets.software`、`cache.status`、`capacity`、`collect.preview`
- `collections`、`device`、`devices`、`discover`、`endpoints`、`errors`、`flap`
- `health`、`history`、`inventory.list`、`ledger.arp`、`ledger.changes`、`ledger.diff`、`ledger.evpn`
- `ledger.fdb`、`ledger.list`、`ledger.prune.preview`、`locate`、`members`、`model`、`network.scope.list`
- `network.scope.show`、`network.subnet.list`、`network.subnet.show`、`optics`、`path`、`path.access`、`port`
- `report`、`risk`、`risk.history`、`route`、`snapshot.list`、`topology`、`topology.link.list`
- `topology.link.show`、`topology.map`、`topology.node.list`、`topology.node.show`、`topology.peers`、`trend`

### 6 项 · 权限 `sensitive_read` · 效果 `read` · 范围 `environment`

- `cache.import.preview`、`inventory.show`、`settings.import.preview`、`settings.show`、`settings.validate`、`snapshot.show`

### 49 项 · 权限 `collect` · 效果 `collect` · 范围 `environment`

- `assets.hardware.collect`、`assets.hardware.live`、`assets.optics.collect`、`assets.optics.live`、`assets.software.collect`、`assets.software.live`、`cache.import`
- `capacity.collect`、`capacity.live`、`collect`、`device.collect`、`device.live`、`devices.collect`、`devices.live`
- `discover.collect`、`discover.live`、`endpoints.collect`、`endpoints.live`、`errors.collect`、`errors.live`、`flap.collect`
- `flap.live`、`health.collect`、`health.live`、`ledger.backfill`、`ledger.build`、`locate.collect`、`locate.live`
- `optics.collect`、`optics.live`、`path.access.collect`、`path.access.live`、`path.collect`、`path.live`、`port.collect`
- `port.live`、`refresh`、`report.collect`、`report.live`、`risk.collect`、`risk.live`、`route.collect`
- `route.live`、`topology.collect`、`topology.live`、`topology.map.collect`、`topology.map.live`、`topology.peers.collect`、`topology.peers.live`

### 1 项 · 权限 `watch+collect` · 效果 `watch` · 范围 `environment`

- `watch`

### 3 项 · 权限 `plan+save` · 效果 `plan` · 范围 `environment`

- `discover.export`、`report.export`、`topology.export`

### 19 项 · 权限 `operator_cli` · 效果 `operator_cli` · 范围 `environment`

- `inventory.add`、`inventory.remove`、`inventory.restore`、`inventory.sync`、`inventory.update`、`ledger.prune`、`network.scope.add`
- `network.scope.remove`、`network.scope.update`、`network.subnet.add`、`network.subnet.remove`、`network.subnet.update`、`settings.import`、`topology.link.add`
- `topology.link.remove`、`topology.link.update`、`topology.node.add`、`topology.node.remove`、`topology.node.update`

## 离线验收

在启用配套 `netops` 的 Go 工作区中进入本仓。首条命令使用合成证据和临时目录复现上述调用，并检查两个目录的操作与权限。后续命令运行全仓回归、竞态检测和静态检查。

~~~sh
go test ./operator -run 'Test(Model|ReviewedCatalog)' -count=1
go test ./...
go test -race ./...
golangci-lint run ./...
~~~
