# 端口配置排障验收

## 一、从值班告警出发

本轮基于 [AI 只读查询与故障复核](atomic.md) 继续改造 swtele。开发期间本地 main 更新到 `2097752`（v0.30.0）。已在独立工作树保留该版本的 `patrol` 和依赖升级，合入端口排障改动。主场景是一台核心交换机同时调整管理状态和 VLAN。值班人员要能分别回答端口配置、运行状态、两批之间的变化，以及哪项变化与当前告警有关。所有查询只读已发布的批次。

`TestPortConfigDiagnosis` 使用两批合成数据。配置管理状态从 `up` 变为 `down`，运行态仍为 `up`。PVID 和允许 VLAN 同时由 10 改到 20，运行态与新 VLAN 配置一致。验收要求只出现 `config.admin_state` 一项，诊断只关联管理状态的变化，保留因果待核实提示。值班和诊断返回的动作固定设备代际、端口、批次。查询结束后仍只有原来的两批。

在已有测试台账上把 `BATCH` 和 `BEFORE` 分别设为本次和上次批次，按实际设备和端口执行。CLI 验证应使用隔离的临时 HOME。

```sh
swtele intent core --port GE1/0/1 --batch "$BATCH" --compare "$BEFORE"
swtele drift core --port GE1/0/1 --batch "$BATCH"
swtele diag core --device --port GE1/0/1 --batch "$BATCH" --compare "$BEFORE"
swtele ledger diff "$BEFORE" "$BATCH" --kind config_port
swtele ledger changes --batch "$BATCH" --kind config_port --gaps
```

## 二、逐段复核

| 环节 | 必须保留的区别 | 回归入口 |
| --- | --- | --- |
| 采集与重开 | 分开报告备份成功和语义解析成功。失败不能用旧文件补成新数据。只刷新 CPU 不更新配置时钟 | [原生采集](../internal/bootstrap/native_round_test.go)、[批次覆盖](../ledger/config_test.go) |
| 解析与归一 | Comware、NX-OS 区分明确值、默认值、非法值、已知空集合和端口别名冲突。问题只带代码和位置 | [厂商反例](../vendors/config_evidence_test.go) |
| 配置与实测 | 逐项核对模式、PVID、允许 VLAN、管理状态和聚合归属。时间错位或聚合证据不足时不认定一致。PVID 不新增默认告警 | [领域比较](../port_comparison_test.go)、[查询](../internal/workflow/intent_test.go) |
| 两批变化与归档 | 同地址换机、时间未前进、复用样本均有缺口。可比的 VLAN 变化给出新增与移除范围。明细过期后仍能回读已归档字段 | [比较](../delta/config_port_test.go)、[SQLite](../adapter/sqlite/publication_test.go)、[CLI 回读](../internal/cli/history_archive_test.go) |
| 诊断关联 | 同设备、同端口、同字段才能关联变化。保留独立问题和缺证状态，不根据时间接近认定根因 | [端口排障](../internal/cli/intent_test.go) |
| MCP 输出 | 普通配置读取不返回原文、地址、描述或任意文本。旧台账中的非法端口名不能带出地址。完整设备模型要求 `sensitive_read` | [注册表与权限](../operator/intent_test.go)、[输出反例](../operator/device_read_test.go) |

`swtele.device` 及采集变体采用结果版本 2。客户端切换和回滚步骤见[配置查询迁移与回退](../docs/mcp-readiness.md#配置查询迁移与回退)。历史表无需迁移。旧记录缺少的字段变化不会自动回填。

## 三、验收结果与接入条件

使用临时 HOME、合成台账和假设备连接。本轮端口排障改动新增 38 个 Go 测试函数，不计同期主分支新增的巡检测试。未使用私有语料或实机。

- `GOWORK=off make check` 通过。静态检查 0 项，39 个包满足 25 条架构规则，35 个含测试的包通过随机顺序竞态测试。漏洞检查和模块校验均通过。`make fuzz` 对查询、多厂商解码和 Comware 解码各运行 30 秒，全部通过。
- 使用 [MCP 回放脚本](inspect_mcp.py) 与配套的本地 net-mcp 候选树临时副本（基于 `0ab80f0`，含未提交的巡检改动，依赖 netops-cli v0.25.0、netops v2.13.0 和 swtele v0.30.0）。临时工作区将 swtele 指向本工作树。23 个中文检索词组均命中预期首项。两种传输均用固定批次复核 `patrol` 和 CLI 返回的报告一致。stdio 和回环 HTTP 直接调用了两个新查询，未采配置时均返回 `partial`，普通会话不公开 `swtele_device_detail`。再用两台 NX-OS 的合成备份经 CLI 导入并配对，确认文件修改时间不能替代采集时间。普通设备摘要与配置查询均不含测试描述和管理地址。未接入外部模型。
- 只替换本地 netparse 和 wireless，其余使用发行依赖，bootstrap、workflow、cli、operator、adapter/sqlite、alert、priority、diagnosis 八个包通过。六个相邻仓库一起替换时，`make check-integration` 在 `go vet` 阶段失败。当前本地 netops 为 `v2.11.0`，缺少 `v2.13.0` 的 `patrol` 包。原基线联调另有两处失败，本地 fabric 依赖 netops 尚缺的 `Codec.NewPlan`，本地 net-connector 依赖 expect 尚缺的 `WithPendingLimit`。
- 宿主 `TestPublishedAccessBindings` 检出 19 条 swtele 声明与其审核清单不一致，包含本轮新增的 `intent`、`drift` 和 `device.detail`，也包含前序工作树的变动。发布前要在 net-mcp 逐项审核 `internal/server/reviewed_access.json` 并重跑宿主门禁。其他仓库未改动。

### 授权详情的宿主差异

普通会话在 stdio 和 HTTP 上都无法发现或调用 `swtele.device.detail`。提供 `sensitive_read` 后，两种 Go 注册表和 stdio 能读到测试描述。上述宿主的 HTTP 会话能看到工具，但实际调用仍返回 `permission_denied`。`internal/server/managed.go` 的 `Managed.invoke` 在调用注册表时未传递 `sensitive_read`。修复应由宿主依据调用者和目标范围传递已批准的授权，继续拒绝普通读取。本模块保留显式权限要求。

`HOST_SRC` 和 `HOST_BIN` 为同一候选宿主的源码目录和可执行文件。`MCP_WORK` 为临时工作区的绝对路径，`use` 同时指向宿主源码和本模块。使用临时 HOME，在模块目录执行 `GOWORK=off make build` 后再运行脚本。脚本默认执行严格验收，包括授权后的 HTTP 成功路径。仅在复现上述候选宿主的缺口时加 `--expect-http-detail-denied`，此模式要求返回指定拒绝且没有任何详情。严格验收已复现该项失败。宿主修复后的验收须去掉该参数。

```sh
GOWORK="$MCP_WORK" python3 qa/inspect_mcp.py --source "$HOST_SRC" --host "$HOST_BIN" --cli bin/swtele --expect-http-detail-denied
```

### 宿主发布检查

宿主需复核以下操作，均省略 `swtele.` 前缀。

| 差异 | 操作 |
| --- | --- |
| 本轮新增只读 | `intent`、`drift` |
| 本轮新增敏感读取 | `device.detail` |
| 本轮新增签名差异 | `device`、`device.live`、`device.collect`、`ledger.diff`、`ledger.changes` |
| 前序尚未登记 | `diagnose`、`triage`、`measurement`、`dependencies`、`redundancy`、`impact` |
| 前序已有签名差异 | `model`、`port`、`port.collect`、`port.live`、`trend` |

复跑时应使用上述配套的宿主源码及发行依赖。旧宿主 `8998da7` 搭配 netops-cli v0.23.0 与 netops v2.13.0 时在注册 evidence 参数时失败，无法用于本版回放。宿主侧在其临时副本执行 `GOWORK="$MCP_WORK" go test -count=1 ./cmd/net-mcp -run '^TestPublishedAccessBindings$'`。模块单独复验可执行以下命令。

```sh
export GOPATH="$(go env GOPATH)" GOCACHE="$(go env GOCACHE)" GOMODCACHE="$(go env GOMODCACHE)"
export HOME="$(mktemp -d)" GOWORK=off
make check
make fuzz
GOMAXPROCS=2 go test -p=1 -run '^$' -bench '^Benchmark(PortConfigOverlay|PortIntent|ConfigPortIndex|ComparePorts)$' -benchmem -benchtime=150ms -count=3 . ./delta ./internal/workflow ./vendors
```

基于 v0.30.0 的工作树在本机 Apple M5 上复跑三次，中位数如下。基准使用内存中的合成样例，耗时不含网络、读库或 MCP 序列化，仅供后续回归对照。

| 工作量 | 中位耗时 |
| --- | ---: |
| 解析 128 个 NX-OS 端口的配置 | 210 µs |
| 建立 1,024 个端口索引并逐一用别名查找 | 94 µs |
| 比较两批各 1,024 个端口，1 处变更 | 1.003 ms |
| 单端口样例的两批意图查询 | 3.62 µs |
