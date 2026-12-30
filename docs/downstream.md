# 下游适配与离线验证

下游调用方升级时先核对 Go 入口和历史库版本，再分别验证工作区与独立构建。

[原子查询联调与发布缺口](../qa/atomic.md)列出本轮宿主版本、只读权限、目录映射和待审签名。前一轮的[值班与诊断接入](../qa/inspection.md)记录历史基线。

## 业务入口

- `operator.LocateCollection(ctx, LocateCollectionRequest{…})` 接收环境库路径、固定采集 ID、单个目标、可选 VRF 和设备选择器。结果保留 `Members`、`Evidence`、`Issues`。成员的 `FirstObservedAt` 与 `ObservedAt` 限定可用于关联的时间窗。
- 跨模块诊断补采使用 `swtele.collect` 并传入 `native-only: true` 与原有 `select`、`exclude` 范围。避免重复触发 Fabric 和 Wireless。对公开导出、缺证或位置冲突的结果保留 `partial`。

1. `suite/path.go` 使用 `operator.TraceCollection(ctx, operator.TraceCollectionRequest{…})`，明确传递 `DBPath`、`CollectionID`、`Source`、`Destination`、`SrcVRF`、`DstVRF` 和 `Selector`。旧的位置参数会导致 CLI 和引用该包的 MCP 编译失败。
2. `migration/history.go` 检测到 `hist_batch`、`history_schema`、`ledger_history` 中任一表时，都执行 `sqlite.InstallArchiveSchema` 的版本检查。仅查 `hist_batch` 会让只有版本表的残缺库、只有旧历史表的库被误报为已成功发布。

历史投影、保留策略和查询结果类型由 [history](../history/history.go) 提供。安装和视图注册仍使用 `adapter/sqlite.InstallArchiveSchema` 和 `adapter/sqlite.RegisterHistoryViews`。CLI 合并时按源列名复制，当前 CLI 和 MCP 无需为这些类型或新增列单独改写 SQL。MCP 源码无需修改，但必须引用已适配的 CLI。

## SQLite 历史库

swtele 的 [history_schema](../adapter/sqlite/history_archive.sql) 新建版本为 **8**，已有版本 7 继续按原约束读写。端点投影单独使用修订号 9。批次记录保留 `digest`，`hist_sample` 和 `hist_day` 的主键均包含 `generation`。`v1_swtele_metrics` 暴露该列。按指标、管理地址、端口和时间聚合时还须保留设备代次，避免把地址复用前后的两台设备合成一条趋势。

更早的历史库须在隔离环境重建。遇到 `ledger.ErrRebuildRequired` 时保留原库和可用快照，在新环境中用原始资料重新建账，核对批次及采样后再切换。仅修改版本号无法恢复设备代次和批次摘要。已过期且缺少原始证据的历史无法还原。

## 在工作区复核

在已包含各模块的工作区根目录执行以下命令，确认 CLI、MCP 和提供方使用同一组本地源码。正式发布前还需按上游依赖顺序验证独立构建。

```sh
go list -m -f '{{.Path}} {{.Dir}}' github.com/gatework/netparse github.com/gatework/swtele github.com/gatework/netops-cli
go test ./swtele/... ./netops-cli/suite ./netops-cli/migration ./net-mcp/cmd/net-mcp
go build ./swtele/cmd/swtele ./netops-cli/cmd/netops ./net-mcp/cmd/net-mcp
```

## 早期联调记录

以下记录来自 `v0.20.0-alpha.1`，用于说明此前覆盖的场景。当前工作树需重新运行以上检查。

`netops-cli` 的 `./suite`、`./migration` 和 `net-mcp` 的 `./cmd/net-mcp` 包测试通过。MCP 运行时有 25 个顶层用例通过，`TestPublishedAccessBindings` 在 ManagedAccess 分支跳过。整包复测使用了同步后的 MCP 命令、服务和授权清单。CLI 和 fabric 的路径接口在联调期间也有同步调整，复现时需使用配套版本。

三个夹具目录没有 Go 单测，已另行运行夹具。新版数据目录会自动加上 `v1`。夹具要写入 `$GATEWORK_DATA_HOME/v1`，否则会被误判为集合不存在。另在临时副本执行了以下验证。

- 用合成 SQLite 数据验证新建、合并到已有环境和重复导入。同一地址、端口、时刻的两个代次在样本、日汇总和公开指标视图中均保留。版本 5、无版本批次表、只有版本表、只有旧历史表的库均返回重建错误且未发布。
- 用 `net-mcp/scripts/verify-swtele.py` 的 `seed` 和 `compare_offline` 对照本地 CLI。标准输入输出与回环 HTTP 都核对了 71 个 CLI 操作、122 个工具声明和 5 个提示词。每种传输实际调用 11 个工具，由 `routecheck` 校验 12 个响应，涵盖固定批次、端点歧义、路径、路由、变更与趋势。未进行设备采集、真实语料验收或远端服务验证。

## 其他 Go 调用方

| 使用位置 | 迁移方式 |
| --- | --- |
| `adapter/sqlite.History.Put` | 传入 `history.Projection{Manifest: m, Ledger: l, Snapshot: s}`，按需附上策略、差异、风险和终端证据。批次 ID、时间与摘要必须一致。 |
| 历史查询和裁剪 | 使用 `history.Batch`、`history.Risk`、`history.Change`、`history.MetricFilter`、`history.DailyMetric` 和 `history.Retention`。文件裁剪的 `PruneArchived` 需要批次到清单摘要的映射，裁剪前调用 `History.VerifyDetail` 核对待删批次的可恢复性，成功后才传入对应的 `sqlite.BatchPoint.Digest`。 |
| 指标与风险 | 将遍历 `metrics.Metrics` 改为遍历 `metrics.Metrics()`。直接运行 `check.Catalog` 中的规则时对带批次范围的模型向 assess 引擎传入 `check.Coverage(round.Coverage(d))`，其中 `round := manifest.Round()`。直接解码的本次完整响应可用 `check.Coverage(d.Coverage)`，以便判断 OSPF 和 BGP 是否至少有一个协议可评估。 |
| 终端轨迹 | `Record(ctx, manifest, seen, keep)` 接收带前驱的清单，每条观测必须有实际采样时间。用 `Records(ctx, batch, ip, mac)` 替代 `Find` 和 `All`，两项筛选均为空时取全部。nil 切片表示该批次需要回放。 |
| 原始输入 | `Store.StageInputs(ctx)` 返回 `*store.InputStage`，无论是否发布都要关闭。直接发布原始输入时，用 `ledger.InputDigest` 对实际解码、按快照精度规范化的每台设备回显计算摘要，写到 `Manifest.Inputs[管理地址]`。提交中断后，若缺少该摘要或回显不匹配，恢复会保留备份并报错。 |
| 错误与重建 | 设备查无结果用 `errors.Is(err, ledger.ErrNoDevice)`，归档冲突用 `sqlite.ErrBatchConflict`。旧格式处理见 [重建步骤](adr/0003-publication-identity.md)。 |
