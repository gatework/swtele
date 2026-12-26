# 下游适配与离线验证

本次核对使用 `netops-cli`（基于 `427bfa5`）和 `net-mcp`（基于 `3a7eb56`）的本地副本，包含已有的未提交改动。当前主线依赖未发布的上游接口。用 Go 1.27.4 在两个独立的临时工作区核对，各自只启用一个主模块。上游正式发布、swtele 通过单模块门禁后，再依次更新 swtele、netops-cli 和 net-mcp 的模块版本。发布构建应移除临时路径、标签和 overlay。

## 必需的改动

[netops-cli 最小补丁](netops-cli.patch)只改两个调用点。补丁无上下文，应用前先核对原行及 `git apply --unidiff-zero --check` 的结果。

在联调后，相邻工作区的 `suite/path.go` 已并行改为请求结构体。对该版本只应用 `migration/history.go` 部分，下面的脚本会按已有调用方式选择补丁范围。

若仍在使用较早的套件测试，更新 `suite/change_test.go`、`contract_test.go` 和 `query_test.go`，把模拟数据写在 `bootstrap.VersionedDir(home)`。在 `suite/bam_test.go` 中兼顾使用 `bam.host` 和 `target` 的新版调用。当前相邻工作区已包含这些测试调整。

1. `suite/path.go` 使用 `operator.TraceCollection(ctx, operator.TraceCollectionRequest{…})`，明确传递 `DBPath`、`CollectionID`、`Source`、`Destination`、`SrcVRF`、`DstVRF` 和 `Selector`。旧的位置参数会导致 CLI 和引用该包的 MCP 编译失败。
2. `migration/history.go` 检测到 `hist_batch`、`history_schema`、`ledger_history` 中任一表时，都执行 `sqlite.InstallArchiveSchema` 的版本检查。仅查 `hist_batch` 会让只有版本表的残缺库、只有旧历史表的库被误报为已成功发布。

历史投影、保留策略和查询结果类型由 [history](../history/history.go) 提供。安装和视图注册仍使用 `adapter/sqlite.InstallArchiveSchema` 和 `adapter/sqlite.RegisterHistoryViews`。CLI 合并时按源列名复制，当前 CLI 和 MCP 无需为这些类型或新增列单独改写 SQL。MCP 源码无需修改，但必须引用已适配的 CLI。

## SQLite 历史库

swtele 的 [history_schema](../adapter/sqlite/history_archive.sql) 版本为 **6**。批次记录保留 `digest`，`hist_sample` 和 `hist_day` 的主键均包含 `generation`。`v1_swtele_metrics` 暴露该列。按指标、管理地址、端口和时间聚合时还须保留设备代次，避免把地址复用前后的两台设备合成一条趋势。

项目处于 v0 未投产阶段，旧版历史库仅支持重建。遇到 `ledger.ErrRebuildRequired` 时保留原库和可用快照，在新环境中用原始资料重新建账，核对批次及采样后再切换。仅修改版本号无法恢复设备代次和批次摘要。已过期且缺少原始证据的历史无法还原。

## 在临时副本复核

从 swtele 根目录执行。需要 Python 3、rsync、以下同级仓库和已缓存的 Go 依赖。CLI 和 MCP 只在临时副本上应用补丁。完整下游还引用 wireless 启动层，需按其 `development/README.md` 启用开发中的记录器。运行结束后删除临时文件。

```sh
(
  set -eu
  export GOWORK=off
  root=$(pwd -P)
  work=$(mktemp -d)
  work=$(cd "$work" && pwd -P)
  trap 'rm -rf "$work"' EXIT
  mkdir -p "$work/home" "$work/tmp" "$work/bin" "$work/fixtures/v1"
  export GOPATH="$(go env GOPATH)" GOMODCACHE="$(go env GOMODCACHE)" GOCACHE="$(go env GOCACHE)"
  export HOME="$work/home" TMPDIR="$work/tmp" GOMAXPROCS=2 GOPROXY=off GOTOOLCHAIN=local
  export GATEWORK_DATA_HOME="$work/fixtures"
  for module in netops-cli net-mcp; do
    rsync -a --exclude=.git --exclude=bin --exclude=go.work --exclude=go.work.sum \
      "../$module/" "$work/$module/"
    export GOWORK="$work/$module.work"
    go work init "$work/$module"
    for dep in swtele netops net-connector fabric wireless baseline firemon bam-cli bam; do
      go work edit "-replace=github.com/gatework/$dep=$root/../$dep"
    done
  done
  go work edit "-replace=github.com/gatework/netops-cli=$work/netops-cli"
  for file in suite/path.go migration/history.go; do
    case "$file" in
      suite/path.go) grep -q 'swtele.TraceCollectionRequest{' "$work/netops-cli/$file" && continue ;;
      migration/history.go) grep -q "'history_schema','ledger_history'" "$work/netops-cli/$file" && continue ;;
    esac
    git -C "$work/netops-cli" apply --include="$file" --unidiff-zero --check "$root/docs/netops-cli.patch"
    git -C "$work/netops-cli" apply --include="$file" --unidiff-zero "$root/docs/netops-cli.patch"
  done
  python3 - "$root/../wireless" > "$work/netops-next.json" <<'PYTHON'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1]).resolve()
r = json.loads((d / 'development/netops-next.json').read_text())['Replace']
print(json.dumps({'Replace': {str(d / k): str(d / v) for k, v in r.items()}}))
PYTHON
  export GOFLAGS="-mod=readonly -tags=netops_next -overlay=$work/netops-next.json"
  export GOWORK="$work/netops-cli.work"
  go -C "$work/netops-cli" test -count=1 ./suite ./migration
  go -C "$work/netops-cli" build -o "$work/bin/netops" ./cmd/netops
  export GOWORK="$work/net-mcp.work"
  go -C "$work/net-mcp" list -m github.com/gatework/netops github.com/gatework/swtele github.com/gatework/netops-cli
  go -C "$work/net-mcp" test -count=1 ./cmd/net-mcp ./testdata/accesscatalog ./testdata/routecheck ./testdata/routefixture
  go -C "$work/net-mcp" build -o "$work/bin/" github.com/gatework/swtele/cmd/swtele \
    ./cmd/net-mcp ./testdata/accesscatalog ./testdata/routecheck ./testdata/routefixture
  "$work/bin/accesscatalog" > "$work/managed.json"
  "$work/bin/routefixture" routing "$work/fixtures/v1"
  "$work/bin/routefixture" routing-ledger "$work/fixtures/v1"
)
```

## 已核对的范围

`netops-cli` 的 `./suite`、`./migration` 和 `net-mcp` 的 `./cmd/net-mcp` 包测试通过。MCP 运行时有 25 个顶层用例通过，`TestPublishedAccessBindings` 在 ManagedAccess 分支跳过。整包复测使用了同步后的 MCP 命令、服务和授权清单。CLI 和 fabric 的路径接口在联调期间也有同步调整，复现时需使用配套版本。

三个夹具目录没有 Go 单测，已另行运行夹具。新版数据目录会自动加上 `v1`。夹具要写入 `$GATEWORK_DATA_HOME/v1`，否则会被误判为集合不存在。另在临时副本执行了以下验证。

- 用合成 SQLite 数据验证新建、合并到已有环境和重复导入。同一地址、端口、时刻的两个代次在样本、日汇总和公开指标视图中均保留。版本 5、无版本批次表、只有版本表、只有旧历史表的库均返回重建错误且未发布。
- 用 `net-mcp/scripts/verify-swtele.py` 的 `seed` 和 `compare_offline` 对照本地 CLI。标准输入输出与回环 HTTP 都核对了 71 个 CLI 操作、122 个工具声明和 5 个提示词。每种传输实际调用 11 个工具，由 `routecheck` 校验 12 个响应，涵盖固定批次、端点歧义、路径、路由、变更与趋势。未进行设备采集、真实语料验收或远端服务验证。

## 其他 Go 调用方

| 使用位置 | 迁移方式 |
| --- | --- |
| `adapter/sqlite.History.Put` | 传入 `history.Projection{Manifest: m, Ledger: l, Snapshot: s}`，按需附上策略、差异、风险和终端证据。批次 ID、时间与摘要必须一致。 |
| 历史查询和裁剪 | 使用 `history.Batch`、`history.Risk`、`history.Change`、`history.MetricFilter`、`history.DailyMetric` 和 `history.Retention`。文件裁剪的 `PruneArchived` 需要批次到清单摘要的映射，裁剪前调用 `History.VerifyDetail` 核对待删批次的可恢复性，成功后才传入对应的 `sqlite.BatchPoint.Digest`。 |
| 指标与风险 | 将遍历 `metrics.Metrics` 改为遍历 `metrics.Metrics()`。直接运行 `check.Catalog` 中的规则时向 assess 引擎传入 `check.Coverage(d.Coverage)`，以便判断 OSPF 和 BGP 是否至少有一个协议可评估。 |
| 终端轨迹 | `Record(ctx, manifest, seen, keep)` 接收带前驱的清单，每条观测必须有实际采样时间。用 `Records(ctx, batch, ip, mac)` 替代 `Find` 和 `All`，两项筛选均为空时取全部。nil 切片表示该批次需要回放。 |
| 原始输入 | `Store.StageInputs(ctx)` 返回 `*store.InputStage`，无论是否发布都要关闭。直接发布原始输入时，用 `ledger.InputDigest` 对实际解码、按快照精度规范化的每台设备回显计算摘要，写到 `Manifest.Inputs[管理地址]`。提交中断后，若缺少该摘要或回显不匹配，恢复会保留备份并报错。 |
| 错误与重建 | 设备查无结果用 `errors.Is(err, ledger.ErrNoDevice)`，归档冲突用 `sqlite.ErrBatchConflict`。旧格式处理见 [重建步骤](adr/0003-publication-identity.md)。 |
