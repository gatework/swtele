# SWTele 运行检查与验收

## 一、先判断证据能回答什么

SWTele 对设备运行状态、批次之间的变化和网络路径给出可核对的判断。一次查询先确定环境、批次、设备身份和维度，再检查来源、时间、覆盖状态。最后才判断风险或展示已核验的事实。

例如，设备返回了可验证的内存使用率，CPU 命令失败。实时查询保留内存值，CPU 留空并附失败原因。CLI 返回 `partial` 和退出码 1。运维人员可以继续查看内存，不应据此宣布整台设备健康。已确认的风险也不能因为下次漏采就自动消失。

审查基线为业务 v2 在研工作树。对照 v0.22.0 和主目录时，已经迁到 NetOps v2 的能力沿用在研实现。根包保留设备模型与计算，厂商包只解码，工作流依赖小接口。文件、SQLite、清单、设备连接由适配器与启动层提供。CLI 和 MCP 共用一套业务判断。

## 二、逐层检查

### 按影响排序的审查记录

| 优先级 | 发现的问题 | 改动和验收依据 |
| --- | --- | --- |
| P0 | 两条实时读取路径对部分成功的处理不同，CPU 采集失败可能一并丢掉可用内存 | `internal/bootstrap/runtime.go`、`internal/workflow/refresh.go` 按维度接纳证据。用 `TestRuntimeReadAcquiresOnlyStaleDimensions` 和 MCP 仓库的 `partial_resources` 同时验收模型和实际 CLI |
| P0 | 采集凭据、设备身份和证据来源的有效范围不同，缓存缺失与损坏可能走同一条回退路径 | `internal/workflow/inputs.go` 区分缺失和存储故障。对照 `TestUnreadableParentIsNotACacheMiss` 和 `TestRefreshRejectsUnverifiedInputs`，身份冲突另用 `TestModelConflictNeverSupportsRows` 验证 |
| P0 | 有效选择器仍可能展开为整网。直接公布所有原生命令会让巡检进入 AI 目录 | `operator.HumanOnly` 限制目录，`checkRefreshScope` 在访问设备前检查实际设备集。`TestRefreshRejectsExpandedFleet` 用两台同站点设备覆盖这一情形 |
| P1 | 以前的风险判断可能受到今天的生命周期策略影响，缺证会让两次结果失去可比性 | `internal/workflow/view.go` 优先使用发布策略。`TestRiskUsesBatchPolicies`、`TestSoftwareDetailPinned` 和 `TestRiskResolvedNeedsObservedDuplex` 验证回放与恢复判断 |
| P1 | 发布多次、重用同一个采样点、设备更换和观测中断容易被混作连续增长 | `metrics/trend.go` 按时间和设备身份区分样本。用 `TestIncompleteCoverageInterruptsTrend`、`TestArchivedCounterGap`、`TestArchiveTimeWindows` 对照文件和历史库 |
| P1 | 已发布批次遇到归档或清理错误时，调用者可能错误地重复执行采集 | `BatchCommittedError` 保留 ID。用 `TestPublicationRecoverySoak` 演练中断、恢复和幂等补录 |
| P2 | 配置检查与实际启动解析不同，帮助输出、分页和诊断缺少一致的机器契约 | 共享 `cli/settings.ResolvedCommand`、Cobra、`log/slog` 和 `term`。验证 `TestMachineDiagnosticsAndSettings`、`TestJSONHelpFormats` 和 `TestListPaginationPreservesResultAndEvidence` |

这里的 P0 涉及错误结论或越界访问，P1 涉及历史一致性和可恢复性，P2 涉及运维体验。优先级用于安排回归与故障处理。

### 配置和运行入口

- Cobra 负责选项、帮助和参数约束。用 `swtele help devices --json` 取得机器可读的说明。CLI 保留人用表格，机器模式只在 stdout 写一个 `gatework.operation.v2` 文档。读取 `operation`、`result_version`、`status` 后再解码 `result`，不要解析 stderr。
- `settings show`、`settings validate` 和实际命令共用环境解析与运行时覆盖逻辑。绑定服务环境遇到其他环境的配置时整份忽略。显式选择的环境不存在应报错。源文件校验可使用 `--syntax-only`，不解析外部环境。检查路径不会创建台账，也不输出凭据。
- 日志沿用 NetOps 的 `log/slog` 和请求 ID。进程级日志由 `GATEWORK_LOG_LEVEL` 控制。错误保留原始原因供 Go 的 `errors.Is`、`errors.AsType` 使用，对调用方只提供公开问题码。日志中不得包含凭据、命令回显或规则 panic 的内容。
- `watch` 每一轮重读设备凭据和清单。计划及通知渠道在启动时确定。变更通知密钥或计划后重启巡检。多轮 JSON 只保留最近 200 条回执，总轮数、失败轮数和省略数量另计。

### 采集、缓存与发布

| 回执字段 | 能证明什么 | 仅据此无法证明什么 |
| --- | --- | --- |
| `stored` | 当前快照写入结果 | 已写入固定采集批次 |
| `batch_stored` | 环境采集事务已保存该成员 | 记录中的每个维度均可用 |
| `ledger_admitted` | 设备已进入这次台账观测范围 | 每条命令成功或整机健康 |
| `identity` | 对观测身份的核对结果 | 空值或缺证可当作匹配 |
| `coverage` | 某维度完整、部分、失败、不支持或未请求 | 其他维度的状态 |

查询补采先计算需要更新的成员，再检查 50 台上限。已足够新的设备不占补采名额。采集按并发宽度分组，取消后停止调度。实时读保留有效维度和失败尝试。快照不存在可以按模式处理，读取异常应单独报告。显式身份冲突不用于建立模型、风险和路径。

设备或任何命令出现 `drifted` 时，同一台设备该轮的全部维度均不能证明当前状态。普通命令超时仍按维度处理，其他通过核验的读数可用。

台账批次 `batch`、环境采集 `collection_id` 和设备证据键 `device_key` 分开记录。已发布后发生归档或输出错误时，先用批次 ID 核对已提交内容。重试查询和重新采集有不同效果。

### 模型、判断和历史

| 模块 | 关键要求 | 回归入口 |
| --- | --- | --- |
| 根模型、六个厂商解码器 | 统一接口序列化、CPU 时间窗、速率窗口与 ARP 校验。0 是有效数值。CPU 优先级为五分钟、当前值、一分钟 | `go test . ./vendors/... ./query` |
| 台账、采集和存储 | 快照、已保存回执和本轮准入分别判断。中断后可以从原始证据重放 | `go test ./ledger ./adapter/store ./internal/workflow ./internal/bootstrap` |
| 风险、容量和生命周期 | 发布时保存生效的评估及生命周期策略。指定规则缺证或执行失败时显示原因。比较需要对象存在、身份相同且测量可比 | `go test ./check ./capacity ./internal/cli` |
| 定位、物理拓扑和路径 | 同名保留候选，跨设备证据检查采样时间和范围。聚合成员未选中不能证明转发，缺表保留待核实状态 | `go test ./topology ./overlay ./locate ./path` |
| 指标与 SQLite | 按设备代际和真实观测时间去重，计数器保留整数精度，失败及部分维度中断连续判断。日桶有缺口时保留事实统计并抑制不可靠的增长率 | `go test ./metrics ./adapter/sqlite` |
| CLI 和 MCP | 读取、选择与补采分别授权。分页先排序，沿用同一批次和过滤条件。固定模型行必须有对应的命令回执 | `go test ./internal/cli ./operator` |

`ledger diff` 返回变化和不可比较项。归档后使用 `ledger changes` 查询确认的变化，`ledger changes --gaps` 核对缺证的一侧、维度、对象及原因。二者分开计数，随历史保留策略清理。趋势的 `after_gap` 表示跨过失败、部分观测、缺少的指标字段或缺失的端口，`previous_sample_required` 提示尚无足够的不同采样点。

### 端口趋势与历史回收

按设备代际、维度观测时钟和规范化端口对齐。一次完整计数器采集也可能缺少某个端口的 CRC。对于 `1、缺失、3、4`，第三次采集恢复基准，第四次确认增长 1。缺口不会传递给同设备的其他完整端口，也不会把缺值当成零。未请求的维度、同一观测的重放都不推进时钟。

批次窗口先校验该批次的采集回执，再按采集范围限制设备和维度。回执摘要不一致时整次查询失败。只刷新接口的批次即使保留旧 CRC，也不会产生计数点。计数采集明确失败或部分成功时中断连续判断。回执允许复用的实测值沿用原观测时间。同一套规则用于待回填查询和新增归档。

`Store.Metrics` 和 `Store.MetricsFor` 保留原始指标快照。`Store.MetricsWindow` 和 `Store.SelectedMetricsWindow` 供趋势使用，只纳入本轮观测设备。读数能否用于计算取决于返回的覆盖状态。索引缺失时仍读取完整文件，校验外层结构、全体设备身份及采样时间字段。只选部分设备时，未选端口集合仅检查对象类型与 JSON 语法。全量读取和所选设备的端口继续校验字段。

使用批次窗口和设备筛选时，按各批次记录的站点、角色和别名判断是否选中。去重后被筛掉的实测点会把序列分成两段。缺少读数时仍按缺口处理，不能跨过该批次计算增量。

日内存在缺口时，UTC 日汇总返回 `interrupted=true`，保留实际点数、最小值、最大值、最新值和适用的样本均值，隐藏增长量、有效区间、速率与清零次数。跨日缺口只阻止从旧基准计算增量，次日已有的连续区间仍有效。原始点到期后不拆分封存日桶。回收时为有日桶的每个指标和设备代际至多保留一条过期完整观测时钟和一条失败时钟，防止迟到样本接回已中断的区间。

历史库 7 和 8 的旧数据支持直接只读查询。首次初始化可写历史索引时增建私表 `hist_metric_clock`，只记录新观测，不回填缺失的旧时钟。旧版已丢失的缺口无法从日桶推断。需要重新计算时，先备份，按[历史迁移说明](adr/0003-publication-identity.md)在隔离副本重放仍有完整证据的批次，核验逐点、日汇总和保留边界后再切换。

### 建议的离线验收顺序

以下示例假定已准备隔离的 lab 环境。请用实际返回的标识替换 BATCH、COLLECTION 和 KEY。

```sh
swtele settings validate --environment lab --json
swtele settings show --environment lab --json
swtele ledger list --environment lab --json
swtele cache status --collection --environment lab --batch BATCH --json
swtele devices --environment lab --batch BATCH --limit 20 --offset 0 --json
swtele ledger changes --environment lab --batch BATCH --gaps --json
netops evidence swtele.members --environment lab --collection-id COLLECTION --json
netops evidence swtele.model --environment lab --collection-id COLLECTION --device-key KEY --table resources --json
```

使用合成的 NX-OS 回显验证部分成功时，`devices --live --json` 的一行包含以下字段。该节选省略了设备标识与其他数值，完整响应还需检查 `evidence.devices[].receipt.dimensions` 中 CPU 与内存的覆盖状态。

```json
{"cpu_percent": null, "memory_percent": 40, "score": null, "findings": 0}
```

普通查询读取已发布台账。模型读取指定采集批次。授权补采使用 `swtele.refresh`，必须提供非空 `select`，不得选择多设备环境的全部成员。设备范围依据实际清单展开结果判断。操作返回失败且无新 ID 时，不以其他人的最新发布替代。

## 三、验收结果与切换条件

### 本轮验证

本次在 macOS、Go 1.27.5 的配套源码工作区执行。四个仓库的 Go 测试通过。SWTele 的 35 个包通过 21 条架构约束，其中有测试的 29 个包通过竞态检测，发布恢复演练使用 12 个批次。NetOps 的命令、设置、生命周期、操作与回放包，NetOps CLI 的套件包及 MCP 的服务端包也单独通过竞态检测。

HTTP 和本机回环 SSH 验证覆盖 77 个 MCP 工具的目录、5 个提示词以及 66 个对应的原生 CLI 操作。完整探针、缺 CPU、缺内存三组数据分别核对。补采生成新 ID，固定模型回放没有向设备发出新命令。验证使用合成数据，未连接生产设备，未运行外部 AI 客户端。共享回执的可选字段 `last_attempt` 也影响了其他模块的输出声明，复核时逐项比对路由、输入、权限和资源范围。

从配套工作区根目录复测时，先隔离 HOME 与配置、凭据、数据目录，保留本机 Go 模块及构建缓存。工作区必须包含四个仓库及相邻的设备模块。以下命令可使用已有的测试夹具。

```sh
SWTELE_SOAK_BATCHES=12 go test -mod=readonly -race -shuffle=on -count=1 -timeout=35m ./swtele/...
go test -mod=readonly -timeout=30m ./netops/... ./netops-cli/... ./net-mcp/...
go test -mod=readonly -race -timeout=30m ./netops/cli ./netops/cli/settings ./netops/lifecycle ./netops/operator ./netops/operator/replay ./netops-cli/suite ./net-mcp/internal/server
lab=$(mktemp -d)
go build -mod=readonly -o "$lab/" ./swtele/cmd/swtele ./net-mcp/cmd/net-mcp
python3 net-mcp/scripts/verify-swtele.py --swtele "$lab/swtele" --net-mcp "$lab/net-mcp" --lab "$lab/check" --skip-codex
```

工作区内的替换关系仅用于联调。使用正式标签构建时，按依赖顺序在各仓库根目录分别核验。SWTele v0.23.0 配套 NetOps v2.3.0、net-connector v0.30.0、Fabric v0.28.0 和 Wireless v0.22.0。使用下列命令确认实际依赖和构建结果。

```sh
export GOWORK=off GOFLAGS=-mod=readonly
go mod verify
go mod tidy -diff
go list -m -f '{{.Path}} {{.Version}} {{if .Replace}}=> {{.Replace.Path}}{{end}}' all | grep '^github.com/gatework/'
go test -race -shuffle=on -count=1 -timeout=35m ./...
go build -trimpath ./cmd/swtele
```

在干净的发布检出中运行。若出现本地替换、候选版本或模块校验失败，停止发布，核对标签和校验和。现场设备验收应由运维人员使用已授权的设备另行执行。

### 切换检查

1. 按[迁移说明](migration-v2.md)保留旧数据，建立新的 v2 数据根。核验发布环境、设备数量、批次来源和关键指标的采样时间。新旧数据不能混写。
2. 在配套 Go 工作区跑各层回归、并发检测、发布中断恢复和 MCP 契约测试。确认读请求零采集，越界选择在连接前拒绝，故障样本保留可信维度。按[模型表契约](mcp-readiness.md)验证分页和脱敏。
3. 发布前在每个模块关闭工作区，按锁定依赖执行独立构建与校验。依赖缺失、历史来源无法核验、契约漂移未审阅或现场设备未通过验收时，暂停生产切换。回退使用只读保留的原环境与配套版本。

重放旧数据时，仍在明细中的原采样和已封存各段的首末时刻可确认重复，均不补记维度时钟。仅剩日汇总时无法还原区间内每个时刻，缺少确证时保守中断区间计算。需要精确追溯时，在独立副本用完整原始批次重建。
