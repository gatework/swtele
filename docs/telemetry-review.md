# v0.29.0 后续复审

## 一、优先核对同一证据能否得到同一结论

巡检已经按回执限制可用维度，但指标快照还保留了设备模型中的其他读数。若只检查模型覆盖状态，趋势查询就可能把未请求的计数和部分采集当作完整的本轮观测。先让批次、待归档和已归档查询使用同一判断，再优化读取、构图和排名。保留原始设备与指标文件、SQLite 表结构、端点投影修订号及已有查询入口。

## 二、复现、决议与实现

### P0　防止趋势误报和读取越界

[六批回归](../internal/cli/trend_observation_test.go)使用下列合成 CRC 观测。旧版在文件窗口、待回填、回填后及再次回填后都给出增长 1,680。

| 顺序 | 模型读数 | 本轮证据 | 可确认增量 |
| ---: | ---: | --- | ---: |
| 1 | 10 | 计数完整，建立基准 | — |
| 2 | 999 | 只请求接口，计数时钟不动 | — |
| 3 | 13 | 复用有效计数，使用原采样时间 | 3 |
| 4 | 700 | 计数部分成功，打断连续性 | — |
| 5 | 20 | 重建基准 | — |
| 6 | 24 | 计数完整 | 4 |

把第 4 批换成同一设备的其他命令成功、计数命令全部超时，`cache.SummarizeCommands` 会同时给出来源 `unavailable` 与状态 `failed`。仅过滤无效读数会留下 4 个点，却把 13 到 20 之间的差值也算进去，合计 14。该失败只用于中断对应维度的连续性，不会给旧计数赋予新时间。

两种用例的四条读取路径现在都得到 4 个有效点，合计增长 7。日汇总保留实测最大值 24，标记中断并隐藏全日增长量。重复维度和身份不匹配不能证明采样成功。[覆盖规则](../ledger/observation.go)与[指标投影](../history/metrics.go)共用这一约束。

[文件适配器](../adapter/store/metrics_selection_test.go)验证回执摘要。选择读取遇到过期索引时，旧版可能把校验失败的整批数据连同错误一起返回。现在校验失败返回空快照。无有效索引仍要读取整个文件，保留全体设备身份、时间字段和 JSON 语法验证，只解码所选设备的端口字段。需要验证每一个端口字段时使用全量读取。

### P1　精确换算设备速率

[端口速率](../vendors/internal/clidoc/value_test.go)按十进制整数换算到 bit/s。`1.001G` 得到 1,001,000,000 bit/s，低于 1 bit/s 的非零尾数和超过 uint64 的结果均拒绝。PAN-OS 负值或溢出不再回绕为有效速率，只降低接口维度的覆盖状态。自动协商和缺省占位仍允许无值。

### P2　减少重复计算

- [拓扑构图](../topology/remote_port_test.go)解析以 MAC 表示的远端口时，第一次扫描该设备，第二次按需建立索引。仅物理口和管理口可作为归属。重复或未知 MAC 保留原通告，索引随本次构图结束而释放。
- [趋势排名](../internal/cli/trend_summary_test.go)中的累计增长和变化量每条序列只计算一次。计数器跨清零的累计值仍用任意精度整数比较。表格和机器输出同步排序，保留同分记录的先后顺序。

## 三、效果、复跑与下一轮

在 Apple M5、Darwin arm64、Go 1.27.5 上，以 `v0.29.0` 和本轮代码编译独立测试程序。使用相同合成样例、`GOWORK=off`、`GOMAXPROCS=2`，每轮交换先后顺序，各运行 8 轮，单项基准时长 220 ms。下表是中位数。共享机器存在负载波动，优先看每次操作累计分配的字节数。时间来自单项基准，不代表整条采集流程。

| 操作 | 基线分配 | 改后分配 | 基线耗时 | 改后耗时 |
| --- | ---: | ---: | ---: | ---: |
| 64 台 × 48 端口，无索引读 1 台 | 1,861.9 KiB | 502.0 KiB | 4.65 ms | 2.21 ms |
| 2,048 个 MAC 端口通告，构建拓扑 | 39.53 MiB | 3.78 MiB | 21.27 ms | 5.13 ms |
| 1,024 条 CRC 序列 × 32 个样本，排名并生成表格 | 2,819.9 KiB | 401.6 KiB | 17.13 ms | 2.82 ms |
| 解析 `10Gbps` | 120 B | 0 B | 279 ns | 53 ns |

单个远端口的构图分配仍为 2,232 B。有效索引读取、单口构图和收光排名的耗时差异没有达到统计显著。原始数据见[基线](../qa/telemetry-before.txt)和[改后](../qa/telemetry-after.txt)。可在仓库根目录复跑。

```sh
export GOWORK=off GOMAXPROCS=2
export GOPATH="$(go env GOPATH)" GOCACHE="$(go env GOCACHE)" GOMODCACHE="$(go env GOMODCACHE)"
export HOME="$(mktemp -d)"
go test -run '^$' -bench '^BenchmarkTrendSummary$' -benchmem -benchtime=220ms -count=8 ./internal/cli
go test -run '^$' -bench '^BenchmarkMetricsForSingleHost$' -benchmem -benchtime=220ms -count=8 ./adapter/store
go test -run '^$' -bench '^BenchmarkBuildRemotePortMAC$/^(1|512|2048)$' -benchmem -benchtime=220ms -count=8 ./topology
go test -run '^$' -bench '^BenchmarkSpeed$/^(1000|10Gbps|2.5G.*)$' -benchmem -benchtime=220ms -count=8 ./vendors/internal/clidoc
benchstat qa/telemetry-before.txt qa/telemetry-after.txt
```

使用 `python3 qa/trend_reads.py` 复核[单设备 CLI 查询](../qa/trend.md)。3 批、每批 128 台 × 24 端口的离线样例中，有索引、紧凑无索引、缩进无索引分别读取 166,864、427,713、762,621 字节，与基线一致。三种布局返回相同的批次和 CPU 读数。此处统计应用读取的正文，未包含在线采集回执。

另用临时 Go 基准探查回执成本。通过 `Store.Publish` 发布 12 批合成设备，每批 32 台，间隔 10 分钟。每台各有 CPU、计数、速率、内存四个完整维度，每个维度一条命令。通过 `MetricsWindow` 选 1 台并计算 CPU 趋势，分别核对 3 点和 12 点。下表为每组 5 次操作的平均分配字节数。无回执组模拟离线导入。两组的差值包含读取、校验、解码和限定覆盖度的全部成本。

| 批次 | 无回执 B/op | 有回执 B/op | 回执文件合计字节 |
| ---: | ---: | ---: | ---: |
| 3 | 270,099 | 796,558 | 125,256 |
| 12 | 1,036,064 | 3,135,651 | 501,024 |

### 验收与上游差异

- 使用 `go.mod` 的锁定版本和 `GOWORK=off` 运行 `make check`、`make build`、`make fuzz` 均通过。36 个包满足 22 条架构规则，31 个有测试的包通过竞态检查。3 个模糊测试目标各运行 30 秒。另以 `SWTELE_SOAK_BATCHES=12` 运行 `TestPublicationRecoverySoak`，验证离线发布中断和重启恢复。
- 在临时 Go 工作区接入本地 `netparse`、`wireless`，其余模块按项目锁定版本解析。观测导入、发布重放、覆盖度和趋势回归通过。另一组使用同一审查基线的 `netparse`、`wireless`、`expect` 和 `fabric` 源码副本，17 个有测试的包通过，超时修复后重跑上述关键用例也通过。
- 将本地旧版本全部接入无法编译。NetOps v2.11.0 缺少 `FastAge`、`WithModuleParallel`、`DefaultRuntimeTTL`、`RetryWindow` 和 `Freshness.Fast`，net-connector v0.32.0-local.1 缺少 `profiles.WithVersionDialects`。另一组旧源码中，expect v0.10.0 缺少 `WithPendingLimit`，fabric 仍调用旧版 `netops/change` 的 `Codec.NewPlan`。联调时先对齐项目锁定版本，未在 SWTele 内复制这些上游机制。

### 后续工作

1. 在隔离副本对照旧归档与留存回执，按设备代次、端口和实际采样时间统计差异。旧库重复回填不会覆盖已有逐点和日汇总，无法复原的区间应保留缺证标记。参见[运维手册](operations.md#升级后核对轨迹和巡检)。
2. 补齐六厂商离线语料，复核接口速率的缺省、非法单位和覆盖分布。合成测试不代替实机或全量语料验收。
3. 将回执对照扩大到更长窗口和并发发布，分别统计解码分配与发布锁等待。优先评估只解码所选设备的回执明细，仍须校验整批摘要、识别重复身份并保留失败命令。
