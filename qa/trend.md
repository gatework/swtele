# 单设备 CPU trend 的文件读取和分配

用 Go 1.27.5 在 macOS arm64（Apple M5）上运行 v0.29.0 的 `cli.Run`。三个 schema 5 批次相隔一小时，每批 128 台设备，每台 24 个物理端口。样例为 CPU 和端口 CRC 同时设置采样时间与完整覆盖状态。固定最后一批，选择 `192.0.2.64`，预期三个 CPU 采样值依次为 3、4、5。三种布局共用同一套命令入口、manifest 和设备文件。基准核对采样批次和数值，并比较输出的 schema、result 和 freshness。

| 指标文件布局 | 每次查询读取的不同数据文件 | 每次查询读取字节 | 每次查询 Go 分配次数，中位数 |
| --- | ---: | ---: | ---: |
| 带设备范围索引的紧凑 JSON | 11 | 166,864 | 14,517 |
| 无索引的紧凑 JSON | 8 | 427,713 | 44,250 |
| 发布格式的缩进 JSON，无索引 | 8 | 762,621 | 44,238 |

索引每批增加一个数据文件。三批选读仍需读取对应 manifest、当前设备模型和索引，再读取指标文件的头部与所选设备片段。无索引对照会读取并解码完整指标文档。单独保留紧凑无索引对照，可以区分去掉缩进与按设备读取的效果。

`data-files/op` 按本次查询中成功返回正文的不同路径去重。`read-B/op` 累加同一文件的每次正文读取和范围读取。统计覆盖 SWTele 数据根下的 `disk.ReadFile` 与指标 `ReadAt`，排除准备批次、目录遍历、stat、锁和系统页缓存。`allocs/op` 来自无插桩的 `-benchmem`，三组各执行五次，取三组中位数。上述数字描述此批次规模的应用读取与分配。实际磁盘 I/O 和不同设备规模的耗时须另测。[原始输出](trend-results.txt)

## 复跑

从 SWTele 模块目录运行。批次和测试 HOME 由 `testing.B.TempDir` 建立。下面同时隔离模块缓存、构建缓存和命令的 HOME。

```sh
private_dir=$(mktemp -d)
mkdir -p "$private_dir/home" "$private_dir/tmp"
export GOWORK=off HOME="$private_dir/home" TMPDIR="$private_dir/tmp"
export GOPATH="$private_dir/go" GOCACHE="$private_dir/cache"
export EXPECT_RECORD=off GOENV=off GOTELEMETRY=off GOMAXPROCS=2
go test -run '^$' -bench '^BenchmarkSingleDeviceTrend$' -benchtime=5x -count=3 -benchmem ./internal/cli
python3 qa/trend_reads.py
```

读取计数使用 `go test -overlay`，临时替换计数位置的源码。Go 不允许在模块缓存中覆盖文件，脚本会将锁定版本的 NetOps 复制到临时目录，用独立的工作区绑定该副本，退出时清理。无插桩基准独立运行。
