# 值班态势验收

本轮使用 SWTele `2097752` 加上已有端口、诊断与值班改动，以及 NetOps `dcf787a` 加上共享选批接口。测试仅使用合成回显、临时 HOME 与本机 SQLite。未接入生产交换机。

## 构建和联调

NetOps v2.14.0 提供 `patrol.SelectRounds` 和 `patrol.Selection`。验证尚未发布的联动改动时，可将两个工作树放在同一个父目录。在相应仓库执行以下命令。

~~~sh
(cd ../netops && GOWORK=off make check)
SWTELE_INTEGRATION=netops make build-integration
SWTELE_INTEGRATION=netops make check-integration
SWTELE_INTEGRATION=netops make fuzz-integration FUZZTIME=30s
~~~

联调脚本创建一次性的 Go 工作区与空 HOME，保留其余模块的锁定版本。发布顺序为先发布共享接口，再更新 SWTele 的 `go.mod` 和 `go.sum`，随后以 `GOWORK=off make check` 和 `GOWORK=off make build` 独立验收。不要把开发机的路径写入发行模块。

## 从问题到证据

| 问题 | 合成场景与预期 | 回归入口 |
| --- | --- | --- |
| 最后一批只有一台设备，会遮住全网异常吗 | 两台设备连巡三次，最后补采一台。保留两轮常规批次、一项新增错包、两台邻居盲区，补采单列。再写失败回执，截断趋势 | `TestSituationScheduled` |
| 风险能确定发生或解除吗 | 端口 UP、DOWN、DOWN、UP。跨中间一次采样能认定新增，连续 DOWN 会保留已确认的中断，后续 UP 能确认恢复 | `TestSituationLinkTransition` |
| 是否持续恶化 | 计数清零、窗口变化、模块更换、同地址设备替换、采样时间停滞或复用都会打断对应序列。未知成员不能证明聚合容量下降 | `TestSituationObservationContinuity`、`TestSituationAggregateContinuity` |
| 告警风暴会遮住核心问题吗 | 一万条低优先级发现和三条紧急发现，先看 P0，再看同级别中的关键对象。静默一项不会吞掉独立风险 | `TestSituationStorm` |
| 指标缺失会被视作正常吗 | 目标含失败、未支持和时钟无效的设备。缺口分开统计，已测零参与分布，大计数保留精确值 | `TestCoveragePopulation`、`TestTelemetrySummaryPopulationAndPaging` |
| 能复核历史数据吗 | 轮转旧批次文件后依旧用同批 SQLite 明细复核，禁止回退到最新批次 | `TestAtomicTelemetryRotatedPins` |
| AI 能否下钻到正确环境 | 测试两套目录、输入限制、受限授权拒绝、固定批次与设备键下钻、游标失效、CLI 与 MCP 对照 | `TestTelemetryRegistry`、`TestTelemetryBoundAccess`、`qa/inspect_mcp.py` |

## 观察性能

在 Apple M5、Go 1.27.5、GOMAXPROCS=3 下，合成两台设备及 100、1,000、10,000 条低优先级发现，每组另有三条紧急发现。三次运行的中位耗时约为 0.22、2.20、19.02 毫秒。范围包括内存态分组、排序和首页 20 条下钻动作，不包括 SQLite 读取、评估生成、游标编码或 MCP 传输。不能直接用作现场时延承诺。见[原始记录](situation-bench.txt)。

~~~sh
go test -run '^$' -bench '^BenchmarkSituationStorm$' -benchmem -count=3 -benchtime=300ms ./internal/workflow
~~~

## 宿主接入

在同时引用上述两个工作树的临时工作区中，用 [MCP 验证脚本](inspect_mcp.py) 测试同一份合成数据，宿主构建步骤见[原子查询验收](atomic.md)。脚本校验紧凑搜索首条命中、展开目录权限、只读调用、两种传输与 CLI 的结果一致性、设备键测量复核和敏感详情授权。独立 CLI 与 stdio 的动作应携带已选环境，托管 HTTP 由宿主绑定环境。

早期联调宿主的 `TestPublishedAccessBindings` 报告 23 个 SWTele 声明与已审清单不一致，其中包含本轮新增的四项。宿主需要逐项复核后再同步清单。普通查询和 stdio 已授权详情路径可用，托管 HTTP 的 `sensitive_read` 当时未传到注册表，严格模式在已授权 `swtele.device.detail` 处失败。`--expect-http-detail-denied` 只用来复现该缺口。宿主修复后须去掉选项重跑，不能把已知拒绝当作敏感权限验收通过。
