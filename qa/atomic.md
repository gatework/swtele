# AI 只读查询与故障复核验收

后续配置查询与权限变化见[端口配置验收](intent.md)。下文保留本阶段记录。当前回放脚本包含新的授权验证，复现旧宿主请参照[授权详情的宿主差异](intent.md#授权详情的宿主差异)。

## 一、验收目标

在本地 `main` 的 `acce141` 上延续[值班与诊断](inspection.md)。本轮只改 swtele。检验一个值班任务能否分解为可复现的查询，每次只回答一个问题。任何结论都要能回到对应的设备、端口、批次和观测时间。

1. 先判优先级，再核实计数增长，最后分清双向物理邻接和可能波及的范围。
2. 证据缺失、设备替换、清零或复用时，保留缺口，不能误报增长、恢复或剩余容量。
3. 仅授权只读查询的会话不能访问补采、静默写入或本机诊断。保留现有的人工授权和操作入口。

## 二、分项复核

| 验收场景 | 观察结果 | 复现入口 |
| --- | --- | --- |
| 同一回显喂给计数和速率两张表 | 分维度投影，零值可见，缺字段留空。换表不返回另一维度的值 | [模型测试](../operator/model_test.go) |
| 交接班时发现核心端口增长 | 两台 NX-OS 合成设备中，核心 P1 优先。`Ethernet1/7` 的 CRC 在 300 秒内从 3 到 13。列表、按动作复核、直接 CLI 查询得到同样的测量 | [CLI 测试](../internal/cli/atomic_test.go)与[传输回放](inspect_mcp.py) |
| 相同管理地址换机或更新范围外沿用旧值 | 设备代际、已验证的序列号、原始命令回执和维度时钟分别校验。不会把另一台设备的读数当作基准，也不借新批次改写旧观测时间 | [来源测试](../internal/workflow/measurement_test.go) |
| 新总数更大，期间已有明确清零 | 本次变化标为重置。直接趋势、补入迟到样本、只读临时合并、原始点过期后的跨日汇总一致。旧库只读不安装新表 | [归档与保留测试](../adapter/sqlite/metric_clock_test.go) |
| 端口故障是否能推断上下游 | 双向邻居、时间窗口及角色共同约束方向。多条链路、环路、方向不明、单向邻居和多跳时间漂移均有回归 | [依赖](../internal/workflow/dependencies_test.go)与[影响](../internal/workflow/exposure_test.go) |
| 聚合成员未选中或状态未知 | 只统计经核实的活动成员。链路状态、分发标志或容量不可核实时保留缺口。堆叠按逻辑端口分别计算 | [冗余测试](../internal/workflow/redundancy_test.go) |
| 告警风暴中的相关与独立问题 | 两个不同下游在同一上游的相关端口出现同类故障时形成候选，独立告警仍在。静默、跨时段、历史和仅静默视图有独立验证 | [相关性测试](../internal/workflow/correlation_test.go) |
| 假设能否复核 | `support_ref`、可用的 `counter_refs` 和 `action_indexes` 可在分页后继续使用。保留选择器，禁止未经请求的写操作。对开放目录和绑定目录分别校验回传后的 JSON 参数 | [诊断证据](../diagnosis/evidence_test.go)、[分页与绑定](../operator/atomic_test.go)与[动作索引](../internal/cli/diagnose_output_test.go) |

### 本地联调

使用独立临时 HOME 和合成数据。宿主为 net-mcp 本地 `8998da7` 的源码快照，临时 Go 工作区把 `swtele v0.28.0-local.1` 指向当前工作树。其他本地占位引用使用本机缓存的发行版。宿主源码及其他仓库未修改。

- 紧凑目录测试 19 个中文问法的首条命中，覆盖接班、报障、错包排行、单项数值、上下游、冗余和故障影响。通过 `netops_operation_read` 依次读取值班页、诊断、单项证据。检索为宿主目录匹配，未连接外部语言模型。
- stdio 和回环 HTTP 均验证同一批次、按键翻页、只读范围、歧义目标、动作回放和缺证。接入交换机端口 `Ethernet1/48` 指向核心，反向查影响得到一台下游设备和一个本地 MAC。未采聚合和堆叠时返回 `partial`。
- 单条值班页、诊断、单项测量的结构化 JSON 分别为 5,802 至 5,846 字节、5,318 至 5,406 字节、1,061 字节。脚本对该样例设置 16、64、4 KiB 的回归阈值。数字使用 Python 按 UTF-8 重新编码计算，不含协议封装，不能外推所有查询的大小。

复跑时 `HOST_SRC` 为上述宿主源码目录，`HOST_BIN` 为链接同一 swtele 的宿主程序，`MCP_WORK` 为对应临时工作区的绝对路径。先设置临时 HOME，并保留本机 Go 缓存路径。

```sh
export GOPATH="$(go env GOPATH)" GOCACHE="$(go env GOCACHE)" GOMODCACHE="$(go env GOMODCACHE)"
export HOME="$(mktemp -d)"
GOWORK=off make check
GOWORK=off make build
GOWORK=off make fuzz
GOWORK="$MCP_WORK" python3 qa/inspect_mcp.py --source "$HOST_SRC" --host "$HOST_BIN" --cli bin/swtele
GOWORK=off GOMAXPROCS=2 go test -p=1 -run '^$' -bench '^Benchmark(DutyStorm|AlertStorm|PriorityStorm|DiagnoseSinglePort|CommonCauses)$' -benchmem -benchtime=150ms -count=6 ./priority ./alert ./diagnosis ./internal/workflow
```

本轮相对上一轮工作树新增 37 个 Go 测试函数。`GOWORK=off` 下运行 `make check` 和构建，静态检查无问题，39 个包符合 25 条架构规则，34 个包通过打乱顺序的竞态测试。模块校验与 `govulncheck` 均通过。网络不稳定时 Go 工具使用本机发行模块缓存，在线数据库连接超时后重试成功。`make fuzz` 对查询参数、多厂商解析和 Comware 解析各执行 30 秒。

本地依赖联调与发行依赖分开运行。临时 `go.work` 仅替换本机 netparse 和 wireless，设置 `GOPROXY=off`。`internal/bootstrap`、`internal/workflow`、`internal/cli`、`operator`、`adapter/sqlite`、`alert`、`priority`、`diagnosis` 八个包全部通过。完整命令如下。

```sh
GOWORK="$INTEGRATION_WORK" GOPROXY=off GOMAXPROCS=2 go test -count=1 -p=2 ./internal/bootstrap ./internal/workflow ./internal/cli ./operator ./adapter/sqlite ./alert ./priority ./diagnosis
```

### 告警规模

[六轮原始记录](atomic-bench.txt)采用 Apple M5、`GOMAXPROCS=2`。指标为单次函数调用的中位数，运行时有并行任务。数据已在内存中，未包含采集、读库、传输和大模型耗时。

| 场景 | 本地中位耗时 | 计算边界 |
| --- | ---: | --- |
| `DutyStorm` | 1.029 ms | 已完成评估的 10,000 条 P3、两条 P1 和一条 P0，默认保留三条高优先级问题 |
| `CommonCauses` | 1.109 ms | 100 台接入交换机各 100 个端口，只有 100 个端口指向同一核心，候选只保留八个示例 |
| `AlertStorm` | 11.42 ms | 仅计算告警处置，不投递通知 |
| `DiagnoseSinglePort` | 47.57 μs | 单端口诊断计算 |

## 三、接入缺口与回退

本模块两个目录各有 133 项声明。四项新增查询都是 `read / environment`。宿主的发布校验 `TestPublishedAccessBindings` 仍失败，不能据此宣称宿主版本已就绪。用于本地回放的工作区中，swtele 相关差异从 6 项增加至 14 项，另有其他模块 44 项差异未变。

| 分组 | 需宿主复核的操作，均省略 `swtele.` 前缀 |
| --- | --- |
| 本轮新增操作 | `measurement`、`dependencies`、`redundancy`、`impact` |
| 本轮新增签名差异 | `model`、`port`、`port.collect`、`port.live` |
| 基线已有差异 | `triage`、`diagnose`、`collect`、`collect.preview`、`trend`、`watch` |

宿主维护者应核实字段和权限后更新 `internal/server/reviewed_access.json`。两种端口采集变体仍需采集权限。宿主脚本 `scripts/verify-swtele.py` 用至少两个空格分割命令名，漏掉最长命令 `dependencies`。结构化 `swtele commands --json` 有 88 个可运行项。排除目录与补全命令后为 86 项，帮助遍历实际取到 85 项。扣除现有 9 项本地命令以及 `doctor` 和四项 `silence`，再把 `duty` 映射至 `triage`，宿主的 CLI 对应操作验收应核对 72 项，当前脚本基线为 66 项。独立证据操作按宿主原有分类另计。

旧库无需手工迁移。写入时新增的 `hist_counter_clear` 依附原始点，旧字段、原始表和公开视图保留。回退可切回原模块和宿主依赖，停止使用新增操作，保留台账及归档。旧版无法识别新增清零证据，回退后对跨清零区间应以设备观测另行核实。发布前仍需在授权环境核对真实设备角色、邻居覆盖与时钟偏差。此次未访问实机、私有语料或通知渠道。
