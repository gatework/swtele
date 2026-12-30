# 值班、诊断与 MCP 联调验收

后续原子能力、宿主差异和本轮验收结果见[原子查询联调](atomic.md)。下文保留该阶段的检查结果。

## 一、从值班任务检查入口

在本地 main 的 `acce141` 上延续[前一轮复审](duty.md)。仅改 swtele。值班员要在告警洪流中先找到关键故障，报障者要知道哪一个端口有何异常，AI 客户端要能带着原批次和原范围继续查询。验收分别核对处置顺序、可观察证据、下一步操作和能否确认恢复。

入口为 [CLI 手册](../docs/duty.md)与 [MCP 使用说明](../docs/mcp-readiness.md)。两种入口共用 `internal/workflow` 的值班列表、排序、影响范围、复核和排查步骤。原有 `risk --triage` 保留独立的待复核字段。此次增量没有变更模块依赖、采集清单、台账格式或告警库结构。

## 二、用合成数据复现并分项核对

|场景|通过条件与证据|
|---|---|
|核心、接入同时断链，低优先级告警集中出现|核心 P1 排在接入 P3 之前。另以 10,000 个 P3、两个 P1 和一个 P0 验证，首页保留三个高优先级问题，相同优先级先列关键对象。[首页](../internal/cli/duty_test.go)与[排序](../internal/workflow/duty_test.go)|
|第一条为已确认故障，第二条缺少恢复证据|两页均标记 `partial`。问题和待复核项共用页码。批次或可见问题改变后，旧游标被拒绝。没有巡检决策与保存了空决策分开处理|
|“昨天报的丢包好了吗”|对照原故障批次，检查同一设备、端口和时钟。持续、部分改善、原问题清除、迁移和缺测分别验证。单次计数、未前进的时间和不完整的覆盖均不足以证明恢复。[跨批次诊断](../internal/cli/diagnose_compare_test.go)|
|“有多少人受影响”|仅报告同窗双向直连证据及端口本地 MAC 去重数。过期邻居、缺测 MAC、远端和阻断条目不纳入推断。未观测到的用户数保持未知|
|托管和非托管客户端继续查询|用 23 台设备检查默认 20 项和最后 3 项。固定批次、环境、目标和排除范围，拒绝切换托管环境、缺少分页凭据或带采集参数的请求。只有经过核验的单设备缺口可以建议只读预览。[注册表回归](../operator/inspection_test.go)|
|没有配置、接口时钟异常、待投递和存储增长|空 HOME 不创建文件。按接口实际观测时间分类，区分等待、投递中、租约过期和失败路由。历史预览保护在用引用、留存台账、归档和审计。发布并发变化时拒绝给出混合估算。[环境自检](../internal/cli/doctor_test.go)与[存储回归](../adapter/sqlite/doctor_test.go)|

### MCP 传输与检索

使用本地 net-mcp main 的 `8998da7` 源码快照。临时 Go 工作区绑定当前 swtele，替换宿主的 `v0.28.0-local.1` 引用，其他本地占位版本指向缓存中的发行模块。未改宿主工作树。两台合成 NX-OS 交换机、两次观测相隔 5 分钟。未访问实际网络设备、通知接收方或外部模型。

- 紧凑目录中，“值班交接”“今天先处理什么”“核心交换机告警优先级”第一项均为 `swtele.triage`。“用户反馈网络很卡”“终端丢包”“昨天的问题恢复了吗”“间歇掉线”第一项均为 `swtele.diagnose`。随后用 `netops_operation_read` 直接传递建议的后续操作。这项测试验证目录检索与分派，未衡量大模型回答质量。
- 完整 stdio 和回环 HTTP 的只读会话均逐页核对 CLI 摘要、问题顺序和唯一标识。核心端口首先显示 `CRC +10`，继续调用诊断后批次、设备和端口一致。冲突 ARP 不给出补采建议，缺少可比较样本时保留 `partial` 和 `incomplete`，未运行巡检时返回 `decisions_unavailable`。
- 两种传输均检查只读目录，未开放采集、静默写入或自检。诊断操作不会把本机命令行或私有回执转交客户端。

在已有联调工作区下复跑时，将 `HOST_SRC`、`HOST_BIN` 和 `MCP_WORK` 分别设为宿主源码、链接此版本的宿主程序和对应的绝对工作区路径。脚本用临时 HOME 构建样例，沿用宿主已有的合成数据和服务启动工具。也可以设置 `GATEWORK_VERIFY_FIXTURE` 指向宿主预编译的 routefixture。

```sh
GOWORK=off make build
GOWORK="$MCP_WORK" python3 qa/inspect_mcp.py --source "$HOST_SRC" --host "$HOST_BIN" --cli bin/swtele
```

### 工程回归

本轮比前一轮新增 28 个 Go 测试函数。发行依赖检查与宿主联调分别运行。测试命令在临时 HOME 下执行，保留独立的 Go 模块和构建缓存路径。

```sh
GOWORK=off make check
GOWORK=off make fuzz
GOWORK=off SWTELE_SOAK_BATCHES=12 go test -race -count=1 -timeout=30m -run '^TestPublicationRecoverySoak$' ./internal/bootstrap
GOWORK=off GOMAXPROCS=2 go test -p=1 -run '^$' -bench '^Benchmark(DutyStorm|AlertStorm|PriorityStorm|DiagnoseSinglePort)$' -benchmem -benchtime=150ms -count=6 ./priority ./alert ./diagnosis ./internal/workflow
```

[六轮基准原始数据](inspection-bench.txt)中，值班列表的测试输入已完成规则评估与优先级计算。该项只覆盖列表生成、排序、分页与后续动作，不含存储读取和设备采集。测试期间系统负载有波动，不据此承诺生产环境响应时间。

## 三、宿主接入与上线前复核

本地只读传输可以执行。宿主的发布门禁 `TestPublishedAccessBindings` 仍未通过。以相同临时工作区分别接入未经修改的 `acce141` 和当前实现，按声明逐项比较，新增差异仅为下列两项。

|操作|所需权限|作用域|
|---|---|---|
|`swtele.triage`|`read`|`environment`|
|`swtele.diagnose`|`read`|`environment`|

1. 宿主选择对应该实现的模块版本，审核操作和输出字段后更新 `internal/server/reviewed_access.json` 并重跑发布检查。原有 `swtele.collect`、`swtele.collect.preview`、`swtele.trend`、`swtele.watch` 以及其他模块的声明差异需单独处理。
2. 宿主的 `scripts/swtele_actions.py` 仍按 66 个 CLI 对应操作验收。实际帮助遍历得到 82 项，扣除现有本地清单后剩 73 项。需把 `doctor`、四项 `silence` 操作归入仅本地执行，映射 `duty` 到 `swtele.triage`，加入 `diagnose`，按公开投影和分页核对响应。建议在宿主交接班、健康检查和终端排障提示词中直接使用这两个入口。
3. 生产前按实际站点校验角色覆盖、双向拓扑、观测窗口和正式通知路由。用户要求继续补证时，先预览，取得授权后限定范围补采。回退可恢复原有宿主依赖，继续用 `risk --triage` 和原查询。前轮告警设置的回退见[值班手册](../docs/duty.md#影子验证启用与回退)。
