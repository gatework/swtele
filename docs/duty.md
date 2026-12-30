# 值班排障与告警治理

## 第一眼看什么

接班先用 `duty`。已有具体报障就直接用 `diag`。以下命令只读取已发布台账和本地巡检记录。AI 客户端可以按[同一批次继续排查](mcp-readiness.md#从用户报障到复核)。

```sh
swtele duty
swtele duty site=west --changes
swtele duty --priority P1 --detail
swtele duty --decisions --silenced
swtele duty --detail --include-silenced --limit 0 --json
```

1. 先处理已确认的 P0、P1，再核实此前发现但缺少恢复证据的高优先级问题，随后查看 P2。首屏给出角色、原因、可用的实测值和固定批次的排查命令。例如 `5m0s 内：CRC +10` 说明两个可比样本之间增长了 10 次。不要把它解读为丢包率。
2. 核对本轮观测台数、接口和聚合缺口。问题数为零时仍要核对覆盖。`--detail` 展开低优先级、合并与关联项。当前静默项需加 `--include-silenced`，或用 `--silenced` 单看。巡检原始决策默认包含静默。
3. 选择时间视角。`--changes` 对比相邻批次并列出已确认恢复项。缺少前批时无法比较。`--batch` 单独回放历史时按当前优先级重评，不套用今天的静默。`--decisions` 只读该批保存的实际决策，与 `--changes` 互斥。没有巡检记录时会返回缺口，投递情况另查。
4. 默认每页 10 项，`--limit 0` 显示所有匹配项。摘要统计整个选择范围，待复核与当前故障共用分页。续页保留筛选和显示选项，按提示传回 `--batch`、`--cursor` 和 `--offset`。出现 `revision_changed` 时回到首页，避免跨批次或静默窗口跳项。旧的 `risk --triage` 保持原输出，JSON 的 `pending_review` 仍为独立字段。

## 从一条告警继续查证

同一时间段内，多台设备在连接同一上游的端口出现同类故障，`duty` 会提示共同上游。只采纳角色有明确高低、双向邻接一致且观测时间能相互印证的链路。候选排除静默和已恢复告警，不改变任何问题的优先级、通知或折叠方式。历史评估和保存的巡检决策不生成这种候选。

假设 `192.0.2.1` 是核心设备，`192.0.2.2` 是接入交换机。将 `BATCH`、`BEFORE` 替换为值班结果中的 `batch`、`previous_batch`，并按实际设备改用对应接口名。

```sh
swtele measurement 192.0.2.1 --port GE1/0/1 --metric crc --batch "$BATCH" --compare "$BEFORE"
swtele dependencies 192.0.2.2 --direction upstream --depth 2 --batch "$BATCH"
swtele redundancy 192.0.2.1 --port Bridge-Aggregation1 --batch "$BATCH"
swtele impact 192.0.2.1 --port GE1/0/1 --depth 2 --batch "$BATCH"
```

- 增长量只比较同一设备、同一端口和指标的两个观测。想确认是否逐次增长，另查 `trend`。清零、复用、换机或缺测时保留缺口，采样时间与台账发布时间分开看。
- `dependencies` 列出物理邻接。方向依赖设备角色，方向不明时不会沿该链路推断下游。`redundancy` 统计可核实的活动成员，容量为线速之和，无法保证单流吞吐量或故障切换成功。
- `impact` 从所查设备向下游统计可能波及的设备和接口。直接邻居与多跳推断分开列出。MAC 数仅统计查询端本地学习到的不同地址。多个地址可能属于同一人，一台汇聚设备后也可能有多个用户。
- 四个命令都不连接设备。设备可用管理 IP、清单 ID 或唯一名称。自动化建议传入 `--device-key`，填前一结果的 `device_key`。遇到 `target_changed` 先核实设备身份。详见[结构化字段和缺口](mcp-readiness.md#单独核实一条证据)。

## 从症状定位到设备

```sh
swtele diag 192.0.2.10 --symptom offline
swtele diag 192.0.2.10 --to 192.0.2.20 --symptom slow --detail
swtele diag 192.0.2.1 --device --port GE1/0/1 --symptom loss
swtele risk --triage --explain
swtele risk --triage --priority P0 --detail
swtele risk --triage site=west --new
swtele risk --triage --resolved
swtele risk --triage --decisions --resolved
```

`diagnose` 的别名为 `diag` 和 `诊断`。症状支持 `auto`、`offline`、`slow`、`loss` 和 `intermittent`。这里的 `--symptom offline` 表示用户报障“掉线”，全局 `--offline` 表示禁止联网。管理地址加 `--device`，否则 IP 或 MAC 按终端定位。定位可用 `--scope`、`--site`、`--vrf`、`--vlan` 消歧。路径两端需用不同范围时，使用原有 `path` 的源、目的范围参数。

先读结论、观测时间、异常和待核实项。用 `--detail` 核查支撑证据、反证和下一步命令。一个端口的累计 CRC 大、计数器回退、无 DOM 或路径推演成功，均不足以证明正在丢包或业务已经恢复。没有覆盖的维度保持未知。证据不足时 JSON 可返回部分结果及非零退出码，调用方应保留结果并检查状态。

`device`、`devices`、`port`、`errors`、`optics`、`risk`、`flap`、`health`、`locate` 和 `path` 在范围可复用的文本结果后给出只读命令。建议固定本次台账批次，不自动开启采集。使用 `--quiet` 隐藏。现有报表、机器接口和技术严重级保持原语义。

处置优先级相同时，症状决定证据和假设的展示顺序。丢包先看错包、丢弃和光功率，慢先看利用率与丢弃，间歇掉线还要核实端口变化、设备重启和终端迁移。每个可能原因都要结合支持证据与反证判断。端口范围只统计同一观测窗口内、邻居覆盖完整且双向确认的受管直连设备，以及本地学习的不同 MAC。MAC 缺测时省略数量。实际受影响的用户和业务需独立验证。

## 修复后怎样复核

保留报障时的台账批次为 `BEFORE`。稍后用最新台账或已发布的新批次 `AFTER`，在相同环境和定位范围内复核。

```sh
swtele diag 192.0.2.10 --symptom loss --compare "$BEFORE"
swtele diag 192.0.2.1 --device --port GE1/0/1 --compare "$BEFORE" --batch "$AFTER" --detail
```

`--compare` 与 `--collect` 互斥。先核对新旧批次、目标身份、端口、观测时间和逐项变化，再解释 `review.status`。

|状态|如何处理|
|---|---|
|`persistent`|仍有异常、出现新问题或风险升级。查看变化明细，优先处理升级项|
|`improved`|部分异常已清除，跟进剩余问题|
|`recovered`|原问题已取得有效的清除证据。其他维度可能仍为 `partial`，业务可达性还需实测|
|`target_changed`|设备、接入口或路径发生变化，先核对新对象|
|`incomplete`|定位有歧义、缺少可比样本或缺少可复核的原故障，保留不确定结论|

## 台账与通知是否可信

```sh
swtele doctor
swtele doctor --max-age 30m --retention-days 30 --json
```

`doctor` 仅检查当前环境，不接受 `--batch`，不创建配置、不连接设备、不启动巡检。接口时效默认按环境运行态有效期计算，可用正时长覆盖。先看清单漂移、未观测设备、过期与异常时钟，再核对最近的巡检批次、模式、折叠比例和待投递路由。最近一条决策不能证明巡检进程存活或通知送达。自检成功可返回退出码 0 并列出待处理项，自动化请读取 `result.attention` 中的代码和建议。

`--retention-days` 接受 1 至 36500 天。仅指定后扫描历史，区分受保护批次、其余决策与审计内容。估算值按内容大小计算，实际可释放的磁盘空间未知。所有批次和审计记录原样保留。

## 证据缺失如何复核

```sh
swtele diag 192.0.2.10 --select site=west --symptom intermittent --collect --dry-run
swtele diag 192.0.2.10 --select site=west --symptom intermittent --collect --max-age 5m
swtele risk --triage core01 --port GE1/0/1 --collect --dry-run
swtele risk --triage core01 --rule health.cpu --collect --dry-run
swtele risk --triage core01 --rule health.cpu --collect --max-age 5m
```

- 仅显式 `--collect` 补采。预览不拨号。只用清单内的受管地址和现有运行态探针，不把报障 IP 交给连接器。补采不包含设备配置、外部生产者或自动清单同步。两阶段累计最多 50 台，自动推断的设备和对端也计入范围。多设备清单不能用这个入口全选。
- 值班补采取对象、类别、规则和排除条件的交集。指定端口后，跳过 CPU、内存、版本和路由邻居等设备级规则。设备命令仍可能返回整张端口表。无可用规则时直接结束并报参数错误。管理地址已换机，或平台、视图已变化时，先核对清单并单独采集新设备。
- 先定位再检查。已有唯一设备可直接查。只看到网关或双端中有一端未定位时，必须用 `--select` 明确限定清单。受管设备 MAC 按已确认归属检查。第二阶段只检查复核后确定的范围。定位冲突、范围变化、证据仍不充分时停止扩张。查看阶段对应的批次和成功、失败、复用情况。补采过程中端点换口或路径范围变化时，停止后续扩采。定位批次已经发布且运行检查在发布前失败时，保留定位批次和失败阶段，返回非零退出码。两阶段采样不承诺同一时刻。
- 默认请求的复用上限为 2 小时，环境快速指标还受更短的时限约束。缺逐命令回执、设备换代、证据过期或覆盖不完整时不能直接按缓存命中。共享同一探针的维度一起刷新。只复用旧观测时不能宣布恢复。
- 指定 `--batch` 回放历史时使用该批发布的评估策略和当前运维排序策略，隔离今天的静默和在途通知。查看过去某次静默的记录用 `silence show`。历史和离线查询都不能叠加补采。

## 回查当时的处置

```sh
swtele risk --triage --decisions --batch 2026-12-28_20-20-00 --detail
swtele risk --triage --decisions --batch 2026-12-28_20-20-00 --silenced
swtele risk --triage --decisions --resolved --json
```

|要确认的事实|使用的入口|
|---|---|
|当前哪些问题需要处理|用 `risk --triage`，缺少恢复证据的已知 P0、P1 单列待复核，`--detail` 展开列表|
|相邻两批之间哪些问题消失|用 `risk --triage --resolved`，两批都需有可比证据|
|巡检当时实际如何分类、静默、关联或确认恢复|用 `risk --triage --decisions`。省略 `--batch` 时读取最新台账对应的决策。可用 `--new`、`--resolved`、`--silenced` 过滤原始记录。若中间一次漏采，后续巡检确认的恢复可能只出现在此处|
|通知是否送达|到接收端核对事件 ID。决策记录只反映通知安排，静默命中及后续撤销另见 `silence show ID`|

`--decisions` 只读保存的记录，不重跑当前规则，不受今天的静默影响。该模式默认列出所有处置类别，仍按页展示。JSON 的 `decided_at` 是巡检决策时间，恢复行的 `observed_at` 是最后看到故障的时间。兼容通知模式记录的影子决策标为 `passive`，正式决策标为 `active`。同一批次两种记录都存在时优先展示正式决策。没有巡检记录时明确报错，巡检已执行且零发现时返回空列表。该模式不能叠加 `--collect`、`--live` 或 `--explain`。

## 为什么这个问题在前面

技术严重级回答“规则发现了什么”，运维优先级回答“先处置什么”。前者继续用于 `--severity` 和 `--fail-on`，后者用于 `--triage` 排序和正式告警。技术阈值在静默、折叠和分页前判定，命中返回 3。首页默认显示最多 10 组，`--limit 0` 取消文本行数限制，JSON 默认不分页。用 `--detail` 展开所有明细，`--silenced` 只看命中静默的条目，`--include-silenced` 把静默项一起列出。

|级别|值班动作与示例|正式通知|
|---|---|---|
|P0|立即核实。如聚合所有可用成员丢失、已证实的全部上联中断或堆叠严重故障|单独提醒，默认 15 分钟后可再次提醒|
|P1|优先处理。如核心交换机普通端口从 UP 变 DOWN、互联故障、聚合降级|提醒，默认 1 小时|
|P2|跟进待确认影响的异常。如用途未知的普通端口变化|按站点和规则汇总，默认 4 小时|
|P3、P4|核对普通接入口变化、低风险和信息项|留档，首页折叠|

上述间隔需要新的有效观测才触发，实际频率受巡检周期约束。设备名称、站点和端口描述不能单独证明业务影响。只有相同设备代际、管理开启、时间前进的有效采样才能证明 UP→DOWN。闲置口、管理关闭、采样失败和重放旧批次不构成新断链。`link.down` 和 `lag.down` 是值班与诊断入口补充的规则，原始 `risk` 仍使用原规则目录。

同缆两端和聚合主故障、成员告警只有在依赖关系可证实时才合并或关联。之前已存在的独立故障、风险升级和独立 P0 保留。邻居老化后仅在同代、同策略和接口仍明确 DOWN 时延续已知故障，去掉不再能证实的关联。局部拓扑不能证明冗余全失。配置了最大时间偏差后，同缆两端及各条上联的同批观测必须落在一个时间窗口内。备用上联对端缺失、换代、聚合表漏列成员或选中状态与管理关闭冲突时，保留不确定性。恢复要求原对象仍可测、规则正常运行、各依赖维度及相关对端样本均向前推进。观察缺口只记“待验证”。

## 配置角色与例外

设备清单在环境的 `config/environment.yml` 里指定，例如 `inventory: devices.yml`。在现有 `config/swtele.yml` 里按需增加以下字段。相对路径从设置文件所在目录解析。只需内置角色时省略 `priority`。

```yaml
priority: priority.yml
alerts:
  mode: shadow
  reminders:
    p0: 15m
    p1: 1h
    p2: 4h
```

示例 `priority.yml` 如下。

```yaml
roles:
  core: critical
  distribution: high
  access: normal
  staging: low
overrides:
  - match: {site: west}
    importance: high
  - match: {device: "192.0.2.1"}
    importance: normal
  - match: {device: "192.0.2.1", port: GE1/0/1}
    importance: critical
    service: payment
```

重要性依次按指定端口、设备、站点、清单 `importance` 标签、角色映射、拓扑线索和普通级别匹配。支持 `critical`、`high`、`normal`、`low`。内置角色包括 core、spine、border、gateway、distribution、aggregation、leaf、access、edge、lab、test。设备优先用唯一 ID 或管理地址，避免重名。端口使用规范名比较。显式标成 `high` 或 `critical` 的业务端口即便是接入口，中级运行态问题也可提升到 P1。单个重要性标签不足以证明冗余已经全失。设置变更后重新启动正在运行的巡检。

## 临时静默与复查

```sh
swtele risk --triage --detail --port GE1/0/1
swtele silence add --device 192.0.2.1 --port GE1/0/1 --rule link.down --for 30m --reason CHG-42 --dry-run
swtele silence add --device 192.0.2.1 --port GE1/0/1 --rule link.down --for 30m --reason CHG-42
swtele silence list
swtele silence show ID
swtele risk --triage --silenced --detail
swtele silence cancel ID --reason CHG-42-done
```

- 设备、站点、角色按交集精确匹配，不接受全局通配或规则前缀。设备从当前台账解析并绑定设备代际。必须提供原因和有效期，最长 7 天。支持 RFC3339 的 `--from` 和 `--until`，结束时间不包含在窗口内。预览只显示现有问题的匹配数量，不预测未来故障。
- P0 需要设备及具体对象。端口问题指定端口，成员、方向或通道等更细对象使用 `--key` 指定明细中的问题标识。P0 窗口最多 24 小时。宽范围维护不会遮住 P0。另一规则、其他精确对象及已升级的风险仍可提醒。静默到期不回放积压。延迟到达的窗口内观测保留并标注等待新证据，巡检离线跨过整个窗口时，第一条有效新观测可触发提醒。已经交给外部接收端的消息无法撤回。
- 记录操作人来自本机用户。原因、解除原因和账号保存在环境库，不随常规文本、JSON 或正式告警发送。命令行可能保留在本机历史里，原因建议写工单号。静默不提供访问控制，具有本地台账读取权限的人仍能查看技术明细。只读查询不增加命中次数，巡检记录命中批次和问题标识。

## 影子验证、启用与回退

默认 `shadow` 保持原有高危通知和终端迁移事件，同时记录新策略会如何处理，精确静默对兼容通知同样生效。`legacy` 只显示兼容通知摘要。用合成场景或已获授权的例行巡检检查 P0、静默、证据缺口和实际通知量后，把 `alerts.mode` 改为 `active` 并重启巡检。切换时可以沿用同批或紧邻前一批的链路证据，当前设备与端口仍须满足故障条件。影子模式的提醒计时和投递队列不会转入正式模式。联动服务可只读查询值班与诊断。静默管理和环境自检保留在本地 CLI。

正式模式按环境在 SQLite 附加告警状态、批次决策、精确静默、命中审计和通知队列。被动状态与正式队列分开。每个批次的状态和待发事件在同一事务提交，重复批次不重复入队。旧批次不能覆盖新决策。文件和 webhook 按路由分别确认，投递失败随后续巡检重试，失联租约 5 分钟后可重新领取。按至少一次投递设计，接收方按事件 ID 去重。失败路由的 P0 在重试前已确认为 P1 时，只更新尚未确认的通道，成功路由不再收一份。只读查询不会启动队列。正式风险事件只传规则、管理地址、问题标识、优先级、原始严重级、状态、数量与批次等白名单字段。P0、P1、P2 路由级别分别映射为 critical、high、medium，webhook 的最低级别仍生效。终端迁移沿用原有事件路径。

需要回退时先将模式调整为 `shadow` 或 `legacy` 并重启。保留环境库和告警表以便核对，正式队列在停用时不再投递。重新启用前检查原路由和待发事件，已取消的路由不会被替换成别的目的地。回退到旧二进制前先移除新设置字段，旧版本不会执行本轮静默。无需改写历史台账。新增审计与告警表未设置自动清理，需监控环境库容量。

## 设计依据与验收

值班流程借鉴 [Google SRE 的症状和原因区分](https://sre.google/sre-book/monitoring-distributed-systems/)。诊断先呈现可观测异常，再列可能原因、限制和复核动作。[Alertmanager 的分组、依赖抑制和静默](https://prometheus.io/docs/alerting/latest/alertmanager/) 分别对应汇总、关联和维护窗口。维护期间继续记录证据的做法可参见 [Zabbix 的带数据采集维护](https://www.zabbix.com/documentation/current/en/manual/maintenance)。P0 至 P4 的判定、提醒间隔和静默期限是本模块的默认选择。

验收先确认同一输入的技术严重级，然后分别验证排序、证据、通知和存储，最后用原始台账复查。

|场景|预期|回归位置|
|---|---|---|
|核心和接入的普通物理口同时从 UP 变 DOWN|同为 high，首页先看核心 P1，接入 P3 可以展开|[值班 CLI](../internal/cli/triage_test.go)|
|同一站点和规则的 10,000 条 P2 去重项叠加独立 P0|保留一个 P2 汇总和独立 P0，明细不丢失|[告警决策](../alert/evaluate_test.go)与[首页](../internal/cli/triage_test.go)|
|两端只有一侧时间前进，或故障后只采到部分维度|不能据此认定恢复。已确认的高优先级问题单列待复核，不计入新发现和退出阈值|[证据比较](../internal/workflow/assurance_test.go)与[巡检](../internal/cli/watch_alerts_test.go)|
|部分投递失败、重启后重试、撤销静默|单路重试保持事件 ID，故障路由积压不阻塞健康路由，命中可追溯|[巡检和投递](../internal/cli/watch_alerts_test.go)|
|预览、复用、补采复测|预览不拨号，未获准的设备不接触，复用不冒充新观测|[诊断 CLI](../internal/cli/diagnose_test.go)与[假连接器](../internal/bootstrap/diagnosis_test.go)|

可复跑以下合成验证，不使用在线设备。

```sh
GOWORK=off go test -race -shuffle=on ./alert ./priority ./diagnosis ./adapter/sqlite ./internal/...
GOWORK=off go test -run '^$' -bench 'Benchmark(AlertStorm|PriorityStorm|DiagnoseSinglePort)$' -benchmem -count=6 ./alert ./priority ./diagnosis
```

具体样例、基准数据及本地上游差异见[验收记录](../qa/duty.md)。
