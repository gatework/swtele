# swtele 设计

业务模块的复现条件和改造决议见[首轮复审](domain-review.md)。趋势与回执的一致性、速率换算和性能对照见[后续复审](telemetry-review.md)。

## 目标

为网络运维提供一个确定的基本面：

- 每台设备有哪些端口，它们的状态、速率、VLAN、地址；
- 设备之间如何互联；
- 一个 IP 落在哪个接入口；
- 光模块是否健康；
- 哪些口的错包在增长；
- CPU、内存、温度、IRF、MAD、聚合、STP、路由邻居是否正常。

借鉴的商用产品：

- IP Fabric / Forward：快照台账与意图校验。
- SolarWinds UDT / Netdisco：终端定位。
- Catalyst Center / U-Center：Device 360 与光模块健康。
- NetBrain：拓扑与链路两端一致性。

## 数据流

```
快照目录 (<ip>/NN-<cmd>.txt + .json)      ← netops store/snapshot 布局
    │  adapter/snapshot
    ▼
capture.Capture ──vendors.Decode──▶ swtele.Device（每台一份，带维度覆盖度）
                                         │ adapter/store（JSON 批次）
                                         ▼
                                   ledger.Ledger（全网索引）
                     ┌───────────────┼──────────────────┐
                topology.Build   locate.Locator     check.Catalog（netops assess）
                     │                 │                  │
                     └──────────── internal/cli（中文）────┘
```

## 设备对象模型（根包）

| 对象 | 内容 |
|---|---|
| `Device` | 身份（netops `device.Device`）、观测时间、维度覆盖度、Issues |
| `System` | 型号、版本、运行时长、CPU（按 机框/槽位/CPU）、内存、传感器、风扇、电源 |
| `Stack` | IRF/vPC/HA：成员（角色、优先级、MAC）、IRF 物理链路、MAD（模式、状态、成员） |
| `Interface` | 名称、类型、管理/运行/协议状态、down 原因、速率、双工、MTU、MAC、介质；二层（模式、PVID、允许 VLAN）、地址、VRF、所属聚合；计数（双向包/字节/单播/组播/广播/pause/错误/丢弃，CRC/runts/giants 等）、设备自报速率、抖动时间；光模块 |
| `Transceiver` | 在位、库存（厂商/PN/SN/类型）、DOM 支持、温度、电压，每通道偏置/收光/发光；每个读数带告警/预警阈值，`Level()`、`Margin()` |
| `Aggregate` | 模式（静态/LACP）、系统 ID、成员（选中、状态码、参考口、LACP 本端/对端标志） |
| `Bridging` | VLAN、MAC 表（动态/静态/认证/远端 VTEP/系统）、STP（down-port 原因等） |
| `Routing` | ARP（IP/MAC/VLAN/接口/VRF/老化）、路由邻居（OSPF/BGP，状态、时长、前缀数）、路由 |
| `Neighbor` | LLDP/CDP：本端口、系统名、对端口、机箱 MAC、管理地址、平台、能力、PVID |

可缺失的标量用 `Opt[T]` 区分零值与未上报。端口配置和运行态中的允许 VLAN 列表，以及运行态中的无标签 VLAN 列表，使用 `github.com/gatework/netops/v2/set` 的 `*set.Set[int]`。未上报时指针为 `nil`，JSON 省略该字段。设备明确报告空列表时指针非空，JSON 写为 `""`。巡检仅在配置和运行态证据都完整、两侧允许列表都已知时比较集合。

Comware 解析接口回显时，优先使用 `VLAN permitted`，包括明确的 `None`。仅在该字段缺失时，取 `Tagged VLANs` 和 `Untagged VLANs` 已上报部分的并集。始终独立保留 `Untagged VLANs`。仅有 `VLAN Passing` 时允许列表仍未知。

## 厂商解码

每条命令在 `clidoc.Step` 中声明解码函数和所供维度。分派先匹配完整命令，再匹配最长前缀。各步骤按声明顺序写入模型，同条命令重复出现时由最后一次回显提供事实。Alteon 的 ARP、FDB、OSPF、BGP 导航菜单可以识别，只有相应的数据命令提供业务维度。

解码函数逐行标记已识别的内容。未消费的正文产生 `unparsed_line`，邻居总数与记录不符产生 `count_mismatch`，两者都会将对应维度降为 `partial`。设备拒绝或采集失败记为 `failed`。未知命令收到可用正文时记为 `unknown_command`。

`vendors.Options.OnOutput` 对每条原始回显调用一次，包括重复命令和未注册命令。调用方将原先接收三个参数的回调改为 `func(r vendors.OutputReport)`。其中 `Family` 是声明的命令或前缀，空串表示未注册。`Status`、`Failure`、`Unparsed` 和 `Issues` 分别给出解析状态、标准失败原因、未消费行数和各问题代码的计数。

`make corpus SWTELE_CORPUS=<目录>` 逐台核对原始回显与回调数，默认要求六个厂商都有样本。通过 `SWTELE_VENDOR=ios` 等选项可单独验收一个厂商。空语料、读取失败、未知平台、未识别命令或行、计数不符都会使验收失败。输出仅含聚合计数、已声明的命令族和原因代码。

离线构建会把任何已尝试维度的 `partial` 和 `failed` 计入主机部分成功列表。未请求或平台不支持的维度单独记录。在线采集依据实际计划和回执判定。归档巡检保留本轮已验证的复用证据，排除继承和失败回退。

## 定位算法

1. 先在台账中查管理地址和接口地址。命中即返回 `network_device` 和已知的所属接口，无需 ARP。其余 IP 查全网已解析的 ARP，多个 MAC 或多个未消歧的网络范围对应同一 IP 时返回 `ambiguous`，保留各绑定供按站点、VRF 或 VLAN 核实。按 MAC 可直接查询转发表，VRRP/HSRP 虚拟 MAC 会附带说明。
2. 按设备和规范化端口归并本地单播转发表项。一个 MAC 在同一口跨多个 VLAN 出现只计一次。系统、远端和阻断表项不计入该口学习的终端数量。
3. 对端已识别为受管设备时，该口计入经过口，即使对端自己的 MAC 表项已老化。聚合口按成员判断，堆叠、隧道和 down 口也归入经过口。
4. 明确的 access 模式、STP 边缘口或已识别的终端邻居支持接入判断。邻居维度完整时，沿用根据端口角色识别 edge 的规则。邻居覆盖不足且只有转发表证据的端口列入 `candidates`，每项 `reason` 说明还缺什么证据。
5. 唯一末端口单独学到该 MAC 时返回 `exact`。该口学到多个终端 MAC，或连接 AP、桌面交换机等非受管网络设备时，返回 `behind_unmanaged`。多个已识别末端口返回 `ambiguous`。仍有端口待核实、无法确认唯一位置时返回 `candidate`。只有 ARP 或经过口证据时返回 `gateway_only`。

`locate` 的终端输出和 JSON 均保留候选。路径遇到候选或多个末端口时返回 `unlocated`。轨迹保留竞争端口和无线关联。两次可确认的接入之间出现歧义时，无法据此断言迁移。MAC 表解析失败或不完整时，已学到的末端口只作为候选。

## 拓扑

- `ledger.Remote` 按机箱 MAC、去域名的系统名、管理地址识别远端。机箱标识可以匹配台账中的桥 MAC 或接口 MAC。链路本地管理地址不参与匹配。
- `confirmed` 要求两端都通告对方，而且两条通告往返指向同一对规范化端口。用 MAC 表示的端口标识可匹配远端唯一拥有该 MAC 的物理或管理接口。
- `one_way` 保留实际收到通告的一端。两台设备的邻居覆盖都完整时，风险规则才在观察端报告一次。多个系统的通告表明存在共享网段时，受管邻居以 `shared` 展示。台账外的邻居以 `unmanaged` 展示。
- 跨端风险和拓扑差异查询只比较已确认链路，并要求两端的邻居及所用维度完整。例如 MTU 比较要求两端接口覆盖完整，光衰计算还要求两端光模块诊断覆盖完整。

## 端口指标与趋势

查询、风险和容量共用根模型的端口计算。CRC 与输入错误可能重叠，只对同名计数器逐项比较两次采样，再取较大的入向增量。首个计数没有增量，回退标记重置。若设备报告的距上次清零时长短于两次采样间隔，新总数即使更大也不计算增长。清零发生在基准时刻或更早时不影响后续比较。相同的采集时间沿用原采样。带宽利用率取已采集方向中的较大值。配置 shutdown 或运行态管理关闭的端口计入管理关闭，可回收时长按抖动维度的观测时间计算。

按批次查询时，`trend` 从截止批次确定目标设备和观测键，在窗口内按采样时间排序，同一时刻保留首次发布的实测值。站点、角色和别名取各批次清单。筛选排除的实测值中断对应端口或整机指标的连续区间。只刷新其他维度不会制造断点。已采集该维度但缺少端口或指标时，下一次有效读数只恢复基准，详见[趋势与回收契约](runtime-contract.md#端口趋势与历史回收)。

新增的观测可在每端口指标中保存可选的 `since_clear_ns`。SQLite 在写入时创建 `hist_counter_clear`，以指标、管理地址、设备代际、端口和采样时间关联原始点。原始点过期会一并移除该记录。日汇总在每段保留首点的清零间隔，确保跨日、乱序重算和封存后不会误接增长区间。旧库只读打开时不建表，旧记录缺少该证据时沿用原有判定。

`trend` 依据计数、速率、光功率、CPU、内存或环境各自的维度时间生成数据点。计数和增量以整数输出，每小时增长率使用实际采样间隔。JSON 中实测持平为 `"delta": 0`，计数清零为 `"reset": true`。指标缓存 schema 5 保存各维度时间、设备 ID 和观测键。指标文件缺失时从当前版本的同批设备文件重算，维度时间缺失时跳过该样本。旧版指标和未知 schema 需要从原始快照重新构建。

## 风险目录（check）

| 规则 | 依据 |
|---|---|
| （共同前提） | 光模块类规则只评估接口 up 的物理口：down 口不收不发，读数不反映链路质量 |
| `optics.rx_power` | up 口收光越过模块阈值或无光，区分偏低和偏高（过载） |
| `optics.module` | 温度、电压、偏置、发光越限 |
| `optics.rx_margin` | 收光距下限不足 `margin_db` |
| `optics.lane_imbalance` | 多通道收光差超过 `spread_db` |
| `optics.link_loss` | 对端发光减本端收光超出预算：多模 3 dB，单模 10 dB |
| `optics.swapped` | 与上批次相比模块序列号变化 |
| `counters.error_growth` | 与上批次相比 CRC、错误、giants、runts 增长，计数回退视为清零，不计 |
| `counters.error_history`、`counters.discard_growth`、`capacity.utilization` | 历史累计错包、出向丢包增长、利用率 |
| `flap.recent` | 互联口近期 up/down，默认不含接入口 |
| `flap.logged`、`flap.resets` | 日志中反复 up/down、接口复位次数增长 |
| `health.cpu`、`health.memory`、`health.temperature`、`health.fan_power` | 设备运行状态 |
| `stack.mad_disabled`、`stack.mad_status`、`stack.link`、`stack.member_lost` | 多成员未开 MAD、MAD 异常、IRF 链路 down 或单链路、成员减少 |
| `lag.member_unselected`、`lag.lacp_state`、`lag.single_member`、`lag.same_member` | 聚合异常与冗余不足 |
| `stp.down_port` | 端口被 STP 保护关闭 |
| `routing.peer_down`、`routing.peer_recent`、`routing.peer_lost` | 路由邻居未建立、近期重建、消失 |
| `link.speed_mismatch`、`link.half_duplex`、`link.pvid_mismatch`、`link.one_way` | 链路两端一致性 |

阈值是 assess 参数，可用策略文件（配置项 `policy`）启停或调整。

## 存储

- 相对于 `$GATEWORK_HOME/environments/<环境>/`，台账位于 `data/collections/swtele/batches/<批次>/{manifest.json,devices/<ip>.json}`，原子提交指针为 `data/collections/swtele/latest`。
- 批次体积主要来自设备 MAC 表。资产与设备详情使用设备索引，端点定位与路径会加载全网设备。
- 增长类规则会自动比较上一批次。设备 ID、管理地址、平台或视图改变时重建基线。
- 路由规则通过 `check.Coverage` 派生 `routing_peers`。OSPF、BGP 至少一个完整时进入评估，发现按协议核对覆盖。同一邻居的 VRF、地址族、进程和路由器标识参与区分。

## 配置叠加

- `ledger build --snapshot ID --config-snapshot CONFIG_ID` 使用固定配置快照，核对设备身份、平台、视图及内容摘要，保留清单记录的来源时间。在线派生可通过配置项 `configs` 提供配置。
- Comware 和 NX-OS 的配置解析使用 netops `config.Comware()` / `config.Cisco()`，结果写入 `Device.Config`，即配置意图：端口模式、PVID、允许 VLAN、shutdown、聚合组、VRF、地址、STP 边缘口与 BPDU 保护、vPC、VLAN、STP 全局、IRF 优先级、MAD BFD、静态路由。
- 意图与运行态分开存放。漂移由 `config.*` 规则报告。
- NX-OS 端口默认的管理状态随版本和 `system default switchport shutdown` 而变，所以只认明确写出的 shutdown / no shutdown。

## 批次对比与终端轨迹

- `delta.Compare` 把每台设备展开为带键的事实，用 netops `diff.Maps` 比对。它核对两侧批次的范围、失败、维度及回执，再报告端口状态/速率/描述、光模块序列号、邻居、路由邻居、堆叠角色、聚合成员、VLAN、软件版本。
- 任一批次中该维度未完整采集时，不参与比对。
- 以全网台账定位终端，按 MAC+IP 记录确定的接入口和最近 10 次迁移。最近出现时间取自接入设备本次观测到的 MAC 表，单独刷新 CPU 会沿用原时间。超过 `history_retention.endpoint_days`（回退至 `history_days`，默认 90 天）未见的终端会被清理。

## 在线采集与定时巡检

- `swtele collect --all` 或指定选择器的完整采集 先冻结本轮清单，按各自的登记范围拉取 Fabric 与 Wireless 上游数据，再通过 net-connector 执行所选设备的运行命令与配置读取流程。首次以成功设备建批，以后从最新台账派生。成功设备的本轮回显写入 `raw/`，未选设备和失败设备保留父批事实和采集时间。清单的 `refreshed.hosts` 和 `refreshed.failed` 记录本轮结果。
- 局部刷新从原快照目录或原始缓存读取父批回显，核对设备输入摘要后替换本次执行的命令。无法核验的设备保留父批记录，其采集结果标为不完整。使用 `--max-age` 时，所需维度都完整且有时限内的观测时间才会跳过采集。
- 所有写入先核对采集开始时的最新批次，写完设备、指标与清单后切换 `latest`。固定快照构建和在线采集共用发布日志。重启时按 latest 判断批次及原始输入的提交状态。两个任务同时从同一父批出发时，后发布的任务会收到冲突，可基于最新批次重试。
- 凭据来自环境的 `secrets/devices.env` 中的 `NC_DEVICE_USERNAME` 和 `NC_DEVICE_PASSWORD`。
- `net-connector/vendors/<厂商>` 用 `TelemetryReader` 声明常规遥测，用 `RoutingReader` 声明路由表、OSPF/BGP 和 LLDP/CDP。修改同级驱动后，在 swtele 运行 `go generate ./vendors` 更新内置清单，独立构建直接使用生成文件。
- 版本回显同时提供系统身份与独立的 `version` 维度。逐台软件查询采用该维度的状态和原始采集时间。配置版本保存在 `Device.Config.Version`，清单版本保存在 `Identity.Version`。
- swtele 按解码器声明的维度选择命令，并按所查地址族选择路由表。默认命令以历史实机回显为依据；型号相关的额外探针通过 `extra_commands: true` 启用。详见[各平台的路由范围](forwarding.md)。
- 普通查询读取最近发布批次。独立命令回显、本轮命令收据和配置读取的摘要用于判断是否可复用。同一管理地址的不同身份或逻辑视图分别核对。
- `swtele watch --all` 用 netops `job` 按计划（`schedule` 或 `--every`）采集，用全网拓扑评估本轮成功设备。高危发现与终端迁移作为 netops 事件写入 `data/events/swtele/events.jsonl`，运行记录保存在 `data/jobs/swtele/`。
- 批次保留 `retention_batches` 个（默认 30）。

## 二期厂商

| 包 | 平台 | 语料 | 说明 |
|---|---|---|---|
| `vendors/hillstone` | StoneOS（SG-6000） | 20 台 | HA 角色取自提示符 `(M)/(B)`；光模块 "normal range" 作为告警阈值；`show lacp aggregateN` 用前缀步骤匹配 |
| `vendors/alteon` | Radware Alteon | 8 台 | 菜单式命令；端口按编号命名，管理口为 `mgmt`；IP 接口命名为 `IF<n>`；菜单提示符 `>> …#` 由 clidoc 识别 |
| `vendors/panos` | PAN-OS | 2 台 | 首行回显 `user@host(role)> 命令`；光功率按 mW 换算为 dBm（0 mW 视为无光） |
| `vendors/ios` | IOS / IOS-XE（Catalyst） | 1 台 | 结构与 NX-OS 接近；五张 DOM 阈值表分别解析 |

这四个平台都没有配置叠加。语料中 830 台设备全部可以解码。

已对覆盖六类平台的七台设备运行只读 `collect`，样本包括 Fabric 成员和无线控制器。`watch` 的调度、事件和批次发布使用假 Dialer 验证。

## 未完成

- **补采命令**：`display stp brief`、`show vpc brief`，需实机验证并补解码器。
- **netops 缺口**：
  - `iface` 缺 Vlan-interface、LoopBack、M-GE、SGE、REG、NULL 等族，当前在 `swtele.InterfaceKey` 中补齐。
  - `neighbor` 的 Comware LLDP list 模板支持两种列顺序。遇到长单元格换行时，解码器按列宽识别续行，再与 verbose 的邻居数核对。

设备台账 schema 5 保存设备索引、设备摘要、观测身份、物理端口数量和邻居标识。局部查询先选择地址再加载设备文件。互联查询按双向直接邻居扩展。指定拓扑跳数时，读取范围延伸到展示设备的直接邻居。身份冲突按全网索引判断。刷新时未变化的设备继承数据文件，发布时重算邻接关系。在线设备按维度保存命令计划和采样时间。旧台账需从原始快照显式构建。

### 包边界

`internal/workflow` 按用例拆分为端口、解码、回执、视图和发布流程。读取、发布和指标端口由调用侧定义。`internal/bootstrap` 注入暂存输入和终端证据的实现。`history` 暴露历史投影、查询结果和保留策略，不执行 I/O。`adapter` 通过公开类型交换数据，架构检查禁止反向依赖内部工作流。

### 批次提交与历史回读

文件台账以 `latest` 的切换为提交点。提交前中断会回滚准备目录和原始回显。提交后的归档或清理出错时，调用方仍可取得已发布的批次号，使用 `swtele ledger backfill` 补录。归档可复用本轮已解码的视图及其确切父批。

定向地址查询以所选批次的 ARP 和 FDB 版本为准。少见地址先从地址索引找候选行，长期反复出现的地址按当批表版本限定查找范围。定位报告中的端口学习数取自整张设备表。多目标查询共享外部观测读取，每个目标分别按作用域及观测时间窗生成结果。

发布时冻结 `trunk_limit` 和 `observation_skew`，默认分别为 32 和 30 分钟。局部刷新及重放继承所选基线。跨交换机路径会同时核实两端、邻居、接口、STP、所用聚合和路由采样。证据缺失或超窗时保留可解释的部分路径。批次顺序、时间和重建语义见 [ADR 0003](adr/0003-publication-identity.md)。


## 运行检查与值班决策

在同一批次评估结果上，`priority` 结合清单、策略、拓扑和接口证据生成运维优先级。`internal/workflow.Review` 负责关联技术发现和问题标识，逐项校验规则执行、设备代际、对端身份、各维度采样时间及可比性。`diagnosis` 将问题限定在报障对象，生成可复查的诊断结果。`alert` 对原始问题做升级、静默、抑制、汇总和提醒决策。

值班首页与诊断只读投影。巡检把已发布批次送交 `adapter/sqlite.Alerts`，在同一事务保存决策、告警活动状态、静默命中和各路由待发记录。外部投递离开事务，按路由确认。影子状态单独保留，无法消耗正式事件。维护窗口与投递时间使用决策时钟，证据比较使用各自的设备采样时间。精确批次回放不使用今天的活动状态。配置、分级约定和验收见[值班排障](duty.md)。
