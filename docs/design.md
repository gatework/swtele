# swtele 设计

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
快照目录 (<ip>/NN-<cmd>.output + .json)      ← netops store/snapshot 布局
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

可缺失的值都是 `Opt[T]`，"0" 与 "未上报" 不混淆。

## 厂商解码

每条命令在 `clidoc.Step` 中声明解码函数和所供维度。分派先匹配完整命令，再匹配最长前缀。各步骤按声明顺序写入模型，同条命令重复出现时由最后一次回显提供事实。Alteon 的 ARP、FDB、OSPF、BGP 导航菜单可以识别，只有相应的数据命令提供业务维度。

解码函数逐行标记已识别的内容。未消费的正文产生 `unparsed_line`，邻居总数与记录不符产生 `count_mismatch`，两者都会将对应维度降为 `partial`。设备拒绝或采集失败记为 `failed`。未知命令收到可用正文时记为 `unknown_command`。

`vendors.Options.OnOutput` 对每条原始回显调用一次，包括重复命令和未注册命令。调用方将原先接收三个参数的回调改为 `func(r vendors.OutputReport)`。其中 `Family` 是声明的命令或前缀，空串表示未注册。`Status`、`Failure`、`Unparsed` 和 `Issues` 分别给出解析状态、标准失败原因、未消费行数和各问题代码的计数。

`make corpus SWTELE_CORPUS=<目录>` 逐台核对原始回显与回调数，默认要求六个厂商都有样本。通过 `SWTELE_VENDOR=ios` 等选项可单独验收一个厂商。空语料、读取失败、未知平台、未识别命令或行、计数不符都会使验收失败。输出仅含聚合计数、已声明的命令族和原因代码。

## 定位算法

1. **IP → MAC**：查全网 ARP。多台网关一致时取多数；多个不同 MAC 解析到同一 IP 时提示 IP 冲突。
2. **MAC → 端口**：查全网 MAC 表，去重同一端口在不同 VLAN 的表项。
3. **分类**：
   - 对端是受管设备的口（LLDP/CDP 解析到台账设备，聚合按成员判断）、IRF/隧道口、down 口都是经过口。
   - edge 口和面向非受管邻居（AP、IP 电话、桌面交换机）的口是末端口。
4. **结论**：
   - 1 个 edge 末端口为精确；若该口学到多个 MAC，标记为共享接入口。
   - 仅有非受管邻居口时，结论为"位于某某之后"。
   - 多个 edge 末端口为不唯一（漂移、环路或重复 MAC）。
   - 只在互联口上学到时为仅网关可见。
5. VRRP/HSRP 虚拟 MAC 与设备自身 MAC 单独提示。

## 拓扑

- 远端设备按机箱 MAC（设备的桥 MAC 与各接口 MAC）、系统名（去域名）、管理地址解析，但不信任 169.254/16。
- 两端互见为 confirmed，单端可见为 one_way，远端不在台账为 unmanaged。
- 一个端口看到多个邻居为 shared：中间有转发 LLDP 的非网管交换机，这种链路不参与两端一致性检查。

## 端口指标与趋势

查询、风险和容量共用根模型的端口计算。CRC 与输入错误可能重叠，只对同名计数器逐项比较两次采样，再取较大的入向增量。首个计数没有增量，回退标记清零，相同的采集时间沿用原采样。带宽利用率取已采集方向中的较大值。配置 shutdown 或运行态管理关闭的端口计入管理关闭，可回收时长按抖动维度的观测时间计算。

`trend` 依据计数、速率、光功率、CPU、内存或环境各自的维度时间生成数据点。计数和增量以整数输出，每小时增长率使用实际采样间隔。JSON 中实测持平为 `"delta": 0`，计数清零为 `"reset": true`。指标缓存 schema 2 保存各维度时间。首次读取旧缓存时，存储层从同批次的设备文件重算，派生批次在父批清理后仍可独立读取。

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

- `~/.local/share/gatework/swtele/ledger/<批次>/{manifest.json,devices/<ip>.json}` 与 `ledger/LATEST`，均为原子写。
- 830 台设备的批次约 300 MB，主要是 MAC 表。查询时全量加载，约 2 秒。
- 增长类规则会自动比较上一批次。

## 配置叠加

- `import --configs <备份目录>`，或配置项 `configs`，按文件名中的管理地址匹配设备。
- 解析使用 netops `config.Comware()` / `config.Cisco()`，结果写入 `Device.Config`，即配置意图：端口模式、PVID、允许 VLAN、shutdown、聚合组、VRF、地址、STP 边缘口与 BPDU 保护、vPC、VLAN、STP 全局、IRF 优先级、MAD BFD、静态路由。
- 意图与运行态分开存放。漂移由 `config.*` 规则报告。
- NX-OS 端口默认的管理状态随版本和 `system default switchport shutdown` 而变，所以只认明确写出的 shutdown / no shutdown。

## 批次对比与终端轨迹

- `delta.Compare` 把每台设备展开为带键的事实，用 netops `diff.Maps` 比对。覆盖的变化：设备增减、端口状态/速率/描述、光模块序列号、邻居、路由邻居、堆叠角色、聚合成员、VLAN、软件版本。
- 任一批次中该维度未完整采集时，不参与比对。
- 以全网台账定位终端，按 MAC+IP 记录确定的接入口和最近 10 次迁移。最近出现时间取自接入设备本次观测到的 MAC 表，单独刷新 CPU 会沿用原时间。超过 `history_days`（默认 90 天）未见的终端会被清理。

## 在线采集与定时巡检

- `swtele collect [选择器]` 经 net-connector 和 netops `ops.Collect` 执行所选设备的采集清单。首次以成功设备建批，以后从最新台账派生。成功设备的本轮回显写入 `raw/`，未选设备和失败设备保留父批事实和采集时间。清单的 `refreshed.hosts` 和 `refreshed.failed` 记录本轮结果。
- 局部刷新从原快照目录或原始缓存读取父批回显，核对设备输入摘要后替换本次执行的命令。旧批次通过重新解码核对运行态。无法核验的设备沿用父批记录。使用 `--max-age` 时，所需维度都完整且有时限内的观测时间才会跳过采集。
- 所有写入先核对采集开始时的最新批次，写完设备、指标与清单后切换 `LATEST`。两个任务同时从同一父批出发时，后发布的任务会收到冲突，可基于最新批次重试。
- 对在线批次运行 `rebuild` 时，按清单逐台核验并重放回显。任一设备输入无法复原时会报告失败并保留当前批次。
- 凭据来自 `~/.gatework/.env` 中的 `NC_DEVICE_USERNAME` / `NC_DEVICE_PASSWORD`。
- 采集清单只含语料采集时已被全网设备接受的命令。已能解码、但未经实机验证的 `display version` / `show version` 需要 `extra_commands: true` 才会采集。
- `swtele watch`：用 netops `job` 按计划（`schedule` 或 `--every`）采集，用全网拓扑评估本轮成功设备。高危发现与终端迁移作为 netops 事件写入 `events_file`，运行记录保存在 `runs/`。
- 批次保留 `retention_batches` 个（默认 30）。

## 二期厂商

| 包 | 平台 | 语料 | 说明 |
|---|---|---|---|
| `vendors/hillstone` | StoneOS（SG-6000） | 20 台 | HA 角色取自提示符 `(M)/(B)`；光模块 "normal range" 作为告警阈值；`show lacp aggregateN` 用前缀步骤匹配 |
| `vendors/alteon` | Radware Alteon | 8 台 | 菜单式命令；端口按编号命名，管理口为 `mgmt`；IP 接口命名为 `IF<n>`；菜单提示符 `>> …#` 由 clidoc 识别 |
| `vendors/panos` | PAN-OS | 2 台 | 首行回显 `user@host(role)> 命令`；光功率按 mW 换算为 dBm（0 mW 视为无光） |
| `vendors/ios` | IOS / IOS-XE（Catalyst） | 1 台 | 结构与 NX-OS 接近；五张 DOM 阈值表分别解析 |

这四个平台都没有配置叠加。语料中 830 台设备全部可以解码。

## 未完成

- **在线采集与 watch 未经实机验证**：已用假 Dialer 测通 `ops.Collect`、raw 存储、导入的整条链路。
- **补采命令**：`display stp brief`、`show vpc brief`、路由表摘要，需实机验证并补解码器。
- **netops 缺口**：
  - `iface` 缺 Vlan-interface、LoopBack、M-GE、SGE、REG、NULL 等族，当前在 `swtele.InterfaceKey` 中补齐。
  - `neighbor` 的 Comware LLDP list 模板支持两种列顺序。遇到长单元格换行时，解码器按列宽识别续行，再与 verbose 的邻居数核对。
