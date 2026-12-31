# 厂商解析能力与边界

本表描述六种 CLI 语法。设备能否提供某项数据，还取决于驱动、型号、已启用的特性、本次读取范围和命令是否成功。H3C 交换机与无线控制器共用 Comware 解码器，各自使用独立的采集清单。

| 平台与驱动 | 接口、二层与设备状态 | 邻居 | 默认路由证据 | 可选或按设备展开的读取 |
| --- | --- | --- | --- | --- |
| H3C Comware · `h3c`、`h3c_wireless` | 接口、流量、光模块、聚合、ARP、MAC、IRF、MAD、STP 关闭端口 | LLDP 列表和详情、OSPF | 公网 IPv4 已选 RIB | 多实例 IPv4、IPv6、BGP IPv4 单播。控制器的 IRF 和 OSPF 还受型号限制 |
| Cisco NX-OS · `cisco_nxos` | 接口、流量、光模块、聚合、分 VRF 的 ARP、MAC、错误禁用端口 | LLDP、CDP、OSPF、BGP | 各 VRF 的 IPv4 已选 RIB | 各 VRF 的 IPv6 路由表 |
| Cisco IOS / IOS XE · `cisco_ios` | 接口、流量、光模块、EtherChannel、ARP、MAC、错误禁用端口 | LLDP、CDP、OSPF、BGP IPv4 | 默认域 IPv4 和 IPv6 已选 RIB | 指定 VRF 的路由表、BGP IPv6 单播 |
| Hillstone StoneOS · `hillstone` | 接口、带宽采样、光模块、ARP、MAC、HA 角色 | LLDP、OSPF、BGP | 按虚拟路由器读取 IPv4，按 FIB 标志选择已安装路径 | 指定虚拟路由器的 IPv4 表、IPv6 表 |
| Palo Alto PAN-OS · `palo_alto` | 接口、计数器、光模块、ARP、MAC、HA 角色 | LLDP、OSPF | 按虚拟路由器读取 FIB，按实际条目区分地址族 | 暂无额外路由探测 |
| Radware Alteon · `radware` | 编号端口、光模块、trunk、ARP、FDB、HA | 未声明 LLDP 或 CDP 读取 | IPv4 RIB 的 best 标记及三层接口号 | 按运行态读取三层接口 |

默认命令见[遥测清单](../vendors/telemetry_commands_generated.go)和[路由清单](../vendors/routing_commands_generated.go)。[条件清单](../vendors/dependent_generated.go)按特性、已发现的实例及型号控制读取。[注册表](../vendors/registry.go)定义平台别名和离线识别规则。新增默认读取前须经实机验证，再由 net-connector 驱动生成清单。

## 解析和取证规则

- **平台**。优先使用已登记的设备平台。平台未知时，同一命令仅以最后一次响应参与推断。超时、正文拒绝和身份冲突不能作为识别依据，多个有效签名相互矛盾时停止推断。
- **CPU 与内存**。CPU 按五分钟、当前、一分钟的次序取第一个 0 至 100 的有效百分比。内存优先采用设备报告的空闲比例，其次按已用字节与总字节计算。数值为零是有效读数，数值越界、单位换算溢出、只有表头或处理器缺少读数会降低对应维度的覆盖率。NX-OS 和 PAN-OS 的同一条资源命令分别判断 CPU 与内存。Alteon 的 `/stats/sp/allcpu` 和 `/stats/sp/allmem` 分别提供 CPU 和内存证据。
- **设备时钟**。显式时区偏移按秒保留。没有时区的本地时间使用配置的设备时区，缺省为 UTC+8。时区名无法识别且缺少偏移时不推断时间，非法偏移也会被拒绝。
- **接口来源**。Comware、NX-OS、IOS 优先采用接口详情。摘要和计数表仅补缺，过期的 down 或 err-disabled 摘要不会推翻详情中的 up。IOS 按同一行的输入或输出方向归属字节数。
- **VLAN**。Comware 采用明确的 `VLAN permitted`，缺少它时合并 tagged 与 untagged 列表。`None` 表示已知空集，非法列表不能作为允许集合。
- **ARP**。六个平台共用 IPv4 和 MAC 绑定校验。明确的 `INCOMPLETE` 保留未解析状态，无法解析的地址、全零 MAC、越界 VLAN 和溢出的老化时间不提供绑定证据。NX-OS 按 context 或 VRF 分段保存地址和核对条目数。缺少分段标题的旧回显保留原有无作用域表示。无法识别的标题不会沿用上一段 VRF。
- **速率**。StoneOS 使用采样字节数和秒数计算 bit/s。Comware、IOS 和 NX-OS 采用最长观测窗口，不会拼接来自不同窗口的上下行读数。窗口为零或时长溢出时不写入该读数，保留部分覆盖。
- **转发**。PAN-OS 的 `show routing fib` 和离线 `show routing route` 分别保留 `source` 为 `fib` 和 `rib`。即使完整 FIB 为空，同一虚拟路由器和地址族的查询也不会退回 RIB。数量不符时不得据此确认转发。
- **邻居**。PAN-OS 同一接口可有多个邻居，管理地址支持 IPv4 和 IPv6。Alteon 的 OSPF/BGP 仅识别明确的禁用回显。PAN-OS 的 BGP 和 LACP 仅识别成功的空回显。上述命令出现未知数据行时保留 `partial`，不推断邻居或成员。

离线解析还可处理 IOS 的指定目标 RIB/CEF 查询、StoneOS 的逐聚合口 LACP、Alteon 的逐端口统计。Alteon 的导航菜单不提供业务维度。配置叠加仅支持 Comware 和 NX-OS，配置意图与运行态分别保留。

## 迁移与回放

设备台账使用 schema 5。保留旧批次和原始采集，在新目录从原始响应重建台账后验证覆盖率。仅修改文件中的版本号无法恢复旧版丢失的接口、测量窗口或命令归属。接口表按设备顺序编码为数组，含空记录、空名称或重复规范化名称的输入会整体拒绝。

`swtele.model` 回放时仅接纳回执可核验且维度可用的已登记读取。共享命令仅读出有回执支持的字段。IOS 的 VRF 与 StoneOS 的虚拟路由器名称必须是单个受限参数，逐聚合口 LACP 必须带正整数编号。动态命令、VRF 和进程名称不出现在公开模型行中。显式身份冲突会阻止整台设备的模型行和命令证据输出。

## 如何验证

每条回显都有独立的诊断结果。未采集为 `not_requested`，设备拒绝或采集失败为 `failed`，未识别行、无效字段或计数不符会使相应解析结果降级。完整覆盖只说明已读取的内容通过了解码器的核对。无计数的命令若刚好截断在完整记录边界，还需要采集器提供完整性信息。

- `go test . ./vendors/... ./adapter/snapshot ./operator` 在工作区验证合成回显、来源优先级、表编码、命令归属和快照校验。
- `go test ./vendors -run '^$' -fuzz '^FuzzDecodeVendors$' -fuzztime 30s` 在六个平台的默认与可选清单中变换命令和正文，检查诊断计数及模型 JSON 编码。
- [私有语料验收](design.md#厂商解码)单独执行。合成样例和模糊测试无法证明某型号或固件的实机支持范围。

## 离线转发证据

下表列出可从离线回显识别的附加信息。使用合成样例验证解析，尚未完成新增命令的实机验证。默认清单和可选在线命令均未增加。

| 平台 | 生成树与 VLAN 映射 | 其他运行态 |
|---|---|---|
| H3C Comware | `display stp brief`、`display stp region-configuration` | 区分接口允许和实际通过的 VLAN，记录聚合两端端口索引 |
| Cisco NX-OS | `show spanning-tree`、`show spanning-tree mst configuration` | `show interface trunk`、`show lacp interface` |
| Cisco IOS / IOS XE | `show spanning-tree`、`show spanning-tree mst configuration` | `show interfaces trunk`、`show lacp internal`、`show lacp neighbor` |

MST 实例必须有适用于当前 VLAN 的唯一映射，PVST 必须命中对应 VLAN。聚合摘要选中标志不证明 LACP 两端都在同步收发。协议明确 Down 的接口不能证明可转发。缺数据、来源冲突、旧台账未记录新增字段时保留缺口，配置不能替代运行态。

命令目录来自 net-connector v0.33.0 的可选驱动声明。执行 `GOWORK=off go generate ./vendors` 更新目录，执行 `GOWORK=off make check-generated` 在临时目录中重新生成并比较三份清单。旧版驱动缺少读取接口时，生成器会在写入前停止。
