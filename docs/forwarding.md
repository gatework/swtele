# 查询地址、网段和网关

`swtele route` 接受 IPv4、IPv6 地址或 CIDR。输入地址时，每台设备在自己的 VRF 和地址族内执行最长前缀匹配，给出接口归属和转发出口。输入网段时，摘要汇总持有该精确前缀的设备、选路协议以及观测到的默认网关。用 `--select` 和 `--vrf` 限定范围。

```sh
swtele route 203.0.113.8
swtele route 203.0.113.0/24
swtele route 203.0.113.0/24 --vrf blue --detail
swtele route 203.0.113.8 --vrf blue --detail
swtele route 203.0.113.8 --batch BATCH_ID --select role=core --vrf blue --json
swtele route 2001:db8::8 --vrf default --offline
swtele route 203.0.113.8 --select id=core-01 --collect
swtele topology peers --protocol ospf --vrf blue --batch BATCH_ID
```

查终端 IP 时，第一行给出所选范围内命中的最长前缀。默认表把同一 VRF 中各设备报告的相同转发路径合成一行。下一跳、出接口、协议、优先级、开销、转发动作或 RIB/FIB 来源有差异时分行显示。用 `--select` 指定一台设备，可以直接看它的选路。用 `--detail` 查看每台设备学到的路由，包括较短的汇总和默认路由。

同一采样时间窗的接口地址和直连路由可以确认终端所在的网段。多台路由设备在同一 VRF 的同一接口上持有相同地址时，摘要只列一次共享网关接口。比如查 `203.0.113.62`，可以同时看到覆盖它的网关接口 `203.0.113.254/24` 和实际命中的 `203.0.113.62/32` 主机路由。本地 VLAN 转发和经 VXLAN 隧道转发各占一行。若不同 VRF 都有直连网段，会保留各自的结果。查询受管设备自己的地址时，还可看到持有该地址的接口以及已确认的网关如何转发。

每台设备在自己的 VRF 内按最长前缀查找。例如，静态 `/32` 和直连 `/24` 同时覆盖一个地址，该地址命中 `/32`。已安装的 FIB 或已选中的 RIB 保留设备给出的全部下一跳。

只有候选路由时，同一前缀先选直连，再选 `Pre` 较小的路由。静态和动态路由使用各自报告的 `Pre`。优先级相同时，只有同协议、同类型且开销可比较的路径才按 `Cost` 择优。等价的不同下一跳一并列出。信息不足时列出候选并提示选路尚待确认。设备选路规则可参见 [Cisco 路由选择说明](https://www.cisco.com/c/en/us/support/docs/ip/enhanced-interior-gateway-routing-protocol-eigrp/8651-21.html) 和 [H3C 路由优先级说明](https://www.h3c.com/en/d_202506/2524612_294551_0.htm)。

下面是一台设备经两个等价下一跳转发的示例。续行沿用上一行的前缀、协议、优先级和开销。

```text
core-01  VRF default  RIB  Destinations: 1  Routes: 2
Destination/Mask  Proto   Pre  Cost  NextHop      Interface
203.0.113.0/24    O_ASE1  150  25    192.0.2.1    XGE1/0/1
                                     192.0.2.2    XGE2/0/1
```

`Pre` 是设备报告的管理距离或路由优先级，`Cost` 是协议度量。`0` 表示设备报告零，`-` 表示该值缺少证据。读取老批次时，若保留的回显通过摘要和采样时间核对，可从对应的路由及下一跳补全默认表的显示字段。历史 JSON 仍按该批次冻结的观测导出。

例如，`blue` 中某台设备的 `Vlan100` 地址是 `203.0.113.1/24`。查 `203.0.113.1` 可以找到持有该地址的接口。查 `203.0.113.8` 时，设备可能通过 `203.0.113.0/24` 直连转发，也可能安装了优先命中的 `203.0.113.8/32`。如果查询 `203.0.113.0` 或 `203.0.113.255`，直连出口的接口掩码可用来识别 IPv4 网络地址和定向广播地址。此时摘要说明地址含义，逐设备明细保留设备报告的 `/32`。

查询 `203.0.113.0/24` 时，`--detail` 和 JSON 给出各设备、各 VRF 覆盖整个网段的最长前缀，以及网段内的更具体路由。例如，`/16` 可以覆盖整个 `/24`，而 `203.0.113.8/32` 只影响一个地址。JSON 的 `covering` 和 `more_specific` 分别保存这两类条目，每条的 `choices` 保留已选下一跳。`more_specific_coverage` 说明更具体路由的并集覆盖了网段的全部（`full`）、部分（`partial`）或零个地址（`none`）。

多台设备在同一网段有三层接口时，每台都可能报告直连路由。默认网关还需要实际使用证据。例如，某设备的默认路由以 `203.0.113.254` 为下一跳，查询可列出这一网关及采用它的设备。出接口上的 ARP 记录与受管接口的 IP、MAC 可以帮助确认持有者，JSON 将这些信息保存在 `gateways` 中。这个结论的范围是有对应默认路由的设备。判断某个终端使用哪台网关，需要该终端自己的默认路由或 DHCP 信息。

精确前缀的已选路由若标记为 OSPF 或 BGP，可确认该设备采用了相应协议的路由。要确认发布设备，需要能关联到该前缀和发布者的 OSPF LSA，或记录该前缀及通告方向的 BGP 邻居通告。已建立的邻居会话可以佐证下一跳的身份。

若某个 VRF 仅命中 `/0`，能确认的是这些设备在该 VRF 查表时会使用默认路由。要判断来自特定端点的流量会经过哪些设备，需要源地址。例如，`swtele path 192.0.2.10 203.0.113.8` 会从源端点的网关追踪并标出证据中断的位置。

用 `--detail` 查看所选范围内每台设备和 VRF 的结果，包括较短的前缀、无匹配和缺表。JSON、CSV 和 Markdown 也可导出明细。查询单个 IP 时，每个等价下一跳各占一行。显式使用 `--sort`、`--limit` 或 `--desc-order` 时，排序和截取作用于明细行。

如果已有核实的命中前缀，默认摘要可在其他观测缺失时给出结果，并在标准错误提示覆盖缺口。逐设备明细和导出按整个所选范围报告状态，覆盖不完整时会保留可用结果并以非零状态退出。读取或存储发生错误时，摘要也会报告失败。

完整 FIB 使用已安装的路由，设备只报告选路结果时使用已选 RIB。递归下一跳和跨 VRF 查找保留原始命中，JSON 的 `resolution` 给出后续查询。配置备份中的静态路由只记录配置意图。

JSON 的 `egress` 描述递归解析后的出口及其 VRF。`addresses` 保留本机出口的实际 IP 和掩码，`next_hop` 是该链路要解析的地址。直连目的使用目的 IP，递归下一跳落在直连网段时使用递归得到的地址。`owners` 列出实际持有该下一跳地址的受管接口，并保留对端 VRF 名称。同名 VRF 中的精确地址匹配可作为地址归属线索。多个接口复用地址时保留所有候选。两端 VRF 名不同时，要求双向 LLDP/CDP 确认两端端口，且地址属于对应的远端接口。聚合接口按已选成员核对。

`peers` 列出会话地址与下一跳相等、VRF 和地址族吻合、状态已建立的 OSPF 或 BGP 邻居。邻居记录给出本地接口时，还要与本跳出口一致。OSPF 记录中的 Router ID 单独保留。BGP 会话可以跨越多跳，物理邻居另见 `physical_ports`。

出口地址、会话和接口归属各保留采样时间，关联时与本次路由查询核对时间窗。IPv6 链路本地地址还需要接口范围才能区分链路，关联其远端接口时要求相符的双向物理邻接。缺少协议邻居证据时仍可按完整的运行表给出最长前缀。

| 查询结果 | 读法 |
| --- | --- |
| `matched` | 已识别出转发出口，或已确认本地接收、广播、丢弃等终止动作 |
| `no_match` | 该设备、VRF 和地址族的完整表中没有匹配的可用路由 |
| `unavailable` | 缺表、表不完整或缺采样时间，无法确认最长匹配 |
| `unresolved` | 已有路由线索，递归、封装或出口关联仍缺证。已确认的前缀和逻辑口保留在结果中 |

物理路由口直接显示。子接口使用已观测的父接口，聚合口列出选中成员，具体流使用哪个成员取决于设备散列。查询单个主机时，VLAN 接口用链路上的下一跳地址核对本机同 VLAN 的 ARP 和 MAC 转发表。已由接口掩码确认的 IPv4 网络地址和定向广播地址在 `subnet_boundary` 中保留接口地址与采样时间，IPv4 点到点 `/31` 的两个地址均按主机地址处理。IPv6 SVI 缺少 NDP 绑定时只显示逻辑口。物理邻居要求 LLDP/CDP 双向指向同一对端口。各项证据须落在同一个采样时间窗内，默认 30 分钟。

`swtele topology peers` 显示 OSPF 邻接与 BGP 会话，可按协议、VRF 或设备筛选。邻居地址确属对端接口、且物理链路满足双向核对时，结果会带上两端口。多跳 BGP 会话可独立存在。JSON 同时提供协议表覆盖状态，用于区分已观测空表和未观测的 VRF。

## 第一次查询

在 `swtele.yml` 中指定 `inventory` 并准备 SSH 凭据后，运行 `bin/swtele collect`。采集器读取各平台的路由表、接口和二层邻居，并按设备配置和发现的 VRF 补采。要把采集范围限定为一台设备，可运行 `bin/swtele collect --select id=core-01`。

运行 `bin/swtele route <目的 IP>` 即可查当前环境最近发布的批次。`--select id=core-01` 将查询限定为该设备，`--batch ID` 固定历史批次。显式使用 `--live` 会联机核验。使用 `--offline` 时只读取本地证据，首次建账前也可读取已有的设备运行缓存。

## 设备回显

各厂商的路由表、OSPF/BGP 和 LLDP/CDP 只读命令由同级 `net-connector` 厂商驱动的 `RoutingCommands()` 声明，包含地址族和是否需要显式启用。默认采集命令已在历史设备回显中核对。快照含这些命令时可直接构建批次。CLI 拒绝、未识别行和回显提供的计数不符分别保留失败或部分覆盖。没有全表总数的命令依赖采集器报告输出是否完整；仅凭正文无法识别恰好截断在完整记录边界的情况。

| 平台 | 默认路由命令 | 路由范围和来源 |
| --- | --- | --- |
| H3C Comware | `display ip routing-table` | 公网 IPv4 已选 RIB |
| Cisco NX-OS | `show ip route vrf all` | 设备列出的各 VRF 的 IPv4 单播已选 RIB |
| Cisco IOS / IOS XE | `show ip route`、`show ipv6 route` | 默认路由域已选 RIB。快照可附带 `show ip route vrf NAME` 和 `show ipv6 route vrf NAME` |
| Hillstone StoneOS | `show ip route` | 按虚拟路由器分表，使用带 FIB 标志的路径 |
| Palo Alto PAN-OS | `show routing fib` | 按虚拟路由器解析已安装的出口。FIB 未给出协议时，协议栏留空 |
| Radware Alteon | `/info/l3/route/dump` | IPv4 RIB 的 best 标记和设备三层接口号 |

`extra_commands: true` 可启用 Comware 的多实例 IPv4 表、IPv6 表和 BGP IPv4 单播邻居、NX-OS 的 IPv6 VRF 表、Hillstone 的 IPv6 表和 IOS 的 IPv6 单播 BGP 邻居。环境缓存查询及 `--live` 按目的地址族选择路由命令。设备端下发可选命令需要启用 `extra_commands`。

`--collect` 按设备的采集配置发布整批结果。本次取得的路由表集替换同一设备的旧表集。只刷新其他维度时，原有路由和采样时间随批次保留。具体型号可能拒绝可选命令。对 RIB、ARP 和 MAC 转发表分别取证的设计可参阅 [IP Fabric Routing Analysis](https://docs.ipfabric.io/8.0/IP_Fabric_GUI/technology_tables/routing_analysis/) 和 [Path Lookup](https://docs.ipfabric.io/latest/IP_Fabric_API/Path_Lookup/)。

## 读取选路属性和 Cisco 单地址回显

JSON 中每条下一跳分别保存 `preference` 和 `metric`，对应表中的 `Pre` 和 `Cost`。Cisco IOS 的方括号中依次是管理距离和度量，NX-OS 使用 preference/metric，Comware 使用 Pre/Cost。Alteon 的 Metr 列提供度量。StoneOS 未标注位置含义的数值组按原顺序保存在 `cost_tuple`，有明确列名时才映射到相应数值字段。PAN-OS 的当前 FIB 输出没有这两列。

快照可包含 Cisco IOS 或 IOS XE 的 `show ip route DEST` 和 `show ip cef DEST`，支持命令缩写 `sh` 以及 `vrf NAME`。这些记录只回答输入的那个地址。以下合成例子中，同一台设备对 `192.0.2.101` 给出了两份答案。

| 点查命令 | 设备报告 | 查询含义 |
| --- | --- | --- |
| `sh ip route 192.0.2.101` | `192.0.2.0/24`，connected，distance 0，metric 0，Vlan8 | 本机 RIB 选择直连网段和逻辑出口 |
| `sh ip cef 192.0.2.101` | `192.0.2.101/32`，attached to Vlan8 | CEF 对这个地址有主机前缀转发项，出口为 Vlan8 |

两份点查分别保留前缀、接口、来源、采样时间及覆盖状态。下一跳描述中的 `from` 单独记作 `reported_from`，表示设备报告的信息来源。OSPF 明确标注的 Advertising Router 才写入 `advertising_router`。单地址回显的覆盖范围限定于对应的地址和 VRF。查询其他主机或整个 CIDR 仍需相应范围的运行表。

## 用运行转发表查询跨网关路径

`swtele path <源 IP> <目的 IP>` 先给出端点和结论。IPv4 跨网关时，每个“三层”分支显示设备、VRF、查询地址、最长匹配前缀、出口及停止位置。`--detail` 增加路由来源、采样时间及接入链路的健康信息。`--format json` 中，`from_branches` 和 `to_branches` 是两端接入段，`routes[].steps` 和 `routes[].stop` 是中间的三层证据。

两端地址位于不同租户或有地址重叠时，分别指定 `--src-scope` 和 `--dst-scope`，或使用 `--src-vrf` 和 `--dst-vrf`。例如 `swtele path 192.0.2.10 203.0.113.10 --src-vrf blue --dst-vrf green`。查询会保留两端范围，在明确的跨域转发步骤缺失处标出断点。

## 快照输入

从设备实际运行的 FIB 或已选 RIB 导出可选的 `forwarding.json`。在构建批次时用 `--forwarding FILE` 指定它。顶层键是对应设备的管理地址，每个设备可以有多个 VRF。每个设备、VRF 与地址族的组合只出现一次。支持 `ipv4` 和 `ipv6`。显式提供的设备表集覆盖该设备从原始回显解析的表集。

表级字段 `source` 可取 `fib` 或 `rib`。已知来源的空表也应填写此项，以便明确区分没有已安装路径和没有已选路由。缺省时根据条目的 `installed` 或 `selected` 证据判断。来源与条目矛盾会使导入失败。

```json
{
  "192.0.2.1": [
    {
      "vrf": "blue",
      "family": "ipv4",
      "source": "fib",
      "observed_at": "2026-05-01T08:01:00Z",
      "coverage": "complete",
      "entries": [
        {
          "prefix": "203.0.113.0/24",
          "protocol": "ospf",
          "installed": true,
          "next_hops": [
            {"action": "via", "address": "198.51.100.2", "interface": "Ethernet1/1"}
          ]
        }
      ]
    }
  ],
  "192.0.2.2": [
    {
      "vrf": "blue",
      "family": "ipv4",
      "observed_at": "2026-05-01T08:01:15Z",
      "coverage": "complete",
      "entries": [
        {
          "prefix": "203.0.113.0/24",
          "protocol": "connected",
          "installed": true,
          "next_hops": [{"action": "connected", "interface": "Vlan100"}]
        }
      ]
    }
  ]
}
```

```sh
swtele cache import ./snapshots
swtele ledger build --snapshot SNAPSHOT_ID --forwarding ./forwarding.json
swtele path 192.0.2.10 203.0.113.10 --batch BATCH_ID
swtele path 192.0.2.10 203.0.113.10 --batch BATCH_ID --detail
```

`observed_at` 填实际采样时间并带时区。默认路由域写 `"default"` 或 `""`。`coverage` 为 `complete` 表示该 VRF 整张表已覆盖，可用空的 `entries` 记录确实无路由。截取的若干前缀应标为 `partial`，查询会指出无法核实最长匹配。`failed`、`unsupported`、`not_requested` 搭配空数组，表示未取得可用表。

设备能给出安装状态时填 `installed`，查询仅使用已安装的条目。只有路由选择结果时填 `selected`，输出注明 RIB，端到端转发仍待核实。同一前缀的等价下一跳全部保存在 `next_hops`，分支分别展示。

来源只提供待比较的路由时，可给相应条目填 `"candidate": true`，在下一跳上填实际取得的 `preference` 和 `metric`。查询结果中的 `selection` 标明推算得到的单条候选（`candidate`）、等价多路径候选（`equal_cost`）或当前无法排出先后的备选（`incomparable`）。

| action | 导入字段 | 本跳含义 |
| --- | --- | --- |
| via | address、interface | 下一跳位于该出口，寻找拥有此地址的受管接口 |
| recursive | address，可选 vrf | 在本机用指定地址递归解析下一跳 |
| lookup | vrf | 在本机指定 VRF 继续查当前目的 |
| connected | interface | 目的在直连网段，或递归下一跳位于此出接口 |
| local | 可选 interface | 本机接收，保留设备报告的接口 |
| broadcast | 可选 interface | 广播目的，终止单播路径追踪 |
| encap | address，可选 vrf | VXLAN 封装的隧道下一跳，叠加层转发待核实 |
| discard | 无 | 命中丢弃路由，停止 |

互联接口有双向邻接时，按对端设备和端口核对下一跳。对端为已观测到地址的三层接口时，下一跳必须属于该口。地址不符时分支停在当前出口。通过二层网段关联时，还要求 VRF 和站点一致，且出口只匹配一个受管接口。到达直连网段后，继续核对目的接入口所属网关和接口。缺少路由、采样超出批次关联窗口、环路以及无法唯一关联的下一跳均保留已知步骤和具体停止原因。每次查询最多展示 64 个分支，每条分支最多 64 次查询。

## 历史重放

导入时，规范化的转发表和原采样时间随设备保存在批次中，每台有转发表的设备在清单中记录 `forwarding_sha256`。读取历史批次时核对这个摘要，原始输入文件移走后仍可复查。导入新快照可更新整张表。在线刷新其他维度时，已有路由表和单地址点查保留原采样时间。点查按设备、VRF、目的地址、RIB 或 CEF 来源分别更新。某一来源的新拒绝或明确无路由会取代该来源的旧答案。接口和路由表的采样时间相隔过久时，查询会在相应分支提示时间差。

SQLite schema 6 在批次归档时索引前缀。查询 IP 可按该地址的祖先前缀找最长匹配，查询 CIDR 还会读取网段内的更具体前缀。每台设备的 VRF、地址族、采样时间、覆盖状态和 RIB/FIB 来源单独保存，重复观测到的同一组路由条目共用索引记录。读取命中条目时会核对其内容的 SHA-256。尚无索引的历史批次可从原台账重放。要为尚未入库的同版本批次建立索引，可执行 `swtele ledger backfill`。详细历史到期后，保留窗口内仍有设备引用的路由条目可继续查询。

Cisco 对 RIB 点查中路由描述块的定义，以及 CEF 输出中 attached、receive 和 nexthop 的说明，分别见 [IOS IP Routing Command Reference](https://www.cisco.com/c/en/us/td/docs/ios/iproute_pi/command/reference/iri_book/iri_pi2.html) 和 [IOS IP Switching Command Reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipswitch/command/isw-cr-book/isw-s1.html)。
