# 检修前先看影响

已发布的台账是本次分析的依据。检修推演只在内存里撤掉对象，不登录设备、不改配置、不切流量。下列命令也可在 `netops swtele` 下使用。

| 想知道什么 | 输入 |
|---|---|
| 终端为什么慢或掉线 | `swtele 192.0.2.10` |
| 这个接口现在怎么样 | `swtele edge01 GE1/0/1` |
| 拔掉一条上联会怎样 | `swtele maintenance edge01 GE1/0/1` |
| 只知道聚合组，拔其中一根会怎样 | `swtele maintenance edge01 Po1 --each-member` |
| 停掉整个聚合对 VLAN 10 有何影响 | `swtele maintenance edge01 Po1 --vlan 10` |
| 关闭一台交换机会怎样 | `swtele maintenance edge01` |
| 巡检后哪些问题仍要跟进 | `swtele patrol` |

首屏给出结论、批次、关键风险与缺证。复制末行命令可用原设备键和原批次展开同一次分析。`--detail` 逐项列出原路径、剩余路径和共同经过的设备。没有默认读取标准输入的步骤。使用 `--json` 时应同时解析 `status`、`result.maintenance` 和 `evidence.page`。缺证返回 `partial`，退出码 1，仍须保留有效条目。`ok` 表示分析所需证据齐全，**不能据此批准检修**。

## 先分清单根与整组

只指定 `Po1` 会撤掉整组。加 `--each-member` 才会逐根推演，每次只移除一条已确认的活动链路。成员身份冲突、未取得采样或分析触及上限时，查看 `unverified_members` 和 `gaps`。找不到组时不会改为整机推演。

例如两端均有两个活动成员，本端只需一个，对端至少需要两个。拔任意一根后，即使本端仍有活动口，对端也不能维持该聚合。若这是唯一已核实的网关路径，报告标记失联。无法确认对端时，保留本端线速和已知风险，标明缺少双端证据。

`member_scenarios` 按严重程度、失联数、冗余下降数和端口名排序。首页统计取最严重的单次结果，不累加互斥场景。用 `--limit` 和固定批次的 `--offset` 翻页，查看某一根的详细路径时直接指定物理口并加 `--detail`。同名设备只列出当前范围的候选，选择后仍核对设备键和批次。

## 怎样判读

- 先确认检修对象。物理口只撤掉该成员，逻辑口连同其成员一起撤掉，整机同时撤掉本机和所有关联链路。对有完整双端证据的 IRF 物理口单独推演堆叠连通性。无法确认所属堆叠口时保留物理口名称和缺口。
- 先看本机，再看已证实的下游。按设备、VLAN、目标列出结果。下游列表为零时，本机接入口仍可能因唯一上联被撤掉而失去网关路径。`edge_ports` 是接入侧端口数，`potential_macs` 是查询对象本地学到的去重 MAC 数。聚合汇总成员，成员不继承整组 MAC。两项都不能换算成受影响人数。
- 网关必须有台账时刻生效的子网声明，且只有一个同站点、同范围、同 VRF、同 VLAN 的活动三层 VLAN 接口持有该地址。有多个归属、虚拟网关无实际持有者或缺少观测时，逐个列出可核实的核心物理路径。`core_topology` 只能回答双向邻接是否仍然存在。
- 在同一观测窗口检查双向邻接、接口状态、两端允许的 VLAN、标签与 PVID、聚合选中状态、生成树转发。缺少 VLAN 到实例映射时，不把其他实例的转发状态套用到当前 VLAN。移除对象后重新搜索，允许比原路径更长的绕行。未确认的邻接或采样超窗不能证明已失联。
- `lost` 表示原先有路径，移除后没有已知可用路径且未见未决分支。`degraded` 表示路径仍在，但原路径或可用出口减少。`preexisting` 是已有阻断。`unknown` 表示证据还不足。原路径和剩余路径只展示可复核的一条，首跳物理链路、逻辑出口及不同对端分别计数。共同经过的中间设备单独列出。不同对端仍可能共用供电或机房。
- 例如两个活动成员各 10 Gbit/s，撤掉一个后只剩 10 Gbit/s。若原出向速率为 12 Gbit/s，列出 `out_overload`。入、出分别比较，不能相加。最低成员数为 2 时整组不再用于转发。缺速率窗口、LACP 标志或最低成员数时保留缺口。
- `--compare BEFORE --batch AFTER` 只比较两批独立观测。身份、时钟、目标或证据不一致时返回缺口。历史回放只反映当时的台账。推演不预测生成树重新收敛、备用链路协商、动态路由切换、流量哈希、端到端业务成功或业务恢复。`service_verified` 始终为 false。

## 检修后复核

从 `swtele ledger list` 取得检修前后的两个独立批次，将下列示例批次替换为实际值。

~~~sh
swtele maintenance edge01 Po1 --compare 2026-12-30_10-00-00 --batch 2026-12-30_11-00-00 --detail
~~~

看 `comparison` 和 `observed_changes` 判断现场变化，另看 `verdict` 判断再次检修的风险。两次都可达，仍可能出现出口减少、成员变动、共用中转或容量下降。对照对象变化、沿用旧采样、任一必要观测没有推进时显示待核实。不能用推演结果代替新观测。

## 迁移旧脚本

同名设备的单口查询（例如 `swtele edge01 GE1/0/1 --json`）会返回退出码 1、`status=partial` 和空的端口结果数组。按 `evidence.candidates` 中的站点和管理地址选择目标，再带上 `evidence.batch` 重查。检修及影响查询将候选放在 `result.candidates` 中，使用 `--device-key` 和 `--batch` 继续，设备键不唯一时不会执行推演。

`impact` 继续列下游，`impact --maintenance` 与 `maintenance` 共用 `swtele.impact` 的 JSON 契约。文本诊断、影响查询、检修查询和 JSON 统一以退出码 1 表示结果不完整或有运行错误，参数错误为 2。其他专项命令保留原有风险退出码。使用 `set -e` 的脚本应先保留输出，再区分有效的部分结果与执行失败。例如以下代码需有 jq。

~~~sh
rc=0
doc=$(swtele maintenance edge01 Po1 --json) || rc=$?
case "$rc" in
  0|1) ;;
  *) exit "$rc" ;;
esac
printf '%s\n' "$doc" | jq -e 'select(.status == "ok" or .status == "partial") | .result | {candidates, maintenance, gaps}'
~~~

使用 `swtele --help` 代替原先的无参数帮助。已注册命令优先，设备与子命令重名时用 `swtele diag --device 设备名`。所有快捷查询只读。补采需要显式选择目标和维度，并先检查预览。对尚未进入采集清单的生成树或 LACP 详情，重复采集现有命令无法补足证据。

## 分工和兼容

| 负责方 | 实现与边界 |
|---|---|
| SWTele | 解释交换机回显、端口意图与覆盖，判断承载、冗余、网关和检修影响。保留普通 `impact` 的下游列表，增加显式 `--maintenance`，普通检修以 `maintenance.paths` 分页，逐成员以 `maintenance.member_scenarios` 分页，不接受 `--depth`。 |
| NetOps | 提供巡检回执、批次选择、证据及权限。`v3_locations` 追加可空 VLAN，保留 v1、v2 读取与旧写入；只有已授权的写入会升级旧库。 |
| NetOps CLI | 使用同一 SWTele 命令树和调用前缀。综合定位按授权范围、采集、时间、站点、VLAN 和可得的 VRF 约束 IP 与 MAC 关联。旧观测缺范围时降为线索。 |
| MCP | `swtele.impact` 使用环境级 `read`。仅传公开设备键时必须固定 `batch`，结果与下一步不包含管理地址、设备名或本地命令。完整设备详情另需 `sensitive_read`。 |

### MCP 示例

~~~json
{"operation":"swtele.impact","arguments":{"target":"edge01","port":"Po1","maintenance":true,"each-member":true,"vlan":10,"detail":true}}
~~~

任务查询沿用返回的 `batch` 和 `device-key`。需要下一页时保留对象、`vlan` 和 `compare`，使用 `evidence.page.next_offset`。检修与复核均没有隐式补采。缺配置声明、身份冲突和缺历史样本不能靠重复采集当前状态消除。
