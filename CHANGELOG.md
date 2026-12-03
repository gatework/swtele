# Changelog

## 未发布

## v0.15.0（2026-12-03）

- 六个平台的路由表回显可直接进入采集批次。`route <IP>` 按设备和 VRF 做最长前缀匹配，保留等价下一跳、逻辑出口和可核实的物理端口。
- `collect` 默认按平台和型号采集运行状态、设备版本、在线时间和配置备份，并调用所选设备对应的 Fabric、Wireless 采集。采集结果和 `cache status --collection` 展示每个业务查询的证据缺口。
- `route` 等日常查询读取最近发布的批次。首次建账使用 `collect`，显式 `--offline` 可读取已有运行缓存。
- `topology peers` 支持按 OSPF、BGP 和 VRF 查询会话、已确认链路及表覆盖情况。

## v0.14.0（2026-12-03）

- `ledger build --snapshot ID --forwarding FILE` 可同时冻结 IPv4 FIB 或已选 RIB。按批次重放时核对逐设备摘要，保留 VRF、覆盖状态、原采样时间与等价下一跳。
- 管理地址换绑后，采集和刷新会为新设备建立独立基线。趋势按设备 ID 和采样时间分段；路由邻居告警核对相应协议的覆盖和采样时间。
- `watch` 每轮重读清单，已配置的 Netdisco 来源可按 `inventory_sync_interval` 同步。部分成功的单轮巡检保留批次号，并返回失败设备计数与原因。`settings validate` 同时检查保留期、SSH、调度及通知配置。

## v0.13.1（2026-12-03）

- 设备查询、清单和采集范围支持同一平台的不同名称。例如，`platform=palo_alto` 可选中记录为 `panos` 的设备。共享解码器的 IOS 与 IOS XE 仍可分别筛选。
- `settings validate` 和实际运行会检查采集并发数、单设备超时及 SSH 登录和命令超时。非法配置返回退出码 2，错误信息指出配置字段。
- 交互式执行 `collect` 或查询加 `--collect` 时显示设备采集进度。

## v0.13.0（2026-12-03）

- 聚合口存在多条下游链路时，终端定位逐条跟踪并核对整条路径的观测时间。设备型号由当前批次的邻居证据推断，限制查询范围时保留管理身份和端口完整 MAC 数。
- 光模块按实际通道号解析读数与阈值。无诊断能力、暗纤和通道缺测分别处理。交换端口只报告确有测量依据的速率或双工差异，端口别名变化不会产生邻居或聚合成员变更。
- 历史 FDB 分组写入，按地址的历史命中频率选择索引。多目标定位共享外部来源读取，逐目标应用 VRF、VLAN 和观测时间窗。
- 发布中断后按可见批次恢复原始回显与台账。采集成功但后续归档失败时，调用方可取得已发布批次号；再次补录可恢复历史索引。

## v0.12.0（2026-12-02）

- 设备、端口、光模块、拓扑和资产列表的 JSON v2 按显示对象返回摘要，排序和限额先于渲染。用 `device --select id=leaf-01 --json` 查看完整模型，风险用 `risk --detail` 查看单条发现。缺少观测时健康分为 null。
- 已归档批次的接入定位按所选范围读取相关观测，保留证据来源和观测时间。ARP/FDB 历史区分设备明确上报的空表、缺少回显和已裁剪的明细。
- 无正文的设备命令保留缺证状态。地址、查询范围和输出格式的错误在采集或创建报表前返回。
- `devices --json` 返回设备清单中的稳定 ID。按设备查端口、错包或单跳拓扑时，已缓存的对端观测可用于核对角色、邻接和 MAC 数。显式排除的对端不参与核对。
- 日常终端查询使用当前接入历史，指定 `--batch` 时按当批可见的历史复盘。资产分布保留已观测设备的身份，并区分缺少软件版本与未能采集设备。

## v0.11.0（2026-12-02）

- 清单可用 `inventory show <管理地址>` 查看生效字段及各来源，用 `inventory update <管理地址> --inherit site` 交还字段给来源管理。
- 已归档批次的双端路径按目标读取 ARP、FDB 和相关外部观测，保留端口完整 MAC 数量。历史 ARP/FDB 按报告设备筛选，空表和已裁剪批次提供独立证据。固定批次的终端迁移统计只使用当时可见的观测。
- 错包查询按所选计数器判断增长，分别显示入向与出向增量。光模块评级采用查询指定的阈值。单跳拓扑只列直连链路，发现结果按观察设备筛选，YAML 导出可独立读取。
- SQLite 历史库在下次写入时升级到版本 4，为按设备和端口查趋势建立组合索引。六厂商离线语料逐条统计默认采集命令。现场连续采集仍待验证。

## v0.10.0（2026-12-02）

- 设备清单、原始快照、固定台账和 SQLite 历史分别按所选环境读取。离线读取支持含活动 WAL 的台账，并保持数据库、索引及批次文件只读。
- 接入路径、手工拓扑、资产及风险历史保留批次、设备身份与观测时间。可将 Fabric 与 Wireless 的观测固定到台账批次，按原证据复盘。
- 查询先筛选、排序和限额，再输出 JSON、CSV 或文本。按单台设备查看趋势时，可直接读取所选设备的指标片段。
- `report --export` 可同时保存 JSON、Markdown 或文本报表。`collect --max-age` 可复用有效期内的完整证据，`--quiet` 隐藏成功提示，查询时加 `--verbose` 可列出实际刷新的设备。

## v0.9.0（2026-12-02）

升级步骤、JSON 输出变更及 Go 调用方迁移见 [发布说明](docs/releases/v0.9.0.md)。

- 从 `cache import` 返回的快照 ID 执行 `ledger build --snapshot ID`，可指定 `--config-snapshot ID` 叠加配置。批次列表及差异入口统一为 `ledger list`、`ledger diff`。工具设置文件使用 `--settings`，并发使用 `--parallel` 或 YAML 的 `parallel`，按需采集使用 `--collect`。
- 台账 schema 3 索引设备身份与直接邻居，按选择范围读取设备文件。旧派生批次需从原始快照重新构建。
- 批次差异保留两侧的范围、失败及维度缺口。风险比较核验同一端口、同一通道的光功率，证据不足时返回部分结果和退出码 1。

## v0.8.0（2026-12-02）

- 采集按唯一管理地址选择设备。设备清单中的重复地址或 ID 会在建立连接前报错。
- 台账 schema 2 保存各维度的命令计划、时间和缺失证据。刷新和重建后仍可判断是否需要重采。新版本可以读取 schema 1，旧版程序与新版台账请使用不同的数据目录。
- 在线及离线批次都以 `LATEST` 为提交点，中断后恢复批次及对应输入。取消导入时停止调度后续设备。
- `risk`、`health`、`flap` 按规则前缀排除发现的参数改为 `--exclude-rule`。`--exclude` 现在排除设备。增长类风险按实际采样时刻和父批次评估，报表与巡检使用同一规则。
- 修正 Comware 接口地址与 LLDP 覆盖判定、IOS/NX-OS 邻居合并及跨 VRF 网关选择。索引拓扑对端和设备清单，降低重复查询成本。

## v0.7.2（2026-12-02）

- 自动查询现在可以使用已验证的设备版本缓存。extra_commands 控制可选命令的联机采集。Cisco IOS 复用 NetOps 的版本解析。版本回显缺少可识别信息时会报告证据不完整。

## v0.7.1（2026-12-02）

- 更新 Net Connector v0.16.1，环境采集与离线回放使用已修复的配置回执契约。

## v0.7.0（2026-12-01）

- 设备、资产和拓扑查询可直接使用环境清单和运行缓存。实时采集分别报告各维度的证据和失败原因，历史台账仍按指定批次回放。

## v0.6.0（2026-12-01）

- 实时查询部分失败时输出成功设备的数据并返回非零退出码。支持环境缓存导入、预演和状态查询。

- 支持 --environment 选择清单和 SSH 参数。在环境模式下，实时命令输出可供其他工具复用，台账保留当次采集证据。

## v0.4.0（2026-12-01）

- 台账使用 `ledger import/list/rebuild/diff`。原顶层命令在本次版本仍可使用。阈值命中的退出码由 1 调整为 3。
- 普通 JSON 查询使用 `--json` 或 `--format json`，脚本从 `.result` 取数。设置路径由 `.path` 迁移至 `.result.path`。
- 与其他运维工具共享中文帮助、补全、凭据文件和终端契约。

## v0.3.0（2026-12-01）

- 按站点或设备采集后仍可查询全网台账。刷新失败的设备保留原记录，`watch` 只评估本轮成功的设备。
- 端口错包增长、利用率和趋势按实际采样时间计算。首次读到的计数和清零后的计数分别处理，单独刷新 CPU 会保留端口曲线的原采样点。
- 单向链路告警归属观测端。终端定位会列出候选端口和依据，路径与迁移历史只使用已确定的接入位置。
- 补充 Comware 告警、Hillstone 机箱与模块、Alteon 菜单的识别。六厂商语料验收逐条核对回显，并分别统计设备拒绝和采集超时。
- Go 调用方需将 `vendors.Options.OnOutput` 更新为 `func(vendors.OutputReport)`。趋势点的 `Value` 使用 `json.Number` 保留大整数精度，读取 `Delta` 和 `PerHour` 前须检查其 `OK` 字段。指标快照使用 `Device.Collected` 记录各维度采样时间，使用 `Port.Util` 记录利用率。已有台账的趋势缓存会在读取时按新格式重建。

## v0.2.1（2026-12-01）

- 前台查询抑制回车回显。在线采集使用同一份凭据和会话录制环境。
- watch 单次失败返回 2，中断返回 130。watch、report、rebuild 使用全局 JSON 输出，空差异返回数组。

## v0.2.0

- 新增共享设置管理命令和 `ledger import` 入口。台账叠加配置时使用共享备份索引。

## v0.1.0

- 设备对象模型：系统、堆叠/MAD、接口（计数、速率、抖动、光模块 DOM）、聚合、二层（MAC/STP）、三层（ARP、路由邻居）、LLDP/CDP 邻居。
- H3C Comware 与 Cisco NX-OS 回显解码，语料中每条命令 0 未识别行。
- 台账索引、LLDP/CDP 拓扑（confirmed/one_way/shared/unmanaged）与端口角色。
- IP/MAC 定位：经过口与末端口分类、共享接入口、非受管设备之后、虚拟网关 MAC 与 IP 冲突提示。
- 风险目录：光模块、错包增长、抖动、设备健康、IRF/MAD、聚合、STP、路由邻居、链路一致性。
- 配置叠加（Comware/NX-OS）与配置漂移规则（端口模式、允许 VLAN、管理状态、聚合归属、边缘口 BPDU 保护、STP 关闭、配置过旧）。
- 批次对比（diff）、终端接入轨迹（history）、批次保留策略。
- 在线采集（collect，net-connector + netops ops.Collect）与定时巡检（watch，netops job + 事件文件）。
- 光模块类规则只评估接口 up 的物理口（down 口读数不反映链路质量），`optics` 列表对 down 口不评级。
- 设备 360 健康分与主要风险；capacity（闲置口与热点口）、errors、flap、health 专项命令，以及 rebuild。
- 缺少设备凭据时 collect 在连接任何设备之前拒绝运行。
- CLI 按用户视角重写：所有输出中文化（状态、角色、链路、级别、IRF 角色）、统一按配置时区显示、对象渲染为“端口 X”、缺失值不再输出占位符；每个列表输出“匹配 N / 共 M”与数据时间。
- 分析命令接受 netops 选择器位置参数（地址、网段、名称、`role=`/`site=`/`platform=` 等），统一 `--format table|json|csv|markdown`、`--sort`、`--limit`。
- 场景过滤（`query` 包，可组合谓词）：
  - `optics --abnormal/--dark/--no-dom/--idle-module/--non-original/--swapped/--level/--margin-below`，评估列写明原因（如“收光偏高预警”）。
  - `port --status/--idle/--errors/--growing/--flapping/--half-duplex/--speed-below/--util-above/--macs-above/--no-desc/--desc-mismatch/--drift`。
  - 新增 `devices` 列表：`--cpu-above/--mem-above/--temp-alarm/--fan-psu-fault/--score-below/--irf-no-mad/--irf-split/--single-uplink/--stale-config/--incomplete`。
  - `topology --hops/--state/--mismatch`，导出 Mermaid/DOT。
  - `risk` 默认按问题汇总，`--detail`、`--category`、`--exclude`，`--new/--resolved` 与上一批次比较。
  - `capacity --free-below`；`locate --exact-only`。
- 设备 360：型号缺失时由邻居 LLDP/CDP 通告补全（注明来源）、采集覆盖一行汇总、环境、端口与速率分布、邻居与路由邻居列表、错包口。
- 拓扑：对端口 ID 为 MAC 时解析为接口名，同一端口对同一设备的多条通告合并，消除 mgmt0 单向误报；只通告 LLDP Station 或系统名为网卡型号的邻居按终端处理。
- 定位：网关只取路由设备，其中优先作为其他设备默认网关的一台，并显示网段所在的三层接口；其余 ARP 持有者折叠为“另有 N 台”；网络设备自身地址直接回答所属设备与上联口。
- 错误率改为 CRC/入包（上限 100%），errors 先列 up 口与仍在增长的口。
- capacity：配置为 shutdown 的端口计入“管理关闭”，不算可回收闲置口。
- batches 显示时间、设备数、来源（导入/刷新自）与最新标记；diff 无变化时直接说明，有变化时按类别汇总。
- 二期厂商解码：Hillstone StoneOS、Radware Alteon、PAN-OS、Cisco IOS-XE，语料中均为 0 未识别行。
- 数据目录无法确定（HOME 为空）时拒绝运行，避免数据写入当前目录。
- JSON 批次存储；中文命令行 import、batches、device、port、locate、topology、optics、risk、report。
