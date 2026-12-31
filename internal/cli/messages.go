package cli

// Chinese texts of the command line.
const (
	errPrefix    = "错误："
	errUsageHint = "（运行 swtele --help 查看用法）"

	shortRoot = "值班摘要、终端定位、端口诊断与维护影响评估"
	longRoot  = `不带参数查看值班摘要。输入 IP、MAC 或设备名直接诊断，输入设备和端口查看该口状态。
只读已有台账。补采需显式使用采集命令或诊断的 --collect，先加 --dry-run 预览。
用 cache import 导入回显，以 ledger build --snapshot ID 生成历史批次。分析命令用 --batch BATCH 读取已解析的批次。`
	rootExamples = `  swtele
  swtele 192.0.2.10
  swtele edge01 GE1/0/1
  swtele diag edge01 GE1/0/1 --detail
  swtele maintenance edge01 GE1/0/1
  swtele impact edge01 --port GE1/0/1 --maintenance
  swtele patrol

  swtele duty
  swtele duty --changes
  swtele doctor
  swtele diag 192.0.2.10 --symptom loss
  swtele risk --triage --explain
  swtele silence list
  swtele cache import DIR --environment lab
  swtele ledger build --environment lab --snapshot ID
  swtele assets software --batch BATCH --environment lab --select id=leaf-a
  swtele ledger diff BEFORE AFTER --environment lab --kind port_state --json
  swtele health --environment lab --select site=hq --collect --max-age 15m`

	flagBatch   = "使用指定的历史台账批次"
	flagJSON    = "以 JSON 输出"
	flagLimit   = "最多显示的行数（0 不限）"
	flagSev     = "只显示不低于该级别的发现：info、low、medium、high、critical"
	flagRule    = "只显示规则 ID 以该前缀开头的发现（可重复）"
	flagWhy     = "同时显示定位经过的互联端口"
	flagConfigs = "兼容旧采集器的配置目录。原生采集只用本轮备份，离线配置请用 cache import 和 ledger build --config-snapshot"

	shortBatches       = "列出台账批次"
	shortDevice        = "设备 360：系统、堆叠、端口汇总"
	shortPort          = "端口台账：状态、速率、VLAN、IP、光模块、计数、邻居"
	shortLocate        = "定位 IP 或 MAC 所在的接入端口"
	shortTopology      = "设备互联拓扑（LLDP/CDP）"
	shortRisk          = "运行风险评估（光模块、错包、抖动、IRF、聚合、路由邻居…）"
	shortReport        = "生成台账与风险汇总报表"
	shortOptics        = "光模块台账与收发光"
	shortCollect       = "在线采集清单中的设备并生成新的台账批次"
	shortWatch         = "按计划定时采集、评估并输出事件"
	flagEvery          = "计划支持 @every、@daily 或 5 段 cron。优先取 schedule，否则快速维度 30m、常规 2h、仅配置 48h"
	flagOnce           = "立即执行一次后退出"
	shortCapacity      = "端口容量：使用率、闲置候选口与热点端口"
	shortErrors        = "错包与丢包：增长、历史累计与利用率"
	shortFlap          = "端口抖动：近期 up/down、日志反复与复位"
	shortHealth        = "设备运行：CPU、内存、温度、风扇电源、IRF/MAD、聚合、路由邻居"
	flagIdleDays       = "down 超过多少天视为闲置候选口"
	flagHot            = "利用率达到多少百分比视为热点"
	flagDetail         = "逐个列出闲置口与热点端口"
	shortHistory       = "终端接入轨迹：首次/最近出现与历史迁移"
	shortDiff          = "比较两个台账批次的变化"
	shortPath          = "两个终端之间的二层转发路径：逐跳端口、VLAN、错包、收光与风险"
	shortAssets        = "资产统计：光模块、软件版本、硬件型号"
	shortAssetOptics   = "光模块按厂商、料号、类型、速率统计，含非原厂与无诊断数量"
	shortAssetSoftware = "软件版本分布；配置 lifecycle 策略后判定合规"
	shortAssetHardware = "硬件型号分布"
	flagNonCompliant   = "只看版本不合规的设备（需配置 lifecycle）"
	flagMaxAge         = "配合 --collect，复用此时限内的完整观测，如 15m、2h"
	shortTrend         = "指标趋势与端口劣化，检查 CRC、丢包、利用率、收光、CPU、内存、温度。按 batches 查最近批次时省略 resolution、from、to"
	flagBatches        = "最近批次数，不可与 --resolution、--from、--to 同用"
	flagSustained      = "只看每个批次都在变差的序列（错包持续增长、收光持续下降…）"
	shortDiscover      = "LLDP/CDP 看到但不在台账中的网络设备，可输出为清单片段"
	shortEndpoints     = "终端清单：IP、MAC、厂商、接入口、首次出现与迁移，可按场景筛选"
	shortDevices       = "设备列表：型号、版本、CPU/内存/温度、健康分，可按运行问题筛选"

	flagSort            = "按该列排序（列名同表头）"
	flagDescOrder       = "降序排序"
	flagPort            = "只看该端口（名称任意写法：GE1/0/1、GigabitEthernet1/0/1）"
	portStatuses        = "up、down、admin-down、standby、testing、monitoring、unknown、err-disabled、stp-down"
	flagStatus          = "端口状态：" + portStatuses
	flagIdle            = "down 超过该时长或从未 up 的端口，如 30d"
	flagFlapping        = "该时长内发生过 up/down 的端口，如 24h"
	flagSpeedBelow      = "速率低于该值的 up 口，如 1G"
	flagMode            = "端口模式：access、trunk、hybrid、routed"
	flagRole            = "拓扑角色：edge（接入）、infra（互联）、stack（堆叠）、unused（未用）、unknown（待核实）"
	flagDesc            = "描述包含该关键字"
	flagVLAN            = "承载该 VLAN 的端口"
	flagMACsAbove       = "学到超过 N 个 MAC 的接入口（疑似私接交换机）"
	flagUtilAbove       = "利用率不低于该百分比的端口"
	flagRateAbove       = "错误率（CRC/入包，0–1）高于该值，如 1e-5"
	flagErrors          = "有 CRC 或输入错误的端口"
	flagGrowing         = "错包较上一批次仍在增长"
	flagHalfDuplex      = "工作在半双工的 up 口"
	flagNoDesc          = "up 但没有描述的物理口"
	flagDescMismatch    = "描述与 LLDP/CDP 对端不符的端口"
	flagDrift           = "运行态与配置意图不一致的端口"
	flagKind            = "错包类别：crc、giants、runts、discards、pause"
	flagAbnormal        = "异常光模块：端口 up 且读数达到预警/告警、无光、余量不足或通道不均"
	flagDark            = "端口 up 但无光"
	flagNoDOM           = "不支持诊断（DOM）的模块"
	flagIdleModule      = "插在 down 或关闭端口上、可回收的模块"
	flagNonOriginal     = "厂商与设备品牌不一致的模块"
	flagSwapped         = "序列号较上一批次变化的模块（被更换）"
	flagLevel           = "最差读数达到该级别：warn、alarm"
	flagVendor          = "模块厂商包含该关键字"
	flagModuleType      = "模块类型或料号包含该关键字，如 SR、LR、AOC"
	flagSpeed           = "端口速率，如 10G"
	flagMarginBelow     = "收光余量低于该 dB 值"
	flagAbnormalMargin  = "--abnormal 判定的收光余量下限（dB）"
	flagAbnormalSpread  = "--abnormal 判定的多通道收光差上限（dB）"
	flagPlatform        = "平台包含该关键字"
	flagModel           = "型号包含该关键字"
	flagVersionFilter   = "软件版本包含该关键字"
	flagStaleConfig     = "配置备份早于运行态超过该时长（或没有配置），如 30d"
	flagCPUAbove        = "CPU 不低于该百分比"
	flagMemAbove        = "内存不低于该百分比"
	flagScoreBelow      = "健康分低于该值"
	flagTempAlarm       = "有传感器达到预警或告警温度"
	flagFanPSU          = "风扇或电源异常"
	flagIRFNoMAD        = "多成员 IRF 未启用 MAD"
	flagIRFSplit        = "IRF 成员数少于配置"
	flagSingleUplink    = "仅观测到一个通向更高层设备的逻辑上联，聚合成员合并计数"
	flagIncomplete      = "有维度未完整采集"
	flagCategory        = "发现类别：runtime、drift、configuration、consistency、capacity"
	flagExclude         = "排除规则 ID 以该前缀开头的发现（可重复）"
	flagRiskDetail      = "逐条列出发现（默认按问题汇总）"
	flagNew             = "只看两批均可判定、较上一批次新增的发现"
	flagResolved        = "只看两批均可判定、较上一批次已消失的发现"
	flagHops            = "同时显示 N 跳内的邻居设备"
	flagLinkState       = "链路状态：confirmed、one-way、shared、unmanaged"
	flagMismatch        = "两端不一致的项：speed、duplex、mtu、pvid、vlans"
	flagAnyMismatch     = "两端有任何不一致的链路"
	flagExactOnly       = "只输出精确定位到接入口的结果"
	flagChangeKind      = "只看该类变化（可重复）：config_port、port_state、neighbor、optics、routing_peer…"
	flagEPVLAN          = "只看该 VLAN 的终端"
	flagSubnet          = "只看该网段的终端，如 192.0.2.0/24"
	flagOUI             = "MAC 前缀（aa:bb:cc）或厂商名关键字（需配置 oui_file）"
	flagEPDesc          = "接入口描述包含该关键字"
	flagBehindUnmanaged = "接在 AP、桌面交换机等非受管设备之后的终端"
	flagNewSince        = "该时长内首次出现的终端，如 1d"
	flagMovedSince      = "该时长内更换过接入口的终端，如 7d"
	flagMovesAbove      = "历史迁移次数超过 N 的终端"
	flagIPConflict      = "同一 IP 对应多个 MAC（IP 冲突）"
	flagFreeBelow       = "可复用端口少于 N 个的设备，排除故障、聚合成员和阻塞端口"
)
