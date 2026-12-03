# swtele

swtele 是网络设备运行态台账。它解析 H3C Comware、Cisco NX-OS、Cisco IOS-XE、Hillstone StoneOS、Radware Alteon 和 PAN-OS 的运行态回显，为每台设备建立厂商无关的对象模型，并在全网台账上提供以下功能：

- IP/MAC 定位到接入端口
- IPv4/IPv6 地址和网段查询，关联命中路由、观测到的默认网关、设备及出口
- LLDP/CDP 拓扑与 OSPF/BGP 邻居查询
- 光模块质量（收光越限、余量、通道不均、链路衰耗）
- 错包增长、端口抖动
- CPU、内存、温度
- 设备运行版本、在线时间、时钟与 NTP 状态
- IRF/MAD、聚合、STP 与路由邻居的风险发现

## 安装

使用 Go 1.26 或更高版本安装。

```sh
make build
```

## 使用

```
bin/swtele collect --dry-run                  # 预览本轮设备、命令和上游范围
bin/swtele collect                            # 采集并发布台账，供下列查询使用
bin/swtele assets software --detail           # 查看各设备版本、在线时间和证据状态
bin/swtele cache status --collection           # 查看各查询的证据缺口
swtele cache import DIR --environment lab     # 使用已有回显时，导入并记下快照 ID
swtele ledger build --environment lab --snapshot ID
swtele device SW01                            # 设备 360
swtele port SW01 --port GE1/0/1                      # 端口台账（含光模块与口下终端）
swtele locate 192.0.2.10 --why                # IP 定位
swtele route 203.0.113.8                      # 查最长匹配、网关接口和各条转发路径，相同路由合并显示
swtele route 203.0.113.0/24                   # 查网段的精确路由、直连或学习设备，以及观测到的默认网关
swtele route 203.0.113.8 --select core-01     # 看指定设备的路由表，等价下一跳分行列出
swtele route 203.0.113.8 --vrf blue --detail  # 查看该 VRF 内各设备的逐表明细
swtele path 192.0.2.10 203.0.113.8            # 从源端点追踪到目的端点
swtele topology peers --protocol bgp          # BGP 会话与有证据的对端链路
swtele topology SW01                          # 互联拓扑
swtele risk --severity high                   # 风险
swtele report --format markdown               # 汇总报表
swtele capacity --detail                      # 端口使用率、可回收闲置口、热点口
swtele errors | flap | health                 # 错包、抖动、设备运行专项
swtele ledger list --environment lab          # 查看设备和端口数量
swtele ledger diff BEFORE AFTER --environment lab
swtele history 192.0.2.10                     # 终端接入轨迹
swtele collect --select site=hq                        # 在线采集（需 inventory 与凭据）
swtele watch --every '@every 4h'              # 定时采集、评估、输出事件
```

台账、历史数据库与采集记录保存在所选环境的 `tools/swtele/`。运行 `swtele settings show` 可查看实际路径。以下示例使用 `~/.gatework/swtele.yml` 为 `campus` 环境设置采集选项。

```yaml
environment: campus
timezone: 8              # 设备时间未带时区时按 UTC+8 解释
inventory: inventory.yml # netops 清单：按管理地址补设备名、平台、站点
policy: policy.yml       # netops assess 策略：启停规则、调整阈值
trunk_limit: 32          # 无邻居通告的 trunk 口学到多少 MAC 视为上联
configs: ~/Documents/backups  # 可选的历史配置目录（主机名-管理地址.txt）
history_days: 90         # 终端轨迹保留天数
retention_batches: 30    # 保留的台账批次数
ssh: {host_key_policy: strict, connect_retries: 1}
parallel: 16
extra_commands: false    # 联机采集时是否发送额外探针
schedule: "@every 4h"    # watch 的计划
events_file: ~/.local/share/gatework/environments/campus/tools/swtele/events.jsonl
```

在线采集的凭据放在 `~/.gatework/.env`：`NC_DEVICE_USERNAME`、`NC_DEVICE_PASSWORD`。

设计见 [docs/design.md](docs/design.md)。

## 工具设置

设备选择、缓存与快照、输出格式和退出码遵循[网络运维 CLI 契约](https://github.com/gatework/netops/blob/v0.18.0/docs/cli-contract.md)。

`swtele settings show --json` 显示配置来源和路径。用 `swtele settings validate FILE` 检查 YAML 字段及类型。

普通 `bin/swtele collect` 使用各平台的只读运行命令和配置读取流程。配置了 Netdisco 时，先同步清单，再应用设备选择器。已登记的 Fabric 交换机和 Wireless 控制器由各自工具执行完整采集，范围取其成员清单与本次所选设备的交集。支持自动发现同一环境或同目录的工具配置。独立安装时可指定对应的 Go 可执行文件和配置文件。

```yaml
observation_sources:
  - {name: dc-east, kind: fabric, settings: fabric.yml, executable: /opt/gatework/bin/fabric}
  - {name: campus-wlan, kind: wireless, settings: wireless.yml}
observation_skew: 30m
```

已有导出目录可以通过 `{name: dc-east, kind: fabric, path: exports/fabric/latest}` 读取。外部证据随台账冻结，并保留逐源摘要、原始采样时间和覆盖状态。`observation_skew` 给出跨来源关联的最大时间差，默认 30 分钟。使用 `swtele ledger evpn --batch ID` 和 `swtele path access 192.0.2.10 --batch ID` 可复查同一批次。`swtele ledger backfill` 可从保留的批次恢复历史索引。

`collect.backed_up` 统计本轮已核验并保存的设备配置数，`import.configured` 统计已解析为配置意图的设备数。

采集时如有设备或来源失败，命令会发布已取得的设备观测并返回非零退出码。`collect --json --quiet` 和 `cache status --collection --json` 的 `.result.readiness` 按业务命令列出可用、部分、缺失和待第二次采样的设备数。`.result.sources` 列出上游采集范围与结果。

`swtele settings import FILE --dry-run` 预览默认位置；去掉 `--dry-run` 后，命令在 `~/.gatework/swtele.yml` 建立指向源文件的符号链接。源文件须保留在原处，重复导入同一文件可直接成功，替换已有配置需要 `--replace`。

### 环境查询与历史批次

设备、端口、路由、拓扑、健康和软件资产等普通查询读取当前环境最近发布的台账。首次使用时运行 `bin/swtele collect`。使用选择器可限定查询范围，使用 `--batch ID` 可固定批次。

`--environment lab` 选择环境所属的清单、缓存和台账。以下命令可分别用于导入已有回显、离线分析和实时核验。

```sh
swtele cache import DIR --environment lab --select site=campus
swtele devices --environment lab --offline --select site=campus
swtele optics --environment lab --live --select id=leaf --json
swtele locate 192.0.2.10 --environment lab --select role=access
```

`--offline` 只读取本地证据。环境尚无台账时，可用于查看已导入的命令缓存。`--live` 要求所选设备在本轮完整提供查询所需的平台维度。多台设备中有失败时，命令输出成功项并以非零状态退出。`--select` 可重复，同一组内任一子句命中即可。设备位置参数与标志同时使用时取交集。`locate` 和 `path` 的位置参数是端点。`risk`、`flap` 和 `health` 的 `--exclude-rule` 按规则前缀过滤发现。`--exclude` 按选择条件排除设备。

查询加 `--collect` 会按清单中的管理地址采集所需维度，可从空台账开始。配合 `--max-age 10m` 时，仅复用覆盖完整且仍在时限内的观测。例如 `swtele health --collect --select site=hq --exclude 'hostname=LAB-*'`。累计计数增长使用实际采样间隔；`risk --new` 和 `risk --resolved` 仅在相邻批次都能判定时报告变化。

JSON 的 `.result` 保存业务结果。`.freshness.devices[]` 按设备列出采集失败码和证据回执。`receipt.dimensions[].commands[]` 给出各条命令的来源及原观测时间。比对查询使用历史台账作为基准时，`.freshness.comparison_batch` 给出基准批次。

六个平台的版本命令已编入默认采集清单。执行 `swtele collect` 或 `swtele watch` 即可记录运行版本和设备自报的整机在线时长。查询软件资产可用以下命令。

```sh
swtele assets software --environment lab
swtele assets software --detail --offline --environment lab
swtele assets software SW01 --detail --live
swtele assets software SW01 --detail --batch BATCH --json
```

`--detail` 按设备显示版本、在线时长、版本观测时间和证据状态。配置 `lifecycle` 后显示策略结论。`--live` 只执行该平台的版本命令。在线时长取采样时刻的读数，JSON 字段 `uptime_seconds` 的单位为秒，缺失为 `null`。旧台账缺少版本证据时显示未采集，可从原始快照重建。

在本地验证版本归档时，执行 `SWTELE_VERSION_INDEX=/path/to/versions-index.json go test -count=1 -v -run TestPrivateVersionIndex ./internal/corpus`。验证会核对原回显摘要、观测时间、运行版本、在线时长是否可解析及命令覆盖，仅输出汇总数量。

用 `swtele ledger build --environment lab --snapshot ID` 从固定运行态快照生成批次。Comware 和 NX-OS 支持配置叠加。先用 `cache import` 导入备份，再加上 `--config-snapshot CONFIG_ID`。批次记录两个来源 ID、设备身份和本次纳入范围。`--snapshot` 用于 `ledger build`，分析命令使用该构建返回的批次 ID。构建无需设备凭据。快照中的设备路由回显会随批次冻结，也支持用 `--forwarding FILE` 导入规范化表。详见[路由查询与跨网关路径](docs/forwarding.md)。

`--batch BATCH` 按该批次的身份和观测查询。按选择器查询设备明细或软件资产时，只打开命中设备的数据文件。互联分析还会读取直接邻居，终端定位和路径分析需要全网 ARP 和转发表。`--collect` 采集所选设备并保存台账，配合 `--max-age` 可沿用满足时限的观测。固定批次与在线刷新冲突时返回 2。

`swtele ledger diff BEFORE AFTER --kind port_state --json` 返回 `result.from`、`result.to`、`result.changes` 和 `result.not_comparable`。“未纳入本次范围”表示该侧没有观察该设备。采集失败、维度缺失和其他设备的实际变化可在同一结果中查看。端口状态、协商速率或光模块序列号缺测时，差异记录指明缺测侧及对象。两侧均有充分证据且一致时输出“无变化”。

`swtele risk --batch AFTER --resolved --rule optics.rx_power --json` 依据该批次与父批次（独立构建取前一批次）判断收光告警是否解除。`--new` 反向核对。缺少同一端口、同一通道的有效测量时，`freshness.not_comparable` 给出批次、对象、通道和原因。比较结果不完整时退出码为 1，JSON 保留可用结果。

设备台账使用 schema 3。升级时保留原始资料，运行 `cache import DIR` 后用返回的快照 ID 执行 `ledger build`。旧批次可在 `ledger list` 中识别。未配置命名环境且已有台账时，普通查询默认读取最新批次。升级步骤及脚本迁移见 [v0.9.0 发布说明](docs/releases/v0.9.0.md)。

### 清单、网络登记与资产历史

环境配置中的 YAML 清单提供默认设备身份。`inventory add` 可登记额外设备，`inventory update` 可覆盖名称、站点等指定字段。停用和恢复保存在当前环境的 `swtele.db`，共享清单继续由原文件维护。配置 Netdisco 后，`inventory sync` 显式联网并同步完整来源。普通清单查询直接读取现有数据。`watch` 每轮重新读取清单；配置 Netdisco 时，默认每 24 小时同步一次，可用 `inventory_sync_interval` 调整。同步失败时报告原因并使用已有清单。

```sh
swtele inventory list --environment lab --select site=campus --json
swtele inventory list --environment lab --select platform=cisco_nxos --exclude id=lab-core --json
swtele inventory show 192.0.2.9 --environment lab --offline --json
swtele inventory update 192.0.2.9 --environment lab --inherit name,site
swtele inventory remove 192.0.2.9 --environment lab
swtele inventory list --environment lab --disabled
swtele inventory restore 192.0.2.9 --environment lab
swtele network scope add office --environment lab --kind vrf
swtele network subnet add office-lan --environment lab --scope office --cidr 192.0.2.0/24
swtele network subnet show 192.0.2.9 --environment lab --scope office --at 2026-12-01T09:00:00+08:00
```

同一地址可以属于不同范围。遇到重叠子网时，`--scope` 限定查找范围。`--at` 按该时刻有效的登记版本查找。默认数据根为 `~/.local/share/gatework`，可通过 `GATEWORK_DATA_HOME` 指定。SWTele 使用 `environments/<环境>/tools/swtele/`，未选环境时名称为 `default`。显式配置的旧 `data_dir` 继续按原有布局解析。

```sh
swtele cache status --environment lab --collection --select id=leaf --json
swtele cache status --environment lab --batch BATCH --json
swtele assets history --environment lab --select id=leaf --from 2026-11-01 --to 2026-12-01 --json
swtele trend --environment lab --batch BATCH --select id=leaf --metric cpu --batches 3 --json
```

`cache status --collection` 同时列出最近采集尝试、最近台账观测、维度计数和回执。`unpublished_attempt` 表示当次尝试尚无对应台账观测。`--batch` 固定设备身份与当时的证据。查旧批次时，今天的采集状态不会覆盖旧结果。

`assets history` 按批次返回设备身份、型号、版本、序列号和光模块观测。时间窗口含起点、排除终点。`system_coverage` 和 `optics_coverage` 分别描述系统和光模块维度，`unobserved` 表示本轮没有测到资产维度。保留下来的文件批次可直接查询。批次写入或回填时，SQLite 在同一事务中保存历史明细与资产观测，详细台账轮转后仍可查到已经归档的资产。

`--offline` 下查询文件台账和 SQLite 历史不会初始化数据目录、重建磁盘索引或写入 SQLite 旁文件。活动 WAL 的已提交观测仍可读取。单设备 `trend` 优先通过可选索引读取所选设备的指标片段，旧文件自动走完整指标文档。文件数、字节数和分配次数见[单设备 trend 基准](qa/trend.md)。

`history IP或MAC` 查询当前环境持久保存的接入轨迹，查无匹配时返回空结果。仅在尚未生成轨迹文件时读取最新保留批次。`--batch ID` 返回该批次当时可见的记录。

SQLite 历史库可离线读取 schema 1 至 5。schema 4 索引设备和端口的原始采样与按日汇总。schema 5 增加路由前缀索引，用于按 IP 或 CIDR 查询。写入新批次或执行 `swtele ledger backfill` 会给保留的历史观测建索引。各批次保留原采样时间，内容相同的路由表共享前缀记录。文件台账有独立的格式版本。

设备等逐行列表的 JSON 默认返回全部命中项。`--sort` 使用表格列名，`--desc-order` 反向排序。显式 `--limit N` 截取排序后的结果，`--limit 0` 返回全部。设备、端口、错包、光模块及拓扑列表的 v2 结果按显示对象给出摘要。用 `device --select id=leaf-01 --json` 取得完整设备模型。健康分缺少观测时返回 `null`。`risk` 的默认 v2 结果按规则和级别统计，`--detail` 或指定 `--rule` 可逐条查看原始发现。软件、硬件和光模块资产按组返回数量及相关字段。按设备或端口查看成员明细可用 `devices`、`port` 或 `optics`。
