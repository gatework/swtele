# swtele

[运行检查与验收](docs/runtime-contract.md) · [升级与数据隔离](docs/migration-v2.md) · [MCP 证据表](docs/mcp-readiness.md)

swtele 是网络设备运行态台账。它解析 H3C Comware、Cisco NX-OS、Cisco IOS-XE、Hillstone StoneOS、Radware Alteon 和 PAN-OS 的运行态回显，为每台设备建立厂商无关的对象模型，并在全网台账上提供以下功能：

- IP/MAC 定位到接入端口
- IPv4/IPv6 地址和网段查询，关联命中路由、观测到的默认网关、设备及出口
- LLDP/CDP 拓扑与 OSPF/BGP 邻居查询
- 光模块质量（收光越限、余量、通道不均、链路衰耗）
- 错包增长、端口抖动
- CPU、内存、温度
- 设备运行版本、在线时间、时钟与 NTP 状态
- IRF/MAD、聚合、STP 与路由邻居的风险发现

[六平台解析能力与已知边界](docs/vendor-coverage.md) · [设计](docs/design.md) · [缺陷与回归用例](docs/review-v0.md) · [联调验证与运行手册](docs/operations.md) · [MCP 操作、权限与固定批次示例](docs/mcp-readiness.md)

## 从一个问题开始

已有配置和台账时可直接查询。首次运行若缺少项目配置，先显式执行 `netops settings init`。普通查询不会创建配置或登录设备。

~~~sh
swtele
swtele 192.0.2.10
swtele 0200-0000-0001
swtele edge01
swtele edge01 GE1/0/1
swtele maintenance edge01 Po1 --each-member
~~~

不带参数先看值班摘要，查看所有命令用 `swtele --help`。输入 IP、MAC 或设备名开始诊断，设备名加端口直接查该口。只有目标不唯一时才列出候选，不会等待读取标准输入。需要检修时可移除一个物理口、一个聚合或整台设备，核实剩余网关路径、冗余和容量。默认只读已发布批次。见[检修推演与结果判读](docs/maintenance.md)。

## 接班先看全网态势

用 `swtele situation` 找出正在恶化的站点、核心链路和覆盖盲区。常规巡检后的局部补采单列，至少三轮的持续劣化只作观察。命令默认只读。CLI 与 MCP 共用[态势判读与遥测查询](docs/situation.md)。

~~~sh
swtele situation --section sites
swtele situation --section observations --json
swtele telemetry catalog
swtele telemetry coverage --dimension neighbors
swtele telemetry summary --metric crc --batch "$NEW" --compare "$OLD"
~~~

## 每日巡检

用 `swtele review --before "$OLD" --after "$NEW" --json` 或 MCP `swtele_review` 对比台账。端口计数器要核对前驱样本和本轮实采回执。连续两个区间增长才称持续，重置、缺基线或分母缺失时查看对应缺口。计数恢复不证明业务访问恢复。

`swtele patrol` 离线查看台账中的冻结风险，`--changes` 仅列已证变化，`--detail` 显示规则和证据。可用 `swtele ledger list` 选取两次发布，执行 `swtele patrol --before "$OLD" --after "$NEW" --json`。MCP 的 `swtele.patrol` 需要全环境读权限，避免把跨设备链路裁成单端结论。

巡检按每条规则使用的观测时间判断时效。默认快速指标为 30 分钟，其他运行态为 120 分钟，运行配置为 48 小时，环境设置可覆盖这些窗口。未发现异常的规则同样检查时效。过期告警仅供回看，当前影响待核。仅剩一次常规采集时仍需核对回执与台账，不能据此推断变化。

常规两轮需有可核验的调度回执。缺回执只展示最新发布并标明待核。缺明细、未建索引、继承或重放数据、策略变化、设备身份不符、采样时钟未推进及端口缺测均不能证明恢复。历史回填缺少发布时策略也会标记缺口。查询不会补建索引、连接设备或关闭风险。

## 安装

SWTele v0.32.0 使用 NetOps v2.17.0 和 net-connector v0.33.0。独立构建使用仓库中已生成的清单，见[命令清单与离线证据](docs/vendor-coverage.md#离线转发证据)。

发行版使用 Go 1.27 或更高版本，在仓库根目录独立构建。

```sh
GOWORK=off make build
```

构建产物为 `bin/swtele`。升级前请阅读[存储重建说明](docs/adr/0003-publication-identity.md)。旧设备和指标文件、历史库须在独立环境用原始快照重建。跨仓开发时可用 `make check-integration` 和 `make build-integration` 联调同级源码，见[运行手册](docs/operations.md)。

## 使用

接班先运行 `swtele`，需要完整队列时用 `swtele duty`，有具体报障从 `swtele diag` 开始，怀疑台账过期或通知积压时用 `swtele doctor`。三者默认只读。AI 助手可通过 [MCP 排障流程](docs/mcp-readiness.md#从用户报障到复核)查询相同的值班和诊断结果。补采、维护静默和历史处置见[值班手册](docs/duty.md)。

|值班问题|从这里开始|
|---|---|
|接班后最先处理哪一项，有哪些恢复尚未确认？|`swtele duty --changes`|
|为什么核心端口排在前面？|`swtele duty --priority P1 --detail`|
|有人报丢包，怀疑哪段链路？|`swtele diag 192.0.2.10 --symptom loss --detail`|
|修复后原问题还有吗？|`swtele diag 192.0.2.10 --symptom loss --compare "$BEFORE"`，其中 `BEFORE` 是报障时的台账批次|
|端口配置了哪些 VLAN，和上批相比改了什么？|`swtele intent core01 --port GE1/0/24 --batch "$BATCH" --compare "$BEFORE"`|
|端口的实际状态符合配置吗？|`swtele drift core01 --port GE1/0/24 --batch "$BATCH"`，逐项显示差异和证据缺口|
|哪些端口配置发生了变化？|`swtele ledger diff "$BEFORE" "$BATCH" --kind config_port`，历史归档用 `swtele ledger changes --kind config_port`|
|这个接口的 CRC 比上批多了多少？|`swtele measurement 192.0.2.1 --port GE1/0/1 --metric crc --compare "$BEFORE"`|
|接入交换机连到哪台核心？|`swtele dependencies 192.0.2.2 --direction upstream --depth 2`|
|聚合口还剩几条活动链路？|`swtele redundancy 192.0.2.1 --port Bridge-Aggregation1`|
|这个上联端口可能影响哪些下游？|`swtele impact 192.0.2.1 --port GE1/0/1 --depth 2`|
|本次巡检为什么没有提醒？|`swtele duty --decisions` 查看处置，`swtele doctor` 查看投递队列|

```
bin/swtele collect --dry-run                  # 预览本轮设备、命令和上游范围
bin/swtele collect --all                      # 采集并发布台账，供下列查询使用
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
swtele watch --all --every '@every 4h'              # 定时采集、评估、输出事件
```

CLI 使用 `~/.gatework`，也可将 `GATEWORK_HOME` 设为独立的绝对路径。根配置为 `gatework.yml`，目录版本为 4。若原目录已有旧配置，请先选用全新的根目录，按[迁移指南](docs/migration-v2.md)核对配置。由 `--environment campus` 或 `GATEWORK_ENVIRONMENT=campus` 选择环境。运行 `swtele settings show` 核对路径。

在根目录 `gatework.yml` 配置 `layout_version: 4` 和 `collect: {parallel: 50}`。以下路径相对 `environments/campus/`，共享设置写入 `config/environment.yml`。

```yaml
inventory: inventory.yml
ssh: {host_key_policy: strict, connect_retries: 1}
collect:
  max_parallel: 50
  modules:
    fabric: {parallel: 20}
    wireless: {parallel: 10}
freshness: {fast: 30m, runtime: 2h, running_config: 48h}
```

Swtele 继承根配置的 50 路并发，`--parallel` 可临时调整。同机同一环境目录下所有模块共享总额，宿主和服务可以施加更低上限。同模块冲突批次在连接设备前拒绝。实采、补采、实时查询和巡检都会参与准入。跨机器和独立的服务根各自计数。

`netops swtele collect --all --kind runtime --dry-run --json` 可预览设备、命令和 `result.concurrency`。`runtime` 仅采集原生运行态，不继承上一批配置。`running-config` 仅执行配置备份流程及版本识别。`both` 或省略 `--kind` 沿用原有运行态、配置和适用的依赖命令。巡检也支持这三种范围。单一范围不能混入外部配置和旧快照，`--dimension` 则用于按维度选择运行态，和 `--kind` 互斥。复用完整批次时，`--max-age` 同时受运行态和当前配置的有效期限制。只补采运行维度时按运行态时效限制。

模块参数写入 `config/swtele.yml`。自动读取的配置引用应位于该环境的 `config/` 内。

```yaml
timezone: 8              # 设备时间、显示及巡检 cron 使用 UTC+8
policy: policy.yml       # netops assess 策略：启停规则、调整阈值
trunk_limit: 32          # 无邻居通告的 trunk 口学到多少 MAC 视为上联
configs: ../artifacts/backups  # 可选的环境内配置备份（主机名-管理地址.txt）
history_days: 90         # 终端轨迹保留天数
retention_batches: 30    # 保留的台账批次数
extra_commands: false    # 联机采集时是否发送额外探针
schedule: "@every 4h"    # watch 的计划
```

在线采集的凭据放在 `secrets/devices.env`，权限设为 `0600`，字段为 `NC_DEVICE_USERNAME` 和 `NC_DEVICE_PASSWORD`。搬迁时单独交付凭据。

| 用途 | 相对于环境的路径 |
| --- | --- |
| 共享采集记录和历史 | `data/environment.sqlite` |
| 台账和原始证据 | `data/collections/swtele/`，其中 `batches/<批次>/` 保存台账，`latest` 记录已提交的批次 |
| 配置与终端观测 | `data/configurations/swtele/`、`data/observations/swtele/` |
| 调度回执和业务事件 | `data/jobs/swtele/`、`data/events/swtele/events.jsonl` |
| 可重建缓存 | `cache/shared/`、`cache/swtele/` |
| 诊断 | 默认写 stderr，显式开启文件日志后另写 `logs/swtele/` 的轮转 JSONL |

设计见 [docs/design.md](docs/design.md)。

## 工具设置

设备选择、缓存与快照、输出格式和退出码遵循 NetOps v2 公共契约。升级和 JSON 结果版本见[迁移指南](docs/migration-v2.md)。

`swtele settings show --json` 显示实际环境、清单和数据目录来源。用 `swtele settings validate FILE` 校验有效配置及环境引用。仅检查源文件时加 `--syntax-only`。设置 `GATEWORK_LOG_LEVEL=info` 可在 stderr 查阅带请求 ID 的结构化日志。

显式启动的 `watch` 默认每 2 小时巡检一次。单独巡检配置时每 48 小时一次，指定快速指标时每 30 分钟一次。命令行 `--every` 优先于模块 `schedule`，两者均优先于默认周期。缓存可复用时间与巡检周期分别设置。环境的快速指标、其他运行态和配置默认分别可复用 30 分钟、2 小时和 48 小时。

采集和巡检需要明确设备范围或 `--all`，预览可省略。使用 `swtele collect --select site=hq --dimension cpu --dimension memory --max-age 5m --json` 仅刷新过期的运行维度。查看[观测生命周期、回执和恢复流程](docs/observation-lifecycle.md)。

普通 `bin/swtele collect --all` 使用各平台的只读运行命令和配置读取流程。配置了 Netdisco 时，先同步清单，再应用设备选择器。已登记的 Fabric 交换机和 Wireless 控制器由各自工具执行完整采集，范围取其成员清单与本次所选设备的交集。支持自动发现同一环境或同目录的工具配置。独立安装时可指定对应的 Go 可执行文件和配置文件。

```yaml
observation_sources:
  - {name: dc-east, kind: fabric, settings: fabric.yml, executable: /opt/gatework/bin/fabric}
  - {name: campus-wlan, kind: wireless, settings: wireless.yml}
observation_skew: 30m
```

需要独立采集时使用 `swtele collect --all --native-only`，可与 `--dry-run`、`--select` 和 `--exclude` 组合。该模式跳过外部生产方和静态导入。受管调用提供逐设备授权时也只执行原生采集，授权不传递给其他进程。

同一环境的 Fabric 和 Wireless 回执提供 `collection_id` 时，按该 ID 从私有环境库载入 `gatework.observation.v2`。逐台检查设备身份、命令回执、观测维度和原始采样时间。缺失或损坏的投影只影响对应设备，保留其他设备的有效观测。ID 无效时报告错误，不改读目录或最新批次。也可通过 `{name: dc-east, kind: fabric, collection_id: fabric-EXAMPLE}` 固定已有采集，请将示例 ID 替换为本环境的实际回执。固定采集只提供观测，不能代替本轮原生命令。

同一环境中由 `snapshot.WriteExport` 生成的导出目录可以通过 `{name: dc-east, kind: fabric, path: exports/fabric/latest}` 读取。外部证据随台账冻结，并保留逐源摘要、原始采样时间和覆盖状态。`observation_skew` 给出跨来源关联的最大时间差，默认 30 分钟。使用 `swtele ledger evpn --batch ID` 和 `swtele path access 192.0.2.10 --batch ID` 可复查同一批次。`swtele ledger backfill` 可从保留的批次恢复历史索引。

`collect.backed_up` 统计本轮已核验并保存的设备配置数，`import.configured` 统计已解析为配置意图的设备数。

采集时如有设备或来源失败，命令会发布已取得的设备观测并返回非零退出码。`collect --json --quiet` 和 `cache status --collection --json` 的 `.result.readiness` 按业务命令列出可用、部分、缺失和待第二次采样的设备数。`.result.sources` 列出上游采集范围与结果。

`swtele settings import FILE --dry-run` 校验并预览目标。去掉 `--dry-run` 后将文件内容安装为当前环境的 `config/swtele.yml`。相对引用按安装后的目录解释，请将相关清单和策略单独放入该目录。替换已有配置需要 `--replace`。

### 环境查询与历史批次

设备、端口、路由、拓扑、健康和软件资产等普通查询读取当前环境最近发布的台账。首次使用时运行 `bin/swtele collect --all`。使用选择器可限定查询范围，使用 `--batch ID` 可固定批次。

`--environment lab` 选择环境所属的清单、缓存和台账。以下命令可分别用于导入已有回显、离线分析和实时核验。

```sh
swtele cache import DIR --environment lab --select site=campus
swtele devices --environment lab --offline --select site=campus
swtele optics --environment lab --live --select id=leaf --json
swtele locate 192.0.2.10 --environment lab --site hq --vlan 10 --why
# --select 会一并限制可用证据，仅选择接入层可能排除网关 ARP。
```

`--offline` 只读取本地证据。环境尚无台账时，可用于查看已导入的命令缓存。`--live` 要求所选设备在本轮完整提供查询所需的平台维度。多台设备中有失败时，命令输出成功项并以非零状态退出。`--select` 可重复，同一组内任一子句命中即可。设备位置参数与标志同时使用时取交集。`locate` 和 `path` 的位置参数是端点。`risk`、`flap` 和 `health` 的 `--exclude-rule` 按规则前缀过滤发现。`--exclude` 按选择条件排除设备。

查询加 `--collect` 会按清单中的管理地址采集所需维度，可从空台账开始。配合 `--max-age 10m` 时，仅复用覆盖完整且仍在时限内的观测。例如 `swtele health --collect --select site=hq --exclude 'hostname=LAB-*'`。累计计数增长使用实际采样间隔；`risk --new` 和 `risk --resolved` 仅在相邻批次都能判定时报告变化。

JSON 只输出一个 `gatework.operation.v2` 文档，`.result` 保存业务结果。`.evidence.devices[]` 按设备列出采集失败码和证据回执。`receipt.dimensions[].commands[]` 给出各条命令的来源及原观测时间。比对查询使用历史台账作为基准时，`.evidence.comparison_batch` 给出基准批次。

六个平台的版本命令已编入默认采集清单。执行 `swtele collect --all` 或 `swtele watch --all` 即可记录运行版本和设备自报的整机在线时长。查询软件资产可用以下命令。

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

`swtele risk --batch AFTER --resolved --rule optics.rx_power --json` 依据该批次与父批次（独立构建取前一批次）判断收光告警是否解除。`--new` 反向核对。缺少同一端口、同一通道的有效测量时，`evidence.not_comparable` 给出批次、对象、通道和原因。比较结果不完整时退出码为 1，JSON 保留可用结果。

设备台账和指标文件使用 schema 5，新环境的 SQLite 历史库使用 schema 8，已有 schema 7 保留原有约束并可继续读写。更早版本需要隔离重建。保留原库、配置和原始快照，在独立环境按时间顺序执行 `cache import DIR`、`ledger build --snapshot ID`，再用 `ledger list` 核对结果。重建步骤和格式变更见[发布与观测身份决策](docs/adr/0003-publication-identity.md)。Go 调用方见[下游迁移与补丁](docs/downstream.md)。

### 清单、网络登记与资产历史

环境配置中的 YAML 清单提供默认设备身份。`inventory add` 可登记额外设备，`inventory update` 可覆盖名称、站点等指定字段。停用和恢复保存在当前环境的 `data/environment.sqlite`，共享清单继续由原文件维护。配置 Netdisco 后，`inventory sync` 显式联网并同步完整来源。普通清单查询直接读取现有数据。`watch` 每轮重新读取清单；配置 Netdisco 时，默认每 24 小时同步一次，可用 `inventory_sync_interval` 调整。同步失败时报告原因并使用已有清单。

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

同一地址可以属于不同范围。遇到重叠子网时，`--scope` 限定查找范围。`--at` 按该时刻有效的登记版本查找。登记数据按所选环境隔离。

```sh
swtele cache status --environment lab --collection --select id=leaf --json
swtele cache status --environment lab --batch BATCH --json
swtele assets history --environment lab --select id=leaf --from 2026-11-01 --to 2026-12-01 --json
swtele trend --environment lab --batch BATCH --select id=leaf --metric cpu --batches 3 --json
```

`cache status --collection` 同时列出最近采集尝试、最近台账观测、维度计数和回执。`unpublished_attempt` 表示当次尝试尚无对应台账观测。`--batch` 固定设备身份与当时的证据。查旧批次时，今天的采集状态不会覆盖旧结果。

`assets history` 按批次返回设备身份、型号、版本、序列号和光模块观测。时间窗口含起点、排除终点。`system_coverage` 和 `optics_coverage` 分别描述系统和光模块维度，`unobserved` 表示本轮没有测到资产维度。保留下来的文件批次可直接查询。批次写入或回填时，SQLite 在同一事务中保存历史明细与资产观测，详细台账轮转后仍可查到已经归档的资产。

`--offline` 下查询文件台账和 SQLite 历史不会初始化数据目录、重建磁盘索引或写入 SQLite 旁文件。活动 WAL 的已提交观测仍可读取。单设备 `trend` 优先通过可选索引读取所选设备的指标片段，同版本文件缺少索引时读取完整指标文档。文件数、字节数和分配次数见[单设备 trend 基准](qa/trend.md)。

`history IP或MAC` 查询接入轨迹。当前轨迹文件缺失、落后或中间缺少发布记录时，查询会从已归档的证据和保留的批次重放。指定 `--batch ID` 将结果限定在该次发布时可见的记录。只读查询不会修复文件，显式执行 `swtele ledger backfill` 会补录当前格式的发布并重建缺失的轨迹。

时间窗口按采样时刻筛选。按日汇总使用 UTC，按站点或名称筛选时采用每次采样记录的身份，排除区间会中断计数器基线。有待回填批次时，按查询范围在临时 SQLite 库中合并指标。运行账户需要可用的临时空间。大规模待补录数据建议先执行 `swtele ledger backfill`。按 IP 或 CIDR 查询时，历史库会复用内容相同的路由前缀记录。

设备等逐行列表的 JSON 默认返回全部命中项。`--sort` 使用表格列名，`--desc-order` 反向排序。显式传入 `--limit N --offset M` 从排序后第 M 行开始读取，M 从 0 开始。支持分页的列表在 `evidence.page` 返回总数和下一页位置。`--limit 0` 返回余下全部。设备、端口、错包、光模块及拓扑列表的 v2 结果按显示对象给出摘要。用 `device --select id=leaf-01 --json` 取得完整设备模型。健康分缺少观测时返回 `null`。`risk` 的默认 v2 结果按规则和级别统计，`--detail` 或指定 `--rule` 可逐条查看原始发现。软件、硬件和光模块资产按组返回数量及相关字段。按设备或端口查看成员明细可用 `devices`、`port` 或 `optics`。
