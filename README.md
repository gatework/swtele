# swtele

swtele 是网络设备运行态台账。它解析 H3C Comware、Cisco NX-OS、Cisco IOS-XE、Hillstone StoneOS、Radware Alteon 和 PAN-OS 的运行态回显，为每台设备建立厂商无关的对象模型，并在全网台账上提供以下功能：

- IP/MAC 定位到接入端口
- LLDP/CDP 拓扑
- 光模块质量（收光越限、余量、通道不均、链路衰耗）
- 错包增长、端口抖动
- CPU、内存、温度
- IRF/MAD、聚合、STP 与路由邻居的风险发现

## 安装

使用 Go 1.26 或更高版本安装。

```sh
go build ./cmd/swtele
```

## 使用

```
swtele cache import DIR --environment lab     # 导入回显，记下快照 ID
swtele ledger build --environment lab --snapshot ID
swtele device SW01                            # 设备 360
swtele port SW01 --port GE1/0/1                      # 端口台账（含光模块与口下终端）
swtele locate 192.0.2.10 --why                # IP 定位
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
configs: ~/Documents/backups  # 配置备份目录（主机名-管理地址.txt），在线采集时叠加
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

可以在 SWTele 设置文件中声明外部观测源。每个来源使用唯一名称，路径相对于该设置文件，指向 Fabric 或 Wireless 导出的命令回显目录。

```yaml
observation_sources:
  - {name: dc-east, kind: fabric, path: exports/fabric/latest}
  - {name: campus-wlan, kind: wireless, path: exports/wireless/latest}
observation_skew: 30m
```

每次发布台账时，SWTele 解析各来源当时的目录，保留命令的采样时间、覆盖状态和来源名称，将观测写入该批次的 `external.json`。批次清单保存文件摘要及逐源摘要。`observation_skew` 控制关联不同采样时间的证据时允许的最大间隔，默认 30 分钟。用 `swtele ledger evpn --batch ID` 查看该批的 Fabric 记录，用 `swtele path access 192.0.2.10 --batch ID` 查看接入证据。`swtele ledger backfill` 可从保留的批次恢复历史索引，即使导出目录已轮换。

`swtele settings import FILE --dry-run` 预览默认位置；去掉 `--dry-run` 后，命令在 `~/.gatework/swtele.yml` 建立指向源文件的符号链接。源文件须保留在原处，重复导入同一文件可直接成功，替换已有配置需要 `--replace`。

### 环境查询与历史批次

`--environment lab` 使用该环境的当前设备清单和共享运行缓存。首次查询即可按清单选择目标。省略选择器时，查询覆盖清单中受支持的平台。普通查询按命令所需的维度和设备平台读取证据，完整且在环境 `runtime_ttl` 内的缓存可直接复用。需要采集时才读取凭据。以下命令可分别用于导入已有回显、离线分析和实时核验。

```sh
swtele cache import DIR --environment lab --select site=campus
swtele devices --environment lab --offline --select site=campus
swtele optics --environment lab --live --select id=leaf --json
swtele locate 192.0.2.10 --environment lab --select role=access
```

`--offline` 仅使用本地回显，可查看过期或部分覆盖的观测。`--live` 要求所选设备在本轮完整提供查询所需的平台维度。多台设备中有失败时，命令输出成功项并以非零状态退出。`--select` 可重复，同一组内任一子句命中即可。设备位置参数与标志同时使用时取交集。`locate` 和 `path` 的位置参数是端点。`risk`、`flap` 和 `health` 的 `--exclude-rule` 按规则前缀过滤发现。`--exclude` 按选择条件排除设备。

查询加 `--collect` 会按清单中的管理地址采集所需维度，可从空台账开始。配合 `--max-age 10m` 时，仅复用覆盖完整且仍在时限内的观测。例如 `swtele health --collect --select site=hq --exclude 'hostname=LAB-*'`。累计计数增长使用实际采样间隔；`risk --new` 和 `risk --resolved` 仅在相邻批次都能判定时报告变化。

JSON 的 `.result` 保存业务结果。`.freshness.devices[]` 按设备列出采集失败码和证据回执。`receipt.dimensions[].commands[]` 给出各条命令的来源及原观测时间。比对查询使用历史台账作为基准时，`.freshness.comparison_batch` 给出基准批次。

例如，已导入 H3C 的 `display version` 后，`swtele assets software --environment lab` 可以直接使用已验证的版本回显。需要联机刷新这条可选命令时，在 `swtele.yml` 中设置 `extra_commands: true`，然后执行 `swtele assets software --environment lab --live`。

用 `swtele ledger build --environment lab --snapshot ID` 从固定运行态快照生成批次。Comware 和 NX-OS 支持配置叠加。先用 `cache import` 导入备份，再加上 `--config-snapshot CONFIG_ID`。批次记录两个来源 ID、设备身份和本次纳入范围。`--snapshot` 用于 `ledger build`，分析命令使用该构建返回的批次 ID。构建无需设备凭据。

`--batch BATCH` 按该批次的身份和观测查询。按选择器查询设备明细或软件资产时，只打开命中设备的数据文件。互联分析还会读取直接邻居，终端定位和路径分析需要全网 ARP 和转发表。`--collect` 采集所选设备并保存台账，配合 `--max-age` 可沿用满足时限的观测。固定批次与在线刷新冲突时返回 2。

`swtele ledger diff BEFORE AFTER --kind port_state --json` 返回 `result.from`、`result.to`、`result.changes` 和 `result.not_comparable`。“未纳入本次范围”表示该侧没有观察该设备。采集失败、维度缺失和其他设备的实际变化可在同一结果中查看。端口状态、协商速率或光模块序列号缺测时，差异记录指明缺测侧及对象。两侧均有充分证据且一致时输出“无变化”。

`swtele risk --batch AFTER --resolved --rule optics.rx_power --json` 依据该批次与父批次（独立构建取前一批次）判断收光告警是否解除。`--new` 反向核对。缺少同一端口、同一通道的有效测量时，`freshness.not_comparable` 给出批次、对象、通道和原因。比较结果不完整时退出码为 1，JSON 保留可用结果。

设备台账使用 schema 3。升级时保留原始资料，运行 `cache import DIR` 后用返回的快照 ID 执行 `ledger build`。旧批次可在 `ledger list` 中识别。未配置环境时，普通查询使用最新台账。升级步骤及脚本迁移见 [v0.9.0 发布说明](docs/releases/v0.9.0.md)。
