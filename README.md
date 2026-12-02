# swtele

swtele 是网络设备运行态台账。它解析 H3C Comware、Cisco NX-OS、Cisco IOS-XE、Hillstone StoneOS、Radware Alteon 和 PAN-OS 的运行态回显，为每台设备建立厂商无关的对象模型，并在全网台账上提供以下功能：

- IP/MAC 定位到接入端口
- LLDP/CDP 拓扑
- 光模块质量（收光越限、余量、通道不均、链路衰耗）
- 错包增长、端口抖动
- CPU、内存、温度
- IRF/MAD、聚合、STP 与路由邻居的风险发现

读取台账和运行 `report --snapshot` 只使用本地观测、报表策略与显示设置。显式采集和定时巡检才读取连接凭据。

## 安装

使用 Go 1.26 或更高版本安装。

```sh
go install github.com/gatework/swtele/cmd/swtele@v0.3.0
```

## 使用

```
swtele ledger import ~/Documents/Snapshots/devices   # 导入快照，生成台账批次
swtele device SW01                            # 设备 360
swtele port SW01 GE1/0/1                      # 端口台账（含光模块与口下终端）
swtele locate 192.0.2.10 --why                # IP 定位
swtele topology SW01                          # 互联拓扑
swtele risk --severity high                   # 风险
swtele report --format markdown               # 汇总报表
swtele capacity --detail                      # 端口使用率、可回收闲置口、热点口
swtele errors | flap | health                 # 错包、抖动、设备运行专项
swtele ledger rebuild                                # 解析器升级后按来源重放生成新批次
swtele ledger diff                                   # 与上一批次比较
swtele history 192.0.2.10                     # 终端接入轨迹
swtele collect --select site=hq                        # 在线采集（需 inventory 与凭据）
swtele inventory --select site=hq --exclude 'hostname=LAB-*' # 筛选配置清单，包含尚未采集的设备
swtele inventory --select platform=cisco_nxos --exclude id=lab-core --json # 按平台导出清单并排除指定设备
swtele health --collect --select site=hq --exclude 'hostname=LAB-*' --parallel 8   # 采集该站点设备的健康证据
swtele health --collect --max-age 10m                  # 复用十分钟内完整的所需维度
swtele collection status --select site=hq              # 查看各设备最近采集和观测时间
swtele report --export report.md                       # 导出报表并显示终端摘要
swtele collect --select site=hq --json --quiet         # 供程序读取批次结果和采集目录
swtele watch --every '@every 4h'              # 定时采集、评估、输出事件
```

采集目录是 `~/.local/share/gatework/swtele/latest`。原始运行状态在 `raw/`，台账在 `ledger/`。把配置备份放入同一目录下的 `configs/` 后，采集和导入会自动叠加配置。可通过 `GATEWORK_COLLECTIONS_DIR` 更改公共根目录。配置文件 `~/.gatework/swtele.yml` 可选，可设置以下字段：

```yaml
timezone: 8              # 设备时间未带时区时按 UTC+8 解释
inventory: inventory.yml # netops 清单：按管理地址补设备名、平台、站点
policy: policy.yml       # netops assess 策略：启停规则、调整阈值
trunk_limit: 32          # 无邻居通告的 trunk 口学到多少 MAC 视为上联
# configs: ~/Documents/backups  # 使用其他配置来源时指定，文件名为 主机名-管理地址.txt
history_days: 90         # 终端轨迹保留天数
retention_batches: 30    # 保留的台账批次数
ssh: {host_key_policy: strict, connect_retries: 1}
parallel: 16
extra_commands: false    # 是否采集未经实机验证的命令
schedule: "@every 4h"    # watch 的计划
events_file: ~/.local/share/gatework/swtele/events.jsonl
```

在线采集的凭据放在 `~/.gatework/.env`：`NC_DEVICE_USERNAME`、`NC_DEVICE_PASSWORD`。

设计见 [docs/design.md](docs/design.md)。

## 工具设置

`swtele settings show --json` 显示配置来源和路径。用 `swtele settings validate FILE` 检查 YAML 字段及类型。

`swtele settings import FILE --dry-run` 预览默认位置；去掉 `--dry-run` 后，命令在 `~/.gatework/swtele.yml` 建立指向源文件的符号链接。源文件须保留在原处，重复导入同一文件可直接成功，替换已有配置需要 `--replace`。


`swtele inventory` 从设置中的 `inventory` 读取设备清单。用 `--file PATH` 直接选择文件，路径相对当前目录。表格及 `--json` 支持相同的 `--select` 和 `--exclude`，JSON 的 `.result` 是设备数组。此命令无需凭据或台账。

`health`、`risk`、`flap` 使用 `--exclude-rule` 排除规则 ID 前缀，`--exclude` 排除设备。

查询默认读取已保存的台账。使用 `--collect` 时，采集范围来自配置的设备清单。同一表达式中不同字段取交集，同字段的多个值取并集。重复的 `--select` 取并集，随后减去各 `--exclude` 命中的设备。仅指定 `--exclude` 会从工具清单或正在查询的批次中排除设备，空范围的采集连接数为零。`--snapshot DIR` 直接读取快照，在内存中分析。需要建立可重放的台账批次时执行 `swtele ledger import DIR`。

`health`、`flap`、`risk`、`report` 支持 `--fail-on high`。完整结果返回 0，证据不完整或执行失败返回 1，用法和设置错误返回 2，命中指定阈值返回 3，取消返回 130。JSON 结果包含证据来源、观测时间与各采集维度的回执。
型号、厂商与主机名可按大小写无关的精确值或通配符筛选。已有采集回执、系统型号和回显主机名可补全清单中的空字段。厂商从清单或可以确认厂商的设备回显取得。缺少某个字段时，依赖该字段的包含条件无法匹配该设备。

```sh
swtele health --collect --select 'site=hq vendor=H3C model=S51*' --exclude 'hostname=LAB-*'
swtele devices --select 'ip=192.0.2.10-192.0.2.30' --select 'ip=198.51.100.0/28' --exclude 192.0.2.17
swtele ledger import ./snapshots --select 'vendor=Cisco model=N9K*' --exclude 'role=lab'
```
