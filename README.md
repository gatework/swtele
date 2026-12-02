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
go install github.com/gatework/swtele/cmd/swtele@v0.3.0
```

## 使用

```
swtele import ~/Documents/Snapshots/devices   # 导入快照，生成台账批次
swtele device SW01                            # 设备 360
swtele port SW01 GE1/0/1                      # 端口台账（含光模块与口下终端）
swtele locate 192.0.2.10 --why                # IP 定位
swtele topology SW01                          # 互联拓扑
swtele risk --severity high                   # 风险
swtele report --format markdown               # 汇总报表
swtele capacity --detail                      # 端口使用率、可回收闲置口、热点口
swtele errors | flap | health                 # 错包、抖动、设备运行专项
swtele rebuild                                # 解析器升级后按来源重放生成新批次
swtele diff                                   # 与上一批次比较
swtele history 192.0.2.10                     # 终端接入轨迹
swtele collect site=hq                        # 在线采集（需 inventory 与凭据）
swtele watch --every '@every 4h'              # 定时采集、评估、输出事件
```

数据在 `~/.local/share/gatework/swtele`。配置文件 `~/.gatework/swtele.yml` 可选，可设置以下字段：

```yaml
timezone: 8              # 设备时间未带时区时按 UTC+8 解释
inventory: inventory.yml # netops 清单：按管理地址补设备名、平台、站点
policy: policy.yml       # netops assess 策略：启停规则、调整阈值
trunk_limit: 32          # 无邻居通告的 trunk 口学到多少 MAC 视为上联
configs: ~/Documents/backups  # 配置备份目录（主机名-管理地址.txt），自动叠加
history_days: 90         # 终端轨迹保留天数
retention_batches: 30    # 保留的台账批次数
ssh: {host_key_policy: strict, connect_retries: 1}
workers: 16
extra_commands: false    # 联机采集时是否发送额外探针
schedule: "@every 4h"    # watch 的计划
events_file: ~/.local/share/gatework/swtele/events.jsonl
```

在线采集的凭据放在 `~/.gatework/.env`：`NC_DEVICE_USERNAME`、`NC_DEVICE_PASSWORD`。

设计见 [docs/design.md](docs/design.md)。

## 工具设置

`swtele settings show --json` 显示配置来源和路径。用 `swtele settings validate FILE` 检查 YAML 字段及类型。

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

`ledger import DIR --environment lab --offline` 创建可重放的历史批次。`--batch ID` 按该批次内的身份和观测查询。`--refresh` 在核验父批次的输入后主动派生新批次，`--max-age` 允许沿用满足时限的父批次观测。显式离线或固定批次与在线刷新冲突时，命令返回退出码 2。未配置环境时，普通查询沿用最新台账。`trend`、`history` 和 `diff` 使用已保存的历史记录。
