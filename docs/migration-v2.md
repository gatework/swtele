# SWTele 迁移到 NetOps v2

v2 指 NetOps 依赖和公共操作信封。当前 CLI 使用目录版本 4，已使用 v2 数据目录的安装也应从空目录启用。SWTele 的 Go 模块路径仍为 `github.com/gatework/swtele`。

## 一、先隔离旧数据

1. 停止旧版 `watch` 和自动采集，记录所用环境、配置路径、时区和最近发布的批次 ID。保留原始配置、设备清单、旧数据库和导出目录的只读备份。
2. 同步升级 Fabric、Wireless 生产方及 SWTele。Go 代码中把共享类型的导入统一改为 `github.com/gatework/netops/v2/...`。使用本仓库 `go.mod` 所列配套依赖，按[运行时验收手册](runtime-contract.md)验证独立构建。
3. 选择空的 `GATEWORK_HOME`（默认 `~/.gatework`）并初始化根配置 `gatework.yml`。移除 `GATEWORK_DATA_HOME`、`GATEWORK_CONFIG_HOME` 和模块设置中的 `data_dir`、`events_file`、`netdisco.cache_directory`、`environment`。按[目录表](../README.md)整理每个环境的配置，核对相对引用并单独设置私密凭据。用 `swtele settings import FILE --dry-run` 预览已转换的模块文件，确认后再导入。
4. 在新环境重新生成原生证据和导出。旧批次可在隔离的旧版本中复核，禁止将旧快照手工改版、复制为新缓存或用后续登录结果补写历史身份。回退时停止新版作业，切回备份对应的旧二进制及原目录。

本轮设备模型与指标文件均为版本 5，新建的 SQLite 历史表使用版本 8，端点投影修订号为 9。已有 SQLite 历史表版本 7 保留原键约束读写。仅端点修订过期时按[运维手册](operations.md#升级后核对轨迹和巡检)重放。更早的格式按[观测生命周期](observation-lifecycle.md)隔离重建。创建独立的新数据根，原数据根保留只读。新版不再因发现 `swtele.db` 自动切换归档。仅用能核对设备、命令和原观测时间的原始资料重建，无法核验的资料标注缺口。切换前核对同一环境的 `ledger list`、`cache status --collection`、`ledger changes --gaps` 和历史趋势。

## 二、核对采集、配置和外部来源

- `settings validate` 和启动使用相同的 SSH 限制。连接重试为 0 到 5 次，`host_key_policy: replace` 要求指定 `known_hosts`。显式配置的凭据文件无法加载时报告 `invalid_input`，凭据缺失、越权与取消分别保留各自的错误。离线读取及完整命中已验证的本轮证据时不需要登录设备。
- `timezone` 是固定 UTC 小时偏移，默认 8。设备无时区时间、显示时间和 `watch` 的 cron 计划使用此配置。原来依赖运行主机本地时区的任务要复核下次运行时间。`@every` 仍按时间间隔运行。
- 设备计划先执行固定命令，再根据同轮配置和运行回显决定依赖命令。命令回执的 `collection_id` 标记一次底层采集调用，独立于顶层环境采集 ID。首次读取、故障续采和跨模块复用保留各自的身份状态。多步配置读取按顺序保留重复的守卫命令，维度时间取最早成功观测，备份时间取流程最后的观测。旧配置流程摘要不会命中新版复用校验。
- 传递外部观测时，优先引用同一环境的不可变 `collection_id`。目录方式要求生产方使用 `snapshot.WriteExport`。加载端校验环境、设备 ID、平台、管理地址、视图、完整命令序列和摘要，再投影本次选择内的设备。文件中的 `matched` 降为 `unavailable`，`mismatch` 保留。私有 `WriteDir` 数据仅供原系统内部读取。
- `collect --max-age` 仅复用完整、时效合格且回执与原文一致的批次。缺失或过期会进入新采集，读取失败或损坏则报告存储错误。要保证全程离线，请使用 `--offline` 查询或指定 `--batch`。

## 三、升级调用方并离线验收

每次 `--json` 调用消费标准输出中的一个 `gatework.operation.v2` 文档。用 `operation`、`result_version` 选择解码器，用 `request_id` 关联诊断。先检查退出码、`status`、`issues`，再读取 `result`、`evidence` 和 `next_actions`。部分成功可能仍带可用结果。预览和实际采集的生产方必须分别返回所选模块的 `fabric.collect` 或 `wireless.collect`，结果版本为 1。重复 JSON 字段、多个文档、错误操作和版本都会被拒绝。

| 操作 | 结果版本 |
| --- | --- |
| `devices`、`port`、`errors`、`optics`、`route`、`endpoints`、`topology`、`topology.peers`、`discover` | 2 |
| `assets.hardware`、`assets.optics`、`assets.software` 汇总 | 2 |
| `assets software --detail` | 1，CLI 操作名为 `swtele.assets.software.detail` |
| `risk` | 默认汇总 2，指定规则时默认明细 1。可用 `--detail` 或 `--detail=false` 显式选择 |
| `health`、`flap` | 默认明细 1，`--detail=false` 选择汇总 2 |
| 人工交接、历史回放、`model` 及其他操作 | 1 |

原生操作按完整 ID 声明版本。MCP 只提供已发布证据读取、计划、人工交接和受限的 `swtele.refresh`。把旧的 `.live`、`.collect` 调用改为先授权补采、再固定新证据读取。可切换明细的操作在输出模式中声明允许的版本集合。

Net MCP v2 保留 `swtele_cache_import_preview`，移除写入工具 `swtele_cache_import`。将自动化导入改为在本地执行 `swtele cache import DIR --environment lab --json`，核对 `result.environment`、`result.snapshot` 与预览结果，再按快照 ID 构建台账。

以下命令只检查配置、预览原生范围或读取已有证据。请在有合成清单和样例导出的隔离环境中运行。

```sh
swtele settings validate swtele.yml --json
swtele collect --environment lab --native-only --dry-run --json
swtele assets software --environment lab --offline --json
swtele devices --environment lab --offline --json
```

验收时核对入口的环境与有效清单，检查禁用或未选中的设备未进入查询。用损坏的导出副本验证拒绝行为。在线能力的单元测试使用合成回显和模拟会话。真实设备的命令兼容性、性能及权限范围仍需独立验证。
