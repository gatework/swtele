# swtele 联调验证与运行手册

值班流程、临时静默、影子评估、正式通知及回退见[值班排障与告警治理](duty.md)。

## 确认使用的代码

只验证本轮共享巡检选批时可将 `netops` 和 `swtele` 放在同一父目录，运行 `SWTELE_INTEGRATION=netops make check-integration`。该模式仅替换本地 NetOps，其他模块沿用锁定依赖。默认联调模式仍核对全部同级仓库。

独立构建使用 `GOWORK=off make build`。跨仓联调时，将 `netops`、`net-connector`、`netparse`、`expect`、`fabric`、`wireless` 和 `swtele` 放在同一个父目录。在 swtele 根目录执行以下命令。

```sh
make check-integration
make soak-integration SWTELE_SOAK_BATCHES=12
make fuzz-integration FUZZTIME=30s
make build-integration
go version -m bin/swtele
```

[联调脚本](../qa/check-integration.sh) 在临时 HOME 中构造单主模块的工作区，用临时路径指向上述六个同级仓库。检查输出中的 Go 版本、模块路径和目录。替换模块的版本栏表示依赖图中的要求，实际代码来自所列本地目录。记录各仓库的提交、未提交变更及构建产物摘要，避免把工作区联调产物当作正式版分发。脚本直接读取相邻目录。若有人同时改动这些目录，将七个模块的同一组源码复制到独立父目录，在其中执行检查。复制时要包括未跟踪的新增文件和嵌入资源。

`check-integration` 执行标准文件、格式、vet、lint、架构、全仓随机顺序竞态测试、漏洞和模块校验。`go mod verify` 校验下载缓存，本地工作区源码仍需单独核对。发布前，先核对模块依赖和校验和，在不依赖工作区、标签及本地路径的干净副本中执行 `GOWORK=off make check` 和 `make build`。其中 `make check` 还会检查 `go mod tidy -diff`。按[下游迁移](downstream.md)依次复核 CLI 和 MCP。

共享投影依赖 `netparse/observation` 和 `netops/v2/store/environment` 的新接口。更新依赖后先执行 `GOWORK=off go list -mod=readonly -deps ./... >/dev/null` 确认这些导入已能解析，再运行独立门禁。

[恢复演练](../internal/bootstrap/recovery_soak_test.go) 仅使用临时目录和合成快照。每轮两个独立实例读取相同的最新批次后争用发布权。每三轮一次，在文件提交后注入归档错误，重新打开环境并回填。批次数至少为 4。验收要求如下。

- 每轮仅一方提交，另一方收到并发更新错误。回拨时钟或复用发布时间仍产生递增批次号。
- 注入故障时返回已提交的批次号。重新打开后能找到它，恢复时只补录一次。
- 文件轮转至两个批次后，所有历史批次仍能逐一从 SQLite 读出原始采样时间。复跑回填无新增。

全仓竞态测试还包括[强制终止写入进程](../adapter/store/crash_test.go)。子进程换入新快照并持有发布锁，测试在写入清单前将它停止。再次打开环境必须恢复前一批快照，后续批次不能复用已预留的编号。演练不模拟主机掉电、磁盘硬件故障或全网负载。另在拥有已落盘私有快照的受控机器执行六厂商语料检查。联调使用 `make corpus-integration SWTELE_CORPUS="$HOME/Documents/Snapshots/devices"`，正式依赖到位后使用 `make corpus` 并传入同一路径。只留汇总计数，禁止提交真实回显。

## 上线前的小范围验收

选定专用账户和命名环境，先确认设备清单、凭据、时区、设备视图、采集范围和保留策略。不要用管理员个人的默认环境做演练。测试 CLI 时使用临时 HOME，并在其中准备隔离的测试配置。以下示例使用 `pilot` 环境和 `site=hq`，须按实际授权范围替换。

```sh
bin/swtele inventory list --environment pilot --select site=hq --json
bin/swtele collect --environment pilot --select site=hq --dry-run
bin/swtele ledger list --environment pilot --json
```

确认预览设备、命令和外部来源范围。获准在线试运行后，先在小范围内执行两轮采集，间隔覆盖计划中的采样周期。

```sh
bin/swtele collect --environment pilot --select site=hq --quiet --json
bin/swtele cache status --environment pilot --collection --select site=hq --json
bin/swtele ledger list --environment pilot --json
```

- 记录退出状态、批次、耗时、成功与部分成功数、失败分类、来源和 `.result.readiness`。返回非零时仍可能已发布部分数据。覆盖不足时规则会跳过，不能据此判断设备健康。
- 用固定批次抽查设备身份、采样时间、计数增长和终端位置。观察实际机型的命令拒绝率，新增默认命令必须经过实机验证。
- 持续观察采集耗时与调度间隔、最后成功批次时间、待回填批次数、数据库和临时盘用量。待回填指标在环境的 `run/swtele/tmp/` 内使用独立临时 SQLite 库合并，结束后清理。仍需容纳单批次模型和最终结果。大批量导入后先回填。实测峰值超出容量预算或无法在下一轮前完成时，先暂停扩容。
- 在启用长期巡检前，核对终止信号、输出端中断、重启后的批次连续性和告警送达。监控程序要同时检查退出码和最后成功批次，避免进程退出或连续缺证未被发现。

## 升级后核对轨迹和巡检

- 核对历史趋势时，先用固定批次和原回执确认哪些维度实际采过。新写入的指标和待回填查询按回执限定范围。已经归档的逐点和日汇总不会因重复回填自动改写。若旧历史包含超出采集范围的读数，保留完整备份，在隔离环境按[重建步骤](adr/0003-publication-identity.md#重建步骤)用同一批原始证据复算，核对样本数、中断和增长量后再切换。原始资料不全时标明无法核验的区间。回退时恢复旧二进制和同一时点的环境备份。
- 端点投影修订从 8 升到 9。新版按聚合成员识别非受管邻居，并区分默认 VRF 和跨域同名地址。设备及指标文件仍为 schema 5，SQLite 表结构不变。旧轨迹缓存不再证明最新批次已覆盖。读取时会从仍保留的批次明细重算，运行 `ledger backfill` 可持久保存结果。若明细已经到期，保留的旧轨迹无法重新核验。对于这样的联调环境，生产启用前应在新环境按原始快照重建。
- 升级前暂停写入，保留同一时间点的环境库及伴随文件、文件台账、轨迹文件和配置。在独立副本运行两次 `swtele ledger backfill --environment lab --json`，用实际环境名替换 `lab`。核对首轮恢复结果、第二轮无新增修复、批次数、历史端点及风险。回填会修复仍有明细的旧端点，已写入的原始风险判定保持不变。需要按新规则复核旧判断时，用 `swtele risk --batch ID` 读取保留的文件台账。
- 回退时停止新版写入，保存新环境供复核，再同时恢复旧二进制和升级前的完整副本。旧程序会拒绝新版轨迹日志。不要修改修订号，也不要将新日志与旧库混用。切换后新采集的证据应先单独保留。
- 首次回填、归档继承和裁剪都会增加校验开销。先在副本上测量一次回填和裁剪预览的耗时与磁盘峰值。正式执行前确认可用空间，完成后再复跑回填。
- `watch --all --once` 和 `watch --all --rounds` 的回执如果带有 `storage_failed`，先核对对应批次是否已经发布。采集成功后，巡检历史仍可能写入失败。观察回调代表作业执行状态，不能单独证明回执已保存。
- 标准输出同时损坏时，联调版共享 CLI 可能只返回输出错误。保留标准错误和批次清单用于核对。巡检调度日志写入失败时会停止继续调度。

## 失败恢复与回退

最新批次、列表、前序和指标窗口会在发布锁内核对 `LATEST` 与最新清单。指针丢失、落后或指向不存在的清单时，暂停写入和裁剪，保留事务目录，先核对备份。普通查询返回错误。已知批次号时可用 `swtele device --batch ID --select id=DEVICE --json` 单独复核。显式 `--offline` 在指针丢失时可显示本地命令缓存，并以非零状态报告异常。缓存不能证明最新批次已提交。

1. 暂停同一环境的采集、巡检、回填和裁剪。核对 `ledger list`、`cache status --collection` 和报错中的批次号。若有已提交批次，先核实该批次，避免直接重采。并发写入冲突时重新读取最新批次和选取范围。
2. 备份前停止共享该环境的所有写入者。将环境内 `data/environment.sqlite` 及其伴随文件、`data/collections/swtele/` 的完整批次和 `latest` 指针、原始快照、观测来源和配置作为同一恢复点保存。限制备份与临时目录的访问权限。在独立目录试恢复并核对最新和最早保留的批次。
3. 确认磁盘空间、权限和存储可写。仅归档或轨迹落后且文件完整时，在对应环境运行以下命令。回填依赖已发布的证据和环境设置，无需在线设备清单或设备凭据。第二次回填应无新增。裁剪预览用于核对将丢失的明细和文件数。

```sh
bin/swtele ledger backfill --environment pilot --json
bin/swtele ledger backfill --environment pilot --json
bin/swtele ledger prune --environment pilot --dry-run --json
```

4. 遇到摘要冲突、设备成员缺失、损坏的发布指针或序号时，停止裁剪并保留现场。若有未完成的事务，保留整个 `raw/.swtele-publish` 目录和对应批次。恢复会先检查旧快照，已提交的事务还要核对当前原始输入与批次摘要。不要手工删除目录、改指针、清空共享库或篡改版本字段。采集会尝试清除能验证归属且锁已释放的暂存目录。旧版或来源不明的目录会保留。
5. 若环境不一致，恢复完整备份，或在新环境按[原始快照重建](adr/0003-publication-identity.md)。旧格式仅支持重建。核对批次、时间和维度覆盖后再切换。需要回退时同时恢复匹配的程序、配置和数据，避免新旧写入者共用环境。
