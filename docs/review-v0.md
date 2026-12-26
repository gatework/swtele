# swtele 工程审查与回归入口

本轮按未投产的 v0 处理。优先级依据是错误是否能在正常结果中静默传播、能否从保留证据恢复，以及是否影响独立构建或下游调用。

## P0  构建与数据可信度

| 触发条件和影响 | 实现与验证 |
| --- | --- |
| 联调所需的新接口尚未全部发布，工作区可能掩盖独立构建失败 | [联调脚本](../qa/check-integration.sh)列出实际模块目录。发布前仍独立执行 `make check`，参阅[运行手册](operations.md)。 |
| 同秒发布、裁剪或时钟回拨后复用批次号，重复回填可能吞掉新证据 | 持久分配序号，提交前后分别处理错误，核对文件及归档摘要。见 [存储回归](../adapter/store/publication_test.go) 和 [归档回归](../internal/bootstrap/archive_integrity_test.go)。 |
| 同 IP 和 ID 的另一平台或视图借用旧路由、计数器或缓存 | 根模型统一观测键，按采样身份过滤。见 [路由回归](../internal/workflow/forwarding_test.go)、[指标回归](../metrics/metrics_test.go) 和 [SQLite 回归](../adapter/sqlite/publication_test.go)。 |
| 固定批次读取了随后才发布、时间戳却更早的数据 | 批次顺序与采样时间分离，验证文件、索引和轮转后的查询。见 [终端回放](../internal/cli/attachment_replay_test.go)。 |
| 采集串入其他设备、视图或未请求命令的回显，老化命令被标为新鲜 | [运行态与配置身份校验](../internal/bootstrap/native_identity_test.go)和[逐命令时效、来源及摘要校验](../internal/workflow/identity_test.go)。 |
| 同一主机两次发布的模型或地址表被互换，各自摘要均合法，裁剪可能删掉有效文件 | 继承校验父批次引用，预览、实际裁剪和自动轮转在删除前按原清单还原待删批次。见[回放与继承](../adapter/sqlite/replay_integrity_test.go)及[裁剪回归](../internal/bootstrap/archive_integrity_test.go)。 |
| 写入进程退出，指针、回滚标记或快照损坏，可能误删可恢复数据 | 核对发布指针、备份和输入摘要，证据矛盾时保留现场。见[终止进程](../adapter/store/crash_test.go)及[中断状态](../adapter/store/inputs_test.go)。 |

## P1  业务判断

| 触发条件和影响 | 实现与验证 |
| --- | --- |
| 刷新漏回设备、回执重复或失败命令仍提供完整覆盖 | 统一核对设备、维度和命令结果。实时查询和已判定为过期的目标拒绝复用缓存。终端位置按轮次和表类型核对。见[刷新契约](../internal/workflow/refresh_contract_test.go)和[轨迹证据](../internal/bootstrap/time_window_evidence_test.go)。 |
| 回显存在未消费行，离线批次仍显示成功。相同地址的 OSPF 邻居可跨进程抵消 | 逐维度计算结果，分协议检查覆盖并区分路由进程。见 [工作流覆盖](../internal/workflow/coverage_test.go)、[风险](../check/check_test.go) 和 [差异](../delta/delta_test.go)。 |
| 转发表不完整或链路证据相隔过久，仍报告唯一接入口或完整路径 | 缺失证据降级为候选或部分路径。冻结阈值与时间窗。见 [定位](../locate/locate_test.go) 和 [路径](../path/forwarding_test.go)。 |
| 发布成功但归档或轨迹写入失败，趋势少点或仍显示上个位置 | 文件与 SQLite 观测按采样时间合并。只读路径在按查询范围构造的临时库中复用指标写入规则，回填修复轨迹进度。见 [时间窗口测试](../internal/cli/time_window_test.go)。 |
| 同一天变更站点时，最后一次样本的站点覆盖了之前的记录 | 逐段保留身份及汇总，匹配中断时重置增长基线。时间窗口测试覆盖跨日、乱序、清零及大整数。 |
| 仅用摘要重建配置归档引用，严格核对字节数时有效备份也被拒绝 | 保存并传递归档返回的字节数，校验失败时不提供配置内容。见[原生采集回归](../internal/bootstrap/native_round_test.go)。 |
| 厂商字段错位、简表覆盖详情、空 FIB 丢失来源 | 核对方向、采样窗口、VLAN 列表、VRF 分段和邻居边界。见 [平台矩阵](vendor-coverage.md) 和 [解析样例](../vendors/evidence_test.go)。 |

## P2  接口与运行维护

- 离线回填固定使用历史设备身份，无需读取现网设备清单或加载凭据。见[命名环境回归](../internal/cli/environment_test.go)。
- 历史投影与查询结果在公开的 `history` 包定义。工作流以消费侧接口接收存储能力。原始输入的暂存由启动层显式注入。[架构规则](../architecture.yaml) 约束依赖方向。
- CLI 在启动采集前验证参数。取消巡检后保留已完成轮次，写入、归档和清理的错误可分别追溯。见 [输入校验](../internal/cli/output_test.go) 和 [巡检](../internal/cli/watch_test.go)。
- 操作目录的结果声明和指标清单独立返回。固定采集路径改用结构体传参。下游使用 [迁移说明](downstream.md) 和 [CLI 补丁](netops-cli.patch)。

## 验证与边界

联调构建、故障演练和独立发布的验证条件见[运行手册](operations.md)。[下游记录](downstream.md)区分了迁移前后使用的模块。早期独立构建的检查结果不覆盖当前联调代码。

私有语料须在文件已实际落盘的机器上另行验收。在线路径使用假拨号器，未新增默认命令。合成数据无法验证特定固件支持情况、全网峰值吞吐或真实设备负载。

### 轨迹过滤基准

[BenchmarkObservedWindow](../internal/bootstrap/time_window_bench_test.go) 生成 192 台交换机，每台 128 条 MAC 记录。每批共 24,576 条，在可比较的完整覆盖场景下单独测量过滤函数。Apple M5、Go 1.27.5、单核，交替运行原版和最终版各 10 次。`benchstat` 统计的中位数从 4.32 ms 降至 0.39 ms，波动分别为 ±20% 和 ±24%。代价是每批新增约 45 KiB 临时分配和 422 次分配。运行间波动较大，结果不能外推为整轮采集或归档吞吐量。

在联调环境使用与[检查脚本](../qa/check-integration.sh)相同的临时工作区和 HOME 复测。

```sh
go test -run '^$' -bench '^BenchmarkObservedWindow$' -benchmem -cpu=1 -count=10 -benchtime=500ms ./internal/bootstrap
```

### 本次联调实测

| 环境 | 核验结果 |
| --- | --- |
| Go 1.27.5，macOS arm64，五个模块的本地源码 | `make check-integration` 通过。静态检查 0 项，35 个包满足 21 条架构规则，全仓竞态测试通过，govulncheck 未报告可达漏洞，下载模块校验通过。 |
| Go 1.26.12，本地联调工作区 | 全仓 `go vet ./...` 和 `go test -count=1 -shuffle=on ./...` 通过。 |
| 模糊测试 | CLI 查询单位、六厂商分派和 Comware 解码各运行 30 秒，均通过。另将 Comware 的单次样本最小化时间限制为 250 ms，双工作进程复测 20 秒，完成 11,313 次执行。 |
| 进程恢复 | 持有发布锁的写入子进程在换入新输入后被终止。带竞态检测连续执行 3 次，旧快照、可见批次及重新发布均符合预期。 |
| 归档恢复 | 双写入者竞争共 36 轮，每三轮注入一次归档中断，保留两个文件批次。逐批回放 36 个样本并再次回填，结果符合预期。 |
| 编译后的 CLI | 临时命名环境导入合成快照、连续建账两次、检查缓存、重复回填和预览裁剪均成功，前后批次清单一致。 |

这些结果限于联调时的源码和测试范围。私有快照未完整落盘，尚未进行全量语料验收、真实设备试运行和现场容量测量。
