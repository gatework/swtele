package cli

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele/internal/bootstrap"
)

// Recovery is a local operator action. In particular the source database path
// must never be exposed as a parameter on a remotely callable operation.
func (a *app) evidenceCmd() *cobra.Command {
	root := &cobra.Command{Use: "evidence", Short: "离线核验固定采集证据并在隔离目录重建台账"}
	var source string
	root.PersistentFlags().StringVar(&source, "source-db", "", "只读来源环境数据库的绝对路径，默认使用本环境")
	for _, item := range []struct{ name, short string }{
		{"list", "按采集时间倒序查看证据"},
		{"show", "查看固定采集的时间和成员统计"},
		{"verify", "核验原始回显、设备绑定和运行配置采集步骤"},
		{"rebuild", "离线生成独立台账，不改变现用批次"},
	} {
		var id, before string
		var limit int
		var dryRun bool
		cmd := &cobra.Command{Use: item.name, Short: item.short, Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				if err := validateEvidenceFlags(cmd, source, id, before, limit); err != nil {
					return err
				}
				env := nboot.Env{App: bootstrap.App, Environ: a.env.Environ, Home: a.env.Home}
				reader, err := bootstrap.OpenEvidence(cmd.Context(), env, a.bootSettings(bootstrap.Settings{Pinned: true, ReadOnly: true}), source)
				if err != nil {
					return err
				}
				switch item.name {
				case "list":
					return a.listEvidence(cmd, reader, before, limit)
				case "show":
					row, err := reader.Show(cmd.Context(), id)
					if err != nil {
						return err
					}
					if a.json {
						return a.invocation.WriteResult(row, nil)
					}
					a.printAcquisition(row)
					return nil
				case "verify":
					result, err := reader.Verify(cmd.Context(), id)
					return a.reportRecovery(result, err)
				default:
					result, err := reader.Rebuild(cmd.Context(), id, dryRun)
					return a.reportRecovery(result, err)
				}
			},
		}
		if item.name == "list" {
			cmd.Flags().StringVar(&before, "before", "", "仅显示此采集之前的记录")
			cmd.Flags().IntVar(&limit, "limit", 20, "每页采集数（1 到 100）")
		} else {
			cmd.Flags().StringVar(&id, "collection-id", "", "固定采集 ID")
		}
		if item.name == "rebuild" {
			cmd.Flags().BoolVar(&dryRun, "dry-run", false, "只验证原始证据和目标冲突，不创建任何文件")
		}
		root.AddCommand(cmd)
	}
	return root
}

func validateEvidenceFlags(cmd *cobra.Command, source, id, before string, limit int) error {
	if cmd.Flags().Changed("batch") || cmd.Flags().Changed("parallel") || cmd.Flags().Changed("env-file") {
		return invalid("离线证据操作不接受 --batch、--parallel 或 --env-file")
	}
	if cmd.Flags().Changed("source-db") && (!filepath.IsAbs(source) || filepath.Clean(source) != source) {
		return invalid("--source-db 需要规范绝对路径")
	}
	if cmd.Name() == "list" {
		if limit < 1 || limit > 100 || cmd.Flags().Changed("before") && !bootstrap.ValidEvidenceID(before) {
			return invalid("--limit 必须为 1 到 100，--before 需要采集 ID")
		}
	} else if !bootstrap.ValidEvidenceID(id) {
		return invalid("--collection-id 需要有效采集 ID，请用 evidence list 查看")
	}
	return nil
}

type evidencePage struct {
	Items      []environment.BatchSummary `json:"items"`
	NextBefore string                     `json:"next_before,omitempty"`
}

func (a *app) printAcquisition(row environment.BatchSummary) {
	fmt.Fprintf(a.out(), "采集 %s  开始 %s  结束 %s  设备 %d  有失败记录 %d\n", row.ID, row.Started, row.Finished, row.Members, row.Failed)
}

func (a *app) listEvidence(cmd *cobra.Command, reader *bootstrap.OfflineEvidence, before string, limit int) error {
	rows, err := reader.List(cmd.Context(), before, limit+1)
	if err != nil {
		return err
	}
	page := evidencePage{Items: rows}
	if len(rows) > limit {
		page.Items = rows[:limit]
		page.NextBefore = rows[limit-1].ID
	}
	if a.json {
		return a.invocation.WriteResult(page, nil)
	}
	for _, row := range page.Items {
		a.printAcquisition(row)
	}
	if page.NextBefore != "" {
		fmt.Fprintf(a.out(), "下一页使用 --before %s\n", page.NextBefore)
	}
	if len(rows) == 0 {
		fmt.Fprintln(a.out(), "暂无采集证据")
	}
	return nil
}

func (a *app) reportRecovery(result bootstrap.RecoveryReport, err error) error {
	if err != nil && result.LedgerBatch == "" {
		return err
	}
	if result.LedgerBatch != "" && result.Failed+result.Partial > 0 {
		err = errors.Join(err, errors.New("隔离台账包含不完整证据，请核对采集范围"))
	}
	if a.json {
		return errors.Join(err, a.invocation.WriteResult(result, nil))
	}
	fmt.Fprintf(a.out(), "采集 %s  完整 %d  部分 %d  失败 %d  核验回显 %d  核验配置 %d\n", result.CollectionID, result.Complete, result.Partial, result.Failed, result.Outputs, result.VerifiedConfigurations)
	if result.DryRun {
		fmt.Fprintln(a.out(), "预检完成，未写入隔离台账")
	}
	if result.LedgerBatch != "" {
		fmt.Fprintf(a.out(), "隔离目录 data/recovery/swtele/%s  台账 %s  现用批次未改变\n", result.CollectionID, result.LedgerBatch)
	}
	return err
}
