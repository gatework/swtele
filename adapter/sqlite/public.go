package sqlite

import (
	"context"
	"database/sql"
	"strings"

	"github.com/gatework/netops/v2/store/environment"
)

// A history publication can retain a measured empty forwarding table or an
// enabled risk rule with zero findings. Preserve these rows through outer
// joins. Fields are selected explicitly so model blobs and command text stay private.
var historyViews = []struct{ table, name, selectSQL, fields string }{
	{"hist_batch", "v1_swtele_batches", "SELECT batch,at,detail FROM hist_batch", "batch TEXT,at INTEGER,detail INTEGER"},
	{"hist_table", "v1_swtele_coverage", `SELECT m.batch,t.host,t.device_id,t.dimension,t.sampled,t.coverage FROM hist_member m JOIN hist_table t ON t.id=m.arp OR t.id=m.fdb`, "batch TEXT,host TEXT,device_id TEXT,dimension TEXT,sampled INTEGER,coverage TEXT"},
	{"hist_sample", "v1_swtele_metrics", "SELECT batch,metric,host,generation,port,sampled,value,i.device_id FROM hist_sample s JOIN hist_identity i ON i.id=s.identity", "batch TEXT,metric TEXT,host TEXT,generation TEXT,port TEXT,sampled INTEGER,value TEXT,device_id TEXT"},
	{"hist_risk", "v1_swtele_risks", `SELECT r.batch,r.at,r.host,r.policy,r.scope,v.value->>'$.rule' AS rule,v.value->>'$.state' AS state,v.value->>'$.reason' AS reason,CAST(v.value->>'$.findings' AS INTEGER) AS findings FROM hist_risk r JOIN json_each(CAST(r.assessment AS TEXT),'$.rules') v`, "batch TEXT,at INTEGER,host TEXT,policy TEXT,scope TEXT,rule TEXT,state TEXT,reason TEXT,findings INTEGER"},
	{"hist_gap", "v1_swtele_comparison_gaps", "SELECT batch,previous,at,host,side,dimension,kind,reason FROM hist_gap", "batch TEXT,previous TEXT,at INTEGER,host TEXT,side TEXT,dimension TEXT,kind TEXT,reason TEXT"},
	{"hist_change", "v1_swtele_changes", "SELECT batch,previous,at,host,kind FROM hist_change", "batch TEXT,previous TEXT,at INTEGER,host TEXT,kind TEXT"},
	{"hist_route_entry", "v1_swtele_routes", `SELECT m.batch,m.host,t.vrf,t.family,t.sampled,t.coverage,t.source,e.ordinal,
    json_extract(CAST(e.payload AS TEXT),'$.prefix') AS prefix,
    json_extract(CAST(e.payload AS TEXT),'$.protocol') AS protocol,
    json_extract(CAST(e.payload AS TEXT),'$.candidate') AS candidate,
    json_extract(CAST(e.payload AS TEXT),'$.selected') AS selected,
    json_extract(CAST(e.payload AS TEXT),'$.installed') AS installed,
    n.key AS path_index,n.value->>'$.action' AS action,n.value->>'$.address' AS next_hop,n.value->>'$.interface' AS interface,n.value->>'$.vrf' AS next_vrf
    FROM hist_member m JOIN hist_route_table t ON m.device=t.device LEFT JOIN hist_route_entry e ON e.routes=t.routes LEFT JOIN json_each(CAST(e.payload AS TEXT),'$.next_hops') n`, "batch TEXT,host TEXT,vrf TEXT,family TEXT,sampled INTEGER,coverage TEXT,source TEXT,ordinal INTEGER,prefix TEXT,protocol TEXT,candidate INTEGER,selected INTEGER,installed INTEGER,path_index INTEGER,action TEXT,next_hop TEXT,interface TEXT,next_vrf TEXT"},
	{"hist_endpoint", "v1_swtele_endpoints", "SELECT batch,device_id,host,port,ip,mac,site,vrf,vlan,sampled FROM hist_endpoint", "batch TEXT,device_id TEXT,host TEXT,port TEXT,ip TEXT,mac TEXT,site TEXT,vrf TEXT,vlan INTEGER,sampled INTEGER"},
}

// RegisterHistoryViews installs public, scalar projections over the retained
// Swtele archive.
func RegisterHistoryViews(ctx context.Context, tx *sql.Tx) error {
	if present, err := checkHistorySchema(ctx, tx); !present || err != nil {
		return err
	}
	for _, v := range historyViews {
		var exists bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)", v.table).Scan(&exists); err != nil {
			return storageError("inspect projection source", err)
		}
		if !exists {
			continue
		}
		if _, err := tx.ExecContext(ctx, "CREATE VIEW IF NOT EXISTS "+v.name+" AS "+v.selectSQL); err != nil {
			return storageError("create history projection", err)
		}
		if err := environment.RegisterProjection(ctx, tx, v.name, strings.Split(v.fields, ",")...); err != nil {
			return err
		}
	}
	return nil
}

func (h *History) ensureHistoryViews(ctx context.Context) error {
	var installed, shared bool
	err := h.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='v1_swtele_batches'), EXISTS(SELECT 1 FROM sqlite_schema WHERE name='public_projections')").Scan(&installed, &shared)
	if err != nil {
		return storageError("check public history views", err)
	}
	if installed || !shared {
		return nil
	}
	return h.transaction(ctx, false, func(tx *sql.Tx) error { return RegisterHistoryViews(ctx, tx) })
}
