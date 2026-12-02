package sqlite

import (
	"context"
	"encoding/json"
	"net/netip"

	"github.com/gatework/swtele/locate"
)

// PublishedSighting binds a timed endpoint observation to the publication that made it known.
type PublishedSighting struct {
	Point    BatchPoint
	Sighting locate.Sighting
}

// AttachmentRecordsThrough reads persisted evidence and identifies older projections
// requiring replay. Both publication order and sample time are bounded by chosen.
func (h *History) AttachmentRecordsThrough(ctx context.Context, chosen BatchPoint, ip, mac string) ([]PublishedSighting, []BatchPoint, error) {
	pending, err := h.pendingAttachmentPoints(ctx)
	if err != nil {
		return nil, nil, err
	}
	repair := map[string]bool{}
	var missing []BatchPoint
	for _, p := range pending {
		if !p.Newer(chosen) {
			missing = append(missing, p)
			repair[p.ID] = true
		}
	}
	q := `SELECT e.batch,p.at,e.payload FROM hist_endpoint e JOIN hist_batch p ON p.batch=e.batch
		WHERE (p.at,p.batch)<=(?,?) AND e.sampled<=?`
	args := []any{chosen.At.UnixNano(), chosen.ID, chosen.At.UnixNano()}
	if ip != "" {
		q += " AND e.ip IN (?,?)"
		args = append(args, ip, mappedIP(ip))
	}
	if mac != "" {
		q += " AND e.mac=?"
		args = append(args, mac)
	}
	rows, err := h.db.QueryContext(ctx, q+" ORDER BY e.sampled,p.at,p.batch,e.ip,e.mac,e.host,e.port", args...)
	if err != nil {
		return nil, nil, storageError("read endpoint records", err)
	}
	defer rows.Close()
	var out []PublishedSighting
	for rows.Next() {
		var r PublishedSighting
		var at int64
		var body []byte
		if err := rows.Scan(&r.Point.ID, &at, &body); err != nil {
			return nil, nil, storageError("read endpoint publication", err)
		}
		if err := json.Unmarshal(body, &r.Sighting); err != nil {
			return nil, nil, storageError("decode endpoint observation", err)
		}
		r.Point.At = stamp(at)
		s := r.Sighting
		if !repair[r.Point.ID] || len(s.Associations) > 0 || s.Level == "wireless_ap" || s.Level == "vpc" {
			out = append(out, r)
		}
	}
	return out, missing, storageError("iterate endpoint records", rows.Err())
}

// Older projections sometimes used the IPv4-mapped textual spelling.
func mappedIP(ip string) string {
	if a, err := netip.ParseAddr(ip); err == nil && a.Is4() {
		return netip.AddrFrom16(a.As16()).String()
	}
	return ip
}
