package cli_test

import (
	"encoding/csv"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/cli"
)

func TestListPaginationPreservesResultAndEvidence(t *testing.T) {
	t.Parallel()
	f := cliFixture{env: cli.Env{Home: t.TempDir()}}
	st, err := store.Open((nboot.Env{Home: f.env.Home, App: "swtele"}).ToolDir(""))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	var devs []*swtele.Device
	for _, n := range []byte{12, 1, 3} {
		h := netip.AddrFrom4([4]byte{192, 0, 2, n})
		devs = append(devs, swtele.New(device.Device{ID: h.String(), Mgmt: h, Platform: "h3c"}, at))
	}
	m, err := st.Save(t.Context(), at, "fixture", devs, nil)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"devices", "--batch", m.Batch, "--sort", "地址", "--desc-order"}
	for _, tc := range []struct {
		flags []string
		want  []string
		next  int
	}{
		{nil, []string{"192.0.2.12", "192.0.2.3", "192.0.2.1"}, 0},
		{[]string{"--limit", "1", "--offset", "1"}, []string{"192.0.2.3"}, 2},
		{[]string{"--offset", "1", "--limit", "0"}, []string{"192.0.2.3", "192.0.2.1"}, 0},
		{[]string{"--offset", "9"}, nil, 0},
	} {
		run := func(format string) string {
			return string(f.run(t, 0, slices.Concat(args, tc.flags, []string{"--format", format})...))
		}
		var doc struct {
			Result   []struct{ Mgmt string }
			Evidence struct {
				Batch string
				Page  *struct {
					Offset, Limit, Total, Returned int
					Next                           int `json:"next_offset"`
				}
			}
		}
		body := run("json")
		if err := json.Unmarshal([]byte(body), &doc); err != nil || doc.Result == nil || len(doc.Result) != len(tc.want) || doc.Evidence.Batch != m.Batch {
			t.Fatalf("JSON %v: %s (%v)", tc.flags, body, err)
		}
		page := doc.Evidence.Page
		if len(tc.flags) == 0 && page != nil || len(tc.flags) > 0 && (page == nil || page.Total != 3 || page.Returned != len(tc.want) || page.Next != tc.next) {
			t.Fatalf("unexpected metadata %v: %s", tc.flags, body)
		}
		if tc.next > 0 && (page.Offset != 1 || page.Limit != 1) {
			t.Fatalf("page bounds: %+v", page)
		}
		rows, err := csv.NewReader(strings.NewReader(run("csv"))).ReadAll()
		if err != nil || len(rows) != len(tc.want)+1 {
			t.Fatalf("csv records: %v (%v)", rows, err)
		}
		for i, addr := range tc.want {
			if doc.Result[i].Mgmt != addr || rows[i+1][1] != addr {
				t.Fatalf("%v row %d: %s %v", tc.flags, i, body, rows)
			}
		}
	}
}
