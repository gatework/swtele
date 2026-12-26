package operator

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	op "github.com/gatework/netops/operator"
	"github.com/gatework/netops/operator/replay"
	"github.com/gatework/netops/operator/replay/replaytest"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store/environment"
)

const interfaceBody = `Ethernet1/1 is up
admin state is up, Dedicated Interface
  Description: PRIVATE_VALUE
  MTU 9216 bytes, BW 25000000 Kbit , DLY 10 usec
  full-duplex, 25 Gb/s, media type is 25G

Ethernet1/2 is down (XCVR not inserted)
admin state is up, Dedicated Interface
`

func TestModelTables(t *testing.T) {
	for _, tc := range []struct {
		table, command, raw string
		want                string
	}{
		{"interfaces", "show interface", interfaceBody, `"speed_bps":25000000000`},
		{"aggregates", "show port-channel summary", "Group Port- Type Protocol Member Ports\n101 Po101(SU) Eth LACP Eth1/1(P) Eth1/2(D)\n", `"selected":1`},
		{"mac", "show mac address-table", "* 171 0200.0000.0072 dynamic 0 F F Eth1/7\n", `"vlan":171`},
		{"arp", "show ip arp vrf all", "Address Age MAC Address Interface Flags\n192.0.2.1 0.462022 5254.b1dd.ba99 Vlan2 +\n", `"incomplete":false`},
	} {
		t.Run(tc.table, func(t *testing.T) {
			req := modelRequest(t, tc.table, evidence.Dimension(tc.table), tc.command, tc.raw)
			page, err := decodeModel(t.Context(), req)
			if err != nil || len(page.Gaps) != 0 || len(page.Rows) == 0 {
				t.Fatalf("page=%+v err=%v", page, err)
			}
			assertPublicRows(t, req, page, tc.want)
			replaytest.ModelTable(t, req, Operations(), OperationsForEnvironment(req.Ref.Environment, t.TempDir()), page, "PRIVATE_VALUE")
		})
	}
}

func defaultRequest(t *testing.T) replay.Request {
	t.Helper()
	return modelRequest(t, "interfaces", "interfaces", "show interface", interfaceBody)
}

func TestModelInvalidNames(t *testing.T) {
	t.Parallel()
	req := modelRequest(t, "mac", "mac", "show mac address-table", "* 171 0200.0000.0072 dynamic 0 F F Eth1/7-PRIVATE_VALUE\n")
	page, err := decodeModel(t.Context(), req)
	if err != nil || page.Total != 0 || len(page.Gaps) == 0 {
		t.Fatalf("untrusted port name: %+v %v", page, err)
	}
}

func modelRequest(t *testing.T, table string, dim evidence.Dimension, cmd, body string) replay.Request {
	t.Helper()
	return vendorRequest(t, "cisco_nxos", table, dim, cmd, body)
}

func vendorRequest(t *testing.T, platform, table string, dim evidence.Dimension, cmd, body string) replay.Request {
	t.Helper()
	d := device.Device{ID: "leaf1", Mgmt: netip.MustParseAddr("192.0.2.10"), Platform: platform, Name: "PRIVATE_VALUE"}
	at := time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)
	c := capture.Capture{Host: d.Mgmt, Prompt: "PRIVATE_VALUE#", Outputs: []capture.Output{
		{Command: "show running-config", Raw: "PRIVATE_VALUE", RecordedAt: at},
		{Command: cmd, Raw: body, RecordedAt: at},
	}}
	plan := ops.CommandSet{"config": {"show running-config"}, dim: {cmd}}
	rc := ops.Receipt(d, plan, []evidence.Dimension{"config", dim}, c, cache.SourceCollected, nil)
	rc.Stored = true
	m, err := environment.AttestedMember(rc, c)
	if err != nil {
		t.Fatal(err)
	}
	return replay.Request{Ref: environment.CollectionRef{Environment: "lab", Module: "swtele", ID: "swtele-audit-run"}, DeviceKey: rc.DeviceKey(), Member: m, Table: table, Limit: 25}
}

func assertPublicRows(t *testing.T, req replay.Request, page replay.Page[modelRow], want string) {
	t.Helper()
	if !slices.Equal(page.Evidence, []string{environment.ObservationID(req.Ref.ID, req.DeviceKey, 1)}) {
		t.Fatalf("wrong command evidence: %q", page.Evidence)
	}
	body, err := json.Marshal(page.Rows)
	if err != nil || !strings.Contains(string(body), want) || strings.Contains(string(body), "PRIVATE_VALUE") {
		t.Fatalf("unexpected projection %s: %v", body, err)
	}
}

func TestModelEvidenceFailures(t *testing.T) {
	t.Parallel()
	replaytest.EvidenceFailures(t, defaultRequest(t), "interfaces", decodeModel)
}

func TestModelPartialAndEmptyPage(t *testing.T) {
	t.Parallel()
	req := defaultRequest(t)
	req.Member.Receipt.Dimensions[1].Status = evidence.StatusPartial
	req.Limit = 1
	for _, offset := range []int{0, 1, 2, 2147483647} {
		req.Offset = offset
		page, err := decodeModel(t.Context(), req)
		if err != nil || !slices.Contains(page.Gaps, "table_partial") || page.Total != 2 || len(page.Rows) != min(1, max(0, 2-offset)) {
			t.Fatalf("offset %d: %+v %v", offset, page, err)
		}
	}
}

func TestModelPinnedRegistryCall(t *testing.T) {
	req := defaultRequest(t)
	replaytest.Publish(t, req)
	registry := func(items []op.Operation) *op.Registry {
		t.Helper()
		r, err := op.NewRegistry(items)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := registry(OperationsForEnvironment(req.Ref.Environment, t.TempDir()))
	replaytest.Access(t, r, req.Ref.Module, "read")
	replaytest.Isolation(t, r, req)
	input := replaytest.Discover(t, r, req, "PRIVATE_VALUE")
	input["offset"], input["limit"] = 1, 1
	check := func(r *op.Registry) {
		t.Helper()
		doc, err := r.Call(t.Context(), "swtele.model", input, nil)
		body, encodeErr := json.Marshal(doc)
		if err != nil || encodeErr != nil || doc["status"] != "ok" || !strings.Contains(string(body), `"oper":"down"`) || !strings.Contains(string(body), `"total":2`) || strings.Contains(string(body), "PRIVATE_VALUE") {
			t.Fatalf("invalid model response: %v %v", err, encodeErr)
		}
	}
	check(r)
	other := registry(OperationsForEnvironment("other", t.TempDir()))
	if doc, err := other.Call(t.Context(), "swtele.model", input, nil); err != nil || doc["status"] != "partial" {
		t.Fatalf("foreign environment: %v", err)
	}
	input["environment"] = req.Ref.Environment
	check(registry(Operations()))
}

func TestReviewedCatalog(t *testing.T) {
	t.Parallel()
	replaytest.Catalog(t, Operations(), OperationsForEnvironment("lab", t.TempDir()), 126)
}

func TestModelRejectsUnexpectedDimensionCommand(t *testing.T) {
	t.Parallel()
	req := defaultRequest(t)
	rc := &req.Member.Receipt
	rc.Dimensions[1].Commands = append(rc.Dimensions[1].Commands, rc.Dimensions[0].Commands...)
	page, err := decodeModel(t.Context(), req)
	if err != nil || page.Total != 0 || len(page.Evidence) != 0 || len(page.Gaps) == 0 {
		t.Fatalf("unrelated command entered model: %+v %v", page, err)
	}
}

func TestModelForwardingDecoders(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ platform, command, raw string }{
		{"h3c", "display mac-address", "MAC Address VLAN ID State Port/Nickname Aging\n0200-0000-0072 10 Learned GE1/0/3 Y\n"},
		{"cisco_ios", "show mac address-table", "10 0200.0000.0072 DYNAMIC Gi1/0/3\n"},
		{"radware", "/info/l2/fdb/dump", "02:00:00:00:00:72 10 3    FWD\n"},
		{"hillstone", "show mac", "0200.0000.0072 10 ethernet0/3 D 60\n"},
		{"palo_alto", "show mac all", "PRIVATE_VALUE 02:00:00:00:00:72 ethernet1/3 c 60\n"},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			t.Parallel()
			req := vendorRequest(t, tc.platform, "mac", "mac", tc.command, tc.raw)
			page, err := decodeModel(t.Context(), req)
			if err != nil || len(page.Gaps) != 0 || page.Total != 1 || len(page.Rows) != 1 || page.Rows[0].Interface == "" {
				t.Fatalf("forwarding page: %+v %v", page, err)
			}
			assertPublicRows(t, req, page, `"mac":"02:00:00:00:00:72"`)
		})
	}
}
