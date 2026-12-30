package operator

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/operator/replay/replaytest"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
)

const interfaceBody = `Ethernet1/1 is up
admin state is up, Dedicated Interface
  Description: PRIVATE_VALUE
  MTU 9216 bytes, BW 25000000 Kbit , DLY 10 usec
  full-duplex, 25 Gb/s, media type is 25G

Ethernet1/2 is down (XCVR not inserted)
admin state is up, Dedicated Interface
`

const resourceBody = "CPU states : 4.0% user, 6.0% kernel, 90.0% idle\nMemory usage: 100K total, 40K used, 60K free\n"
const versionBody = "Device name: PRIVATE_VALUE\nNXOS: version 10.4(1)\nKernel uptime is 0 day(s), 2 hour(s), 1 minute(s), 3 second(s)\n"

func TestModelTables(t *testing.T) {
	for _, tc := range []struct {
		table, command, raw string
		want                string
	}{
		{"interfaces", "show interface", interfaceBody, `"speed_bps":25000000000`},
		{"aggregates", "show port-channel summary", "Group Port- Type Protocol Member Ports\n101 Po101(SU) Eth LACP Eth1/1(P) Eth1/2(D)\n", `"selected":1`},
		{"mac", "show mac address-table", "* 171 0200.0000.0072 dynamic 0 F F Eth1/7\n", `"vlan":171`},
		{"arp", "show ip arp vrf all", "Address Age MAC Address Interface Flags\n192.0.2.1 0.462022 5254.b1dd.ba99 Vlan2 +\n", `"incomplete":false`},
		{"system", "show version", versionBody, `"uptime_seconds":7263`},
		{"resources", "show system resources", resourceBody, `"cpu_percent":10`},
		{"optics", "show interface transceiver details", "Ethernet1/1\n transceiver is present\n serial number is PRIVATE_VALUE\n Temperature 28 C\n Rx Power -12 dBm\n", `"rx_dbm":-12`},
		{"neighbors", "show lldp neighbors detail", "Chassis id: 0200.0000.0020\nSystem Name: PRIVATE_VALUE\nPort id: Eth1/2\nLocal Port id: Eth1/1\n", `"discovery_protocol":"lldp"`},
		{"routes", "show ip route vrf all", "IP Route Table for VRF \"PRIVATE_VALUE\"\n198.51.100.0/24, ubest/mbest: 1/0\n    *via 192.0.2.1, Eth1/1, [110/40], 19h00m, ospf-7, intra\n", `"prefix":"198.51.100.0/24"`},
		{"routing_peers", "show ip ospf neighbors vrf all", "OSPF Process ID 10 VRF PRIVATE_VALUE\nTotal number of neighbors: 1\n192.0.2.1 1 2-WAY/DROTHER 1d10h 198.51.100.2 Eth1/1\n", `"established":true`},
	} {
		t.Run(tc.table, func(t *testing.T) {
			req := modelRequest(t, tc.table, modelDimensions(tc.table)[0], tc.command, tc.raw)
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
	replaytest.Catalog(t, Operations(), OperationsForEnvironment("lab", t.TempDir()), 128)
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

func TestModelConflictNeverSupportsRows(t *testing.T) {
	t.Parallel()
	for _, where := range []string{"receipt", "dimension", "command", "capture", "rejected"} {
		req := defaultRequest(t)
		switch where {
		case "receipt":
			req.Member.Receipt.Identity = cache.IdentityMismatch
		case "dimension":
			req.Member.Receipt.Dimensions[0].Identity = cache.IdentityMismatch
		case "command":
			req.Member.Receipt.Dimensions[1].Commands[0].Identity = cache.IdentityMismatch
		case "capture":
			req.Member.Capture.Outputs[1].Identity = evidence.IdentityMismatch
		case "rejected":
			req = modelRequest(t, "interfaces", "interfaces", "show interface", "% Invalid input detected at '^' marker.\n")
		}
		page, err := decodeModel(t.Context(), req)
		if err != nil || len(page.Gaps) == 0 || len(page.Evidence) != 0 || page.Total != 0 || len(page.Rows) != 0 {
			t.Errorf("%s: %+v, %v", where, page, err)
		}
	}
}

func TestModelScopeSeparation(t *testing.T) {
	t.Parallel()
	const entry = "192.0.2.1 0.462022 5254.b1dd.ba99 Vlan2 +\n"
	req := modelRequest(t, "arp", "arp", "show ip arp vrf all", "IP ARP Table for context PRIVATE_VALUE\n"+entry+"IP ARP Table for context blue\n"+entry)
	page, err := decodeModel(t.Context(), req)
	if err != nil || len(page.Rows) != 2 || len(page.Gaps) != 0 || page.Rows[0].ScopeID == page.Rows[1].ScopeID || !page.Rows[0].ScopeID.Valid() {
		t.Fatalf("lost scope: %+v %v", page, err)
	}
	assertPublicRows(t, req, page, `"scope_id"`)
	req.Limit = 1
	req.Offset = 1
	next, err := decodeModel(t.Context(), req)
	if err != nil || len(next.Rows) != 1 || next.Rows[0].ScopeID != page.Rows[1].ScopeID {
		t.Fatalf("unstable paged scope: %+v %v", next, err)
	}
}

func TestModelJointProbe(t *testing.T) {
	t.Parallel()
	req := modelRequest(t, "resources", "cpu", "show system resources", resourceBody)
	page, err := decodeModel(t.Context(), req)
	if err != nil || len(page.Rows) != 1 || page.Rows[0].Memory != nil {
		t.Fatalf("unattested memory: %+v %v", page, err)
	}
	r := &req.Member.Receipt
	m := r.Dimensions[1]
	m.Dimension = "memory"
	r.Dimensions = append(r.Dimensions, m)
	page, err = decodeModel(t.Context(), req)
	if err != nil || len(page.Rows) != 2 || len(page.Gaps) > 0 {
		t.Fatalf("missing resource: %+v %v", page, err)
	}
	assertPublicRows(t, req, page, `"memory_percent":40`)
	r.Dimensions[2].Status = evidence.StatusFailed
	page, err = decodeModel(t.Context(), req)
	if err != nil || len(page.Rows) != 1 || page.Rows[0].CPU == nil || !slices.Contains(page.Gaps, "table_partial") {
		t.Fatalf("failed dimension: %+v %v", page, err)
	}
}

func TestModelDynamicReads(t *testing.T) {
	t.Parallel()
	const lacp = " member 1: ethernet0/1\n status: active\n"
	const route = "Routing Table: PRIVATE_VALUE\nGateway of last resort is not set\nC 192.0.2.0/24 is directly connected, Gi1/0/1\n"
	for _, tc := range []struct {
		platform, table, cmd, body, want string
	}{
		{"hillstone", "aggregates", "show lacp aggregate1", lacp, `"selected":1`},
		{"hillstone", "aggregates", "show lacp aggregate", lacp, ""},
		{"hillstone", "aggregates", "show lacp aggregate1_EXTRA", lacp, ""},
		{"cisco_ios", "routes", "show ip route vrf PRIVATE_VALUE", route, `"route_source":"rib"`},
		{"cisco_ios", "routes", "show ip route vrf PRIVATE_VALUE extra", route, ""},
		{"cisco_ios", "routes", "show ip route vrf PRIVATE_VALUE|extra", route, ""},
		{"cisco_ios", "routes", "show ip route 192.0.2.1", route, ""},
	} {
		req := vendorRequest(t, tc.platform, tc.table, modelDimensions(tc.table)[0], tc.cmd, tc.body)
		page, err := decodeModel(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		if tc.want == "" {
			if len(page.Gaps) == 0 || page.Total != 0 || len(page.Evidence) != 0 {
				t.Errorf("unexpected command %q: %+v", tc.cmd, page)
			}
		} else {
			if page.Total != 1 || len(page.Gaps) != 0 {
				t.Errorf("expected command %q: %+v", tc.cmd, page)
			}
			assertPublicRows(t, req, page, tc.want)
		}
	}
}

func TestModelVersionAllowlist(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"10.4(1)", "10.4-PRIVATE_VALUE"} {
		req := modelRequest(t, "system", "system", "show version", strings.Replace(versionBody, "10.4(1)", version, 1))
		r := &req.Member.Receipt
		d := r.Dimensions[1]
		d.Dimension = "version"
		r.Dimensions = append(r.Dimensions, d)
		page, err := decodeModel(t.Context(), req)
		if err != nil || len(page.Rows) != 1 || (page.Rows[0].Version != "") != (version == "10.4(1)") {
			t.Fatalf("bad release token: %+v %v", page, err)
		}
		assertPublicRows(t, req, page, `"uptime_seconds":7263`)
	}
}
