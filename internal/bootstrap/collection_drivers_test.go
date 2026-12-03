package bootstrap

import (
	"testing"

	"github.com/gatework/net-connector/driver"
	"github.com/gatework/net-connector/terminal"

	"github.com/gatework/swtele/vendors"
)

func TestCollectionAliasesUseARegisteredWireDriver(t *testing.T) {
	t.Parallel()
	registry, err := collectionDrivers()
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range vendors.Platforms() {
		d, err := registry.Lookup(key)
		if err != nil || d.Platform() != key {
			t.Fatalf("inventory platform %s: %v", key, err)
		}
		if alias, ok := d.(platformAlias); ok && alias.Unwrap().Platform() != vendors.DriverPlatform(key) {
			t.Errorf("%s wraps %s", key, alias.Unwrap().Platform())
		}
		reads, ok := driver.As[driver.ReadOnly](d)
		if !ok {
			t.Fatalf("%s lost read-only command guard", key)
		}
		for _, cmd := range vendors.Profile(key, true) {
			if !reads.ReadOnly(cmd) {
				t.Errorf("%s driver rejects collection command %q", key, cmd)
			}
		}
	}
}

func TestAlteonCollectionDetectsUnfinishedPage(t *testing.T) {
	t.Parallel()
	registry, err := collectionDrivers()
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"radware", "alteon"} {
		d, err := registry.Lookup(key)
		if err != nil {
			t.Fatal(err)
		}
		_, err = d.Grammar().RecordedResponse(terminal.Command{Text: "/info/l3/ip"}, []string{"192.0.2.1", "Press q to quit, any other key to continue"})
		if err == nil {
			t.Errorf("%s treated a table paused at its pager as complete", key)
		}
	}
}
