package bootstrap

import (
	"slices"
	"sync"

	"github.com/gatework/net-connector/driver"
	"github.com/gatework/net-connector/terminal"
	ncv "github.com/gatework/net-connector/vendors"

	"github.com/gatework/swtele/vendors"
)

// Keep the inventory key available to credential providers and capture receipts
// while using the canonical driver's grammar and optional capabilities.
type platformAlias struct {
	driver.Driver
	key string
}

func (p platformAlias) Platform() string      { return p.key }
func (p platformAlias) Unwrap() driver.Driver { return p.Driver }

var collectionDrivers = sync.OnceValues(func() (*driver.Registry, error) {
	builtin, err := collectionRegistry()
	if err != nil {
		return nil, err
	}
	drivers := builtin.Drivers()
	keys := vendors.Platforms()
	slices.Sort(keys)
	for _, key := range keys {
		canonical := vendors.DriverPlatform(key)
		if key == canonical {
			continue
		}
		d, err := builtin.Lookup(canonical)
		if err != nil {
			return nil, err
		}
		drivers = append(drivers, platformAlias{Driver: d, key: key})
	}
	return driver.NewRegistry(drivers...)
})

// Apply the generated pager when the pinned connector predates its driver declaration.
func collectionRegistry() (*driver.Registry, error) {
	drivers := ncv.Builtin().Drivers()
	for i, d := range drivers {
		if d.Platform() != "radware" || slices.ContainsFunc(d.Grammar().Pager, func(r terminal.Rule) bool {
			return r.Pattern == vendors.AlteonTablePagerPattern
		}) {
			continue
		}
		updated, err := driver.Override(d, func(g *terminal.Grammar) {
			g.Pager = append(g.Pager, terminal.Rule{Name: "alteon_table", Pattern: vendors.AlteonTablePagerPattern, Reply: terminal.Key(" "), Limit: -1})
		})
		if err != nil {
			return nil, err
		}
		drivers[i] = updated
	}
	return driver.NewRegistry(drivers...)
}
