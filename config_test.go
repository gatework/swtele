package swtele_test

import (
	"fmt"
	"testing"

	"github.com/gatework/swtele"
)

func TestConfigPortIndex(t *testing.T) {
	t.Parallel()
	var missing *swtele.DeviceConfig
	if missing.PortIndex() != nil || missing.Port("GE1/0/1") != nil {
		t.Fatal("unexpected index for absent configuration")
	}
	p := &swtele.PortConfig{Mode: swtele.ModeTrunk}
	c := &swtele.DeviceConfig{Ports: map[string]*swtele.PortConfig{"GigabitEthernet1/0/1": p}}
	key := swtele.InterfaceKey("GE1/0/1")
	before := c.PortIndex()
	if before[key] != p || c.Port("Gi1/0/1") != p {
		t.Fatal("alias did not match intent")
	}
	c.Ports["GE1/0/1"] = &swtele.PortConfig{Mode: swtele.ModeAccess}
	conflict := c.PortIndex()
	if v, ok := conflict[key]; !ok || v != nil || c.Port("GE1/0/1") != nil || c.Port("GigabitEthernet1/0/1") != nil {
		t.Fatal("exact spelling masked a conflict")
	}
	delete(c.Ports, "GigabitEthernet1/0/1")
	if before[key] != p || conflict[key] != nil || c.PortIndex()[key] != c.Port("Gi1/0/1") || c.PortIndex()[key] == p {
		t.Fatal("stale index after mutation")
	}
}

func BenchmarkConfigPortIndex(b *testing.B) {
	for _, size := range []int{48, 1024} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			c := &swtele.DeviceConfig{Ports: make(map[string]*swtele.PortConfig, size)}
			names := make([]string, size)
			for i := range size {
				c.Ports[fmt.Sprintf("GigabitEthernet1/0/%d", i+1)] = &swtele.PortConfig{Mode: swtele.ModeAccess}
				names[i] = fmt.Sprintf("GE1/0/%d", i+1)
			}
			b.ReportAllocs()
			for b.Loop() {
				index := c.PortIndex()
				for _, name := range names {
					if index[swtele.InterfaceKey(name)] == nil {
						b.Fatal("alias missing")
					}
				}
			}
		})
	}
}
