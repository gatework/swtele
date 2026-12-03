//go:build ignore

// Generate the standalone collection catalog from net-connector's registered drivers.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"go/format"
	"log"
	"os"

	"github.com/gatework/net-connector/driver"
	"github.com/gatework/net-connector/vendors"
)

func main() {
	out := flag.String("out", "", "output Go file")
	telemetry := flag.String("telemetry", "", "telemetry catalog output")
	flag.Parse()
	var buf bytes.Buffer
	fmt.Fprintln(&buf, "// Code generated from net-connector RoutingReader declarations by go generate ./vendors. DO NOT EDIT.")
	fmt.Fprintln(&buf, "package vendors")
	fmt.Fprintln(&buf, "var routingProbes = map[string][]routingProbe{")
	for _, d := range vendors.Builtin().Drivers() {
		reader, ok := driver.As[driver.RoutingReader](d)
		if !ok {
			continue
		}
		fmt.Fprintf(&buf, "%q: {\n", d.Platform())
		for _, c := range reader.RoutingCommands() {
			fmt.Fprintf(&buf, "{command:%q, kind:%q", c.Text, c.Kind)
			if c.Family != "" {
				fmt.Fprintf(&buf, ", family:%q", c.Family)
			}
			if c.Optional {
				fmt.Fprint(&buf, ", optional:true")
			}
			fmt.Fprintln(&buf, "},")
		}
		fmt.Fprintln(&buf, "},")
	}
	fmt.Fprintln(&buf, "}")
	writeGo(*out, &buf)
	if *telemetry == "" {
		return
	}
	buf.Reset()
	fmt.Fprintln(&buf, "// Code generated from net-connector TelemetryReader declarations by go generate ./vendors. DO NOT EDIT.")
	fmt.Fprintln(&buf, "package vendors")
	fmt.Fprintln(&buf, "var telemetryCommands = map[string][]string{")
	for _, d := range vendors.Builtin().Drivers() {
		if reader, ok := driver.As[driver.TelemetryReader](d); ok {
			fmt.Fprintf(&buf, "%q: {\n", d.Platform())
			for _, cmd := range reader.TelemetryCommands() {
				fmt.Fprintf(&buf, "%q,\n", cmd)
			}
			fmt.Fprintln(&buf, "},")
		}
	}
	fmt.Fprintln(&buf, "}")
	writeGo(*telemetry, &buf)
}

func writeGo(path string, buf *bytes.Buffer) {
	src, err := format.Source(buf.Bytes())
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(path, src, 0o644); err != nil {
		log.Fatal(err)
	}
}
