//go:build ignore

// Generate guarded native read templates from net-connector's registered drivers.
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
	"github.com/gatework/net-connector/vendors/radware"
)

func main() {
	out := flag.String("out", "", "output Go file")
	flag.Parse()
	var b bytes.Buffer
	fmt.Fprintln(&b, "// Code generated from net-connector collection drivers. DO NOT EDIT.\npackage vendors")
	fmt.Fprintf(&b, "// AlteonTablePagerPattern identifies the continuation prompt for long Alteon tables.\nconst AlteonTablePagerPattern = %q\n", radware.TablePagerPattern)
	fmt.Fprintln(&b, "var dependentReads = map[string][]DependentRead{")
	for _, d := range vendors.Builtin().Drivers() {
		r, ok := driver.As[driver.DependentReader](d)
		if !ok {
			continue
		}
		fmt.Fprintf(&b, "%q: {\n", d.Platform())
		for _, cmd := range r.DependentReads() {
			fmt.Fprintf(&b, "{Command:%q,Feature:%q", cmd.Command, cmd.Feature)
			if cmd.AfterRuntime {
				fmt.Fprint(&b, ",AfterRuntime:true")
			}
			if len(cmd.ExceptModels) > 0 {
				fmt.Fprint(&b, ",ExceptModels:[]string{")
				for _, m := range cmd.ExceptModels {
					fmt.Fprintf(&b, "%q,", m)
				}
				fmt.Fprint(&b, "}")
			}
			fmt.Fprintln(&b, "},")
		}
		fmt.Fprintln(&b, "},")
	}
	fmt.Fprintln(&b, "}")
	src, err := format.Source(b.Bytes())
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, src, 0644); err != nil {
		log.Fatal(err)
	}
}
