// Command mib2go generates Go managed objects from MIB files.
//
// Usage:
//
//	mib2go -package examplemib -out example_mib.go EXAMPLE-MIB.mib [DEPENDENCY.mib...]
//
// The first file is the module to generate; additional files are
// loaded only so imported symbols resolve.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/wasim-nihal/snmp4go/mib"
)

func main() {
	pkg := flag.String("package", "mibgen", "Go package name for generated code")
	out := flag.String("out", "", "output file (default: stdout)")
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mib2go [-package name] [-out file] MODULE.mib [DEPENDENCY.mib...]")
		os.Exit(2)
	}

	var modules []*mib.Module
	for _, path := range flag.Args() {
		mod, err := mib.ParseFile(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "mib2go: %s: %v\n", path, err)
			os.Exit(1)
		}
		modules = append(modules, mod)
	}
	reg := mib.NewRegistry(modules...)
	if unresolved := reg.Unresolved(); len(unresolved) > 0 {
		fmt.Fprintf(os.Stderr, "mib2go: warning: unresolved OIDs (missing dependency MIBs?): %v\n", unresolved)
	}
	src, err := mib.Generate(reg, modules[0], mib.GenerateOptions{Package: *pkg})
	if err != nil {
		fmt.Fprintf(os.Stderr, "mib2go: %v\n", err)
		os.Exit(1)
	}
	if *out == "" {
		os.Stdout.Write(src)
		return
	}
	if err := os.WriteFile(*out, src, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "mib2go: %v\n", err)
		os.Exit(1)
	}
}
