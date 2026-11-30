// gvpctl is the virtual-patching management CLI entry point.
package main

import (
	"flag"
	"fmt"
	"os"

	"gc-virtual-patching/internal/buildinfo"
)

func main() {
	version := flag.Bool("version", false, "print version and exit")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "Usage: gvpctl [--version] [--help]")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "gvpctl: unsupported command %q (Step 1 scaffold)\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}
	if *version {
		fmt.Println(buildinfo.String("gvpctl"))
		return
	}
	flag.Usage()
}
