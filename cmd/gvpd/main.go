// gvpd is the virtual-patching daemon entry point.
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
		fmt.Fprintln(flag.CommandLine.Output(), "Usage: gvpd [--version] [--help]")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if *version {
		fmt.Println(buildinfo.String("gvpd"))
		return
	}
	fmt.Println("gvpd: Step 1 scaffold; daemon service not implemented yet")
}
