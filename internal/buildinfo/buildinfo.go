// Package buildinfo contains build-time version metadata.
package buildinfo

import "fmt"

// Version can be set using go build -ldflags.
var Version = "0.1.0-dev"

// String returns the version banner for a named binary.
func String(name string) string {
	return fmt.Sprintf("%s %s", name, Version)
}
