// Package buildinfo carries the version, commit and build date injected at
// link time with -ldflags -X.
package buildinfo

import (
	"fmt"
	"runtime"
)

// These are set with -ldflags "-X github.com/vectorcore/twag/internal/buildinfo.Version=..." .
var (
	Version = "dev"
	Commit  = "unknown"
	Date    = "unknown"
)

// Product is the product name reported by the CLI and the admin API.
const Product = "EasyAGW"

// Info is the machine-readable build description (admin API /status and /health).
type Info struct {
	Product string `json:"product"`
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Date    string `json:"build_date"`
	Go      string `json:"go"`
}

// Get returns the current build info.
func Get() Info {
	return Info{Product: Product, Version: Version, Commit: Commit, Date: Date, Go: runtime.Version()}
}

// String is the text printed by -version.
func String() string {
	i := Get()
	return fmt.Sprintf("%s %s\ncommit: %s\nbuild_date: %s\ngo: %s\n", i.Product, i.Version, i.Commit, i.Date, i.Go)
}
