// Package ui embeds the console page, built from web/console with Vite
// (make console-ui). The built files are committed, so building boxectl
// needs no Node toolchain.
package ui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// Files returns the built page.
func Files() fs.FS {
	f, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err)
	}
	return f
}
