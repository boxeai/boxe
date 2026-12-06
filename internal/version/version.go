// Package version reports the build's version, set at link time.
package version

// Version is overwritten with -ldflags "-X github.com/boxeai/boxe/internal/version.Version=...".
var Version = "dev"
