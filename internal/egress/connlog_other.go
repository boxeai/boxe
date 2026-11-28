//go:build !linux

package egress

import "os"

// punchHole is Linux only; elsewhere the consumed log is kept.
func punchHole(*os.File, int64) error { return nil }
