//go:build !linux

package logfollow

import "os"

func punchHole(*os.File, int64) error { return nil }
