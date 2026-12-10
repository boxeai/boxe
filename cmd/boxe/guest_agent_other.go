//go:build !linux

package main

import (
	"context"
	"errors"
	"log/slog"
)

func runGuestAgent(context.Context, []string, *slog.Logger) error {
	return errors.New("boxe guest-agent requires Linux")
}
