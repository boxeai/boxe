// Command boxe-node is the node agent: it confines Sandboxes on its node and
// runs their Tunnels and DNS relays. This is the skeleton from P1.1.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/samueltorres/boxe/internal/version"
)

func main() {
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("boxe-node starting", "version", version.Version)
	<-ctx.Done()
	slog.Info("boxe-node stopping")
}
