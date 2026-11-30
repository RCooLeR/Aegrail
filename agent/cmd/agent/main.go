// Command agent runs the standalone Aegrail Agent app.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/RCooLeR/kit/buildinfo"
	"github.com/rcooler/aegrail/agent/internal/adapters/cli"
	"github.com/rcooler/aegrail/agent/internal/domain"
)

func main() {
	meta := appMeta()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := cli.New(meta).Run(ctx, os.Args); err != nil {
		fmt.Fprintf(os.Stderr, "agent: %v\n", err)
		os.Exit(1)
	}
}

// appMeta names the binary and carries the build stamped into the kit's
// buildinfo package (-X github.com/RCooLeR/kit/buildinfo.Version=...).
func appMeta() domain.AppMeta {
	build := buildinfo.Info()
	return domain.AppMeta{
		Name:      "Aegrail Agent",
		Binary:    "agent",
		Version:   build.Version,
		Commit:    build.Commit,
		BuildDate: build.Date,
	}
}
