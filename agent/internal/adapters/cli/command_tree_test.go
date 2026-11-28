package cli

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rcooler/aegrail/agent/internal/domain"
	urfavecli "github.com/urfave/cli/v3"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden files in testdata")

// TestCommandTreeGolden pins every command path, flag name, default and
// environment variable of the agent binary. Deployments and the Docker examples
// script these, so a change here is a contract change (go test -update).
func TestCommandTreeGolden(t *testing.T) {
	root := New(domain.AppMeta{Name: "Aegrail Agent", Binary: "agent", Version: "test"})
	var tree strings.Builder
	writeCommandTree(&tree, root, root.Name)
	assertGolden(t, "command_tree.golden", tree.String())
}

func TestVersionCommandOutput(t *testing.T) {
	app := New(domain.AppMeta{Name: "Aegrail Agent", Binary: "agent", Version: "1.4.0", Commit: "3f2a9c1", BuildDate: "2026-11-28T10:00:00Z"})
	var stdout strings.Builder
	app.Writer = &stdout
	if err := app.Run(t.Context(), []string{"agent", "version"}); err != nil {
		t.Fatalf("version: %v", err)
	}
	want := "agent 1.4.0\ncommit: 3f2a9c1\nbuilt:  2026-11-28T10:00:00Z\n"
	if stdout.String() != want {
		t.Fatalf("version output = %q, want %q", stdout.String(), want)
	}
}

func writeCommandTree(out *strings.Builder, command *urfavecli.Command, path string) {
	out.WriteString(path)
	if len(command.Aliases) > 0 {
		out.WriteString(" (aliases: " + strings.Join(command.Aliases, ", ") + ")")
	}
	if command.Hidden {
		out.WriteString(" [hidden]")
	}
	out.WriteString("\n")
	for _, f := range command.Flags {
		out.WriteString("  " + describeFlag(f) + "\n")
	}
	for _, sub := range command.Commands {
		writeCommandTree(out, sub, path+" "+sub.Name)
	}
}

func describeFlag(f urfavecli.Flag) string {
	names := f.Names()
	parts := []string{"--" + names[0]}
	for _, alias := range names[1:] {
		parts = append(parts, "alias="+alias)
	}
	if doc, ok := f.(urfavecli.DocGenerationFlag); ok {
		parts = append(parts, "type="+doc.TypeName())
		if doc.TakesValue() {
			parts = append(parts, "default="+doc.GetValue())
		} else {
			// Built but never run, so Get is the declared default.
			parts = append(parts, fmt.Sprintf("default=%v", f.Get()))
		}
		if env := doc.GetEnvVars(); len(env) > 0 {
			parts = append(parts, "env="+strings.Join(env, ","))
		}
	}
	if required, ok := f.(urfavecli.RequiredFlag); ok && required.IsRequired() {
		parts = append(parts, "required")
	}
	return strings.Join(parts, " ")
}

func assertGolden(t *testing.T, name string, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *updateGolden {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatalf("create testdata: %v", err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatalf("write golden %s: %v", path, err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s (run go test -update to create it): %v", path, err)
	}
	if got != strings.ReplaceAll(string(want), "\r\n", "\n") {
		t.Fatalf("%s changed; review the diff and run go test -update if it is intended\n--- got ---\n%s", path, got)
	}
}
