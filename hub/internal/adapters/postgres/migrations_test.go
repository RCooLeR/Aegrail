package postgres

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pressly/goose/v3"
)

func TestProjectMigrationsParseCleanly(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "migrations")
	migrations, err := goose.CollectMigrations(dir, 0, goose.MaxVersion)
	if err != nil {
		t.Fatalf("collect migrations: %v", err)
	}
	if len(migrations) < 18 {
		t.Fatalf("collected %d migrations, want at least 18", len(migrations))
	}
	for _, m := range migrations {
		raw, err := os.ReadFile(m.Source)
		if err != nil {
			t.Fatalf("read migration %05d (%s): %v", m.Version, filepath.Base(m.Source), err)
		}
		text := string(raw)
		if got := strings.Count(text, "-- +goose Up"); got != 1 {
			t.Fatalf("migration %05d (%s) has %d '-- +goose Up' annotations, want 1", m.Version, filepath.Base(m.Source), got)
		}
		if got := strings.Count(text, "-- +goose Down"); got > 1 {
			t.Fatalf("migration %05d (%s) has %d '-- +goose Down' annotations, want at most 1", m.Version, filepath.Base(m.Source), got)
		}
		if downIdx := strings.Index(text, "-- +goose Down"); downIdx >= 0 && downIdx < strings.Index(text, "-- +goose Up") {
			t.Fatalf("migration %05d (%s) has '-- +goose Down' before '-- +goose Up'", m.Version, filepath.Base(m.Source))
		}
	}
}
