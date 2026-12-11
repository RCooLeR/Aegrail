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
		if !strings.Contains(string(raw), "-- +goose Up") {
			t.Fatalf("migration %05d (%s) is missing '-- +goose Up' annotation", m.Version, filepath.Base(m.Source))
		}
	}
}
