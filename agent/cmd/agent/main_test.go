package main

import (
	"testing"

	"github.com/rcooler/aegrail/agent/internal/domain"
)

// TestAppMetaUnstampedBuild pins what a build without -ldflags reports, such as
// go run or the Docker images, which stamp nothing yet.
func TestAppMetaUnstampedBuild(t *testing.T) {
	want := domain.AppMeta{Name: "Aegrail Agent", Binary: "agent", Version: "dev", Commit: "unknown", BuildDate: "unknown"}
	if got := appMeta(); got != want {
		t.Fatalf("appMeta() = %+v, want %+v", got, want)
	}
}
