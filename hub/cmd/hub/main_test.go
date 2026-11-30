package main

import (
	"testing"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

// TestAppMetaUnstampedBuild pins what a build without -ldflags reports, such as
// go run or the Docker images, which stamp nothing yet.
func TestAppMetaUnstampedBuild(t *testing.T) {
	want := domain.AppMeta{Name: "Aegrail Hub", Binary: "hub", Version: "dev", Commit: "unknown", BuildDate: "unknown"}
	if got := appMeta(); got != want {
		t.Fatalf("appMeta() = %+v, want %+v", got, want)
	}
}
