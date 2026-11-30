package hub

import (
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden files in testdata")

// TestNotificationOutboxRetryDelayGolden pins the whole retry schedule,
// including the edges (no minimum, a maximum below the minimum, the largest
// Duration), so a change of the backoff arithmetic shows up as a diff.
func TestNotificationOutboxRetryDelayGolden(t *testing.T) {
	settings := []struct {
		minimum time.Duration
		maximum time.Duration
	}{
		{defaultNotificationOutboxRetryMin, defaultNotificationOutboxRetryMax},
		{0, defaultNotificationOutboxRetryMax},
		{-time.Second, -time.Second},
		{5 * time.Second, time.Minute},
		{time.Minute, 5 * time.Second},
		{3 * time.Second, 0},
		{7 * time.Second, 100 * time.Second},
		{time.Nanosecond, math.MaxInt64},
		{5 * time.Second, math.MaxInt64},
		{math.MaxInt64, math.MaxInt64},
	}
	attempts := []int{math.MinInt, -1, 0}
	for attempt := 1; attempt <= 40; attempt++ {
		attempts = append(attempts, attempt)
	}
	attempts = append(attempts, 62, 63, 64, 65, 100, 1_000_000, math.MaxInt)

	var table strings.Builder
	for _, setting := range settings {
		for _, attempt := range attempts {
			fmt.Fprintf(&table, "min=%s max=%s attempt=%d delay=%s\n",
				setting.minimum, setting.maximum, attempt,
				notificationOutboxRetryDelay(attempt, setting.minimum, setting.maximum))
		}
	}
	assertGolden(t, "notification_outbox_retry_delays.golden", table.String())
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
		t.Fatalf("%s changed; review the diff and run go test -update if it is intended", path)
	}
}
