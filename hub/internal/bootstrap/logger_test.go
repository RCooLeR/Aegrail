package bootstrap

import (
	"encoding/json"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

// captureStderr runs fn with os.Stderr redirected, because the root logger
// writes there and leaves stdout to command output.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("create pipe: %v", err)
	}
	original := os.Stderr
	os.Stderr = writer
	read := make(chan string, 1)
	go func() {
		out, _ := io.ReadAll(reader)
		read <- string(out)
	}()
	func() {
		defer func() { os.Stderr = original }()
		fn()
	}()
	if err := writer.Close(); err != nil {
		t.Fatalf("close pipe: %v", err)
	}
	out := <-read
	_ = reader.Close()
	return out
}

func logSample(cfg LoggingConfig) {
	logger := NewLogger(cfg)
	logger.Debug().Msg("debug sample")
	logger.Info().Str("addr", "127.0.0.1:8787").Msg("info sample")
	logger.Warn().Msg("warn sample")
}

// TestNewLoggerJSONOutput pins the JSON log line: its keys, the RFC 3339 time,
// and which events each AEGRAIL_LOG_LEVEL value lets through.
func TestNewLoggerJSONOutput(t *testing.T) {
	previous := zerolog.GlobalLevel()
	t.Cleanup(func() { zerolog.SetGlobalLevel(previous) })

	cases := []struct {
		level string
		want  []string
	}{
		{level: "debug", want: []string{"debug:debug sample", "info:info sample", "warn:warn sample"}},
		{level: "info", want: []string{"info:info sample", "warn:warn sample"}},
		{level: "warn", want: []string{"warn:warn sample"}},
		{level: "WARN", want: []string{"warn:warn sample"}},
		{level: " warn", want: []string{"info:info sample", "warn:warn sample"}},
		{level: "loud", want: []string{"info:info sample", "warn:warn sample"}},
	}
	for _, tc := range cases {
		t.Run(tc.level, func(t *testing.T) {
			zerolog.SetGlobalLevel(previous)
			output := captureStderr(t, func() { logSample(LoggingConfig{Level: tc.level, Format: "json"}) })
			var got []string
			for line := range strings.SplitSeq(strings.TrimSpace(output), "\n") {
				var event map[string]any
				if err := json.Unmarshal([]byte(line), &event); err != nil {
					t.Fatalf("log line is not JSON: %q", line)
				}
				keys := make([]string, 0, len(event))
				for key := range event {
					keys = append(keys, key)
				}
				slices.Sort(keys)
				wantKeys := []string{"level", "message", "time"}
				if event["message"] == "info sample" {
					wantKeys = []string{"addr", "level", "message", "time"}
				}
				if !slices.Equal(keys, wantKeys) {
					t.Fatalf("log keys = %v, want %v", keys, wantKeys)
				}
				if _, err := time.Parse(time.RFC3339, event["time"].(string)); err != nil {
					t.Fatalf("time %q is not RFC 3339: %v", event["time"], err)
				}
				got = append(got, event["level"].(string)+":"+event["message"].(string))
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("events at level %q = %v, want %v", tc.level, got, tc.want)
			}
		})
	}
}

var (
	ansiEscape       = regexp.MustCompile(`\x1b\[[0-9;]*m`)
	consoleTimestamp = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2}) `)
)

// TestNewLoggerConsoleOutput pins the readable format, which is the default for
// every AEGRAIL_LOG_FORMAT other than "json".
func TestNewLoggerConsoleOutput(t *testing.T) {
	previous := zerolog.GlobalLevel()
	t.Cleanup(func() { zerolog.SetGlobalLevel(previous) })

	for _, format := range []string{"console", "", "text", "JSON"} {
		t.Run(format, func(t *testing.T) {
			output := captureStderr(t, func() { logSample(LoggingConfig{Level: "info", Format: format}) })
			var got []string
			for line := range strings.SplitSeq(strings.TrimSpace(ansiEscape.ReplaceAllString(output, "")), "\n") {
				if !consoleTimestamp.MatchString(line) {
					t.Fatalf("console line %q does not start with an RFC 3339 time", line)
				}
				got = append(got, consoleTimestamp.ReplaceAllString(line, ""))
			}
			want := []string{"INF info sample addr=127.0.0.1:8787", "WRN warn sample"}
			if !slices.Equal(got, want) {
				t.Fatalf("console lines = %q, want %q", got, want)
			}
		})
	}
}
