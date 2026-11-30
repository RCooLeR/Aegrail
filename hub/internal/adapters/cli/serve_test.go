package cli

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

// syncBuffer collects log output written from the server goroutines.
type syncBuffer struct {
	mu  sync.Mutex // guards buf
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve a loopback port: %v", err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatalf("release the loopback port: %v", err)
	}
	return addr
}

func waitForListener(t *testing.T, addr string) {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = conn.Close()
			return
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatalf("server did not listen on %s: %v", addr, err)
		}
	}
}

func TestRunHubHTTPServerServesAndShutsDownGracefully(t *testing.T) {
	addr := freeLoopbackAddr(t)
	server := newHubHTTPServer(addr, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "served")
	}))
	var logs syncBuffer
	var workersWaited atomic.Bool

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- runHubHTTPServer(ctx, server, zerolog.New(&logs), func() { workersWaited.Store(true) })
	}()
	waitForListener(t, addr)

	response, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatalf("request the running server: %v", err)
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || string(body) != "served" {
		t.Fatalf("response = %d %q, want 200 served", response.StatusCode, body)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runHubHTTPServer after cancel = %v, want nil", err)
		}
	case <-time.After(3 * hubGracefulStopTimeout):
		t.Fatal("runHubHTTPServer did not return after cancel")
	}
	if !workersWaited.Load() {
		t.Fatal("background workers were not awaited")
	}
	want := []string{
		`{"level":"info","addr":"` + addr + `","message":"starting aegrail hub api"}`,
		`{"level":"info","message":"stopping aegrail hub api"}`,
	}
	assertLogLines(t, logs.String(), want)
}

func TestRunHubHTTPServerReportsBusyAddress(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("occupy a loopback port: %v", err)
	}
	defer occupied.Close()
	addr := occupied.Addr().String()

	var logs syncBuffer
	var workersWaited atomic.Bool
	err = runHubHTTPServer(t.Context(), newHubHTTPServer(addr, http.NotFoundHandler()), zerolog.New(&logs), func() { workersWaited.Store(true) })
	if err == nil || !strings.Contains(err.Error(), addr) {
		t.Fatalf("runHubHTTPServer on a busy address = %v, want an error naming %s", err, addr)
	}
	if workersWaited.Load() {
		t.Fatal("workers were awaited although the server never started")
	}
	assertLogLines(t, logs.String(), []string{
		`{"level":"info","addr":"` + addr + `","message":"starting aegrail hub api"}`,
	})
}

func assertLogLines(t *testing.T, got string, want []string) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(got), "\n")
	if len(lines) != len(want) {
		t.Fatalf("log lines = %q, want %q", lines, want)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("log line %d = %s, want %s", i, lines[i], want[i])
		}
	}
}
