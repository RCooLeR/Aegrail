package httpadapter

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
	hubapp "github.com/rcooler/aegrail/hub/internal/hub"
)

func TestEstateSummaryEndpointReturnsAggregatedOverview(t *testing.T) {
	repo := newHTTPTestInventoryRepository()
	h := hubapp.New(hubapp.Dependencies{Inventory: repo})
	router := NewHubRouter(domain.AppMeta{Name: "Aegrail"}, h, HubOptions{})

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/estate/summary", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	var body hubapp.EstateSummary
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if body.TotalOrganizations != 1 || body.TotalApps != 1 || len(body.Apps) != 1 {
		t.Fatalf("summary = %+v", body)
	}
}

func TestHubEventStreamDeliversSSE(t *testing.T) {
	h := hubapp.New(hubapp.Dependencies{})
	router := NewHubRouter(domain.AppMeta{Name: "Aegrail"}, h, HubOptions{})

	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "/api/v1/stream", nil).WithContext(ctx)
	rec := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		defer close(done)
		router.ServeHTTP(rec, req)
	}()

	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("SSE handler did not exit on context cancel")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q", ct)
	}
	if !strings.Contains(rec.Body.String(), ": connected") {
		t.Fatalf("body = %q, want initial connected comment", rec.Body.String())
	}
}
