package hub

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

type memoryAPITokenRepository struct {
	tokens []domain.HubAPIToken
	nextID int
}

func (r *memoryAPITokenRepository) CreateHubAPIToken(_ context.Context, token domain.HubAPIToken) (domain.HubAPIToken, error) {
	r.nextID++
	token.ID = domain.ID(fmt.Sprintf("tok-%d", r.nextID))
	token.CreatedAt = time.Now().UTC()
	r.tokens = append(r.tokens, token)
	return token, nil
}

func (r *memoryAPITokenRepository) FindHubAPITokenByHash(_ context.Context, hash []byte) (domain.HubAPIToken, bool, error) {
	for _, t := range r.tokens {
		if bytes.Equal(t.TokenHash, hash) {
			return t, true, nil
		}
	}
	return domain.HubAPIToken{}, false, nil
}

func (r *memoryAPITokenRepository) ListHubAPITokens(_ context.Context) ([]domain.HubAPIToken, error) {
	return append([]domain.HubAPIToken(nil), r.tokens...), nil
}

func (r *memoryAPITokenRepository) TouchHubAPIToken(_ context.Context, id domain.ID, usedAt time.Time) error {
	for i := range r.tokens {
		if r.tokens[i].ID == id {
			u := usedAt.UTC()
			r.tokens[i].LastUsedAt = &u
		}
	}
	return nil
}

func (r *memoryAPITokenRepository) RevokeHubAPIToken(_ context.Context, id domain.ID, revokedAt time.Time) (bool, error) {
	for i := range r.tokens {
		if r.tokens[i].ID == id && r.tokens[i].RevokedAt == nil {
			rev := revokedAt.UTC()
			r.tokens[i].RevokedAt = &rev
			return true, nil
		}
	}
	return false, nil
}

func TestScopedAPITokensLifecycleAndScopeEnforcement(t *testing.T) {
	repo := &memoryAPITokenRepository{}
	h := New(Dependencies{APITokens: repo})
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	created, err := h.CreateAPIToken(ctx, CreateAPITokenInput{
		Name:             "github-deploy",
		Scopes:           []string{APITokenScopeDeploymentsWrite},
		OrganizationSlug: "acme",
		ProjectSlug:      "customer-site",
		CreatedBy:        "owner@example.test",
	})
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	if created.Token.ExpiresAt != nil {
		t.Fatalf("expected non-expiring token by default, got %v", created.Token.ExpiresAt)
	}
	if _, ok, err := h.AuthenticateAPIToken(ctx, created.Plaintext, APITokenScopeDeploymentsWrite, "acme", "customer-site", "main-web", now); err != nil || !ok {
		t.Fatalf("valid token rejected: ok=%v err=%v", ok, err)
	}
	if _, ok, _ := h.AuthenticateAPIToken(ctx, created.Plaintext, APITokenScopeReportsRead, "acme", "customer-site", "main-web", now); ok {
		t.Fatal("wrong scope was accepted")
	}
	if _, ok, _ := h.AuthenticateAPIToken(ctx, created.Plaintext, APITokenScopeDeploymentsWrite, "other-org", "customer-site", "main-web", now); ok {
		t.Fatal("wrong org was accepted")
	}
	revoked, err := h.RevokeAPIToken(ctx, created.Token.ID, now)
	if err != nil || !revoked {
		t.Fatalf("RevokeAPIToken: revoked=%v err=%v", revoked, err)
	}
	if _, ok, _ := h.AuthenticateAPIToken(ctx, created.Plaintext, APITokenScopeDeploymentsWrite, "acme", "customer-site", "main-web", now); ok {
		t.Fatal("revoked token was accepted")
	}
}

func TestEvaluateAgentLivenessRaisesAndAutoResolves(t *testing.T) {
	inventory := newMemoryInventoryRepository()
	findings := newMemoryHubFindingRepository()
	h := New(Dependencies{Inventory: inventory, Findings: findings})
	ctx := context.Background()
	bootstrapDatabaseDiffInventory(t, ctx, h, "wordpress")

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	stale := now.Add(-30 * time.Minute)
	for id, ag := range inventory.agents {
		ag.LastSeenAt = &stale
		inventory.agents[id] = ag
	}

	res, err := h.EvaluateAgentLiveness(ctx, now, 15*time.Minute)
	if err != nil {
		t.Fatalf("EvaluateAgentLiveness stale: %v", err)
	}
	if res.Stale != 1 || res.Raised != 1 || res.AutoResolved != 0 {
		t.Fatalf("stale result = %+v", res)
	}

	// Agent resumes reporting -> stale finding auto-resolves.
	fresh := now.Add(-1 * time.Minute)
	for id, ag := range inventory.agents {
		ag.LastSeenAt = &fresh
		inventory.agents[id] = ag
	}
	res2, err := h.EvaluateAgentLiveness(ctx, now, 15*time.Minute)
	if err != nil {
		t.Fatalf("EvaluateAgentLiveness recovered: %v", err)
	}
	if res2.Stale != 0 || res2.AutoResolved != 1 {
		t.Fatalf("recovery result = %+v", res2)
	}

	// Second outage later must open a fresh active finding rather than remaining resolved.
	secondNow := now.Add(time.Hour)
	res3, err := h.EvaluateAgentLiveness(ctx, secondNow, 15*time.Minute)
	if err != nil {
		t.Fatalf("EvaluateAgentLiveness second outage: %v", err)
	}
	if res3.Stale != 1 || res3.Raised != 1 {
		t.Fatalf("second outage result = %+v", res3)
	}
	var envID domain.ID
	for _, env := range inventory.environments {
		envID = env.ID
		break
	}
	all, err := findings.ListHubFindings(ctx, envID, "", 20)
	if err != nil {
		t.Fatalf("ListHubFindings: %v", err)
	}
	openCount := 0
	resolvedCount := 0
	for _, item := range all {
		if item.RuleID != "agent-heartbeat-stale" {
			continue
		}
		switch item.Status {
		case "", "open":
			openCount++
		case "resolved":
			resolvedCount++
		}
	}
	if openCount != 1 || resolvedCount != 1 {
		t.Fatalf("after second outage: open=%d resolved=%d (findings=%+v), want 1 open and 1 resolved", openCount, resolvedCount, all)
	}
}

func TestEvaluateCollectorCoverageEventsRaisesAndAutoResolves(t *testing.T) {
	findings := newMemoryHubFindingRepository()
	h := New(Dependencies{Findings: findings})
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	degraded := []domain.IngestEvent{{
		EventType: "agent.config.coverage",
		EventTime: now,
		Target:    "main-web",
		Payload: map[string]any{
			"site":     map[string]any{"slug": "main-web"},
			"coverage": map[string]any{"level": "degraded", "failed_collectors": []any{"nginx-access"}},
		},
	}}
	if err := h.EvaluateCollectorCoverageEvents(ctx, "org-1", "proj-1", "env-1", "app-1", degraded); err != nil {
		t.Fatalf("degraded: %v", err)
	}
	list, _ := findings.ListHubFindings(ctx, "env-1", "", 10)
	if len(list) != 1 || list[0].RuleID != "collector-coverage-degraded" || list[0].Status != "open" {
		t.Fatalf("findings after degraded = %+v", list)
	}

	healthy := []domain.IngestEvent{{
		EventType: "agent.config.coverage",
		EventTime: now.Add(time.Minute),
		Target:    "main-web",
		Payload: map[string]any{
			"site":     map[string]any{"slug": "main-web"},
			"coverage": map[string]any{"level": "full"},
		},
	}}
	for _, other := range []domain.ID{"app-2", ""} {
		if err := h.EvaluateCollectorCoverageEvents(ctx, "org-1", "proj-1", "env-1", other, healthy); err != nil {
			t.Fatal(err)
		}
		got, _ := findings.ListHubFindings(ctx, "env-1", "", 10)
		if got[0].Status != "open" {
			t.Error("different app resolved coverage")
		}
	}
	if err := h.EvaluateCollectorCoverageEvents(ctx, "org-1", "proj-1", "env-1", "app-1", healthy); err != nil {
		t.Fatalf("healthy: %v", err)
	}
	list, _ = findings.ListHubFindings(ctx, "env-1", "", 10)
	if len(list) != 1 || list[0].Status != "resolved" {
		t.Fatalf("findings after recovery = %+v", list)
	}

	// A second degradation after auto-recovery must open a fresh open finding.
	degradedAgain := []domain.IngestEvent{{
		EventType: "agent.config.coverage",
		EventTime: now.Add(5 * time.Minute),
		Target:    "main-web",
		Payload: map[string]any{
			"site":     map[string]any{"slug": "main-web"},
			"coverage": map[string]any{"level": "degraded", "failed_collectors": []any{"nginx-access"}},
		},
	}}
	if err := h.EvaluateCollectorCoverageEvents(ctx, "org-1", "proj-1", "env-1", "app-1", degradedAgain); err != nil {
		t.Fatalf("degradedAgain: %v", err)
	}
	list, _ = findings.ListHubFindings(ctx, "env-1", "", 10)
	openCount := 0
	for _, item := range list {
		if item.Status == "" || item.Status == "open" {
			openCount++
		}
	}
	if openCount != 1 {
		t.Fatalf("expected 1 open finding after second coverage degradation, got %d (%+v)", openCount, list)
	}
}

func TestTokenTenantHierarchyAtIssueAndUse(t *testing.T) {
	for _, tc := range []struct {
		scope, org, project, app string
		valid                    bool
	}{
		{APITokenScopeReportsRead, "", "shop", "", false},
		{APITokenScopeReportsRead, "acme", "", "web", false},
		{APITokenScopeReportsRead, "acme", "shop", "web", true},
		{APITokenScopeGateFeed, "", "shop", "", false},
		{APITokenScopeGateFeed, "acme", "shop", "web", false},
		{APITokenScopeGateFeed, "acme", "", "", true},
	} {
		repo := &memoryAPITokenRepository{}
		h := New(Dependencies{APITokens: repo})
		input := CreateAPITokenInput{Name: "test", Scopes: []string{tc.scope}, OrganizationSlug: tc.org, ProjectSlug: tc.project, AppSlug: tc.app}
		_, err := h.CreateAPIToken(t.Context(), input)
		if (err == nil) != tc.valid {
			t.Errorf("issue %v: %v", tc, err)
		}
		// Include pre-existing tokens created before hierarchy validation.
		input.OrganizationSlug, input.ProjectSlug, input.AppSlug = "acme", "", ""
		created, err := h.CreateAPIToken(t.Context(), input)
		if err != nil {
			t.Fatal(err)
		}
		token := &repo.tokens[len(repo.tokens)-1]
		token.OrganizationSlug, token.ProjectSlug, token.AppSlug = tc.org, tc.project, tc.app
		_, ok, err := h.AuthenticateAPIToken(t.Context(), created.Plaintext, tc.scope, "acme", "shop", "web", time.Now())
		if err != nil || ok != tc.valid {
			t.Errorf("use %v: %v, %v", tc, ok, err)
		}
	}
}
