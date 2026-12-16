package postgres

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

func TestPushSubscriptionQuotaIntegration(t *testing.T) {
	ctx := t.Context()
	pool, cleanup := newHubUserIntegrationPool(t, ctx)
	defer cleanup()
	owner, err := NewHubUserRepository(pool).CreateHubUser(ctx, authResetOwner())
	if err != nil {
		t.Fatal(err)
	}
	repo := NewHubPushSubscriptionRepository(pool)
	sample := domain.HubPushSubscription{UserID: owner.ID, Endpoint: "https://web.push.apple.com/test", P256DH: "sample", Auth: "sample"}
	var wg sync.WaitGroup
	var enrolled atomic.Int32
	for i := range 15 {
		wg.Go(func() {
			sub := sample
			sub.Endpoint += fmt.Sprint(i)
			if _, err := repo.SaveHubPushSubscription(ctx, sub); err == nil {
				enrolled.Add(1)
			}
		})
	}
	wg.Wait()
	if enrolled.Load() != domain.MaxPushSubscriptionsPerUser {
		t.Fatalf("enrolled %d devices concurrently", enrolled.Load())
	}
	active, err := repo.ListActiveHubPushSubscriptions(ctx)
	if err != nil || len(active) != domain.MaxPushSubscriptionsPerUser {
		t.Fatalf("active count=%d, err=%v", len(active), err)
	}
	other := authResetOwner()
	other.Email = "other@example.test"
	user, err := NewHubUserRepository(pool).CreateHubUser(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	conflict := active[0]
	conflict.UserID = user.ID
	if _, err := repo.SaveHubPushSubscription(ctx, conflict); err == nil {
		t.Fatal("transferred a different user's endpoint")
	}
	if _, err := repo.SaveHubPushSubscription(ctx, active[0]); err != nil {
		t.Fatalf("refresh at quota: %v", err)
	}
	if _, err := repo.SaveHubPushSubscription(ctx, sample); err == nil {
		t.Fatal("accepted over quota")
	}
	if _, err := repo.DeleteHubPushSubscription(ctx, owner.ID, active[0].Endpoint); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.SaveHubPushSubscription(ctx, sample); err != nil {
		t.Fatalf("reuse disabled slot: %v", err)
	}
	var count int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM hub_push_subscriptions WHERE user_id=$1", owner.ID).Scan(&count); err != nil || count != domain.MaxPushSubscriptionsPerUser {
		t.Fatalf("stored count=%d, err=%v", count, err)
	}
}
