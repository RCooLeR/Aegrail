package hub

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/rcooler/aegrail/hub/internal/domain"
	"github.com/rcooler/aegrail/hub/internal/ports"
)

type pushRecorder struct {
	ports.PushSubscriptionRepository
	saved int
}

func (r *pushRecorder) SaveHubPushSubscription(_ context.Context, item domain.HubPushSubscription) (domain.HubPushSubscription, error) {
	r.saved++
	return item, nil
}

func TestPushSubscriptionValidationBeforeStorage(t *testing.T) {
	repo := &pushRecorder{}
	h := New(Dependencies{PushSubscriptions: repo})
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good := SaveHubPushSubscriptionInput{UserID: "user", Endpoint: "https://fcm.googleapis.com/fcm/send/test", UserAgent: "browser", P256DH: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), Auth: base64.RawURLEncoding.EncodeToString(make([]byte, 16))}
	for _, endpoint := range []string{good.Endpoint, "https://updates.push.services.mozilla.com/wpush/v2/test", "https://web.push.apple.com/test", "https://db5.notify.windows.com/w/test"} {
		item := good
		item.Endpoint = endpoint
		if _, err := h.SaveHubPushSubscription(t.Context(), item); err != nil {
			t.Fatalf("browser subscription rejected: %v", err)
		}
	}
	for _, endpoint := range []string{"http://fcm.googleapis.com/fcm/send/test", "https://127.0.0.1/test", "https://[::1]/test", "https://example.org/test", "https://fcm.googleapis.com.invalid/test", "https://user@web.push.apple.com/test", "https://web.push.apple.com:8080/test", good.Endpoint + strings.Repeat("x", 2048)} {
		item := good
		item.Endpoint = endpoint
		if _, err := h.SaveHubPushSubscription(t.Context(), item); err == nil {
			t.Error("accepted invalid endpoint")
		}
	}
	for _, field := range []string{"auth", "p256dh", "agent", "point"} {
		item := good
		switch field {
		case "auth":
			item.Auth = strings.Repeat("a", 1024)
		case "p256dh":
			item.P256DH = "invalid"
		case "agent":
			item.UserAgent = strings.Repeat("a", 1025)
		case "point":
			item.P256DH = base64.RawURLEncoding.EncodeToString(make([]byte, 65))
		}
		if _, err := h.SaveHubPushSubscription(t.Context(), item); err == nil {
			t.Errorf("accepted invalid %s", field)
		}
	}
	if repo.saved != 4 {
		t.Errorf("stored %d subscriptions", repo.saved)
	}
}
