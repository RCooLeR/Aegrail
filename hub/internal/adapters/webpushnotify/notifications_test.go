package webpushnotify

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
	"github.com/rcooler/aegrail/hub/internal/ports"
)

func TestNewNotificationSinkDisabledWhenUnconfigured(t *testing.T) {
	sink, err := NewNotificationSink(nil, Config{})
	if err != nil {
		t.Fatalf("NewNotificationSink returned error: %v", err)
	}
	if sink != nil {
		t.Fatalf("sink = %#v, want nil", sink)
	}
}

func TestNewNotificationSinkRequiresVAPIDPair(t *testing.T) {
	_, err := NewNotificationSink(memoryPushSubscriptions{}, Config{PublicKey: "public-only"})
	if err == nil {
		t.Fatalf("NewNotificationSink returned nil error")
	}
}

func TestNewNotificationSinkNormalizesMailtoSubject(t *testing.T) {
	sink, err := NewNotificationSink(memoryPushSubscriptions{}, Config{
		PublicKey:  "public",
		PrivateKey: "private",
		Subject:    "mailto:security@example.test",
	})
	if err != nil {
		t.Fatalf("NewNotificationSink returned error: %v", err)
	}
	if sink.subject != "security@example.test" {
		t.Fatalf("subject = %q, want security@example.test", sink.subject)
	}
}

func TestNotificationSinkPayloadIncludesFindingURL(t *testing.T) {
	sink, err := NewNotificationSink(memoryPushSubscriptions{}, Config{
		PublicKey:  "public",
		PrivateKey: "private",
		BaseURL:    "https://hub.example.test/",
	})
	if err != nil {
		t.Fatalf("NewNotificationSink returned error: %v", err)
	}
	payload := sink.payload(ports.HubFindingNotification{
		Type:   "finding.observed",
		SentAt: time.Date(2026, 5, 18, 1, 2, 3, 0, time.UTC),
		Finding: domain.HubFinding{
			ID:       "finding-1",
			RuleID:   "web-script",
			Severity: domain.SeverityHigh,
			Title:    "Script changed",
			Summary:  "A new browser script was observed.",
		},
	})
	if got := payload["url"]; got != "https://hub.example.test/dashboard/issue/finding-1" {
		t.Fatalf("url = %#v", got)
	}
	if got := payload["title"]; !strings.Contains(got.(string), "HIGH") {
		t.Fatalf("title = %#v", got)
	}
}

func TestNotificationSinkNotifyNoopWithNoSubscriptions(t *testing.T) {
	sink, err := NewNotificationSink(memoryPushSubscriptions{}, Config{
		PublicKey:  "public",
		PrivateKey: "private",
	})
	if err != nil {
		t.Fatalf("NewNotificationSink returned error: %v", err)
	}
	if err := sink.NotifyHubFinding(context.Background(), ports.HubFindingNotification{
		Type:    "finding.observed",
		Finding: domain.HubFinding{Severity: domain.SeverityHigh},
	}); err != nil {
		t.Fatalf("NotifyHubFinding returned error: %v", err)
	}
}

func TestSanitizePushErrorRemovesEndpointToken(t *testing.T) {
	endpoint := "https://fcm.googleapis.com/fcm/send/subscription-token"
	message := sanitizePushError(`Post "https://fcm.googleapis.com/fcm/send/subscription-token": tls: failed`, endpoint)
	if strings.Contains(message, "subscription-token") {
		t.Fatalf("message = %q, want subscription token removed", message)
	}
	if !strings.Contains(message, "fcm.googleapis.com") {
		t.Fatalf("message = %q, want provider host retained", message)
	}
}

type memoryPushSubscriptions struct{}

func (memoryPushSubscriptions) SaveHubPushSubscription(context.Context, domain.HubPushSubscription) (domain.HubPushSubscription, error) {
	return domain.HubPushSubscription{}, nil
}

func (memoryPushSubscriptions) ListActiveHubPushSubscriptions(context.Context) ([]domain.HubPushSubscription, error) {
	return nil, nil
}

func (memoryPushSubscriptions) DisableHubPushSubscription(context.Context, string) error {
	return nil
}

func (memoryPushSubscriptions) DeleteHubPushSubscription(context.Context, domain.ID, string) (bool, error) {
	return false, nil
}

func TestDeliveryRefusesRedirectsAndUnsafeStoredSubscriptions(t *testing.T) {
	sink, err := NewNotificationSink(memoryPushSubscriptions{}, Config{PublicKey: "test", PrivateKey: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if sink.client.CheckRedirect == nil || sink.client.CheckRedirect(&http.Request{}, nil) == nil {
		t.Error("redirects allowed")
	}
	if err := sink.send(t.Context(), domain.HubPushSubscription{Endpoint: "https://example.invalid/legacy"}, nil); err != nil {
		t.Error("invalid legacy subscription should be skipped without retry")
	}
}

func TestPushDialAddress(t *testing.T) {
	for _, address := range []string{"127.0.0.1:443", "[::ffff:10.0.0.1]:443", "[::1]:443", "169.254.1.1:443", "100.64.0.1:443", "[fc00::1]:443", "8.8.8.8:80"} {
		if checkPushAddress("tcp", address, nil) == nil {
			t.Errorf("accepted %s", address)
		}
	}
	if err := checkPushAddress("tcp", "8.8.8.8:443", nil); err != nil {
		t.Fatal(err)
	}
}
