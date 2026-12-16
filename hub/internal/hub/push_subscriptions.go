package hub

import (
	"context"
	"errors"
	"strings"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

type SaveHubPushSubscriptionInput struct {
	UserID    string
	Endpoint  string
	P256DH    string
	Auth      string
	UserAgent string
}

type DeleteHubPushSubscriptionInput struct {
	UserID   string
	Endpoint string
}

func (h *Hub) SaveHubPushSubscription(ctx context.Context, input SaveHubPushSubscriptionInput) (domain.HubPushSubscription, error) {
	if h.pushSubscriptions == nil {
		return domain.HubPushSubscription{}, errors.New("push subscription repository is not configured")
	}
	userID := domain.ID(strings.TrimSpace(input.UserID))
	if userID == "" {
		return domain.HubPushSubscription{}, errors.New("user id is required")
	}
	subscription := domain.HubPushSubscription{
		UserID:    userID,
		Endpoint:  input.Endpoint,
		P256DH:    input.P256DH,
		Auth:      input.Auth,
		UserAgent: input.UserAgent,
		Status:    "active",
	}
	if err := subscription.Validate(); err != nil {
		return domain.HubPushSubscription{}, err
	}
	return h.pushSubscriptions.SaveHubPushSubscription(ctx, subscription)
}

func (h *Hub) DeleteHubPushSubscription(ctx context.Context, input DeleteHubPushSubscriptionInput) (bool, error) {
	if h.pushSubscriptions == nil {
		return false, errors.New("push subscription repository is not configured")
	}
	userID := domain.ID(strings.TrimSpace(input.UserID))
	endpoint := strings.TrimSpace(input.Endpoint)
	if userID == "" || endpoint == "" || len(endpoint) > domain.MaxPushEndpointBytes {
		return false, errors.New("user id and push endpoint are required")
	}
	return h.pushSubscriptions.DeleteHubPushSubscription(ctx, userID, endpoint)
}
