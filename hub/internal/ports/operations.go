package ports

import (
	"context"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

type HubOperationsRepository interface {
	ListHubRuleOverrides(ctx context.Context) ([]domain.HubRuleOverride, error)
	CreateHubRuleOverride(ctx context.Context, override domain.HubRuleOverride) (domain.HubRuleOverride, error)
	DeleteHubRuleOverride(ctx context.Context, id domain.ID) (bool, error)

	ListHubMaintenanceWindows(ctx context.Context) ([]domain.HubMaintenanceWindow, error)
	CreateHubMaintenanceWindow(ctx context.Context, window domain.HubMaintenanceWindow) (domain.HubMaintenanceWindow, error)
	DeleteHubMaintenanceWindow(ctx context.Context, id domain.ID) (bool, error)

	ListHubNotificationRoutes(ctx context.Context) ([]domain.HubNotificationRoute, error)
	CreateHubNotificationRoute(ctx context.Context, route domain.HubNotificationRoute) (domain.HubNotificationRoute, error)
	DeleteHubNotificationRoute(ctx context.Context, id domain.ID) (bool, error)
}
