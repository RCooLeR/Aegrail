package ports

import (
	"context"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

type HubAPITokenRepository interface {
	CreateHubAPIToken(ctx context.Context, token domain.HubAPIToken) (domain.HubAPIToken, error)
	FindHubAPITokenByHash(ctx context.Context, tokenHash []byte) (domain.HubAPIToken, bool, error)
	ListHubAPITokens(ctx context.Context) ([]domain.HubAPIToken, error)
	TouchHubAPIToken(ctx context.Context, tokenID domain.ID, usedAt time.Time) error
	RevokeHubAPIToken(ctx context.Context, tokenID domain.ID, revokedAt time.Time) (bool, error)
}
