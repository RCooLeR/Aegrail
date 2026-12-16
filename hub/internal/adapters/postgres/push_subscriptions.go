package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rcooler/aegrail/hub/internal/domain"
)

type HubPushSubscriptionRepository struct {
	pool *pgxpool.Pool
}

func NewHubPushSubscriptionRepository(pool *pgxpool.Pool) *HubPushSubscriptionRepository {
	return &HubPushSubscriptionRepository{pool: pool}
}

func (r *HubPushSubscriptionRepository) SaveHubPushSubscription(ctx context.Context, subscription domain.HubPushSubscription) (domain.HubPushSubscription, error) {
	// Lock a stable row before counting. A concurrent enrollment for the
	// same user must see the previous transaction's committed subscription.
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return domain.HubPushSubscription{}, err
	}
	defer tx.Rollback(ctx)
	var id string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM hub_users WHERE id=$1 FOR UPDATE`, subscription.UserID).Scan(&id); err != nil {
		return domain.HubPushSubscription{}, err
	}
	var count int
	var exists bool
	err = tx.QueryRow(ctx, `SELECT count(*),coalesce(bool_or(endpoint=$2),false)
		FROM hub_push_subscriptions WHERE user_id=$1`, subscription.UserID, subscription.Endpoint).Scan(&count, &exists)
	if err != nil {
		return domain.HubPushSubscription{}, err
	}
	if !exists && count >= domain.MaxPushSubscriptionsPerUser {
		// Recycle only a disabled entry, keeping the total row count bounded.
		tag, err := tx.Exec(ctx, `DELETE FROM hub_push_subscriptions WHERE id=(
			SELECT id FROM hub_push_subscriptions WHERE user_id=$1 AND status='disabled'
			ORDER BY updated_at LIMIT 1 FOR UPDATE)`, subscription.UserID)
		if err != nil {
			return domain.HubPushSubscription{}, err
		}
		if tag.RowsAffected() == 0 {
			return domain.HubPushSubscription{}, errors.New("push subscription limit reached")
		}
	}
	query := `INSERT INTO hub_push_subscriptions (
			user_id, endpoint, p256dh, auth, user_agent, status, last_seen_at
		) VALUES ($1, $2, $3, $4, $5, 'active', now())
		ON CONFLICT (endpoint) DO UPDATE SET
			p256dh = EXCLUDED.p256dh,
			auth = EXCLUDED.auth,
			user_agent = EXCLUDED.user_agent,
			status = 'active',
			updated_at = now(),
			last_seen_at = now()
		WHERE hub_push_subscriptions.user_id=EXCLUDED.user_id
		RETURNING ` + hubPushSubscriptionColumns
	saved, err := scanHubPushSubscription(tx.QueryRow(ctx, query, subscription.UserID, subscription.Endpoint, subscription.P256DH, subscription.Auth, subscription.UserAgent))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.HubPushSubscription{}, errors.New("push endpoint cannot be registered")
	}
	if err != nil {
		return domain.HubPushSubscription{}, err
	}
	return saved, tx.Commit(ctx)
}

func (r *HubPushSubscriptionRepository) ListActiveHubPushSubscriptions(ctx context.Context) ([]domain.HubPushSubscription, error) {
	rows, err := r.pool.Query(ctx, `SELECT `+hubPushSubscriptionColumns+` FROM (
		SELECT *, row_number() OVER (PARTITION BY user_id ORDER BY updated_at DESC,id) AS position
		FROM hub_push_subscriptions
		WHERE status = 'active' AND user_id IS NOT NULL AND octet_length(endpoint)<=$1
			AND octet_length(user_agent)<=$2 AND octet_length(auth)<=24 AND octet_length(p256dh)<=88
	) AS bounded WHERE position<=$3 ORDER BY updated_at DESC`, domain.MaxPushEndpointBytes, domain.MaxPushUserAgentBytes, domain.MaxPushSubscriptionsPerUser)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var subscriptions []domain.HubPushSubscription
	for rows.Next() {
		subscription, err := scanHubPushSubscription(rows)
		if err != nil {
			return nil, err
		}
		subscriptions = append(subscriptions, subscription)
	}
	return subscriptions, rows.Err()
}

func (r *HubPushSubscriptionRepository) DisableHubPushSubscription(ctx context.Context, endpoint string) error {
	_, err := r.pool.Exec(ctx, `UPDATE hub_push_subscriptions SET status = 'disabled', updated_at = now() WHERE endpoint = $1`, endpoint)
	return err
}

func (r *HubPushSubscriptionRepository) DeleteHubPushSubscription(ctx context.Context, userID domain.ID, endpoint string) (bool, error) {
	tag, err := r.pool.Exec(ctx, `UPDATE hub_push_subscriptions SET status = 'disabled', updated_at = now() WHERE user_id = $1 AND endpoint = $2`, userID, endpoint)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

const hubPushSubscriptionColumns = `id::text, user_id::text, endpoint, p256dh, auth, user_agent, status, created_at, updated_at, last_seen_at`

type pushSubscriptionScanner interface {
	Scan(dest ...any) error
}

func scanHubPushSubscription(row pushSubscriptionScanner) (domain.HubPushSubscription, error) {
	var subscription domain.HubPushSubscription
	err := row.Scan(
		&subscription.ID,
		&subscription.UserID,
		&subscription.Endpoint,
		&subscription.P256DH,
		&subscription.Auth,
		&subscription.UserAgent,
		&subscription.Status,
		&subscription.CreatedAt,
		&subscription.UpdatedAt,
		&subscription.LastSeenAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.HubPushSubscription{}, err
	}
	return subscription, err
}
