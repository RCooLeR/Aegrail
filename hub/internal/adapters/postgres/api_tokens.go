package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rcooler/aegrail/hub/internal/domain"
)

type HubAPITokenRepository struct {
	pool *pgxpool.Pool
}

func NewHubAPITokenRepository(pool *pgxpool.Pool) *HubAPITokenRepository {
	return &HubAPITokenRepository{pool: pool}
}

func (r *HubAPITokenRepository) CreateHubAPIToken(ctx context.Context, token domain.HubAPIToken) (domain.HubAPIToken, error) {
	const query = `
		INSERT INTO hub_api_tokens (
			name, token_prefix, token_hash, scopes,
			organization_slug, project_slug, app_slug, created_by, expires_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING id::text, created_at
	`
	var id string
	if err := r.pool.QueryRow(
		ctx,
		query,
		token.Name,
		token.TokenPrefix,
		token.TokenHash,
		token.Scopes,
		token.OrganizationSlug,
		token.ProjectSlug,
		token.AppSlug,
		token.CreatedBy,
		token.ExpiresAt,
	).Scan(&id, &token.CreatedAt); err != nil {
		return domain.HubAPIToken{}, err
	}
	token.ID = domain.ID(id)
	return token, nil
}

func (r *HubAPITokenRepository) FindHubAPITokenByHash(ctx context.Context, tokenHash []byte) (domain.HubAPIToken, bool, error) {
	const query = `
		SELECT id::text, name, token_prefix, token_hash, scopes,
			organization_slug, project_slug, app_slug, created_by,
			expires_at, last_used_at, revoked_at, created_at
		FROM hub_api_tokens
		WHERE token_hash = $1
	`
	var token domain.HubAPIToken
	var id string
	err := r.pool.QueryRow(ctx, query, tokenHash).Scan(
		&id,
		&token.Name,
		&token.TokenPrefix,
		&token.TokenHash,
		&token.Scopes,
		&token.OrganizationSlug,
		&token.ProjectSlug,
		&token.AppSlug,
		&token.CreatedBy,
		&token.ExpiresAt,
		&token.LastUsedAt,
		&token.RevokedAt,
		&token.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.HubAPIToken{}, false, nil
	}
	if err != nil {
		return domain.HubAPIToken{}, false, err
	}
	token.ID = domain.ID(id)
	return token, true, nil
}

func (r *HubAPITokenRepository) ListHubAPITokens(ctx context.Context) ([]domain.HubAPIToken, error) {
	const query = `
		SELECT id::text, name, token_prefix, scopes,
			organization_slug, project_slug, app_slug, created_by,
			expires_at, last_used_at, revoked_at, created_at
		FROM hub_api_tokens
		ORDER BY created_at DESC, id DESC
	`
	rows, err := r.pool.Query(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tokens := make([]domain.HubAPIToken, 0)
	for rows.Next() {
		var token domain.HubAPIToken
		var id string
		if err := rows.Scan(
			&id,
			&token.Name,
			&token.TokenPrefix,
			&token.Scopes,
			&token.OrganizationSlug,
			&token.ProjectSlug,
			&token.AppSlug,
			&token.CreatedBy,
			&token.ExpiresAt,
			&token.LastUsedAt,
			&token.RevokedAt,
			&token.CreatedAt,
		); err != nil {
			return nil, err
		}
		token.ID = domain.ID(id)
		tokens = append(tokens, token)
	}
	return tokens, rows.Err()
}

func (r *HubAPITokenRepository) TouchHubAPIToken(ctx context.Context, tokenID domain.ID, usedAt time.Time) error {
	_, err := r.pool.Exec(ctx, `UPDATE hub_api_tokens SET last_used_at = $2 WHERE id = $1`, tokenID, usedAt.UTC())
	return err
}

func (r *HubAPITokenRepository) RevokeHubAPIToken(ctx context.Context, tokenID domain.ID, revokedAt time.Time) (bool, error) {
	tag, err := r.pool.Exec(ctx, `
		UPDATE hub_api_tokens
		SET revoked_at = $2
		WHERE id = $1 AND revoked_at IS NULL
	`, tokenID, revokedAt.UTC())
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}
