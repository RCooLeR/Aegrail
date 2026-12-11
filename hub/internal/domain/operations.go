package domain

import "time"

type HubRuleOverride struct {
	ID               ID         `json:"id"`
	OrganizationSlug string     `json:"org,omitempty"`
	ProjectSlug      string     `json:"project,omitempty"`
	EnvironmentSlug  string     `json:"environment,omitempty"`
	AppSlug          string     `json:"app,omitempty"`
	RuleID           string     `json:"rule_id"`
	Action           string     `json:"action"` // "mute" | "override_severity"
	OverrideSeverity Severity   `json:"override_severity,omitempty"`
	Reason           string     `json:"reason,omitempty"`
	CreatedBy        string     `json:"created_by,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

type HubMaintenanceWindow struct {
	ID               ID        `json:"id"`
	OrganizationSlug string    `json:"org,omitempty"`
	ProjectSlug      string    `json:"project,omitempty"`
	EnvironmentSlug  string    `json:"environment,omitempty"`
	AppSlug          string    `json:"app,omitempty"`
	Label            string    `json:"label"`
	StartsAt         time.Time `json:"starts_at"`
	EndsAt           time.Time `json:"ends_at"`
	CreatedBy        string    `json:"created_by,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

type HubNotificationRoute struct {
	ID               ID        `json:"id"`
	Name             string    `json:"name"`
	OrganizationSlug string    `json:"org,omitempty"`
	ProjectSlug      string    `json:"project,omitempty"`
	EnvironmentSlug  string    `json:"environment,omitempty"`
	AppSlug          string    `json:"app,omitempty"`
	MinSeverity      Severity  `json:"min_severity"`
	RulePrefixes     []string  `json:"rule_prefixes,omitempty"`
	ChannelType      string    `json:"channel_type"` // "webhook" | "email" | "push" | "slack"
	ChannelTarget    string    `json:"channel_target"`
	Enabled          bool      `json:"enabled"`
	CreatedBy        string    `json:"created_by,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}
