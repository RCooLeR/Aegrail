package domain

import "time"

type HubRuleOverride struct {
	ID               ID
	OrganizationSlug string
	ProjectSlug      string
	EnvironmentSlug  string
	AppSlug          string
	RuleID           string
	Action           string // "mute" | "override_severity"
	OverrideSeverity Severity
	Reason           string
	CreatedBy        string
	ExpiresAt        *time.Time
	CreatedAt        time.Time
}

type HubMaintenanceWindow struct {
	ID               ID
	OrganizationSlug string
	ProjectSlug      string
	EnvironmentSlug  string
	AppSlug          string
	Label            string
	StartsAt         time.Time
	EndsAt           time.Time
	CreatedBy        string
	CreatedAt        time.Time
}

type HubNotificationRoute struct {
	ID               ID
	Name             string
	OrganizationSlug string
	ProjectSlug      string
	EnvironmentSlug  string
	AppSlug          string
	MinSeverity      Severity
	RulePrefixes     []string
	ChannelType      string // "webhook" | "email" | "push" | "slack"
	ChannelTarget    string
	Enabled          bool
	CreatedBy        string
	CreatedAt        time.Time
}
