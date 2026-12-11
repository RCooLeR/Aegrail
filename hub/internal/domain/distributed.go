package domain

import "time"

type Organization struct {
	ID        ID
	Slug      string
	Name      string
	CreatedAt time.Time
	UpdatedAt time.Time
}

type OrganizationUpdate struct {
	Slug string
	Name string
}

type Project struct {
	ID             ID
	OrganizationID ID
	Slug           string
	Name           string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

type ProjectUpdate struct {
	Slug string
	Name string
}

type Environment struct {
	ID        ID
	ProjectID ID
	Slug      string
	Name      string
	CreatedAt time.Time
	UpdatedAt time.Time
}

type EnvironmentUpdate struct {
	Slug string
	Name string
}

type MonitoredApp struct {
	ID            ID
	EnvironmentID ID
	Slug          string
	Name          string
	Kind          string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

type MonitoredAppUpdate struct {
	Slug string
	Name string
	Kind string
}

type Service struct {
	ID        ID
	AppID     ID
	Slug      string
	Name      string
	Role      string
	CreatedAt time.Time
	UpdatedAt time.Time
}

type ServiceUpdate struct {
	Slug string
	Name string
	Role string
}

type Host struct {
	ID            ID
	EnvironmentID ID
	Slug          string
	Hostname      string
	Region        string
	Labels        map[string]string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

type HostUpdate struct {
	Slug     string
	Hostname string
	Region   string
	Labels   map[string]string
}

type Agent struct {
	ID                    ID
	HostID                ID
	AgentID               string
	Fingerprint           string
	Version               string
	LastSeenAt            *time.Time
	WireProtocol          string
	NodePublicKey         string
	PreviousNodePublicKey string
	KeyRotatedAt          *time.Time
	OrgScope              bool
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

type AgentUpdate struct {
	AgentID  string
	Version  string
	OrgScope *bool
}

type DistributedEventContext struct {
	OrganizationID ID
	ProjectID      ID
	EnvironmentID  ID
	AppID          ID
	ServiceID      ID
	HostID         ID
	AgentID        ID
	Region         string
	Labels         map[string]string
	EventTime      time.Time
	ReceivedTime   time.Time
}

type DeploymentMarker struct {
	ID            ID
	EnvironmentID ID
	AppID         ID
	Version       string
	CommitSHA     string
	Actor         string
	StartedAt     time.Time
	FinishedAt    *time.Time
	CreatedAt     time.Time
}

const HubFindingMetadataSaveCreated = "_aegrail_save_created"

type HubFinding struct {
	ID              ID
	OrganizationID  ID
	ProjectID       ID
	EnvironmentID   ID
	AppID           ID
	RuleID          string
	RuleVersion     string
	DedupeKey       string
	Severity        Severity
	Confidence      Confidence
	Title           string
	Summary         string
	Description     string
	EventIDs        []ID
	FirstEventAt    time.Time
	LastEventAt     time.Time
	Status          string
	StatusReason    string
	StatusNote      string
	StatusActor     string
	StatusUpdatedAt time.Time
	Metadata        map[string]any
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

type HubFindingStatusUpdate struct {
	Status string
	Reason string
	Note   string
	Actor  string
}

type HubFileIgnoreRule struct {
	ID              ID
	OrganizationID  ID
	ProjectID       ID
	EnvironmentID   ID
	AppID           ID
	MatchKind       string
	MatchValue      string
	NormalizedValue string
	Reason          string
	CreatedBy       string
	Status          string
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

type ModelAnalysisReport struct {
	ID                             ID
	OrganizationID                 ID
	ProjectID                      ID
	EnvironmentID                  ID
	AppID                          ID
	ReportSchema                   string
	Status                         string
	ModelProvider                  string
	ModelName                      string
	PromptTemplateID               string
	PromptTemplateVersion          string
	PromptTemplateSHA256           string
	PromptSHA256                   string
	EvidenceBundleSchema           string
	EvidenceBundleSHA256           string
	EvidenceBundleRedactionVersion string
	EvidenceBundleGeneratedAt      time.Time
	SourceFindingIDs               []ID
	Analysis                       string
	Error                          string
	TotalDurationMillis            int64
	PromptEvalCount                int
	EvalCount                      int
	GeneratedAt                    time.Time
	Metadata                       map[string]any
	CreatedAt                      time.Time
}

type BrowserScriptAllowlistEntry struct {
	ID             ID
	OrganizationID ID
	ProjectID      ID
	EnvironmentID  ID
	AppID          ID
	PageURL        string
	Kind           string
	Value          string
	Reason         string
	ApprovedBy     string
	Status         string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

type BrowserScriptAllowlistStatusUpdate struct {
	Status     string
	Reason     string
	ApprovedBy string
}

type HubUser struct {
	ID                  ID
	Email               string
	DisplayName         string
	AccessLevel         string
	Status              string
	PasswordHash        string
	PasswordSetAt       *time.Time
	TwoFactorRequired   bool
	TOTPEnabledAt       *time.Time
	IdentityLinked      bool
	LastLoginAt         *time.Time
	FailedLoginAttempts int
	LockedUntil         *time.Time
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

// TOTPEnabled reports whether the account has an authenticator app turned on.
func (u HubUser) TOTPEnabled() bool { return u.TOTPEnabledAt != nil }

// HasPassword reports whether the account can sign in with a password.
func (u HubUser) HasPassword() bool { return u.PasswordHash != "" }

type HubUserUpdate struct {
	DisplayName       string
	AccessLevel       string
	Status            string
	TwoFactorRequired bool
}

// HubUserTOTP is the authenticator state of one account. The seeds are sealed.
type HubUserTOTP struct {
	SecretCiphertext        string
	EnabledAt               *time.Time
	LastCounter             *int64
	PendingSecretCiphertext string
	PendingTokenHash        []byte
	PendingUntil            *time.Time
}

// HubUserIdentity links an account to the exact issuer and subject of an OpenID Connect identity.
type HubUserIdentity struct {
	UserID   ID
	Issuer   string
	Subject  string
	LinkedBy string
	LinkedAt time.Time
}

// Ways a dashboard session can start.
const (
	HubSessionMethodPassword   = "password"
	HubSessionMethodFederation = "federation"
)

type HubUserSession struct {
	ID         ID
	UserID     ID
	TokenHash  []byte
	Method     string
	ExpiresAt  time.Time
	CreatedAt  time.Time
	LastSeenAt time.Time
}

type HubAuthEvent struct {
	ID              ID
	UserID          ID
	EmailNormalized string
	Event           string
	RemoteIP        string
	UserAgent       string
	CreatedAt       time.Time
}

type HubMaintenancePruneOptions struct {
	Now                      time.Time
	EventRetention           time.Duration
	ResolvedFindingRetention time.Duration
	ModelReportRetention     time.Duration
	AuthEventRetention       time.Duration
	BatchSize                int
}

type HubMaintenancePruneResult struct {
	IngestEventsDeleted     int
	IngestBatchesDeleted    int
	ResolvedFindingsDeleted int
	ModelReportsDeleted     int
	AuthEventsDeleted       int
	StartedAt               time.Time
	FinishedAt              time.Time
}

type HubSystemTableStats struct {
	Name  string
	Rows  int64
	Bytes int64
}

type HubSystemStatus struct {
	DatabaseSizeBytes int64
	Tables            []HubSystemTableStats
	GeneratedAt       time.Time
}

type HubPushSubscription struct {
	ID         ID
	UserID     ID
	Endpoint   string
	P256DH     string
	Auth       string
	UserAgent  string
	Status     string
	CreatedAt  time.Time
	UpdatedAt  time.Time
	LastSeenAt time.Time
}
