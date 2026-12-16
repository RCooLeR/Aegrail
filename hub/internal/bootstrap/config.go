package bootstrap

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Environment   string
	Paths         PathsConfig
	Database      DatabaseConfig
	Cache         CacheConfig
	Notifications NotificationsConfig
	Ollama        OllamaConfig
	HTTP          HTTPConfig
	Hub           HubConfig
	Logging       LoggingConfig
	ParseErrors   []string
}

type PathsConfig struct {
	DataDir       string
	MigrationsDir string
}

type DatabaseConfig struct {
	URL string
}

type CacheConfig struct {
	RedisURL  string
	KeyPrefix string
}

type NotificationsConfig struct {
	WebhookURL     string
	WebhookSecret  string
	WebhookTimeout time.Duration
	PublicURL      string
	Email          EmailNotificationsConfig
	Push           PushNotificationsConfig
}

type EmailNotificationsConfig struct {
	SMTPHost    string
	SMTPPort    string
	Username    string
	Password    string
	From        string
	To          []string
	MinSeverity string
	Events      []string
	Timeout     time.Duration
}

type PushNotificationsConfig struct {
	VAPIDPublicKey  string
	VAPIDPrivateKey string
	Subject         string
	MinSeverity     string
	Events          []string
	TTL             int
	Timeout         time.Duration
}

type OllamaConfig struct {
	BaseURL             string
	InvestigationModel  string
	InvestigationModels []string
	EmbeddingModel      string
	Offline             bool
	Timeout             time.Duration
}

type HTTPConfig struct {
	Addr string
}

type HubConfig struct {
	// OIDCConfigFile names kit's OpenID Connect client file for Sign in with Google; empty turns
	// it off.
	OIDCConfigFile            string
	WirePrivateKey            string
	WireTimestampSkew         time.Duration
	UserSecretKey             string
	SetupToken                string
	TrustedProxyCIDRs         []*net.IPNet
	TrustedProxyErrors        []string
	ModelAnalysisAuto         bool
	ModelAnalysisEvery        time.Duration
	ModelAnalysisLimit        int
	CorrelationWorkers        int
	IngestDebug               bool
	AllowPendingMigrations    bool
	MigrateOnStart            bool
	MaintenanceEvery          time.Duration
	RetentionEvents           time.Duration
	RetentionResolvedFindings time.Duration
	RetentionModelReports     time.Duration
	RetentionAuthEvents       time.Duration
	RetentionBatchSize        int
	DBSoftLimitBytes          int64
}

type LoggingConfig struct {
	Level  string
	Format string
}

func LoadConfig() Config {
	trustedProxies := parseCIDRList(envString("AEGRAIL_TRUSTED_PROXY_CIDRS", ""))
	parseErrors := collectConfigParseErrors()
	return Config{
		Environment: envString("AEGRAIL_ENV", "local"),
		Paths: PathsConfig{
			DataDir:       envString("AEGRAIL_DATA_DIR", "data"),
			MigrationsDir: envString("AEGRAIL_MIGRATIONS_DIR", "migrations"),
		},
		Database: DatabaseConfig{
			URL: envString("AEGRAIL_DATABASE_URL", ""),
		},
		Cache: CacheConfig{
			RedisURL:  envString("AEGRAIL_REDIS_URL", ""),
			KeyPrefix: envString("AEGRAIL_REDIS_KEY_PREFIX", "aegrail"),
		},
		Notifications: NotificationsConfig{
			WebhookURL:     envString("AEGRAIL_NOTIFICATION_WEBHOOK_URL", ""),
			WebhookSecret:  envString("AEGRAIL_NOTIFICATION_WEBHOOK_SECRET", ""),
			WebhookTimeout: envDuration("AEGRAIL_NOTIFICATION_WEBHOOK_TIMEOUT", 5*time.Second),
			PublicURL:      envString("AEGRAIL_HUB_PUBLIC_URL", ""),
			Email: EmailNotificationsConfig{
				SMTPHost:    envString("AEGRAIL_NOTIFICATION_EMAIL_SMTP_HOST", "in-v3.mailjet.com"),
				SMTPPort:    envString("AEGRAIL_NOTIFICATION_EMAIL_SMTP_PORT", "587"),
				Username:    envString("AEGRAIL_NOTIFICATION_EMAIL_USERNAME", ""),
				Password:    envString("AEGRAIL_NOTIFICATION_EMAIL_PASSWORD", ""),
				From:        envString("AEGRAIL_NOTIFICATION_EMAIL_FROM", ""),
				To:          envStringList("AEGRAIL_NOTIFICATION_EMAIL_TO", nil),
				MinSeverity: envString("AEGRAIL_NOTIFICATION_EMAIL_MIN_SEVERITY", "high"),
				Events:      envStringList("AEGRAIL_NOTIFICATION_EMAIL_EVENTS", []string{"finding.observed"}),
				Timeout:     envDuration("AEGRAIL_NOTIFICATION_EMAIL_TIMEOUT", 10*time.Second),
			},
			Push: PushNotificationsConfig{
				VAPIDPublicKey:  envString("AEGRAIL_NOTIFICATION_PUSH_VAPID_PUBLIC_KEY", ""),
				VAPIDPrivateKey: envString("AEGRAIL_NOTIFICATION_PUSH_VAPID_PRIVATE_KEY", ""),
				Subject:         envString("AEGRAIL_NOTIFICATION_PUSH_SUBJECT", ""),
				MinSeverity:     envString("AEGRAIL_NOTIFICATION_PUSH_MIN_SEVERITY", "medium"),
				Events:          envStringList("AEGRAIL_NOTIFICATION_PUSH_EVENTS", []string{"finding.observed"}),
				TTL:             envInt("AEGRAIL_NOTIFICATION_PUSH_TTL", 3600),
				Timeout:         envDuration("AEGRAIL_NOTIFICATION_PUSH_TIMEOUT", 10*time.Second),
			},
		},
		Ollama: OllamaConfig{
			BaseURL:             envString("AEGRAIL_OLLAMA_BASE_URL", "http://localhost:11434"),
			InvestigationModel:  envString("AEGRAIL_OLLAMA_INVESTIGATION_MODEL", ""),
			InvestigationModels: envStringList("AEGRAIL_OLLAMA_INVESTIGATION_MODELS", defaultInvestigationModels()),
			EmbeddingModel:      envString("AEGRAIL_OLLAMA_EMBEDDING_MODEL", "qwen3-embedding:0.6b"),
			Offline:             envBool("AEGRAIL_OLLAMA_OFFLINE", false),
			Timeout:             envDuration("AEGRAIL_OLLAMA_TIMEOUT", 5*time.Minute),
		},
		HTTP: HTTPConfig{
			Addr: envString("AEGRAIL_HTTP_ADDR", "127.0.0.1:8787"),
		},
		Hub: HubConfig{
			WirePrivateKey:            envString("AEGRAIL_HUB_WIRE_PRIVATE_KEY", ""),
			WireTimestampSkew:         envDuration("AEGRAIL_HUB_WIRE_TIMESTAMP_SKEW", 5*time.Minute),
			UserSecretKey:             envString("AEGRAIL_HUB_USER_SECRET", ""),
			SetupToken:                envString("AEGRAIL_HUB_SETUP_TOKEN", ""),
			OIDCConfigFile:            envString("AEGRAIL_HUB_OIDC_CONFIG_FILE", ""),
			TrustedProxyCIDRs:         trustedProxies.Networks,
			TrustedProxyErrors:        trustedProxies.Errors,
			ModelAnalysisAuto:         envBool("AEGRAIL_MODEL_ANALYSIS_AUTO", true),
			ModelAnalysisEvery:        envDuration("AEGRAIL_MODEL_ANALYSIS_INTERVAL", time.Minute),
			ModelAnalysisLimit:        envInt("AEGRAIL_MODEL_ANALYSIS_LIMIT", 5),
			CorrelationWorkers:        envInt("AEGRAIL_CORRELATION_WORKERS", 1),
			IngestDebug:               envBool("AEGRAIL_INGEST_DEBUG", false),
			AllowPendingMigrations:    envBool("AEGRAIL_ALLOW_PENDING_MIGRATIONS", false),
			MigrateOnStart:            envBool("AEGRAIL_MIGRATE_ON_START", false),
			MaintenanceEvery:          envDurationExtended("AEGRAIL_MAINTENANCE_INTERVAL", time.Hour),
			RetentionEvents:           envDurationExtended("AEGRAIL_RETENTION_EVENTS", 180*24*time.Hour),
			RetentionResolvedFindings: envDurationExtended("AEGRAIL_RETENTION_RESOLVED_FINDINGS", 0),
			RetentionModelReports:     envDurationExtended("AEGRAIL_RETENTION_MODEL_REPORTS", 180*24*time.Hour),
			RetentionAuthEvents:       envDurationExtended("AEGRAIL_RETENTION_AUTH_EVENTS", 180*24*time.Hour),
			RetentionBatchSize:        envInt("AEGRAIL_RETENTION_BATCH_SIZE", 5000),
			DBSoftLimitBytes:          envInt64("AEGRAIL_DB_SOFT_LIMIT_BYTES", 0),
		},
		Logging: LoggingConfig{
			Level:  envString("AEGRAIL_LOG_LEVEL", "info"),
			Format: envString("AEGRAIL_LOG_FORMAT", "console"),
		},
		ParseErrors: parseErrors,
	}
}

func (c Config) ValidateServe() error {
	var issues []string
	issues = append(issues, c.ParseErrors...)
	if strings.TrimSpace(c.Database.URL) == "" {
		issues = append(issues, "AEGRAIL_DATABASE_URL is required")
	}
	if strings.TrimSpace(c.Hub.WirePrivateKey) == "" {
		issues = append(issues, "AEGRAIL_HUB_WIRE_PRIVATE_KEY is required")
	}
	if strings.TrimSpace(c.Hub.UserSecretKey) == "" {
		issues = append(issues, "AEGRAIL_HUB_USER_SECRET is required")
	}
	if err := c.validateFederation(); err != nil {
		issues = append(issues, err.Error())
	}
	if len(c.Hub.TrustedProxyErrors) > 0 {
		issues = append(issues, fmt.Sprintf("AEGRAIL_TRUSTED_PROXY_CIDRS contains invalid entries: %s", strings.Join(c.Hub.TrustedProxyErrors, "; ")))
	}
	if len(issues) > 0 {
		return errors.New(strings.Join(issues, "; "))
	}
	return nil
}

// validateFederation checks that Sign in with Google has the public URL its callback is built from.
func (c Config) validateFederation() error {
	if strings.TrimSpace(c.Hub.OIDCConfigFile) == "" {
		return nil
	}
	if _, err := ParsePublicURL(c.Notifications.PublicURL); err != nil {
		return errors.New("AEGRAIL_HUB_OIDC_CONFIG_FILE needs " + err.Error())
	}
	return nil
}

type parsedCIDRList struct {
	Networks []*net.IPNet
	Errors   []string
}

func parseCIDRList(value string) parsedCIDRList {
	var parsed parsedCIDRList
	for item := range strings.SplitSeq(value, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		_, network, err := net.ParseCIDR(item)
		if err != nil {
			parsed.Errors = append(parsed.Errors, fmt.Sprintf("%s: %v", item, err))
			continue
		}
		parsed.Networks = append(parsed.Networks, network)
	}
	return parsed
}

func defaultInvestigationModels() []string {
	return []string{
		"qwen2.5-coder:14b",
		"mistral-small3.2:latest",
		"deepseek-coder-v2:16b",
		"qwen3:14b",
		"starcoder2:15b",
	}
}

func envString(key string, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func envStringList(key string, fallback []string) []string {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parts := strings.Split(value, ",")
	items := make([]string, 0, len(parts))
	for _, part := range parts {
		if item := strings.TrimSpace(part); item != "" {
			items = append(items, item)
		}
	}
	if len(items) == 0 {
		return fallback
	}
	return items
}

func envBool(key string, fallback bool) bool {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envInt(key string, fallback int) int {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envInt64(key string, fallback int64) int64 {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return fallback
	}
	return parsed
}

func envDuration(key string, fallback time.Duration) time.Duration {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	if strings.TrimSpace(value) == "0" {
		return 0
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envDurationExtended(key string, fallback time.Duration) time.Duration {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	if before, ok := strings.CutSuffix(value, "d"); ok {
		days, err := strconv.ParseFloat(before, 64)
		if err != nil {
			return fallback
		}
		return time.Duration(days * float64(24*time.Hour))
	}
	return envDuration(key, fallback)
}

func collectConfigParseErrors() []string {
	var issues []string
	for _, key := range []string{
		"AEGRAIL_OLLAMA_OFFLINE",
		"AEGRAIL_MODEL_ANALYSIS_AUTO",
		"AEGRAIL_INGEST_DEBUG",
		"AEGRAIL_ALLOW_PENDING_MIGRATIONS",
		"AEGRAIL_MIGRATE_ON_START",
	} {
		validateEnvBool(&issues, key)
	}
	for _, key := range []string{
		"AEGRAIL_NOTIFICATION_PUSH_TTL",
		"AEGRAIL_MODEL_ANALYSIS_LIMIT",
		"AEGRAIL_CORRELATION_WORKERS",
		"AEGRAIL_RETENTION_BATCH_SIZE",
	} {
		validateEnvInt(&issues, key)
	}
	validateEnvInt64(&issues, "AEGRAIL_DB_SOFT_LIMIT_BYTES")
	for _, key := range []string{
		"AEGRAIL_NOTIFICATION_WEBHOOK_TIMEOUT",
		"AEGRAIL_NOTIFICATION_EMAIL_TIMEOUT",
		"AEGRAIL_NOTIFICATION_PUSH_TIMEOUT",
		"AEGRAIL_OLLAMA_TIMEOUT",
		"AEGRAIL_HUB_WIRE_TIMESTAMP_SKEW",
		"AEGRAIL_MODEL_ANALYSIS_INTERVAL",
	} {
		validateEnvDuration(&issues, key)
	}
	for _, key := range []string{
		"AEGRAIL_MAINTENANCE_INTERVAL",
		"AEGRAIL_RETENTION_EVENTS",
		"AEGRAIL_RETENTION_RESOLVED_FINDINGS",
		"AEGRAIL_RETENTION_MODEL_REPORTS",
		"AEGRAIL_RETENTION_AUTH_EVENTS",
	} {
		validateEnvDurationExtended(&issues, key)
	}
	return issues
}

func validateEnvBool(issues *[]string, key string) {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return
	}
	if _, err := strconv.ParseBool(value); err != nil {
		*issues = append(*issues, fmt.Sprintf("%s has invalid boolean value %q", key, value))
	}
}

func validateEnvInt(issues *[]string, key string) {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return
	}
	if _, err := strconv.Atoi(value); err != nil {
		*issues = append(*issues, fmt.Sprintf("%s has invalid integer value %q", key, value))
	}
}

func validateEnvInt64(issues *[]string, key string) {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return
	}
	if _, err := strconv.ParseInt(value, 10, 64); err != nil {
		*issues = append(*issues, fmt.Sprintf("%s has invalid integer value %q", key, value))
	}
}

func validateEnvDuration(issues *[]string, key string) {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" || value == "0" {
		return
	}
	if _, err := time.ParseDuration(value); err != nil {
		*issues = append(*issues, fmt.Sprintf("%s has invalid duration value %q", key, value))
	}
}

func validateEnvDurationExtended(issues *[]string, key string) {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" || value == "0" {
		return
	}
	if before, ok := strings.CutSuffix(value, "d"); ok {
		if _, err := strconv.ParseFloat(before, 64); err != nil {
			*issues = append(*issues, fmt.Sprintf("%s has invalid duration value %q", key, value))
		}
		return
	}
	validateEnvDuration(issues, key)
}
