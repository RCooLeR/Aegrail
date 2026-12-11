package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const ServerConfigSchema = "aegrail.agent.server_config.v1"

type ServerConfig struct {
	Schema   string               `yaml:"schema"`
	Hub      ServerHubConfig      `yaml:"hub"`
	Identity ServerIdentityConfig `yaml:"identity"`
	Runtime  ServerRuntimeConfig  `yaml:"runtime"`
	Sites    []ServerSiteConfig   `yaml:"sites"`
}

type ServerHubConfig struct {
	URL           string `yaml:"url"`
	Protocol      string `yaml:"protocol"`
	HubPublicKey  string `yaml:"hub_public_key"`
	NodeSecret    string `yaml:"node_secret"`
	NodeSecretEnv string `yaml:"node_secret_env"`
	Timeout       string `yaml:"timeout"`
	SendLimit     int    `yaml:"send_limit"`
}

type ServerIdentityConfig struct {
	Org         string            `yaml:"org"`
	Project     string            `yaml:"project"`
	Environment string            `yaml:"environment"`
	Host        string            `yaml:"host"`
	AgentID     string            `yaml:"agent_id"`
	Region      string            `yaml:"region"`
	Labels      map[string]string `yaml:"labels"`
}

type ServerRuntimeConfig struct {
	QueueDir        string `yaml:"queue_dir"`
	StateDir        string `yaml:"state_dir"`
	Interval        string `yaml:"interval"`
	SentRetention   string `yaml:"sent_retention"`
	Timezone        string `yaml:"timezone"`
	MaxPendingFiles int    `yaml:"max_pending_files"`
}

type ServerSiteConfig struct {
	Slug         string                   `yaml:"slug"`
	Name         string                   `yaml:"name"`
	Domain       string                   `yaml:"domain"`
	Kind         string                   `yaml:"kind"`
	Project      string                   `yaml:"project"`
	Environment  string                   `yaml:"environment"`
	App          string                   `yaml:"app"`
	Service      string                   `yaml:"service"`
	Root         string                   `yaml:"root"`
	Labels       map[string]string        `yaml:"labels"`
	Files        ServerFileWatchConfig    `yaml:"files"`
	Coverage     ServerCoverageConfig     `yaml:"coverage"`
	Logs         []ServerLogConfig        `yaml:"logs"`
	Databases    []ServerDatabaseConfig   `yaml:"databases"`
	BrowserCrawl ServerBrowserCrawlConfig `yaml:"browser_crawl"`
	Surface      ServerSurfaceConfig      `yaml:"surface"`
	GateEvents   ServerGateEventsConfig   `yaml:"gate_events"`
	WordPress    ServerWordPressConfig    `yaml:"wordpress"`
}

type ServerGateEventsConfig struct {
	Enabled bool   `yaml:"enabled"`
	Path    string `yaml:"path"`
	SiteID  string `yaml:"site_id"`
}

type ServerSurfaceConfig struct {
	Enabled      bool   `yaml:"enabled"`
	Domain       string `yaml:"domain"`
	URL          string `yaml:"url"`
	CheckTLS     *bool  `yaml:"check_tls"`
	CheckHeaders *bool  `yaml:"check_headers"`
	CheckDNS     *bool  `yaml:"check_dns"`
	Timeout      string `yaml:"timeout"`
	Schedule     string `yaml:"schedule"`
}

type ServerFileWatchConfig struct {
	Enabled    *bool    `yaml:"enabled"`
	Profiles   []string `yaml:"profiles"`
	ExtraPaths []string `yaml:"extra_paths"`
	Exclude    []string `yaml:"exclude"`
}

type ServerCoverageConfig struct {
	Enabled *bool `yaml:"enabled"`
}

type ServerLogConfig struct {
	Path string `yaml:"path"`
	Kind string `yaml:"kind"`
}

type ServerDatabaseConfig struct {
	Name        string `yaml:"name"`
	Engine      string `yaml:"engine"`
	DSN         string `yaml:"dsn"`
	DSNEnv      string `yaml:"dsn_env"`
	Profile     string `yaml:"profile"`
	TablePrefix string `yaml:"table_prefix"`
	Timeout     string `yaml:"timeout"`
	Schedule    string `yaml:"schedule"`
	Persistent  *bool  `yaml:"persistent"`
}

type ServerBrowserCrawlConfig struct {
	Enabled            bool     `yaml:"enabled"`
	Rendered           bool     `yaml:"rendered"`
	WaitTagManager     bool     `yaml:"wait_tag_manager"`
	DisableImages      bool     `yaml:"disable_images"`
	MaxPages           int      `yaml:"max_pages"`
	Timeout            string   `yaml:"timeout"`
	TotalBudget        string   `yaml:"total_budget"`
	Schedule           string   `yaml:"schedule"`
	UserAgent          string   `yaml:"user_agent"`
	FallbackUserAgents []string `yaml:"fallback_user_agents"`
	URLs               []string `yaml:"urls"`
}

type ServerWordPressConfig struct {
	Multisite    bool                        `yaml:"multisite"`
	NetworkSites []ServerWordPressSiteConfig `yaml:"network_sites"`
}

type ServerWordPressSiteConfig struct {
	BlogID int    `yaml:"blog_id"`
	Domain string `yaml:"domain"`
}

type ServerConfigValidationError struct {
	Issues []string
}

func (e ServerConfigValidationError) Error() string {
	return "invalid agent config: " + strings.Join(e.Issues, "; ")
}

type ServerRunResult struct {
	Sites   []ServerRunSiteResult
	Queued  int
	Sent    int
	Failed  int
	Pending int
	Errors  []string
}

type ServerRunSiteResult struct {
	Slug          string
	App           string
	Service       string
	FilesWatched  int
	LogsWatched   int
	FilesQueued   int
	LogsQueued    int
	Queued        int
	FileBaselined bool
	LogBaselined  bool
	StateDir      string
	Error         string
}

func LoadServerConfig(path string) (ServerConfig, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return ServerConfig{}, err
	}
	var config ServerConfig
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	decoder.KnownFields(true)
	if err := decoder.Decode(&config); err != nil {
		return ServerConfig{}, err
	}
	config = NormalizeServerConfig(config)
	if err := ValidateServerConfig(config); err != nil {
		return ServerConfig{}, err
	}
	return config, nil
}

func NormalizeServerConfig(config ServerConfig) ServerConfig {
	config.Schema = strings.TrimSpace(config.Schema)
	config.Hub.URL = strings.TrimSpace(config.Hub.URL)
	config.Hub.Protocol = strings.TrimSpace(config.Hub.Protocol)
	if config.Hub.Protocol == "" {
		config.Hub.Protocol = "aegrail-wire-v1"
	}
	config.Hub.HubPublicKey = strings.TrimSpace(config.Hub.HubPublicKey)
	config.Hub.NodeSecret = strings.TrimSpace(config.Hub.NodeSecret)
	config.Hub.NodeSecretEnv = strings.TrimSpace(config.Hub.NodeSecretEnv)
	config.Hub.Timeout = strings.TrimSpace(config.Hub.Timeout)
	config.Identity.Org = strings.TrimSpace(config.Identity.Org)
	config.Identity.Project = strings.TrimSpace(config.Identity.Project)
	config.Identity.Environment = strings.TrimSpace(config.Identity.Environment)
	config.Identity.Host = strings.TrimSpace(config.Identity.Host)
	config.Identity.AgentID = strings.TrimSpace(config.Identity.AgentID)
	config.Identity.Region = strings.TrimSpace(config.Identity.Region)
	config.Identity.Labels = cloneStringMap(config.Identity.Labels)
	config.Runtime.QueueDir = expandConfigPath(config.Runtime.QueueDir)
	if config.Runtime.QueueDir == "" {
		config.Runtime.QueueDir = ".aegrail/queue"
	}
	config.Runtime.StateDir = expandConfigPath(config.Runtime.StateDir)
	if config.Runtime.StateDir == "" {
		config.Runtime.StateDir = filepath.Join(filepath.Dir(config.Runtime.QueueDir), "state")
	}
	config.Runtime.Interval = strings.TrimSpace(config.Runtime.Interval)
	if config.Runtime.Interval == "" {
		config.Runtime.Interval = "30s"
	}
	config.Runtime.SentRetention = strings.TrimSpace(config.Runtime.SentRetention)
	config.Runtime.Timezone = strings.TrimSpace(config.Runtime.Timezone)
	for index := range config.Sites {
		site := &config.Sites[index]
		site.Slug = strings.TrimSpace(site.Slug)
		site.Name = strings.TrimSpace(site.Name)
		site.Domain = strings.TrimSpace(site.Domain)
		site.Kind = normalizeSiteKind(site.Kind)
		site.Project = strings.TrimSpace(site.Project)
		site.Environment = strings.TrimSpace(site.Environment)
		site.App = strings.TrimSpace(site.App)
		if site.App == "" {
			site.App = site.Slug
		}
		site.Service = strings.TrimSpace(site.Service)
		if site.Service == "" {
			site.Service = "frontend"
		}
		site.Root = expandConfigPath(site.Root)
		site.Labels = cloneStringMap(site.Labels)
		site.Files.Profiles = normalizeStringSlice(site.Files.Profiles, true)
		if siteFilesEnabled(*site) && len(site.Files.Profiles) == 0 {
			switch site.Kind {
			case "wordpress", "wordpress-multisite", "woocommerce":
				site.Files.Profiles = []string{"wordpress"}
			case "prestashop":
				site.Files.Profiles = []string{"prestashop"}
			case "mautic":
				site.Files.Profiles = []string{"mautic"}
			case "yii2-rbac":
				site.Files.Profiles = []string{"yii2-rbac"}
			case "laravel":
				site.Files.Profiles = []string{"laravel"}
			case "static":
				site.Files.Profiles = []string{"static"}
			case "react":
				site.Files.Profiles = []string{"react"}
			case "nodejs":
				site.Files.Profiles = []string{"nodejs"}
			}
		}
		site.Files.ExtraPaths = normalizePathSlice(site.Files.ExtraPaths)
		site.Files.Exclude = normalizePathSlice(site.Files.Exclude)
		for logIndex := range site.Logs {
			site.Logs[logIndex].Path = expandConfigPath(site.Logs[logIndex].Path)
			site.Logs[logIndex].Kind = strings.ToLower(strings.TrimSpace(site.Logs[logIndex].Kind))
		}
		for dbIndex := range site.Databases {
			db := &site.Databases[dbIndex]
			db.Name = strings.TrimSpace(db.Name)
			db.Engine = strings.ToLower(strings.TrimSpace(db.Engine))
			db.DSN = strings.TrimSpace(db.DSN)
			db.DSNEnv = strings.TrimSpace(db.DSNEnv)
			db.Profile = strings.ToLower(strings.TrimSpace(db.Profile))
			db.TablePrefix = strings.TrimSpace(db.TablePrefix)
			db.Timeout = strings.TrimSpace(db.Timeout)
			db.Schedule = strings.TrimSpace(db.Schedule)
		}
		site.BrowserCrawl.Timeout = strings.TrimSpace(site.BrowserCrawl.Timeout)
		site.BrowserCrawl.TotalBudget = strings.TrimSpace(site.BrowserCrawl.TotalBudget)
		site.BrowserCrawl.Schedule = strings.TrimSpace(site.BrowserCrawl.Schedule)
		site.BrowserCrawl.URLs = normalizeStringSlice(site.BrowserCrawl.URLs, false)
		site.Surface.Domain = strings.TrimSpace(site.Surface.Domain)
		site.Surface.URL = strings.TrimSpace(site.Surface.URL)
		site.Surface.Timeout = strings.TrimSpace(site.Surface.Timeout)
		site.Surface.Schedule = strings.TrimSpace(site.Surface.Schedule)
		site.GateEvents.Path = expandConfigPath(site.GateEvents.Path)
		site.GateEvents.SiteID = strings.TrimSpace(site.GateEvents.SiteID)
		if site.Surface.Enabled && site.Surface.Domain == "" && site.Surface.URL == "" && site.Domain != "" {
			site.Surface.Domain = site.Domain
		}
		for wpIndex := range site.WordPress.NetworkSites {
			site.WordPress.NetworkSites[wpIndex].Domain = strings.TrimSpace(site.WordPress.NetworkSites[wpIndex].Domain)
		}
	}
	return config
}

func expandConfigPath(value string) string {
	return strings.TrimSpace(os.ExpandEnv(value))
}

func ValidateServerConfig(config ServerConfig) error {
	var issues []string
	if config.Schema != ServerConfigSchema {
		issues = append(issues, fmt.Sprintf("schema must be %q", ServerConfigSchema))
	}
	if !isHTTPURL(config.Hub.URL) {
		issues = append(issues, "hub.url must be an absolute http or https URL")
	}
	if config.Hub.Protocol != "aegrail-wire-v1" && config.Hub.Protocol != "aegrail-wire-v2" {
		issues = append(issues, "hub.protocol must be aegrail-wire-v1 or aegrail-wire-v2")
	}
	if config.Hub.HubPublicKey == "" {
		issues = append(issues, "hub.hub_public_key is required")
	}
	if ResolveServerConfigNodeSecret(config) == "" {
		issues = append(issues, "hub.node_secret or hub.node_secret_env is required")
	}
	if _, err := config.HubTimeout(); err != nil {
		issues = append(issues, "hub.timeout must be a positive valid duration")
	}
	if config.Identity.Org == "" {
		issues = append(issues, "identity.org is required")
	}
	if config.Identity.Project == "" {
		issues = append(issues, "identity.project is required")
	}
	if config.Identity.Environment == "" {
		issues = append(issues, "identity.environment is required")
	}
	if config.Identity.Host == "" {
		issues = append(issues, "identity.host is required")
	}
	if config.Identity.AgentID == "" {
		issues = append(issues, "identity.agent_id is required")
	}
	if !isAbsoluteConfigPath(config.Runtime.QueueDir) {
		issues = append(issues, "runtime.queue_dir must be an absolute path")
	}
	if !isAbsoluteConfigPath(config.Runtime.StateDir) {
		issues = append(issues, "runtime.state_dir must be an absolute path")
	}
	if _, err := config.RuntimeInterval(); err != nil {
		issues = append(issues, "runtime.interval must be a valid duration")
	}
	if _, err := config.RuntimeSentRetention(); err != nil {
		issues = append(issues, "runtime.sent_retention must be a valid duration")
	}
	if config.Runtime.MaxPendingFiles < 0 {
		issues = append(issues, "runtime.max_pending_files must be zero or greater")
	}
	if len(config.Sites) == 0 {
		issues = append(issues, "at least one site is required")
	}
	seenSites := map[string]struct{}{}
	for index, site := range config.Sites {
		prefix := fmt.Sprintf("sites[%d]", index)
		if site.Slug == "" {
			issues = append(issues, prefix+".slug is required")
		} else if _, ok := seenSites[site.Slug]; ok {
			issues = append(issues, prefix+".slug must be unique")
		} else {
			seenSites[site.Slug] = struct{}{}
		}
		if !isKnownSiteKind(site.Kind) {
			issues = append(issues, prefix+".kind is unknown")
		}
		if site.App == "" {
			issues = append(issues, prefix+".app is required")
		}
		if site.Service == "" {
			issues = append(issues, prefix+".service is required")
		}
		if siteFilesEnabled(site) && site.Root == "" {
			issues = append(issues, prefix+".root is required")
		} else if site.Root != "" && !isAbsoluteConfigPath(site.Root) {
			issues = append(issues, prefix+".root must be an absolute path")
		}
		for _, profile := range site.Files.Profiles {
			if !isKnownWatchProfile(profile) {
				issues = append(issues, prefix+".files.profiles contains unknown profile "+profile)
			}
		}
		for _, path := range site.Files.ExtraPaths {
			if !isAbsoluteConfigPath(path) {
				issues = append(issues, prefix+".files.extra_paths must contain only absolute paths")
			}
		}
		for _, path := range site.Files.Exclude {
			if !isAbsoluteConfigPath(path) {
				issues = append(issues, prefix+".files.exclude must contain only absolute paths")
			}
		}
		for logIndex, log := range site.Logs {
			logPrefix := fmt.Sprintf("%s.logs[%d]", prefix, logIndex)
			if log.Path == "" {
				issues = append(issues, logPrefix+".path is required")
			} else if !isAbsoluteConfigPath(log.Path) {
				issues = append(issues, logPrefix+".path must be an absolute path")
			}
			if log.Kind != "" && !isKnownLogKind(log.Kind) {
				issues = append(issues, logPrefix+".kind is unknown")
			}
		}
		for dbIndex, db := range site.Databases {
			dbPrefix := fmt.Sprintf("%s.databases[%d]", prefix, dbIndex)
			if db.Engine != "" && !isKnownDBEngine(db.Engine) {
				issues = append(issues, dbPrefix+".engine is unknown")
			}
			if db.DSN != "" {
				issues = append(issues, dbPrefix+".dsn must not contain literal credentials; use dsn_env")
			}
			if db.DSNEnv == "" {
				issues = append(issues, dbPrefix+".dsn_env is required")
			}
			if db.Profile != "" && !isKnownDatabaseProfile(db.Profile) {
				issues = append(issues, dbPrefix+".profile is unknown")
			}
			if db.TablePrefix != "" && !isSafeDBTablePrefix(db.TablePrefix) {
				issues = append(issues, dbPrefix+".table_prefix may contain only letters, numbers, and underscores")
			}
			if db.Timeout != "" {
				if _, err := time.ParseDuration(db.Timeout); err != nil {
					issues = append(issues, dbPrefix+".timeout must be a valid duration")
				}
			}
			if db.Schedule != "" {
				if _, err := time.ParseDuration(db.Schedule); err != nil {
					issues = append(issues, dbPrefix+".schedule must be a valid duration")
				}
			}
		}
		if site.BrowserCrawl.Enabled && len(site.BrowserCrawl.URLs) == 0 {
			issues = append(issues, prefix+".browser_crawl.urls is required when browser_crawl.enabled is true")
		}
		if site.BrowserCrawl.Timeout != "" {
			if _, err := time.ParseDuration(site.BrowserCrawl.Timeout); err != nil {
				issues = append(issues, prefix+".browser_crawl.timeout must be a valid duration")
			}
		}
		if site.BrowserCrawl.TotalBudget != "" {
			if _, err := time.ParseDuration(site.BrowserCrawl.TotalBudget); err != nil {
				issues = append(issues, prefix+".browser_crawl.total_budget must be a valid duration")
			}
		}
		if site.BrowserCrawl.Schedule != "" {
			if _, err := time.ParseDuration(site.BrowserCrawl.Schedule); err != nil {
				issues = append(issues, prefix+".browser_crawl.schedule must be a valid duration")
			}
		}
		for urlIndex, rawURL := range site.BrowserCrawl.URLs {
			if !isHTTPURL(rawURL) {
				issues = append(issues, fmt.Sprintf("%s.browser_crawl.urls[%d] must be an absolute http or https URL", prefix, urlIndex))
			}
		}
		if site.Surface.Enabled && site.Surface.Domain == "" && site.Surface.URL == "" {
			issues = append(issues, prefix+".surface.domain or surface.url (or site.domain) is required when surface.enabled is true")
		}
		if site.Surface.URL != "" && !isHTTPURL(site.Surface.URL) {
			issues = append(issues, prefix+".surface.url must be an absolute http or https URL")
		}
		if site.Surface.Timeout != "" {
			if _, err := time.ParseDuration(site.Surface.Timeout); err != nil {
				issues = append(issues, prefix+".surface.timeout must be a valid duration")
			}
		}
		if site.Surface.Schedule != "" {
			if _, err := time.ParseDuration(site.Surface.Schedule); err != nil {
				issues = append(issues, prefix+".surface.schedule must be a valid duration")
			}
		}
		if site.GateEvents.Enabled {
			if site.GateEvents.Path == "" {
				issues = append(issues, prefix+".gate_events.path is required when gate_events.enabled is true")
			} else if !isAbsoluteConfigPath(site.GateEvents.Path) {
				issues = append(issues, prefix+".gate_events.path must be an absolute path")
			}
		}
	}
	if len(issues) > 0 {
		return ServerConfigValidationError{Issues: issues}
	}
	return nil
}

func (config ServerConfig) RuntimeInterval() (time.Duration, error) {
	return time.ParseDuration(config.Runtime.Interval)
}

func (config ServerConfig) RuntimeSentRetention() (time.Duration, error) {
	if strings.TrimSpace(config.Runtime.SentRetention) == "" {
		return 0, nil
	}
	return time.ParseDuration(config.Runtime.SentRetention)
}

func (config ServerConfig) HubTimeout() (time.Duration, error) {
	if strings.TrimSpace(config.Hub.Timeout) == "" {
		return 60 * time.Second, nil
	}
	timeout, err := time.ParseDuration(config.Hub.Timeout)
	if err != nil {
		return 0, err
	}
	if timeout <= 0 {
		return 0, fmt.Errorf("timeout must be positive")
	}
	return timeout, nil
}

func (config ServerConfig) AgentIdentity() Identity {
	return Identity{
		Schema:       ConfigSchema,
		HubURL:       config.Hub.URL,
		HubProtocol:  config.Hub.Protocol,
		HubPublicKey: config.Hub.HubPublicKey,
		NodeSecret:   ResolveServerConfigNodeSecret(config),
		QueueDir:     config.Runtime.QueueDir,
		Org:          config.Identity.Org,
		Project:      config.Identity.Project,
		Environment:  config.Identity.Environment,
		Host:         config.Identity.Host,
		AgentID:      config.Identity.AgentID,
		Region:       config.Identity.Region,
		Labels:       cloneStringMap(config.Identity.Labels),
	}
}

func ResolveServerConfigNodeSecret(config ServerConfig) string {
	if strings.TrimSpace(config.Hub.NodeSecret) != "" {
		return strings.TrimSpace(config.Hub.NodeSecret)
	}
	if strings.TrimSpace(config.Hub.NodeSecretEnv) == "" {
		return ""
	}
	return strings.TrimSpace(os.Getenv(config.Hub.NodeSecretEnv))
}

func (r *Runtime) RunServerConfigOnce(ctx context.Context, config ServerConfig, sendLimit int, bootstrap bool) (ServerRunResult, error) {
	result, err := r.RunServerConfigScan(ctx, config, bootstrap)
	if err != nil {
		return ServerRunResult{}, err
	}
	if bootstrap {
		status, err := r.Status(ctx)
		if err != nil {
			return result, err
		}
		result.Pending = status.Pending
	} else {
		sendResult, err := r.SendQueuedAll(ctx, sendLimit, DefaultSendDrainBudget)
		if err != nil {
			return result, err
		}
		result.Sent = sendResult.Sent
		result.Failed = sendResult.Failed
		result.Pending = sendResult.PendingAfter
	}
	return result, nil
}

// RunServerConfigScan runs file and log scans for every configured site without
// draining the queue. Per-site scan errors are recorded on the site result so
// one broken site does not block remaining sites on the host.
func (r *Runtime) RunServerConfigScan(ctx context.Context, config ServerConfig, bootstrap bool) (ServerRunResult, error) {
	config = NormalizeServerConfig(config)
	if err := ValidateServerConfig(config); err != nil {
		return ServerRunResult{}, err
	}
	identity := config.AgentIdentity()
	r.Config.Identity = &identity
	r.Config.QueueDir = identity.QueueDir
	sentRetention, err := config.RuntimeSentRetention()
	if err != nil {
		return ServerRunResult{}, err
	}
	hubTimeout, err := config.HubTimeout()
	if err != nil {
		return ServerRunResult{}, err
	}
	r.Config.SentRetention = sentRetention
	r.Config.MaxPendingFiles = config.Runtime.MaxPendingFiles
	r.Config.HubTimeout = hubTimeout
	r.client.Timeout = hubTimeout
	if err := ensureQueueDirs(identity.QueueDir); err != nil {
		return ServerRunResult{}, err
	}

	result := ServerRunResult{}
	for _, site := range config.Sites {
		siteResult := ServerRunSiteResult{
			Slug:     site.Slug,
			App:      site.App,
			Service:  site.Service,
			StateDir: siteStateDir(config, site),
		}
		labels := siteEventLabels(site)
		var siteErrs []string
		if siteFilesEnabled(site) && (len(site.Files.Profiles) > 0 || len(site.Files.ExtraPaths) > 0) {
			watchResult, err := r.ScanWatchedPaths(ctx, WatchOptions{
				Paths:       site.Files.ExtraPaths,
				Root:        site.Root,
				Profiles:    site.Files.Profiles,
				Exclude:     site.Files.Exclude,
				StatePath:   siteStatePath(config, site, "file-watch.json"),
				NoEvents:    bootstrap,
				Project:     site.Project,
				Environment: site.Environment,
				App:         site.App,
				Service:     site.Service,
				Region:      config.Identity.Region,
				Labels:      labels,
			})
			if err != nil {
				msg := fmt.Sprintf("site %s file watch: %v", site.Slug, err)
				siteErrs = append(siteErrs, msg)
				result.Errors = append(result.Errors, msg)
			} else {
				siteResult.FilesWatched = watchResult.WatchedFiles
				siteResult.FileBaselined = watchResult.Baselined
				siteResult.FilesQueued = watchResult.Queued
				siteResult.Queued += watchResult.Queued
			}
			if site.Root != "" {
				swResult, swErr := r.ScanSoftwareInventory(ctx, SoftwareInventoryOptions{
					Root:        site.Root,
					SiteSlug:    site.Slug,
					SiteKind:    site.Kind,
					StatePath:   siteStatePath(config, site, "software-inventory.json"),
					NoEvents:    bootstrap,
					Project:     site.Project,
					Environment: site.Environment,
					App:         site.App,
					Service:     site.Service,
					Region:      config.Identity.Region,
					Labels:      labels,
				})
				if swErr != nil {
					msg := fmt.Sprintf("site %s software inventory: %v", site.Slug, swErr)
					siteErrs = append(siteErrs, msg)
					result.Errors = append(result.Errors, msg)
				} else {
					siteResult.Queued += swResult.Queued
				}
			}
		}
		if len(site.Logs) > 0 {
			logPaths := make([]string, 0, len(site.Logs))
			for _, log := range site.Logs {
				logPaths = append(logPaths, log.Path)
			}
			logResult, err := r.ScanLogPaths(ctx, LogWatchOptions{
				Paths:       logPaths,
				StatePath:   siteStatePath(config, site, "log-tail.json"),
				NoEvents:    bootstrap,
				Project:     site.Project,
				Environment: site.Environment,
				App:         site.App,
				Service:     site.Service,
				Region:      config.Identity.Region,
				Labels:      labels,
			})
			if err != nil {
				msg := fmt.Sprintf("site %s log watch: %v", site.Slug, err)
				siteErrs = append(siteErrs, msg)
				result.Errors = append(result.Errors, msg)
			} else {
				siteResult.LogsWatched = logResult.WatchedLogs
				siteResult.LogBaselined = logResult.Baselined
				siteResult.LogsQueued = logResult.Queued
				siteResult.Queued += logResult.Queued
			}
		}
		if site.GateEvents.Enabled && site.GateEvents.Path != "" {
			gateResult, gateErr := r.ScanGateEvents(ctx, GateEventsWatchOptions{
				Path:        site.GateEvents.Path,
				SiteID:      site.GateEvents.SiteID,
				SiteSlug:    site.Slug,
				StatePath:   siteStatePath(config, site, "gate-events.json"),
				NoEvents:    bootstrap,
				Project:     site.Project,
				Environment: site.Environment,
				App:         site.App,
				Service:     site.Service,
				Region:      config.Identity.Region,
				Labels:      labels,
			})
			if gateErr != nil {
				msg := fmt.Sprintf("site %s gate events: %v", site.Slug, gateErr)
				siteErrs = append(siteErrs, msg)
				result.Errors = append(result.Errors, msg)
			} else {
				siteResult.Queued += gateResult.Queued
			}
		}
		if len(siteErrs) > 0 {
			siteResult.Error = strings.Join(siteErrs, "; ")
		}
		result.Queued += siteResult.Queued
		result.Sites = append(result.Sites, siteResult)
	}
	return result, nil
}

func siteEventLabels(site ServerSiteConfig) map[string]string {
	labels := cloneStringMap(site.Labels)
	labels["site"] = site.Slug
	labels["site_slug"] = site.Slug
	if site.Domain != "" {
		labels["domain"] = site.Domain
	}
	if site.Kind != "" {
		labels["site_kind"] = site.Kind
	}
	return labels
}

func siteFilesEnabled(site ServerSiteConfig) bool {
	return site.Files.Enabled == nil || *site.Files.Enabled
}

func siteCoverageEnabled(site ServerSiteConfig) bool {
	return site.Coverage.Enabled == nil || *site.Coverage.Enabled
}

func SiteEventLabels(site ServerSiteConfig) map[string]string {
	return siteEventLabels(NormalizeServerConfig(ServerConfig{Sites: []ServerSiteConfig{site}}).Sites[0])
}

func SiteStatePath(config ServerConfig, site ServerSiteConfig, name string) string {
	return siteStatePath(config, site, name)
}

func siteStateDir(config ServerConfig, site ServerSiteConfig) string {
	return filepath.Join(config.Runtime.StateDir, "sites", safeFilename(site.Slug))
}

func siteStatePath(config ServerConfig, site ServerSiteConfig, name string) string {
	return filepath.Join(siteStateDir(config, site), name)
}

func normalizeStringSlice(values []string, lower bool) []string {
	seen := map[string]struct{}{}
	normalized := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if lower {
			value = strings.ToLower(value)
		}
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		normalized = append(normalized, value)
	}
	return normalized
}

func normalizePathSlice(values []string) []string {
	seen := map[string]struct{}{}
	normalized := make([]string, 0, len(values))
	for _, value := range values {
		value = expandConfigPath(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		normalized = append(normalized, value)
	}
	return normalized
}

func isHTTPURL(value string) bool {
	parsed, err := url.Parse(strings.TrimSpace(value))
	return err == nil && parsed.IsAbs() && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != ""
}

func isAbsoluteConfigPath(value string) bool {
	value = strings.TrimSpace(value)
	return filepath.IsAbs(value) || strings.HasPrefix(filepath.ToSlash(value), "/")
}

func isKnownSiteKind(kind string) bool {
	switch normalizeSiteKind(kind) {
	case "wordpress", "wordpress-multisite", "woocommerce", "prestashop", "generic-php", "mautic", "yii2-rbac", "laravel", "static", "react", "nodejs", "pressprout", "go":
		return true
	default:
		return false
	}
}

func isKnownWatchProfile(profile string) bool {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "wordpress", "wp", "woocommerce", "prestashop", "ps", "mautic", "yii2-rbac", "laravel", "static", "static-site", "static-html", "react", "node", "nodejs", "node.js":
		return true
	default:
		return false
	}
}

func isKnownDatabaseProfile(profile string) bool {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "wordpress", "wp", "woocommerce", "prestashop", "ps", "mautic", "yii2-rbac", "laravel":
		return true
	default:
		return false
	}
}

func normalizeSiteKind(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "static-site", "static-html":
		return "static"
	case "node", "node.js", "node-js":
		return "nodejs"
	default:
		return strings.ToLower(strings.TrimSpace(kind))
	}
}

func isKnownLogKind(kind string) bool {
	switch kind {
	case "nginx_access", "apache_access", "php_error", "generic":
		return true
	default:
		return false
	}
}

func isKnownDBEngine(engine string) bool {
	switch engine {
	case "mysql", "mariadb", "postgres", "postgresql":
		return true
	default:
		return false
	}
}

func isSafeDBTablePrefix(value string) bool {
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			continue
		}
		return false
	}
	return true
}

func IsServerConfigValidationError(err error) bool {
	var validationError ServerConfigValidationError
	return errors.As(err, &validationError)
}
