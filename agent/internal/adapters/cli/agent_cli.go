package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/rcooler/aegrail/agent/internal/agent"
	"github.com/rcooler/aegrail/agent/internal/collector"
	"github.com/rcooler/aegrail/agent/internal/domain"
	urfavecli "github.com/urfave/cli/v3"
)

func agentInstallCommand() *urfavecli.Command {
	return &urfavecli.Command{
		Name:  "install",
		Usage: "install local Agent configuration",
		Flags: append(agentConfigFlags(),
			&urfavecli.StringFlag{Name: "hub-url", Required: true},
			&urfavecli.StringFlag{Name: "hub-protocol", Value: "aegrail-wire-v1"},
			&urfavecli.StringFlag{Name: "hub-public-key", Required: true},
			&urfavecli.StringFlag{Name: "node-secret"},
			&urfavecli.StringFlag{Name: "node-secret-env"},
			&urfavecli.StringFlag{Name: "org", Required: true},
			&urfavecli.StringFlag{Name: "project", Required: true},
			&urfavecli.StringFlag{Name: "env", Required: true},
			&urfavecli.StringFlag{Name: "app"},
			&urfavecli.StringFlag{Name: "service"},
			&urfavecli.StringFlag{Name: "host", Required: true},
			&urfavecli.StringFlag{Name: "agent-id", Required: true},
			&urfavecli.StringFlag{Name: "region"},
			&urfavecli.StringSliceFlag{Name: "label"},
		),
		Action: func(ctx context.Context, c *urfavecli.Command) error {
			if strings.TrimSpace(c.String("node-secret")) == "" && strings.TrimSpace(c.String("node-secret-env")) == "" {
				return fmt.Errorf("node-secret or node-secret-env is required")
			}
			runtime := newAgentRuntime(c)
			identity, err := runtime.Install(ctx, agent.Identity{
				HubURL:        c.String("hub-url"),
				HubProtocol:   c.String("hub-protocol"),
				HubPublicKey:  c.String("hub-public-key"),
				NodeSecret:    c.String("node-secret"),
				NodeSecretEnv: c.String("node-secret-env"),
				QueueDir:      c.String("queue-dir"),
				Org:           c.String("org"),
				Project:       c.String("project"),
				Environment:   c.String("env"),
				App:           c.String("app"),
				Service:       c.String("service"),
				Host:          c.String("host"),
				AgentID:       c.String("agent-id"),
				Region:        c.String("region"),
				Labels:        parseLabels(c.StringSlice("label")),
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(c.Root().Writer, "Installed agent %s for host %s\n", identity.AgentID, identity.Host)
			fmt.Fprintf(c.Root().Writer, "Config: %s\n", runtime.Config.ConfigPath)
			fmt.Fprintf(c.Root().Writer, "Queue:  %s\n", identity.QueueDir)
			return nil
		},
	}
}

func agentStatusCommand() *urfavecli.Command {
	return &urfavecli.Command{
		Name:  "status",
		Usage: "show local Agent queue and identity status",
		Flags: agentConfigFlags(),
		Action: func(ctx context.Context, c *urfavecli.Command) error {
			runtime := newAgentStatusRuntime(c)
			status, err := runtime.Status(ctx)
			if err != nil {
				return err
			}
			writer := tabwriter.NewWriter(c.Root().Writer, 0, 0, 2, ' ', 0)
			fmt.Fprintln(writer, "CONFIG\tQUEUE\tINSTALLED\tPENDING\tSENT\tFAILED\tDISCARDED")
			fmt.Fprintf(writer, "%s\t%s\t%t\t%d\t%d\t%d\t%d\n", status.ConfigPath, status.QueueDir, status.Installed, status.Pending, status.Sent, status.Failed, status.Discarded)
			return writer.Flush()
		},
	}
}

func agentQueueCommand() *urfavecli.Command {
	return &urfavecli.Command{
		Name:  "queue",
		Usage: "inspect and recover quarantined Agent queue batches",
		Commands: []*urfavecli.Command{
			{
				Name:  "inspect-failed",
				Usage: "list batches quarantined in the failed queue directory",
				Flags: append(agentConfigFlags(),
					&urfavecli.IntFlag{Name: "limit", Value: 50, Usage: "maximum failed batches to list"},
				),
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					runtime := newAgentStatusRuntime(c)
					items, err := runtime.InspectFailed(ctx, c.Int("limit"))
					if err != nil {
						return err
					}
					if len(items) == 0 {
						fmt.Fprintln(c.Root().Writer, "No failed batches found.")
						return nil
					}
					writer := tabwriter.NewWriter(c.Root().Writer, 0, 0, 2, ' ', 0)
					fmt.Fprintln(writer, "FILE\tBATCH_ID\tAGENT_ID\tEVENTS\tBYTES\tQUEUED_AT\tERROR")
					for _, item := range items {
						queuedAt := ""
						if !item.QueuedAt.IsZero() {
							queuedAt = item.QueuedAt.UTC().Format(time.RFC3339)
						}
						fmt.Fprintf(writer, "%s\t%s\t%s\t%d\t%d\t%s\t%s\n", item.File, item.BatchID, item.AgentID, item.Events, item.SizeBytes, queuedAt, item.ParseErr)
					}
					return writer.Flush()
				},
			},
			{
				Name:  "retry-failed",
				Usage: "move quarantined failed batches back into the pending queue",
				Flags: append(agentConfigFlags(),
					&urfavecli.IntFlag{Name: "limit", Value: 0, Usage: "maximum failed batches to requeue (0 = all)"},
				),
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					runtime := newAgentStatusRuntime(c)
					result, err := runtime.RetryFailed(ctx, c.Int("limit"))
					if err != nil {
						return err
					}
					fmt.Fprintf(c.Root().Writer, "Requeued %d of %d failed batch(es); failed %d; pending %d\n", result.Requeued, result.FailedBefore, result.FailedAfter, result.PendingAfter)
					for _, item := range result.Errors {
						fmt.Fprintf(c.Root().ErrWriter, "%s\n", item)
					}
					return nil
				},
			},
		},
	}
}

func agentConfigCommand() *urfavecli.Command {
	return &urfavecli.Command{
		Name:  "config",
		Usage: "inspect Agent server configuration",
		Commands: []*urfavecli.Command{
			{
				Name:  "validate",
				Usage: "validate a multi-site Agent config",
				Flags: []urfavecli.Flag{
					&urfavecli.StringFlag{Name: "config", Usage: "Agent server config path", Value: ".aegrail/agent.yaml"},
				},
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					config, err := agent.LoadServerConfig(c.String("config"))
					if err != nil {
						return err
					}
					fmt.Fprintf(c.Root().Writer, "Config valid: %d site(s), host %s, agent %s\n", len(config.Sites), config.Identity.Host, config.Identity.AgentID)
					return nil
				},
			},
		},
	}
}

func agentEnqueueCommand() *urfavecli.Command {
	return &urfavecli.Command{
		Name:  "enqueue",
		Usage: "enqueue local Agent evidence events",
		Commands: []*urfavecli.Command{
			{
				Name:  "event",
				Usage: "enqueue one normalized event",
				Flags: append(agentConfigFlags(),
					&urfavecli.StringFlag{Name: "batch-id"},
					&urfavecli.StringFlag{Name: "type", Required: true},
					&urfavecli.StringFlag{Name: "target"},
					&urfavecli.StringFlag{Name: "severity", Value: string(domain.SeverityInfo)},
					&urfavecli.StringFlag{Name: "message"},
					&urfavecli.StringFlag{Name: "event-time"},
					&urfavecli.StringFlag{Name: "region"},
					&urfavecli.StringSliceFlag{Name: "label"},
					&urfavecli.StringSliceFlag{Name: "payload"},
				),
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					eventTime, err := parseOptionalTime(c.String("event-time"))
					if err != nil {
						return err
					}
					runtime := newAgentRuntime(c)
					batch, path, err := runtime.EnqueueEvent(ctx, agent.EnqueueEventInput{
						BatchID:   c.String("batch-id"),
						EventTime: eventTime,
						Type:      c.String("type"),
						Target:    c.String("target"),
						Severity:  c.String("severity"),
						Message:   c.String("message"),
						Region:    c.String("region"),
						Labels:    parseLabels(c.StringSlice("label")),
						Payload:   parsePayload(c.StringSlice("payload")),
					})
					if err != nil {
						return err
					}
					fmt.Fprintf(c.Root().Writer, "Queued batch %s with %d event(s)\n", batch.BatchID, len(batch.Events))
					fmt.Fprintf(c.Root().Writer, "Path: %s\n", path)
					return nil
				},
			},
		},
	}
}

func agentRunCommand() *urfavecli.Command {
	return &urfavecli.Command{
		Name:  "run",
		Usage: "run an Agent from a multi-site server config",
		Flags: []urfavecli.Flag{
			&urfavecli.StringFlag{Name: "config", Usage: "Agent server config path", Value: ".aegrail/agent.yaml"},
			&urfavecli.BoolFlag{Name: "once", Usage: "run one scan and exit"},
			&urfavecli.BoolFlag{Name: "bootstrap", Usage: "capture current state as baseline; do not enqueue detection events"},
			&urfavecli.BoolFlag{Name: "discard-pending", Usage: "with --bootstrap, move existing pending queue batches to discarded after baseline"},
			&urfavecli.IntFlag{Name: "send-limit", Usage: "maximum pending batches to send after each scan"},
			&urfavecli.DurationFlag{Name: "interval", Usage: "override configured polling interval"},
		},
		Action: func(ctx context.Context, c *urfavecli.Command) error {
			config, err := agent.LoadServerConfig(c.String("config"))
			if err != nil {
				return err
			}
			interval := c.Duration("interval")
			if interval <= 0 {
				interval, err = config.RuntimeInterval()
				if err != nil {
					return err
				}
			}
			sendLimit := c.Int("send-limit")
			if sendLimit == 0 {
				sendLimit = config.Hub.SendLimit
			}
			runtime := agent.NewRuntime(agent.Config{
				QueueDir: config.Runtime.QueueDir,
			})
			databaseCollectorRuntime := collector.NewRuntime(collector.Config{Name: "database"})
			defer func() {
				if err := databaseCollectorRuntime.Close(); err != nil {
					fmt.Fprintf(c.Root().ErrWriter, "database connection close: %v\n", err)
				}
			}()
			ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			runOnce := func(config agent.ServerConfig) error {
				bootstrap := c.Bool("bootstrap")
				if c.Bool("discard-pending") && !bootstrap {
					return fmt.Errorf("--discard-pending can only be used with --bootstrap")
				}
				result, err := runtime.RunServerConfigScan(ctx, config, bootstrap)
				if err != nil {
					return err
				}
				for _, siteErr := range result.Errors {
					fmt.Fprintf(c.Root().ErrWriter, "%s\n", siteErr)
				}
				databaseResult, err := runConfiguredDatabaseCollectorsWithRuntime(ctx, runtime, databaseCollectorRuntime, config, bootstrap)
				if err != nil {
					return err
				}
				result.Queued += databaseResult.Queued
				browserResult, err := runConfiguredBrowserCrawls(ctx, runtime, config, bootstrap)
				if err != nil {
					return err
				}
				result.Queued += browserResult.Queued
				surfaceQueued, surfaceWarnings := runConfiguredSurfaceChecks(ctx, runtime, config, bootstrap)
				for _, warn := range surfaceWarnings {
					fmt.Fprintf(c.Root().ErrWriter, "%s\n", warn)
				}
				result.Queued += surfaceQueued
				var coverageResult agent.ServerConfigCoverageRunResult
				if !bootstrap {
					coverageResult, err = runtime.QueueServerConfigCoverage(ctx, config)
					if err != nil {
						return err
					}
				}
				result.Queued += coverageResult.Queued
				if bootstrap {
					status, err := runtime.Status(ctx)
					if err != nil {
						return err
					}
					result.Pending = status.Pending
					if c.Bool("discard-pending") {
						discard, err := runtime.DiscardPending(ctx, 0)
						if err != nil {
							return err
						}
						result.Pending = discard.PendingAfter
						fmt.Fprintf(c.Root().Writer, "Discarded %d existing pending batch(es); pending %d\n", discard.Discarded, discard.PendingAfter)
						for _, item := range discard.Errors {
							fmt.Fprintf(c.Root().ErrWriter, "%s\n", item)
						}
					}
				} else {
					send, err := runtime.SendQueuedAll(ctx, sendLimit, agent.DefaultSendDrainBudget)
					if err != nil {
						return err
					}
					result.Sent = send.Sent
					result.Failed = send.Failed
					result.Pending = send.PendingAfter
					for _, item := range send.Errors {
						fmt.Fprintf(c.Root().ErrWriter, "%s\n", item)
					}
				}
				fmt.Fprintf(c.Root().Writer, "Scanned %d site(s); queued %d event(s); sent %d; failed %d; pending %d\n", len(result.Sites), result.Queued, result.Sent, result.Failed, result.Pending)
				for _, site := range result.Sites {
					fmt.Fprintf(
						c.Root().Writer,
						"  %s app=%s service=%s files=%d logs=%d queued=%d state=%s\n",
						site.Slug,
						site.App,
						site.Service,
						site.FilesWatched,
						site.LogsWatched,
						site.Queued,
						site.StateDir,
					)
				}
				if databaseResult.Databases > 0 || databaseResult.Queued > 0 {
					fmt.Fprintf(c.Root().Writer, "Database collected %d database(s); queued %d event(s)\n", databaseResult.Databases, databaseResult.Queued)
					for _, site := range databaseResult.Sites {
						fmt.Fprintf(c.Root().Writer, "  %s databases=%d baselines=%d changes=%d skipped=%d queued=%d warnings=%d\n", site.Slug, site.Databases, site.Baselines, site.Changes, site.Skipped, site.Queued, site.Warnings)
					}
				}
				if browserResult.Pages > 0 || browserResult.Queued > 0 {
					fmt.Fprintf(c.Root().Writer, "Browser crawled %d page(s); queued %d event(s)\n", browserResult.Pages, browserResult.Queued)
					for _, site := range browserResult.Sites {
						fmt.Fprintf(c.Root().Writer, "  %s browser_pages=%d queued=%d\n", site.Slug, site.Pages, site.Queued)
					}
				}
				if coverageResult.Sites > 0 {
					fmt.Fprintf(c.Root().Writer, "Config coverage checked %d site(s); queued %d update(s)\n", coverageResult.Sites, coverageResult.Queued)
				}
				printAgentRunCollectorStatus(c.Root().Writer, config, result, databaseResult, browserResult, coverageResult, bootstrap)
				if bootstrap {
					fmt.Fprintln(c.Root().Writer, "Bootstrap mode enabled: baselines captured, no events queued.")
				}
				return nil
			}

			if c.Bool("once") {
				return runOnce(config)
			}

			for {
				if err := runOnce(config); err != nil {
					fmt.Fprintf(c.Root().ErrWriter, "%s\n", err)
				}
				timer := time.NewTimer(interval)
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil
				case <-timer.C:
					nextConfig, err := agent.LoadServerConfig(c.String("config"))
					if err != nil {
						fmt.Fprintf(c.Root().ErrWriter, "%s\n", err)
						continue
					}
					config = nextConfig
					if nextInterval, err := config.RuntimeInterval(); err == nil && c.Duration("interval") <= 0 {
						interval = nextInterval
					}
					if c.Int("send-limit") == 0 {
						sendLimit = config.Hub.SendLimit
					}
				}
			}
		},
	}
}

func printAgentRunCollectorStatus(writer io.Writer, config agent.ServerConfig, result agent.ServerRunResult, databaseResult agentDatabaseRunResult, browserResult agentBrowserRunResult, coverageResult agent.ServerConfigCoverageRunResult, bootstrap bool) {
	if len(config.Sites) == 0 {
		return
	}
	fileSites := map[string]agent.ServerRunSiteResult{}
	for _, site := range result.Sites {
		fileSites[site.Slug] = site
	}
	databaseSites := map[string]agentDatabaseSiteRunResult{}
	for _, site := range databaseResult.Sites {
		databaseSites[site.Slug] = site
	}
	browserSites := map[string]agentBrowserSiteRunResult{}
	for _, site := range browserResult.Sites {
		browserSites[site.Slug] = site
	}

	fmt.Fprintln(writer, "Collector status:")
	for _, site := range config.Sites {
		fileSite := fileSites[site.Slug]
		fmt.Fprintf(
			writer,
			"  %s files=%s logs=%s db=%s browser=%s config=%s\n",
			site.Slug,
			agentRunFileStatus(site, fileSite),
			agentRunLogStatus(site, fileSite),
			agentRunDatabaseStatus(site, databaseSites[site.Slug]),
			agentRunBrowserStatus(site, browserSites[site.Slug]),
			agentRunCoverageStatus(site, coverageResult, bootstrap),
		)
	}
}

func agentRunFileStatus(site agent.ServerSiteConfig, result agent.ServerRunSiteResult) string {
	if !cliSiteFilesEnabled(site) {
		return "disabled"
	}
	if len(site.Files.Profiles) == 0 && len(site.Files.ExtraPaths) == 0 {
		return "not-configured"
	}
	if result.Slug == "" {
		return "not-run"
	}
	return collectorRunStatus(result.FileBaselined, result.FilesWatched, result.FilesQueued)
}

func agentRunLogStatus(site agent.ServerSiteConfig, result agent.ServerRunSiteResult) string {
	if len(site.Logs) == 0 {
		return "disabled"
	}
	if result.Slug == "" {
		return "not-run"
	}
	return collectorRunStatus(result.LogBaselined, result.LogsWatched, result.LogsQueued)
}

func collectorRunStatus(baselined bool, watched int, queued int) string {
	switch {
	case baselined:
		return fmt.Sprintf("baseline(%d)", watched)
	case queued > 0:
		return fmt.Sprintf("queued(%d)", queued)
	default:
		return fmt.Sprintf("ok(%d)", watched)
	}
}

func agentRunDatabaseStatus(site agent.ServerSiteConfig, result agentDatabaseSiteRunResult) string {
	if len(site.Databases) == 0 {
		return "disabled"
	}
	if result.Slug == "" {
		return "not-run"
	}
	switch {
	case result.Warnings > 0:
		return fmt.Sprintf("warning(%d)", result.Warnings)
	case result.Skipped > 0 && result.Skipped >= result.Databases:
		return "skipped(schedule)"
	case result.Baselines > 0:
		return fmt.Sprintf("baseline(%d)", result.Baselines)
	case result.Changes > 0:
		return fmt.Sprintf("changes(%d)", result.Changes)
	default:
		return fmt.Sprintf("ok(%d)", result.Databases)
	}
}

func agentRunBrowserStatus(site agent.ServerSiteConfig, result agentBrowserSiteRunResult) string {
	if !site.BrowserCrawl.Enabled || len(site.BrowserCrawl.URLs) == 0 {
		return "disabled"
	}
	if result.Slug == "" {
		return "not-run"
	}
	if result.Skipped {
		return "skipped(schedule)"
	}
	return fmt.Sprintf("ok(%d)", result.Pages)
}

func agentRunCoverageStatus(site agent.ServerSiteConfig, result agent.ServerConfigCoverageRunResult, bootstrap bool) string {
	if !cliSiteCoverageEnabled(site) {
		return "disabled"
	}
	if bootstrap {
		return "skipped(bootstrap)"
	}
	if result.Sites > 0 {
		return "checked"
	}
	return "not-run"
}

func cliSiteFilesEnabled(site agent.ServerSiteConfig) bool {
	return site.Files.Enabled == nil || *site.Files.Enabled
}

func cliSiteCoverageEnabled(site agent.ServerSiteConfig) bool {
	return site.Coverage.Enabled == nil || *site.Coverage.Enabled
}

type agentDatabaseRunResult struct {
	Sites     []agentDatabaseSiteRunResult
	Databases int
	Queued    int
}

type agentDatabaseSiteRunResult struct {
	Slug      string
	Databases int
	Baselines int
	Changes   int
	Skipped   int
	Queued    int
	Warnings  int
}

func runConfiguredDatabaseCollectors(ctx context.Context, runtime *agent.Runtime, config agent.ServerConfig, bootstrap bool) (agentDatabaseRunResult, error) {
	collectorRuntime := collector.NewRuntime(collector.Config{Name: "database"})
	defer collectorRuntime.Close()
	return runConfiguredDatabaseCollectorsWithRuntime(ctx, runtime, collectorRuntime, config, bootstrap)
}

func runConfiguredDatabaseCollectorsWithRuntime(ctx context.Context, runtime *agent.Runtime, collectorRuntime *collector.Runtime, config agent.ServerConfig, bootstrap bool) (agentDatabaseRunResult, error) {
	piiKey := strings.TrimSpace(os.Getenv("AEGRAIL_PII_KEY"))
	summary := agentDatabaseRunResult{}
	for _, site := range config.Sites {
		if len(site.Databases) == 0 {
			continue
		}
		siteSummary := agentDatabaseSiteRunResult{Slug: site.Slug}
		for _, database := range site.Databases {
			profile := databaseProfileForSite(site, database)
			name := databaseEventName(database, profile)
			statePath := databaseStatePath(config, site, collector.DatabaseCollectResult{
				Name:    name,
				Engine:  databaseEngineForConfig(database),
				Profile: profile,
			})
			siteSummary.Databases++
			summary.Databases++
			if !bootstrap {
				schedule, err := parseOptionalDuration(database.Schedule)
				if err != nil {
					return agentDatabaseRunResult{}, fmt.Errorf("site %s database %s schedule: %w", site.Slug, name, err)
				}
				if schedule > 0 {
					skip, err := shouldSkipDatabaseCollection(schedule, statePath)
					if err != nil {
						if !errors.Is(err, os.ErrNotExist) {
							return agentDatabaseRunResult{}, fmt.Errorf("site %s database %s schedule check: %w", site.Slug, name, err)
						}
					} else if skip {
						siteSummary.Skipped++
						continue
					}
				}
			}
			timeout, err := parseOptionalDuration(database.Timeout)
			if err != nil {
				return agentDatabaseRunResult{}, fmt.Errorf("site %s database %s timeout: %w", site.Slug, database.Name, err)
			}
			dsn := strings.TrimSpace(os.Getenv(database.DSNEnv))
			var snapshot collector.DatabaseCollectResult
			if dsn == "" {
				now := time.Now().UTC()
				snapshot = collector.DatabaseCollectResult{
					StartedAt:  now,
					FinishedAt: now,
					Name:       name,
					Engine:     databaseEngineForConfig(database),
					Profile:    profile,
					Warnings:   []string{fmt.Sprintf("database DSN env %s is not set", database.DSNEnv)},
				}
			} else {
				snapshot, err = collectorRuntime.CollectDatabaseSnapshot(ctx, collector.DatabaseCollectInput{
					Name:        name,
					Engine:      database.Engine,
					DSN:         dsn,
					Profile:     profile,
					TablePrefix: database.TablePrefix,
					Timeout:     timeout,
					PIIKey:      piiKey,
					Persistent:  databasePersistent(database),
				})
				if err != nil {
					now := time.Now().UTC()
					snapshot = collector.DatabaseCollectResult{
						StartedAt:  now,
						FinishedAt: now,
						Name:       name,
						Engine:     databaseEngineForConfig(database),
						Profile:    profile,
						Warnings:   []string{fmt.Sprintf("database collector failed: %v", err)},
					}
				}
			}
			labels := databaseBatchLabels(site, snapshot)
			statePath = databaseStatePath(config, site, snapshot)
			stateUpdate, err := collector.PlanDatabaseSnapshotStateUpdate(statePath, snapshot)
			if err != nil {
				snapshot.Warnings = append(snapshot.Warnings, fmt.Sprintf("database snapshot state planning failed: %v", err))
			}
			diffResult := stateUpdate.Diff
			if diffResult.Baselined {
				siteSummary.Baselines++
			}
			siteSummary.Changes += len(diffResult.Changes) + len(diffResult.EntityChanges)
			siteSummary.Warnings += len(snapshot.Warnings)
			if bootstrap {
				if err == nil {
					if commitErr := collector.CommitDatabaseSnapshotStateUpdate(statePath, stateUpdate); commitErr != nil {
						return agentDatabaseRunResult{}, fmt.Errorf("site %s database %s state save: %w", site.Slug, name, commitErr)
					}
				}
				continue
			}
			events := collector.BuildDatabaseSnapshotEvents(snapshot, labels)
			events = append(events, collector.BuildDatabaseSnapshotDiffEvents(snapshot, diffResult, labels)...)
			if len(events) == 0 {
				if err == nil {
					if commitErr := collector.CommitDatabaseSnapshotStateUpdate(statePath, stateUpdate); commitErr != nil {
						return agentDatabaseRunResult{}, fmt.Errorf("site %s database %s state save: %w", site.Slug, name, commitErr)
					}
				}
				continue
			}
			inputEvents := make([]agent.EnqueueEventInput, 0, len(events))
			for _, event := range events {
				inputEvents = append(inputEvents, agent.EnqueueEventInput{
					EventTime: event.EventTime,
					Type:      event.Type,
					Target:    event.Target,
					Severity:  event.Severity,
					Message:   event.Message,
					Labels:    event.Labels,
					Payload:   event.Payload,
				})
			}
			if _, _, err := runtime.EnqueueEvents(ctx, agent.EnqueueEventsInput{
				BatchID:     dbQueueBatchID(site, snapshot),
				Project:     site.Project,
				Environment: site.Environment,
				App:         site.App,
				Service:     site.Service,
				Source:      "agent.database",
				Region:      config.Identity.Region,
				Labels:      labels,
				Events:      inputEvents,
			}); err != nil {
				return agentDatabaseRunResult{}, fmt.Errorf("site %s database %s enqueue: %w", site.Slug, name, err)
			}
			if err == nil {
				if commitErr := collector.CommitDatabaseSnapshotStateUpdate(statePath, stateUpdate); commitErr != nil {
					return agentDatabaseRunResult{}, fmt.Errorf("site %s database %s state save: %w", site.Slug, name, commitErr)
				}
			}
			siteSummary.Queued += len(events)
			summary.Queued += len(events)
		}
		if siteSummary.Databases > 0 || siteSummary.Queued > 0 {
			summary.Sites = append(summary.Sites, siteSummary)
		}
	}
	return summary, nil
}

func databasePersistent(database agent.ServerDatabaseConfig) bool {
	if database.Persistent == nil {
		return true
	}
	return *database.Persistent
}

func shouldSkipDatabaseCollection(schedule time.Duration, statePath string) (bool, error) {
	if schedule <= 0 {
		return false, nil
	}
	info, err := os.Stat(statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return time.Since(info.ModTime()) < schedule, nil
}

type agentBrowserRunResult struct {
	Sites  []agentBrowserSiteRunResult
	Pages  int
	Queued int
}

type agentBrowserSiteRunResult struct {
	Slug    string
	Pages   int
	Queued  int
	Skipped bool
}

func runConfiguredBrowserCrawls(ctx context.Context, runtime *agent.Runtime, config agent.ServerConfig, bootstrap bool) (agentBrowserRunResult, error) {
	collectorRuntime := collector.NewRuntime(collector.Config{Name: "browser"})
	summary := agentBrowserRunResult{}
	for _, site := range config.Sites {
		crawl := site.BrowserCrawl
		if !crawl.Enabled || len(crawl.URLs) == 0 {
			continue
		}
		siteSummary := agentBrowserSiteRunResult{Slug: site.Slug}
		if !bootstrap {
			schedule, err := parseOptionalDuration(crawl.Schedule)
			if err != nil {
				return agentBrowserRunResult{}, fmt.Errorf("site %s browser schedule: %w", site.Slug, err)
			}
			if schedule > 0 {
				skip, err := shouldSkipDatabaseCollection(schedule, browserStatePath(config, site))
				if err != nil {
					if !errors.Is(err, os.ErrNotExist) {
						return agentBrowserRunResult{}, fmt.Errorf("site %s browser schedule check: %w", site.Slug, err)
					}
				} else if skip {
					siteSummary.Skipped = true
					summary.Sites = append(summary.Sites, siteSummary)
					continue
				}
			}
		}
		timeout, err := parseOptionalDuration(crawl.Timeout)
		if err != nil {
			return agentBrowserRunResult{}, fmt.Errorf("site %s browser timeout: %w", site.Slug, err)
		}
		totalBudget, err := parseOptionalDuration(crawl.TotalBudget)
		if err != nil {
			return agentBrowserRunResult{}, fmt.Errorf("site %s browser total budget: %w", site.Slug, err)
		}
		crawlResult, err := collectorRuntime.CrawlBrowserPages(ctx, collector.BrowserCrawlInput{
			URLs:               crawl.URLs,
			MaxPages:           crawl.MaxPages,
			Timeout:            timeout,
			TotalBudget:        totalBudget,
			UserAgent:          crawl.UserAgent,
			FallbackUserAgents: crawl.FallbackUserAgents,
			SameHostOnly:       true,
			Rendered:           crawl.Rendered,
			DisableImages:      crawl.DisableImages,
			WaitTagManager:     crawl.WaitTagManager,
		})
		if err != nil {
			return agentBrowserRunResult{}, fmt.Errorf("site %s browser crawl: %w", site.Slug, err)
		}
		labels := agent.SiteEventLabels(site)
		siteSummary.Pages = len(crawlResult.Pages)
		summary.Pages += len(crawlResult.Pages)
		if bootstrap {
			summary.Sites = append(summary.Sites, siteSummary)
			continue
		}
		events := collector.BuildBrowserCrawlEvents(crawlResult, labels)
		if len(events) == 0 {
			if crawl.Schedule != "" {
				if err := touchCollectionState(browserStatePath(config, site), crawlResult.FinishedAt); err != nil {
					return agentBrowserRunResult{}, fmt.Errorf("site %s browser schedule state: %w", site.Slug, err)
				}
			}
			summary.Sites = append(summary.Sites, siteSummary)
			continue
		}
		inputEvents := make([]agent.EnqueueEventInput, 0, len(events))
		for _, event := range events {
			inputEvents = append(inputEvents, agent.EnqueueEventInput{
				EventTime: event.EventTime,
				Type:      event.Type,
				Target:    event.Target,
				Severity:  event.Severity,
				Message:   event.Message,
				Labels:    event.Labels,
				Payload:   event.Payload,
			})
		}
		if _, _, err := runtime.EnqueueEvents(ctx, agent.EnqueueEventsInput{
			BatchID:     browserQueueBatchID(site, crawlResult),
			Project:     site.Project,
			Environment: site.Environment,
			App:         site.App,
			Service:     site.Service,
			Source:      "agent.browser",
			Region:      config.Identity.Region,
			Labels:      labels,
			Events:      inputEvents,
		}); err != nil {
			return agentBrowserRunResult{}, fmt.Errorf("site %s browser enqueue: %w", site.Slug, err)
		}
		if crawl.Schedule != "" {
			if err := touchCollectionState(browserStatePath(config, site), crawlResult.FinishedAt); err != nil {
				return agentBrowserRunResult{}, fmt.Errorf("site %s browser schedule state: %w", site.Slug, err)
			}
		}
		siteSummary.Queued = len(events)
		summary.Queued += len(events)
		summary.Sites = append(summary.Sites, siteSummary)
	}
	return summary, nil
}

func runConfiguredSurfaceChecks(ctx context.Context, runtime *agent.Runtime, config agent.ServerConfig, bootstrap bool) (int, []string) {
	queued := 0
	var warnings []string
	for _, site := range config.Sites {
		if !site.Surface.Enabled {
			continue
		}
		schedule := 6 * time.Hour
		if site.Surface.Schedule != "" {
			if parsed, err := time.ParseDuration(site.Surface.Schedule); err == nil && parsed > 0 {
				schedule = parsed
			}
		}
		schedulePath := agent.SiteStatePath(config, site, "surface-schedule.txt")
		if !bootstrap {
			if info, err := os.Stat(schedulePath); err == nil && time.Since(info.ModTime()) < schedule {
				continue
			}
		}
		timeout := 10 * time.Second
		if site.Surface.Timeout != "" {
			if parsed, err := time.ParseDuration(site.Surface.Timeout); err == nil && parsed > 0 {
				timeout = parsed
			}
		}
		checkTLS := site.Surface.CheckTLS == nil || *site.Surface.CheckTLS
		checkHeaders := site.Surface.CheckHeaders == nil || *site.Surface.CheckHeaders
		checkDNS := site.Surface.CheckDNS == nil || *site.Surface.CheckDNS
		statePath := agent.SiteStatePath(config, site, "surface-state.json")
		res, err := collector.CollectSurface(ctx, collector.SurfaceCheckOptions{
			Domain:         site.Surface.Domain,
			URL:            site.Surface.URL,
			CheckTLS:       checkTLS,
			CheckHeaders:   checkHeaders,
			CheckDNS:       checkDNS,
			Timeout:        timeout,
			StatePath:      statePath,
			NoEvents:       bootstrap,
			DeferStateSave: true,
		})
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("site %s surface check: %v", site.Slug, err))
			continue
		}
		for _, w := range res.Warnings {
			warnings = append(warnings, fmt.Sprintf("site %s surface warning: %s", site.Slug, w))
		}
		if !bootstrap && len(res.Events) > 0 {
			labels := agent.SiteEventLabels(site)
			inputs := make([]agent.EnqueueEventInput, 0, len(res.Events))
			for _, ev := range res.Events {
				inputs = append(inputs, agent.EnqueueEventInput{
					EventTime: ev.EventTime,
					Type:      ev.Type,
					Target:    ev.Target,
					Severity:  ev.Severity,
					Message:   ev.Message,
					Labels:    labels,
					Payload:   ev.Payload,
				})
			}
			if _, _, err := runtime.EnqueueEvents(ctx, agent.EnqueueEventsInput{
				Project:     site.Project,
				Environment: site.Environment,
				App:         site.App,
				Service:     site.Service,
				Source:      "agent.surface",
				Region:      config.Identity.Region,
				Labels:      labels,
				Events:      inputs,
			}); err != nil {
				warnings = append(warnings, fmt.Sprintf("site %s surface enqueue: %v", site.Slug, err))
				continue
			}
			queued += len(inputs)
		}
		if commitErr := collector.CommitSurfaceState(statePath, res.Snapshot); commitErr != nil {
			warnings = append(warnings, fmt.Sprintf("site %s surface state save: %v", site.Slug, commitErr))
			continue
		}
		if !bootstrap {
			_ = touchCollectionState(schedulePath, time.Now().UTC())
		}
	}
	return queued, warnings
}

func touchCollectionState(path string, timestamp time.Time) error {
	if timestamp.IsZero() {
		timestamp = time.Now().UTC()
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	content := []byte(timestamp.UTC().Format(time.RFC3339Nano) + "\n")
	temp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tempPath)
		}
	}()
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(content); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	cleanup = false
	syncCollectionStateDir(dir)
	return os.Chtimes(path, timestamp, timestamp)
}

func syncCollectionStateDir(dir string) {
	handle, err := os.Open(dir)
	if err != nil {
		return
	}
	defer handle.Close()
	_ = handle.Sync()
}

func parseOptionalDuration(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, nil
	}
	return time.ParseDuration(value)
}

func browserQueueBatchID(site agent.ServerSiteConfig, result collector.BrowserCrawlResult) string {
	timestamp := result.FinishedAt
	if timestamp.IsZero() {
		timestamp = time.Now().UTC()
	}
	return "browser-" + cliSafeID(site.Slug) + "-" + timestamp.UTC().Format("20060102T150405.000000000Z")
}

func dbQueueBatchID(site agent.ServerSiteConfig, result collector.DatabaseCollectResult) string {
	timestamp := result.FinishedAt
	if timestamp.IsZero() {
		timestamp = time.Now().UTC()
	}
	return "db-" + cliSafeID(site.Slug) + "-" + cliSafeID(result.Name) + "-" + timestamp.UTC().Format("20060102T150405.000000000Z")
}

func databaseStatePath(config agent.ServerConfig, site agent.ServerSiteConfig, result collector.DatabaseCollectResult) string {
	return agent.SiteStatePath(config, site, "db-"+cliSafeID(result.Name)+".json")
}

func browserStatePath(config agent.ServerConfig, site agent.ServerSiteConfig) string {
	return agent.SiteStatePath(config, site, "browser-crawl.state")
}

func databaseBatchLabels(site agent.ServerSiteConfig, result collector.DatabaseCollectResult) map[string]string {
	labels := agent.SiteEventLabels(site)
	labels["collector"] = "database"
	if result.Name != "" {
		labels["db_name"] = result.Name
	}
	if result.Engine != "" {
		labels["db_engine"] = result.Engine
	}
	if result.Profile != "" {
		labels["db_profile"] = result.Profile
	}
	return labels
}

func databaseEventName(database agent.ServerDatabaseConfig, profile string) string {
	name := strings.TrimSpace(database.Name)
	if name != "" {
		return name
	}
	if profile != "" {
		return profile
	}
	return "database"
}

func databaseProfileForSite(site agent.ServerSiteConfig, database agent.ServerDatabaseConfig) string {
	if strings.TrimSpace(database.Profile) != "" {
		switch strings.ToLower(strings.TrimSpace(database.Profile)) {
		case "wp":
			return "wordpress"
		case "ps":
			return "prestashop"
		case "woocommerce", "wordpress-multisite":
			return "wordpress"
		case "mautic":
			return "mautic"
		case "yii2-rbac":
			return "yii2-rbac"
		case "laravel":
			return "laravel"
		default:
			return strings.ToLower(strings.TrimSpace(database.Profile))
		}
	}
	switch site.Kind {
	case "prestashop":
		return "prestashop"
	case "mautic":
		return "mautic"
	case "yii2-rbac":
		return "yii2-rbac"
	case "laravel":
		return "laravel"
	case "wordpress", "wordpress-multisite":
		return "wordpress"
	default:
		return site.Kind
	}
}

func databaseEngineForConfig(database agent.ServerDatabaseConfig) string {
	engine := strings.ToLower(strings.TrimSpace(database.Engine))
	if engine == "" {
		return "mysql"
	}
	return engine
}

func cliSafeID(value string) string {
	var builder strings.Builder
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			builder.WriteRune(r)
			continue
		}
		builder.WriteByte('_')
	}
	if builder.Len() == 0 {
		return "site"
	}
	return builder.String()
}

func agentSendCommand(name string, usage string) *urfavecli.Command {
	return &urfavecli.Command{
		Name:  name,
		Usage: usage,
		Flags: append(agentConfigFlags(),
			&urfavecli.IntFlag{Name: "limit", Usage: "maximum pending batches to send"},
		),
		Action: func(ctx context.Context, c *urfavecli.Command) error {
			runtime := newAgentRuntime(c)
			result, err := runtime.SendQueued(ctx, c.Int("limit"))
			if err != nil {
				return err
			}
			fmt.Fprintf(c.Root().Writer, "Sent %d queued batch(es); %d failed; %d pending remain\n", result.Sent, result.Failed, result.PendingAfter)
			for _, item := range result.Errors {
				fmt.Fprintf(c.Root().ErrWriter, "%s\n", item)
			}
			if result.Failed > 0 {
				return fmt.Errorf("failed to send %d queued batch(es)", result.Failed)
			}
			return nil
		},
	}
}

func agentStartCommand() *urfavecli.Command {
	return &urfavecli.Command{
		Name:  "start",
		Usage: "watch local paths and enqueue evidence events",
		Flags: append(agentConfigFlags(),
			&urfavecli.StringSliceFlag{Name: "watch", Usage: "file or directory path to watch; can be repeated"},
			&urfavecli.StringSliceFlag{Name: "log", Usage: "log file or directory to tail; can be repeated"},
			&urfavecli.StringFlag{Name: "root", Usage: "application root used by watch profiles"},
			&urfavecli.StringSliceFlag{Name: "profile", Usage: "watch profile: wordpress, prestashop, mautic, yii2-rbac, laravel"},
			&urfavecli.DurationFlag{Name: "interval", Usage: "watch polling interval", Value: 30 * time.Second},
			&urfavecli.BoolFlag{Name: "once", Usage: "run one scan and exit"},
			&urfavecli.IntFlag{Name: "send-limit", Usage: "maximum pending batches to send after each scan"},
		),
		Action: func(ctx context.Context, c *urfavecli.Command) error {
			interval := c.Duration("interval")
			if interval <= 0 {
				return fmt.Errorf("interval must be positive")
			}
			options := agent.WatchOptions{
				Paths:    c.StringSlice("watch"),
				Root:     c.String("root"),
				Profiles: c.StringSlice("profile"),
			}
			logOptions := agent.LogWatchOptions{
				Paths: c.StringSlice("log"),
			}
			paths, err := agent.ResolveWatchPaths(options)
			if err != nil {
				return err
			}
			logPaths := agent.ResolveLogWatchPaths(logOptions)
			if len(paths) == 0 && len(logPaths) == 0 {
				return fmt.Errorf("at least one watch or log path is required")
			}

			runtime := newAgentRuntime(c)
			ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			runOnce := func() error {
				queued := 0
				if len(paths) > 0 {
					result, err := runtime.ScanWatchedPaths(ctx, options)
					if err != nil {
						return err
					}
					queued += result.Queued
					if result.Baselined {
						fmt.Fprintf(c.Root().Writer, "Watch baseline saved at %s (%d file(s))\n", result.StatePath, result.WatchedFiles)
					} else {
						fmt.Fprintf(c.Root().Writer, "Watch scan queued %d event(s) from %d file(s)\n", result.Queued, result.WatchedFiles)
					}
				}
				if len(logPaths) > 0 {
					result, err := runtime.ScanLogPaths(ctx, logOptions)
					if err != nil {
						return err
					}
					queued += result.Queued
					if result.Baselined {
						fmt.Fprintf(c.Root().Writer, "Log baseline saved at %s (%d log file(s))\n", result.StatePath, result.WatchedLogs)
					} else {
						fmt.Fprintf(c.Root().Writer, "Log scan queued %d event(s) from %d log file(s)\n", result.Queued, result.WatchedLogs)
					}
				}

				send, err := runtime.SendQueuedAll(ctx, c.Int("send-limit"), agent.DefaultSendDrainBudget)
				if err != nil {
					if c.Bool("once") {
						return err
					}
					fmt.Fprintf(c.Root().ErrWriter, "%s\n", err)
					return nil
				}
				fmt.Fprintf(c.Root().Writer, "Sent %d queued batch(es); %d failed; %d pending remain\n", send.Sent, send.Failed, send.PendingAfter)
				for _, item := range send.Errors {
					fmt.Fprintf(c.Root().ErrWriter, "%s\n", item)
				}
				if send.Failed > 0 {
					err := fmt.Errorf("failed to send %d queued batch(es)", send.Failed)
					if c.Bool("once") {
						return err
					}
					fmt.Fprintf(c.Root().ErrWriter, "%s\n", err)
				}
				return nil
			}

			if c.Bool("once") {
				return runOnce()
			}

			for {
				if err := runOnce(); err != nil {
					fmt.Fprintf(c.Root().ErrWriter, "%s\n", err)
				}

				timer := time.NewTimer(interval)
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil
				case <-timer.C:
				}
			}
		},
	}
}

func newAgentRuntime(c *urfavecli.Command) *agent.Runtime {
	return agent.NewRuntime(agent.Config{
		ConfigPath: c.String("config"),
		QueueDir:   c.String("queue-dir"),
	})
}

func newAgentStatusRuntime(c *urfavecli.Command) *agent.Runtime {
	if config, err := agent.LoadServerConfig(c.String("config")); err == nil {
		identity := config.AgentIdentity()
		return agent.NewRuntime(agent.Config{
			ConfigPath: c.String("config"),
			QueueDir:   identity.QueueDir,
			Identity:   &identity,
		})
	}
	return newAgentRuntime(c)
}

func agentConfigFlags() []urfavecli.Flag {
	return []urfavecli.Flag{
		&urfavecli.StringFlag{Name: "config", Usage: "Agent config path", Value: ".aegrail/agent.json"},
		&urfavecli.StringFlag{Name: "queue-dir", Usage: "Agent queue directory", Value: ".aegrail/queue"},
	}
}
