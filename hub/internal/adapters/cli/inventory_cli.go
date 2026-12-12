package cli

import (
	"context"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
	hubapp "github.com/rcooler/aegrail/hub/internal/hub"
	urfavecli "github.com/urfave/cli/v3"
)

func inventoryCommand(meta domain.AppMeta) *urfavecli.Command {
	return &urfavecli.Command{
		Name:  "inventory",
		Usage: "manage distributed monitoring inventory",
		Commands: []*urfavecli.Command{
			inventoryBootstrapCommand(meta),
			inventoryOrgCommand(meta),
			inventoryProjectCommand(meta),
			inventoryEnvironmentCommand(meta),
			inventoryAppCommand(meta),
			inventoryServiceCommand(meta),
			inventoryHostCommand(meta),
			inventoryAgentCommand(meta),
			inventoryDeployCommand(meta),
		},
	}
}

func inventoryBootstrapCommand(meta domain.AppMeta) *urfavecli.Command {
	return &urfavecli.Command{
		Name:  "bootstrap",
		Usage: "create common inventory topologies",
		Commands: []*urfavecli.Command{
			{
				Name:  "single-site",
				Usage: "create a WordPress or PrestaShop single-site inventory path",
				Flags: []urfavecli.Flag{
					&urfavecli.StringFlag{Name: "kind", Usage: "site kind: wordpress, prestashop, mautic, yii2-rbac, laravel, static, react, or nodejs", Required: true},
					&urfavecli.StringFlag{Name: "org", Usage: "organization slug", Required: true},
					&urfavecli.StringFlag{Name: "org-name", Usage: "organization display name"},
					&urfavecli.StringFlag{Name: "project", Usage: "project slug", Required: true},
					&urfavecli.StringFlag{Name: "project-name", Usage: "project display name"},
					&urfavecli.StringFlag{Name: "env", Usage: "environment slug", Value: "production"},
					&urfavecli.StringFlag{Name: "env-name", Usage: "environment display name", Value: "Production"},
					&urfavecli.StringFlag{Name: "app", Usage: "monitored app slug", Value: "main-web"},
					&urfavecli.StringFlag{Name: "app-name", Usage: "monitored app display name"},
					&urfavecli.StringFlag{Name: "service", Usage: "service slug", Value: "frontend"},
					&urfavecli.StringFlag{Name: "service-name", Usage: "service display name", Value: "Frontend"},
					&urfavecli.StringFlag{Name: "service-role", Usage: "service role", Value: "web"},
					&urfavecli.StringFlag{Name: "host", Usage: "host slug", Required: true},
					&urfavecli.StringFlag{Name: "hostname", Usage: "host DNS name; defaults to host slug"},
					&urfavecli.StringFlag{Name: "region", Usage: "host region"},
					&urfavecli.StringSliceFlag{Name: "label", Usage: "host label in key=value form; can be repeated"},
					&urfavecli.StringFlag{Name: "agent-id", Usage: "agent identity", Required: true},
					&urfavecli.StringFlag{Name: "fingerprint", Usage: "agent fingerprint", Required: true},
					&urfavecli.StringFlag{Name: "agent-version", Usage: "agent version label"},
				},
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					container, cleanup, err := newDatabaseContainer(ctx, meta)
					if err != nil {
						return err
					}
					defer cleanup()

					result, err := container.Hub.BootstrapSingleSite(ctx, hubapp.BootstrapSingleSiteInput{
						OrganizationSlug: c.String("org"),
						OrganizationName: c.String("org-name"),
						ProjectSlug:      c.String("project"),
						ProjectName:      c.String("project-name"),
						EnvironmentSlug:  c.String("env"),
						EnvironmentName:  c.String("env-name"),
						AppSlug:          c.String("app"),
						AppName:          c.String("app-name"),
						Kind:             c.String("kind"),
						ServiceSlug:      c.String("service"),
						ServiceName:      c.String("service-name"),
						ServiceRole:      c.String("service-role"),
						HostSlug:         c.String("host"),
						Hostname:         c.String("hostname"),
						Region:           c.String("region"),
						HostLabels:       parseLabels(c.StringSlice("label")),
						AgentID:          c.String("agent-id"),
						Fingerprint:      c.String("fingerprint"),
						AgentVersion:     c.String("agent-version"),
					})
					if err != nil {
						return err
					}

					fmt.Fprintf(c.Root().Writer, "Bootstrapped %s inventory path\n", result.App.Kind)
					writer := tabwriter.NewWriter(c.Root().Writer, 0, 0, 2, ' ', 0)
					fmt.Fprintln(writer, "TYPE\tSLUG\tDETAIL\tID")
					fmt.Fprintf(writer, "org\t%s\t%s\t%s\n", result.Organization.Slug, result.Organization.Name, result.Organization.ID)
					fmt.Fprintf(writer, "project\t%s\t%s\t%s\n", result.Project.Slug, result.Project.Name, result.Project.ID)
					fmt.Fprintf(writer, "environment\t%s\t%s\t%s\n", result.Environment.Slug, result.Environment.Name, result.Environment.ID)
					fmt.Fprintf(writer, "app\t%s\t%s/%s\t%s\n", result.App.Slug, result.App.Name, result.App.Kind, result.App.ID)
					fmt.Fprintf(writer, "service\t%s\t%s/%s\t%s\n", result.Service.Slug, result.Service.Name, result.Service.Role, result.Service.ID)
					fmt.Fprintf(writer, "host\t%s\t%s\t%s\n", result.Host.Slug, result.Host.Hostname, result.Host.ID)
					fmt.Fprintf(writer, "agent\t%s\t%s\t%s\n", result.Agent.AgentID, result.Agent.Version, result.Agent.ID)
					return writer.Flush()
				},
			},
		},
	}
}

func inventoryOrgCommand(meta domain.AppMeta) *urfavecli.Command {
	return &urfavecli.Command{
		Name:  "org",
		Usage: "manage organizations",
		Commands: []*urfavecli.Command{
			{
				Name:      "add",
				Usage:     "create or update an organization",
				ArgsUsage: "[slug]",
				Flags: []urfavecli.Flag{
					&urfavecli.StringFlag{Name: "slug", Usage: "organization slug"},
					&urfavecli.StringFlag{Name: "name", Usage: "display name"},
				},
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					container, cleanup, err := newDatabaseContainer(ctx, meta)
					if err != nil {
						return err
					}
					defer cleanup()
					item, err := container.Hub.SaveOrganization(ctx, hubapp.SaveOrganizationInput{
						Slug: argOrFlag(c, "slug"),
						Name: c.String("name"),
					})
					if err != nil {
						return err
					}
					fmt.Fprintf(c.Root().Writer, "Saved organization %s (%s)\n", item.Slug, item.ID)
					return nil
				},
			},
			{
				Name:  "list",
				Usage: "list organizations",
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					container, cleanup, err := newDatabaseContainer(ctx, meta)
					if err != nil {
						return err
					}
					defer cleanup()
					items, err := container.Hub.ListOrganizations(ctx)
					if err != nil {
						return err
					}
					writer := tabwriter.NewWriter(c.Root().Writer, 0, 0, 2, ' ', 0)
					fmt.Fprintln(writer, "SLUG\tNAME\tID")
					for _, item := range items {
						fmt.Fprintf(writer, "%s\t%s\t%s\n", item.Slug, item.Name, item.ID)
					}
					return writer.Flush()
				},
			},
		},
	}
}

func inventoryProjectCommand(meta domain.AppMeta) *urfavecli.Command {
	return &urfavecli.Command{
		Name:  "project",
		Usage: "manage projects",
		Commands: []*urfavecli.Command{
			{
				Name:      "add",
				Usage:     "create or update a project",
				ArgsUsage: "[slug]",
				Flags:     append(orgFlag(), &urfavecli.StringFlag{Name: "slug"}, &urfavecli.StringFlag{Name: "name"}),
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					container, cleanup, err := newDatabaseContainer(ctx, meta)
					if err != nil {
						return err
					}
					defer cleanup()
					item, err := container.Hub.SaveProject(ctx, hubapp.SaveProjectInput{
						OrganizationSlug: c.String("org"),
						Slug:             argOrFlag(c, "slug"),
						Name:             c.String("name"),
					})
					if err != nil {
						return err
					}
					fmt.Fprintf(c.Root().Writer, "Saved project %s (%s)\n", item.Slug, item.ID)
					return nil
				},
			},
			{
				Name:  "list",
				Usage: "list projects",
				Flags: orgFlag(),
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					container, cleanup, err := newDatabaseContainer(ctx, meta)
					if err != nil {
						return err
					}
					defer cleanup()
					items, err := container.Hub.ListProjects(ctx, c.String("org"))
					if err != nil {
						return err
					}
					writer := tabwriter.NewWriter(c.Root().Writer, 0, 0, 2, ' ', 0)
					fmt.Fprintln(writer, "SLUG\tNAME\tID")
					for _, item := range items {
						fmt.Fprintf(writer, "%s\t%s\t%s\n", item.Slug, item.Name, item.ID)
					}
					return writer.Flush()
				},
			},
		},
	}
}

func inventoryEnvironmentCommand(meta domain.AppMeta) *urfavecli.Command {
	return &urfavecli.Command{
		Name:    "environment",
		Aliases: []string{"env"},
		Usage:   "manage environments",
		Commands: []*urfavecli.Command{
			{
				Name:      "add",
				Usage:     "create or update an environment",
				ArgsUsage: "[slug]",
				Flags:     append(projectPathFlags(), &urfavecli.StringFlag{Name: "slug"}, &urfavecli.StringFlag{Name: "name"}),
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					container, cleanup, err := newDatabaseContainer(ctx, meta)
					if err != nil {
						return err
					}
					defer cleanup()
					item, err := container.Hub.SaveEnvironment(ctx, hubapp.SaveEnvironmentInput{
						OrganizationSlug: c.String("org"),
						ProjectSlug:      c.String("project"),
						Slug:             argOrFlag(c, "slug"),
						Name:             c.String("name"),
					})
					if err != nil {
						return err
					}
					fmt.Fprintf(c.Root().Writer, "Saved environment %s (%s)\n", item.Slug, item.ID)
					return nil
				},
			},
			{
				Name:  "list",
				Usage: "list environments",
				Flags: projectPathFlags(),
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					container, cleanup, err := newDatabaseContainer(ctx, meta)
					if err != nil {
						return err
					}
					defer cleanup()
					items, err := container.Hub.ListEnvironments(ctx, c.String("org"), c.String("project"))
					if err != nil {
						return err
					}
					writer := tabwriter.NewWriter(c.Root().Writer, 0, 0, 2, ' ', 0)
					fmt.Fprintln(writer, "SLUG\tNAME\tID")
					for _, item := range items {
						fmt.Fprintf(writer, "%s\t%s\t%s\n", item.Slug, item.Name, item.ID)
					}
					return writer.Flush()
				},
			},
		},
	}
}

func inventoryAppCommand(meta domain.AppMeta) *urfavecli.Command {
	return &urfavecli.Command{
		Name:  "app",
		Usage: "manage monitored apps",
		Commands: []*urfavecli.Command{
			{
				Name:      "add",
				Usage:     "create or update a monitored app",
				ArgsUsage: "[slug]",
				Flags:     append(environmentPathFlags(), &urfavecli.StringFlag{Name: "slug"}, &urfavecli.StringFlag{Name: "name"}, &urfavecli.StringFlag{Name: "kind"}),
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					container, cleanup, err := newDatabaseContainer(ctx, meta)
					if err != nil {
						return err
					}
					defer cleanup()
					item, err := container.Hub.SaveMonitoredApp(ctx, hubapp.SaveMonitoredAppInput{
						OrganizationSlug: c.String("org"),
						ProjectSlug:      c.String("project"),
						EnvironmentSlug:  c.String("env"),
						Slug:             argOrFlag(c, "slug"),
						Name:             c.String("name"),
						Kind:             c.String("kind"),
					})
					if err != nil {
						return err
					}
					fmt.Fprintf(c.Root().Writer, "Saved app %s (%s)\n", item.Slug, item.ID)
					return nil
				},
			},
			{
				Name:  "list",
				Usage: "list monitored apps",
				Flags: environmentPathFlags(),
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					container, cleanup, err := newDatabaseContainer(ctx, meta)
					if err != nil {
						return err
					}
					defer cleanup()
					items, err := container.Hub.ListMonitoredApps(ctx, c.String("org"), c.String("project"), c.String("env"))
					if err != nil {
						return err
					}
					writer := tabwriter.NewWriter(c.Root().Writer, 0, 0, 2, ' ', 0)
					fmt.Fprintln(writer, "SLUG\tNAME\tKIND\tID")
					for _, item := range items {
						fmt.Fprintf(writer, "%s\t%s\t%s\t%s\n", item.Slug, item.Name, item.Kind, item.ID)
					}
					return writer.Flush()
				},
			},
		},
	}
}

func inventoryServiceCommand(meta domain.AppMeta) *urfavecli.Command {
	return &urfavecli.Command{
		Name:  "service",
		Usage: "manage app services",
		Commands: []*urfavecli.Command{
			{
				Name:      "add",
				Usage:     "create or update a service",
				ArgsUsage: "[slug]",
				Flags:     append(appPathFlags(), &urfavecli.StringFlag{Name: "slug"}, &urfavecli.StringFlag{Name: "name"}, &urfavecli.StringFlag{Name: "role"}),
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					container, cleanup, err := newDatabaseContainer(ctx, meta)
					if err != nil {
						return err
					}
					defer cleanup()
					item, err := container.Hub.SaveService(ctx, hubapp.SaveServiceInput{
						OrganizationSlug: c.String("org"),
						ProjectSlug:      c.String("project"),
						EnvironmentSlug:  c.String("env"),
						AppSlug:          c.String("app"),
						Slug:             argOrFlag(c, "slug"),
						Name:             c.String("name"),
						Role:             c.String("role"),
					})
					if err != nil {
						return err
					}
					fmt.Fprintf(c.Root().Writer, "Saved service %s (%s)\n", item.Slug, item.ID)
					return nil
				},
			},
			{
				Name:  "list",
				Usage: "list services",
				Flags: appPathFlags(),
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					container, cleanup, err := newDatabaseContainer(ctx, meta)
					if err != nil {
						return err
					}
					defer cleanup()
					items, err := container.Hub.ListServices(ctx, c.String("org"), c.String("project"), c.String("env"), c.String("app"))
					if err != nil {
						return err
					}
					writer := tabwriter.NewWriter(c.Root().Writer, 0, 0, 2, ' ', 0)
					fmt.Fprintln(writer, "SLUG\tNAME\tROLE\tID")
					for _, item := range items {
						fmt.Fprintf(writer, "%s\t%s\t%s\t%s\n", item.Slug, item.Name, item.Role, item.ID)
					}
					return writer.Flush()
				},
			},
		},
	}
}

func inventoryHostCommand(meta domain.AppMeta) *urfavecli.Command {
	return &urfavecli.Command{
		Name:  "host",
		Usage: "manage hosts",
		Commands: []*urfavecli.Command{
			{
				Name:      "add",
				Usage:     "create or update a host",
				ArgsUsage: "[slug]",
				Flags:     append(environmentPathFlags(), &urfavecli.StringFlag{Name: "slug"}, &urfavecli.StringFlag{Name: "hostname"}, &urfavecli.StringFlag{Name: "region"}, &urfavecli.StringSliceFlag{Name: "label"}),
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					container, cleanup, err := newDatabaseContainer(ctx, meta)
					if err != nil {
						return err
					}
					defer cleanup()
					item, err := container.Hub.SaveHost(ctx, hubapp.SaveHostInput{
						OrganizationSlug: c.String("org"),
						ProjectSlug:      c.String("project"),
						EnvironmentSlug:  c.String("env"),
						Slug:             argOrFlag(c, "slug"),
						Hostname:         c.String("hostname"),
						Region:           c.String("region"),
						Labels:           parseLabels(c.StringSlice("label")),
					})
					if err != nil {
						return err
					}
					fmt.Fprintf(c.Root().Writer, "Saved host %s (%s)\n", item.Slug, item.ID)
					return nil
				},
			},
			{
				Name:  "list",
				Usage: "list hosts",
				Flags: environmentPathFlags(),
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					container, cleanup, err := newDatabaseContainer(ctx, meta)
					if err != nil {
						return err
					}
					defer cleanup()
					items, err := container.Hub.ListHosts(ctx, c.String("org"), c.String("project"), c.String("env"))
					if err != nil {
						return err
					}
					writer := tabwriter.NewWriter(c.Root().Writer, 0, 0, 2, ' ', 0)
					fmt.Fprintln(writer, "SLUG\tHOSTNAME\tREGION\tID")
					for _, item := range items {
						fmt.Fprintf(writer, "%s\t%s\t%s\t%s\n", item.Slug, item.Hostname, item.Region, item.ID)
					}
					return writer.Flush()
				},
			},
		},
	}
}

func inventoryAgentCommand(meta domain.AppMeta) *urfavecli.Command {
	return &urfavecli.Command{
		Name:  "agent",
		Usage: "manage agent identities",
		Commands: []*urfavecli.Command{
			{
				Name:  "register",
				Usage: "register or update an agent identity",
				Flags: append(environmentPathFlags(),
					&urfavecli.StringFlag{Name: "host", Required: true},
					&urfavecli.StringFlag{Name: "agent-id", Required: true},
					&urfavecli.StringFlag{Name: "fingerprint", Required: true},
					&urfavecli.StringFlag{Name: "version"},
					&urfavecli.BoolFlag{Name: "org-scope", Usage: "allow agent to ingest for any project in its organization"},
				),
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					container, cleanup, err := newDatabaseContainer(ctx, meta)
					if err != nil {
						return err
					}
					defer cleanup()
					item, err := container.Hub.SaveAgent(ctx, hubapp.SaveAgentInput{
						OrganizationSlug: c.String("org"),
						ProjectSlug:      c.String("project"),
						EnvironmentSlug:  c.String("env"),
						HostSlug:         c.String("host"),
						AgentID:          c.String("agent-id"),
						Fingerprint:      c.String("fingerprint"),
						Version:          c.String("version"),
						OrgScope:         c.Bool("org-scope"),
						OrgScopeExplicit: c.IsSet("org-scope"),
					})
					if err != nil {
						return err
					}
					fmt.Fprintf(c.Root().Writer, "Saved agent %s (%s)\n", item.AgentID, item.ID)
					return nil
				},
			},
			{
				Name:  "list",
				Usage: "list agents for a host",
				Flags: append(environmentPathFlags(), &urfavecli.StringFlag{Name: "host", Required: true}),
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					container, cleanup, err := newDatabaseContainer(ctx, meta)
					if err != nil {
						return err
					}
					defer cleanup()
					items, err := container.Hub.ListAgents(ctx, c.String("org"), c.String("project"), c.String("env"), c.String("host"))
					if err != nil {
						return err
					}
					writer := tabwriter.NewWriter(c.Root().Writer, 0, 0, 2, ' ', 0)
					fmt.Fprintln(writer, "AGENT_ID\tVERSION\tORG_SCOPE\tFINGERPRINT\tID")
					for _, item := range items {
						fmt.Fprintf(writer, "%s\t%s\t%t\t%s\t%s\n", item.AgentID, item.Version, item.OrgScope, item.Fingerprint, item.ID)
					}
					return writer.Flush()
				},
			},
		},
	}
}

func inventoryDeployCommand(meta domain.AppMeta) *urfavecli.Command {
	return &urfavecli.Command{
		Name:  "deploy",
		Usage: "manage deployment markers",
		Commands: []*urfavecli.Command{
			{
				Name:  "add",
				Usage: "record a deployment marker",
				Flags: append(environmentPathFlags(),
					&urfavecli.StringFlag{Name: "app"},
					&urfavecli.StringFlag{Name: "version", Required: true},
					&urfavecli.StringFlag{Name: "commit"},
					&urfavecli.StringFlag{Name: "actor"},
					&urfavecli.StringFlag{Name: "started-at"},
					&urfavecli.StringFlag{Name: "finished-at"},
				),
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					startedAt, err := parseOptionalTime(c.String("started-at"))
					if err != nil {
						return err
					}
					finishedAt, err := parseOptionalTimePtr(c.String("finished-at"))
					if err != nil {
						return err
					}
					container, cleanup, err := newDatabaseContainer(ctx, meta)
					if err != nil {
						return err
					}
					defer cleanup()
					item, err := container.Hub.SaveDeploymentMarker(ctx, hubapp.SaveDeploymentMarkerInput{
						OrganizationSlug: c.String("org"),
						ProjectSlug:      c.String("project"),
						EnvironmentSlug:  c.String("env"),
						AppSlug:          c.String("app"),
						Version:          c.String("version"),
						CommitSHA:        c.String("commit"),
						Actor:            c.String("actor"),
						StartedAt:        startedAt,
						FinishedAt:       finishedAt,
					})
					if err != nil {
						return err
					}
					fmt.Fprintf(c.Root().Writer, "Saved deployment %s (%s)\n", item.Version, item.ID)
					return nil
				},
			},
			{
				Name:  "list",
				Usage: "list deployment markers",
				Flags: append(environmentPathFlags(), &urfavecli.StringFlag{Name: "app"}),
				Action: func(ctx context.Context, c *urfavecli.Command) error {
					container, cleanup, err := newDatabaseContainer(ctx, meta)
					if err != nil {
						return err
					}
					defer cleanup()
					items, err := container.Hub.ListDeploymentMarkers(ctx, c.String("org"), c.String("project"), c.String("env"), c.String("app"))
					if err != nil {
						return err
					}
					writer := tabwriter.NewWriter(c.Root().Writer, 0, 0, 2, ' ', 0)
					fmt.Fprintln(writer, "VERSION\tCOMMIT\tACTOR\tSTARTED_AT\tID")
					for _, item := range items {
						fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\n", item.Version, item.CommitSHA, item.Actor, item.StartedAt.Format(time.RFC3339), item.ID)
					}
					return writer.Flush()
				},
			},
		},
	}
}

func orgFlag() []urfavecli.Flag {
	return []urfavecli.Flag{&urfavecli.StringFlag{Name: "org", Required: true}}
}

func projectPathFlags() []urfavecli.Flag {
	return []urfavecli.Flag{
		&urfavecli.StringFlag{Name: "org", Required: true},
		&urfavecli.StringFlag{Name: "project", Required: true},
	}
}

func environmentPathFlags() []urfavecli.Flag {
	return []urfavecli.Flag{
		&urfavecli.StringFlag{Name: "org", Required: true},
		&urfavecli.StringFlag{Name: "project", Required: true},
		&urfavecli.StringFlag{Name: "env", Required: true},
	}
}

func appPathFlags() []urfavecli.Flag {
	return []urfavecli.Flag{
		&urfavecli.StringFlag{Name: "org", Required: true},
		&urfavecli.StringFlag{Name: "project", Required: true},
		&urfavecli.StringFlag{Name: "env", Required: true},
		&urfavecli.StringFlag{Name: "app", Required: true},
	}
}

func argOrFlag(c *urfavecli.Command, name string) string {
	value := c.String(name)
	if value == "" && c.NArg() > 0 {
		return c.Args().First()
	}
	return value
}

func parseLabels(values []string) map[string]string {
	labels := make(map[string]string)
	for _, value := range values {
		key, val, ok := strings.Cut(value, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		labels[key] = strings.TrimSpace(val)
	}
	return labels
}

func parseOptionalTime(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("time %q must be RFC3339: %w", value, err)
	}
	return parsed.UTC(), nil
}

func parseOptionalTimePtr(value string) (*time.Time, error) {
	parsed, err := parseOptionalTime(value)
	if err != nil || parsed.IsZero() {
		return nil, err
	}
	return &parsed, nil
}
