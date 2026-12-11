package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/rcooler/aegrail/agent/internal/fsutil"
)

const SoftwareInventoryStateSchema = "aegrail.agent.software_inventory.v1"

const (
	maxVersionFileBytes  = 16 << 10
	maxComposerLockBytes = 4 << 20
	maxPackageJSONBytes  = 256 << 10
	maxWPPluginHeader    = 4 << 10
	maxWPPluginsScanned  = 200
)

var (
	reWPVersion     = regexp.MustCompile(`\$wp_version\s*=\s*['"]([^'"]+)['"]`)
	reWPPluginName  = regexp.MustCompile(`(?im)^\s*\*?\s*Plugin Name:\s*(.+?)\s*$`)
	reWPPluginVer   = regexp.MustCompile(`(?im)^\s*\*?\s*Version:\s*([^\r\n]+?)\s*$`)
	rePSVersion     = regexp.MustCompile(`(?:_PS_VERSION_['"]\s*,\s*['"]|const\s+VERSION\s*=\s*['"])([0-9]+\.[0-9]+[^'"]*)['"]`)
	trackedComposer = []string{"laravel/framework", "symfony/http-kernel", "yiisoft/yii2", "mautic/core-lib"}
	trackedNodeDeps = []string{"react", "next", "vite", "express", "vue", "nuxt"}
)

type SoftwareComponent struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Source    string `json:"source"`
}

type SoftwareInventoryState struct {
	Schema     string              `json:"schema"`
	UpdatedAt  time.Time           `json:"updated_at"`
	Components []SoftwareComponent `json:"components"`
}

type SoftwareInventoryOptions struct {
	Root        string
	SiteSlug    string
	SiteKind    string
	StatePath   string
	NoEvents    bool
	Project     string
	Environment string
	App         string
	Service     string
	Region      string
	Labels      map[string]string
}

type SoftwareInventoryResult struct {
	Components int
	Changed    int
	Baselined  bool
	Queued     int
}

// CollectSoftwareComponents extracts version metadata (never file contents or secrets)
// from supported CMS and framework manifests under root.
func CollectSoftwareComponents(root string) []SoftwareComponent {
	root = strings.TrimSpace(root)
	if root == "" {
		return nil
	}
	var out []SoftwareComponent

	// WordPress core + plugins.
	if data, err := readBoundedFile(filepath.Join(root, "wp-includes", "version.php"), maxVersionFileBytes); err == nil {
		if m := reWPVersion.FindSubmatch(data); len(m) == 2 {
			out = append(out, SoftwareComponent{
				Ecosystem: "wordpress",
				Name:      "wordpress-core",
				Version:   strings.TrimSpace(string(m[1])),
				Source:    "wp-includes/version.php",
			})
		}
	}
	out = append(out, collectWordPressPlugins(filepath.Join(root, "wp-content", "plugins"))...)

	// PrestaShop core.
	for _, rel := range []string{filepath.Join("app", "AppKernel.php"), filepath.Join("config", "settings.inc.php")} {
		if data, err := readBoundedFile(filepath.Join(root, rel), maxVersionFileBytes); err == nil {
			if m := rePSVersion.FindSubmatch(data); len(m) == 2 {
				out = append(out, SoftwareComponent{
					Ecosystem: "prestashop",
					Name:      "prestashop-core",
					Version:   strings.TrimSpace(string(m[1])),
					Source:    filepath.ToSlash(rel),
				})
				break
			}
		}
	}

	// PHP Composer lockfile (Laravel, Symfony, Yii2, Mautic).
	if data, err := readBoundedFile(filepath.Join(root, "composer.lock"), maxComposerLockBytes); err == nil {
		var lock struct {
			Packages []struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"packages"`
		}
		if json.Unmarshal(data, &lock) == nil {
			for _, pkg := range lock.Packages {
				name := strings.ToLower(strings.TrimSpace(pkg.Name))
				if slices.Contains(trackedComposer, name) && strings.TrimSpace(pkg.Version) != "" {
					out = append(out, SoftwareComponent{
						Ecosystem: "composer",
						Name:      name,
						Version:   strings.TrimSpace(pkg.Version),
						Source:    "composer.lock",
					})
				}
			}
		}
	}

	// Node / React package.json.
	if data, err := readBoundedFile(filepath.Join(root, "package.json"), maxPackageJSONBytes); err == nil {
		var pkg struct {
			Name            string            `json:"name"`
			Version         string            `json:"version"`
			Dependencies    map[string]string `json:"dependencies"`
			DevDependencies map[string]string `json:"devDependencies"`
		}
		if json.Unmarshal(data, &pkg) == nil {
			if strings.TrimSpace(pkg.Name) != "" && strings.TrimSpace(pkg.Version) != "" {
				out = append(out, SoftwareComponent{
					Ecosystem: "npm",
					Name:      strings.TrimSpace(pkg.Name),
					Version:   strings.TrimSpace(pkg.Version),
					Source:    "package.json",
				})
			}
			for _, dep := range trackedNodeDeps {
				ver := strings.TrimSpace(pkg.Dependencies[dep])
				if ver == "" {
					ver = strings.TrimSpace(pkg.DevDependencies[dep])
				}
				if ver != "" {
					out = append(out, SoftwareComponent{
						Ecosystem: "npm",
						Name:      dep,
						Version:   ver,
						Source:    "package.json",
					})
				}
			}
		}
	}

	slices.SortFunc(out, func(a, b SoftwareComponent) int {
		if a.Ecosystem != b.Ecosystem {
			return strings.Compare(a.Ecosystem, b.Ecosystem)
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

func collectWordPressPlugins(pluginsDir string) []SoftwareComponent {
	entries, err := os.ReadDir(pluginsDir)
	if err != nil {
		return nil
	}
	var out []SoftwareComponent
	scanned := 0
	for _, entry := range entries {
		if scanned >= maxWPPluginsScanned {
			break
		}
		if !entry.IsDir() {
			continue
		}
		slug := entry.Name()
		dirPath := filepath.Join(pluginsDir, slug)
		files, err := os.ReadDir(dirPath)
		if err != nil {
			continue
		}
		for _, f := range files {
			if f.IsDir() || !strings.HasSuffix(strings.ToLower(f.Name()), ".php") {
				continue
			}
			data, readErr := readBoundedFile(filepath.Join(dirPath, f.Name()), maxWPPluginHeader)
			if readErr != nil {
				continue
			}
			if !reWPPluginName.Match(data) {
				continue
			}
			if m := reWPPluginVer.FindSubmatch(data); len(m) == 2 {
				out = append(out, SoftwareComponent{
					Ecosystem: "wordpress-plugin",
					Name:      slug,
					Version:   strings.TrimSpace(string(m[1])),
					Source:    "wp-content/plugins/" + slug + "/" + f.Name(),
				})
				scanned++
				break
			}
		}
	}
	return out
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func (r *Runtime) ScanSoftwareInventory(ctx context.Context, options SoftwareInventoryOptions) (SoftwareInventoryResult, error) {
	components := CollectSoftwareComponents(options.Root)
	result := SoftwareInventoryResult{Components: len(components)}
	if len(components) == 0 && strings.TrimSpace(options.StatePath) == "" {
		return result, nil
	}

	var prev SoftwareInventoryState
	hadState := false
	if strings.TrimSpace(options.StatePath) != "" {
		if data, err := os.ReadFile(options.StatePath); err == nil {
			if json.Unmarshal(data, &prev) == nil && prev.Schema != "" {
				hadState = true
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return result, err
		}
	}
	result.Baselined = !hadState

	changes := diffSoftwareComponents(prev.Components, components)
	result.Changed = len(changes)
	now := r.now().UTC()

	if hadState && len(changes) > 0 && !options.NoEvents {
		ev := EnqueueEventInput{
			EventTime: now,
			Type:      "inventory.software.observed",
			Target:    firstNonEmptyString(options.SiteSlug, options.App, options.Root),
			Severity:  "low",
			Message:   "Observed software version changes",
			Labels:    options.Labels,
			Payload: map[string]any{
				"site_slug":  options.SiteSlug,
				"site_kind":  options.SiteKind,
				"components": components,
				"changes":    changes,
			},
		}
		if _, _, err := r.EnqueueEvents(ctx, EnqueueEventsInput{
			Project:     options.Project,
			Environment: options.Environment,
			App:         options.App,
			Service:     options.Service,
			Source:      "agent.software_inventory",
			Region:      options.Region,
			Labels:      options.Labels,
			Events:      []EnqueueEventInput{ev},
		}); err != nil {
			return result, err
		}
		result.Queued = 1
	}

	if strings.TrimSpace(options.StatePath) != "" && (len(components) > 0 || hadState) {
		if err := os.MkdirAll(filepath.Dir(options.StatePath), 0o750); err != nil {
			return result, err
		}
		encoded, err := json.MarshalIndent(SoftwareInventoryState{
			Schema:     SoftwareInventoryStateSchema,
			UpdatedAt:  now,
			Components: components,
		}, "", "  ")
		if err != nil {
			return result, err
		}
		if err := fsutil.WriteFileAtomicSync(options.StatePath, encoded, 0o600); err != nil {
			return result, err
		}
	}
	return result, nil
}

type SoftwareVersionChange struct {
	Ecosystem       string `json:"ecosystem"`
	Name            string `json:"name"`
	ChangeType      string `json:"change_type"`
	PreviousVersion string `json:"previous_version,omitempty"`
	CurrentVersion  string `json:"current_version,omitempty"`
}

func diffSoftwareComponents(previous, current []SoftwareComponent) []SoftwareVersionChange {
	prevMap := make(map[string]SoftwareComponent, len(previous))
	for _, c := range previous {
		prevMap[c.Ecosystem+":"+c.Name] = c
	}
	currMap := make(map[string]SoftwareComponent, len(current))
	for _, c := range current {
		currMap[c.Ecosystem+":"+c.Name] = c
	}
	var changes []SoftwareVersionChange
	for key, curr := range currMap {
		prev, ok := prevMap[key]
		if !ok {
			changes = append(changes, SoftwareVersionChange{
				Ecosystem:      curr.Ecosystem,
				Name:           curr.Name,
				ChangeType:     "added",
				CurrentVersion: curr.Version,
			})
		} else if prev.Version != curr.Version {
			changes = append(changes, SoftwareVersionChange{
				Ecosystem:       curr.Ecosystem,
				Name:            curr.Name,
				ChangeType:      "updated",
				PreviousVersion: prev.Version,
				CurrentVersion:  curr.Version,
			})
		}
	}
	for key, prev := range prevMap {
		if _, ok := currMap[key]; !ok {
			changes = append(changes, SoftwareVersionChange{
				Ecosystem:       prev.Ecosystem,
				Name:            prev.Name,
				ChangeType:      "removed",
				PreviousVersion: prev.Version,
			})
		}
	}
	slices.SortFunc(changes, func(a, b SoftwareVersionChange) int {
		if a.Ecosystem != b.Ecosystem {
			return strings.Compare(a.Ecosystem, b.Ecosystem)
		}
		return strings.Compare(a.Name, b.Name)
	})
	return changes
}

func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
