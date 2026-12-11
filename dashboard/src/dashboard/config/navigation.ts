import type { IconName } from "@rcooler/react-ui";
import type { FilterState, ViewKey } from "../types";

export const basePath = import.meta.env.BASE_URL.replace(/\/$/, "") || "/dashboard";
export const autoRefreshIntervalMs = 30_000;

/** Where the light or dark choice is remembered, beside the dashboard's other preferences. */
export const themeStorageKey = "aegrail.dashboard.theme";

export type NavEntry = { key: ViewKey; label: string; icon: IconName };

/** The sidebar's sections in groups; a group without a label continues the one above. */
export const navGroups: Array<{ label?: string; items: NavEntry[] }> = [
  {
    items: [
      { key: "overview", label: "Overview", icon: "overview" },
      { key: "issues", label: "Issues", icon: "warning" },
      { key: "nodes", label: "Nodes", icon: "server" }
    ]
  },
  {
    label: "Traffic",
    items: [
      { key: "traffic", label: "Traffic", icon: "chart" },
      { key: "bots", label: "Bots and crawlers", icon: "crosshair" },
      { key: "rules", label: "Rules & blocks", icon: "shield" }
    ]
  },
  {
    label: "Evidence",
    items: [
      { key: "signals", label: "Signals", icon: "pulse" },
      { key: "browser", label: "Browser scripts", icon: "monitor" },
      { key: "deployments", label: "Deployments", icon: "branch" }
    ]
  },
  {
    label: "Admin",
    items: [{ key: "settings", label: "Settings", icon: "sliders" }]
  }
];

export const navItems: NavEntry[] = navGroups.flatMap((group) => group.items);

export const viewKeys = new Set<ViewKey>([...navItems.map((item) => item.key), "issue"]);

/** The address of a view, as `go` pushes it. */
export function viewPath(view: ViewKey) {
  return view === "overview" ? `${basePath}/` : `${basePath}/${view}`;
}

export const severityRank: Record<string, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1
};

export const initialFilters: FilterState = {
  company: "all",
  site: "all",
  node: "all",
  severity: "all",
  query: ""
};
