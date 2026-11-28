// The dashboard's frame: web-kit's AppShell (sidebar, phone menu, theme switch, sign-out) with the
// Aegrail mark, the page header with refresh and baseline actions, the global filters and the
// action messages. Sidebar links are real addresses; clicks on them go through `onView`.
import { AppShell, Button, Dot, type NavGroup } from "@rcooler/react-ui";
import type { MouseEvent, ReactNode } from "react";
import type { EstateModel } from "../../estate";
import type { HubUser } from "../../types";
import { basePath, navGroups, navItems, themeStorageKey, viewKeys, viewPath } from "../config/navigation";
import { viewSubtitle } from "../model/viewModels";
import type { FilterState, SiteRow, ViewKey } from "../types";
import { formatRelative } from "../utils/time";
import { AegrailMark } from "./AegrailMark";
import { GlobalFilters } from "./GlobalFilters";
import { InlineAlert, InlineSuccess, PageHeader } from "./common";
import { Spinner, UiIcon } from "./UiIcon";

export function DashboardShell({
  actionError,
  actionLoading,
  actionMessage,
  allSites,
  children,
  estate,
  filters,
  lastLoadedAt,
  loading,
  newScriptCount,
  offlineNodeCount,
  onAcceptBaseline,
  onFilterChange,
  onFilterReset,
  onRefresh,
  onSignOut,
  onView,
  user,
  visibleOpenIssueCount,
  visibleOpenIssueCountExact,
  view
}: {
  actionError: string;
  actionLoading: boolean;
  actionMessage: string;
  allSites: SiteRow[];
  children: ReactNode;
  estate: EstateModel;
  filters: FilterState;
  lastLoadedAt: Date | null;
  loading: boolean;
  newScriptCount: number;
  offlineNodeCount: number;
  onAcceptBaseline: () => void;
  onFilterChange: (patch: Partial<FilterState>) => void;
  onFilterReset: () => void;
  onRefresh: () => void;
  onSignOut: () => void;
  onView: (view: ViewKey) => void;
  user?: HubUser;
  visibleOpenIssueCount: number;
  visibleOpenIssueCountExact: boolean;
  view: ViewKey;
}) {
  const activeKey: ViewKey = view === "issue" ? "issues" : view;
  const counts: Partial<Record<ViewKey, { count: number; tone?: "warn" }>> = {
    issues: { count: visibleOpenIssueCount },
    nodes: { count: offlineNodeCount, tone: "warn" },
    browser: { count: newScriptCount, tone: "warn" }
  };
  const nav: NavGroup[] = navGroups.map((group) => ({
    ...(group.label ? { label: group.label } : {}),
    items: group.items.map((item) => {
      const counted = counts[item.key];
      return {
        href: viewPath(item.key),
        label: item.label,
        icon: item.icon,
        current: item.key === activeKey,
        ...(counted ? { count: counted.count, ...(counted.tone ? { countTone: counted.tone } : {}) } : {})
      };
    })
  }));

  // AppShell draws plain links; a plain left click on one changes the view without a page load.
  function handleNavClick(event: MouseEvent<HTMLDivElement>) {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
      return;
    }
    const link = (event.target as Element).closest("a.nav");
    const href = link?.getAttribute("href");
    if (!href || !href.startsWith(basePath)) {
      return;
    }
    const next = href.slice(basePath.length).split("/").filter(Boolean)[0] ?? "overview";
    if (viewKeys.has(next as ViewKey)) {
      event.preventDefault();
      onView(next as ViewKey);
    }
  }

  const title = navItems.find((item) => item.key === view)?.label ?? "Overview";
  const refreshed = lastLoadedAt ? `updated ${formatRelative(lastLoadedAt.toISOString())}` : "not loaded yet";
  const baselineCount = `${visibleOpenIssueCount}${visibleOpenIssueCountExact ? "" : "+"}`;

  return (
    <div className="shell-root" onClick={handleNavClick}>
      <AppShell
        name="Aegrail"
        subtitle="Incident triage"
        mark={<AegrailMark />}
        navLabel="Sections"
        nav={nav}
        footer={(
          <span className="live" title={user?.email}>
            <Dot state={loading ? "warn" : "ok"} />
            {loading ? "Refreshing" : `Live · ${refreshed}`}
          </span>
        )}
        themeLabel="Light theme"
        themeKey={themeStorageKey}
        signOut={{ label: "Sign out", onSignOut }}
      >
        {view !== "issue" && (
          <PageHeader
            title={title}
            subtitle={viewSubtitle(view, filters, estate)}
            actions={view === "settings" ? undefined : (
              <>
                <span className="mu sm">{lastLoadedAt ? `Updated ${formatRelative(lastLoadedAt.toISOString())}` : "Not loaded yet"}</span>
                <Button disabled={loading || actionLoading || visibleOpenIssueCount === 0} onClick={onAcceptBaseline}>
                  {actionLoading ? <Spinner /> : <UiIcon name="shield" />}
                  Accept baseline{visibleOpenIssueCount > 0 ? ` (${baselineCount})` : ""}
                </Button>
                <Button disabled={loading} onClick={onRefresh}>
                  {loading ? <Spinner /> : <UiIcon name="refresh" />}
                  Refresh
                </Button>
              </>
            )}
          />
        )}

        {view !== "settings" && view !== "issue" && (
          <GlobalFilters
            allSites={allSites}
            estate={estate}
            filters={filters}
            onChange={onFilterChange}
            onReset={onFilterReset}
          />
        )}

        {actionError && <InlineAlert message={actionError} />}
        {actionMessage && <InlineSuccess message={actionMessage} />}
        {children}
      </AppShell>
    </div>
  );
}
