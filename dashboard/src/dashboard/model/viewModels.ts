import { buildEstateModel, collectorIsProblem, type CompanyModel, type EstateModel, type InstanceModel } from "../../estate";
import type { HubFinding, RuleDefinition, TimelineEvent } from "../../types";
import { severityRank } from "../config/navigation";
import type { AllowlistRow, BrowserScriptRow, DashboardStats, FilterState, IssueRow, SignalRow, SiteRow, ViewKey } from "../types";
import { operatorActionGuidance } from "../utils/metadata";
import { newest, titleCase } from "../utils/time";

const agentFreshWindowMs = 30 * 60 * 1000;

function isAgentTimestampFresh(value?: string) {
  if (!value) return false;
  const parsed = new Date(value).getTime();
  return !Number.isNaN(parsed) && Date.now() - parsed <= agentFreshWindowMs;
}

export function summarizeUniqueAgents(instances: InstanceModel[]) {
  const allAgentIds = new Set<string>();
  const activeAgentIds = new Set<string>();
  for (const instance of instances) {
    for (const agent of instance.data.topology.data.agents) {
      const id = agent.agent_id?.trim();
      if (!id) continue;
      allAgentIds.add(id);
      if (isAgentTimestampFresh(agent.last_seen_at)) {
        activeAgentIds.add(id);
      }
    }
    for (const event of instance.data.timeline.data) {
      const id = event.agent?.trim();
      if (!id) continue;
      allAgentIds.add(id);
      if (isAgentTimestampFresh(event.event_time)) {
        activeAgentIds.add(id);
      }
    }
    for (const record of instance.data.coverage.data) {
      const id = record.agent?.trim();
      if (!id) continue;
      allAgentIds.add(id);
      if (isAgentTimestampFresh(record.reported_at)) {
        activeAgentIds.add(id);
      }
    }
  }
  if (allAgentIds.size > 0) {
    return { active: activeAgentIds.size, total: allAgentIds.size };
  }
  const byEnv = new Map<string, { active: number; total: number }>();
  for (const instance of instances) {
    const envKey = `${instance.companySlug}:${instance.projectSlug}:${instance.environmentSlug}`;
    const prev = byEnv.get(envKey) ?? { active: 0, total: 0 };
    byEnv.set(envKey, {
      active: Math.max(prev.active, instance.activeAgentCount),
      total: Math.max(prev.total, instance.agentCount)
    });
  }
  let active = 0;
  let total = 0;
  for (const counts of byEnv.values()) {
    active += counts.active;
    total += counts.total;
  }
  return { active, total };
}

export function buildSiteRows(instances: InstanceModel[]): SiteRow[] {
  const groups = new Map<string, InstanceModel[]>();
  for (const instance of instances) {
    const key = `${instance.companySlug}:${instance.projectSlug}`;
    groups.set(key, [...(groups.get(key) ?? []), instance]);
  }
  return Array.from(groups.entries()).map(([key, groupInstances]) => {
    const first = groupInstances[0];
    const status = worstStatus(groupInstances);
    const agents = summarizeUniqueAgents(groupInstances);
    return {
      agentActive: agents.active,
      agentCount: agents.total,
      companyName: first.companyName,
      companySlug: first.companySlug,
      criticalIssues: groupInstances.reduce((sum, instance) => sum + instance.criticalFindings, 0),
      findingCountsExact: groupInstances.every((instance) => instance.findingCountsExact),
      instances: groupInstances,
      key,
      lastSignalAt: newest(groupInstances.map((instance) => instance.lastSignalAt)),
      openIssues: groupInstances.reduce((sum, instance) => sum + instance.openFindings, 0),
      projectName: first.projectName,
      projectSlug: first.projectSlug,
      status,
      statusReason: groupInstances.find((instance) => instance.status === status)?.statusReason ?? "OK"
    };
  }).sort((left, right) => statusRank(right.status) - statusRank(left.status) || right.openIssues - left.openIssues || left.projectName.localeCompare(right.projectName));
}

export function companiesFromInstances(instances: InstanceModel[]): CompanyModel[] {
  return buildEstateModel(instances.map((instance) => instance.snapshot)).companies;
}

export function filterInstances(instances: InstanceModel[], filters: FilterState) {
  const query = filters.query.trim().toLowerCase();
  return instances.filter((instance) => {
    if (filters.company !== "all" && instance.companySlug !== filters.company) return false;
    if (filters.site !== "all" && `${instance.companySlug}:${instance.projectSlug}` !== filters.site) return false;
    if (filters.node !== "all" && instance.key !== filters.node) return false;
    if (query && ![instance.companyName, instance.projectName, instance.environmentName, instance.appName, instance.appKind].some((value) => value.toLowerCase().includes(query))) {
      return instance.data.findings.data.some((finding) => [finding.title, finding.summary, finding.rule_id].filter(Boolean).some((value) => String(value).toLowerCase().includes(query))) ||
        instance.data.timeline.data.some((event) => [event.type, event.message, event.target].filter(Boolean).some((value) => String(value).toLowerCase().includes(query)));
    }
    return true;
  });
}

export function buildIssueRows(instances: InstanceModel[], ruleByID: Map<string, RuleDefinition>): IssueRow[] {
  return sortIssueRows(instances.flatMap((instance) =>
    instance.data.findings.data.map((finding) => ({
      finding,
      instance,
      service: serviceForFinding(finding, ruleByID.get(finding.rule_id))
    }))
  ));
}

export function filterIssueRows(rows: IssueRow[], filters: FilterState) {
  const query = filters.query.trim().toLowerCase();
  return rows.filter((row) => {
    if (filters.severity !== "all" && row.finding.severity !== filters.severity) return false;
    if (!query) return true;
    const guidance = operatorActionGuidance(row.finding);
    return [row.finding.title, row.finding.summary, row.finding.description, row.finding.rule_id, guidance.primaryAction, guidance.safeToAcknowledgeWhen, guidance.escalateWhen, row.instance.companyName, row.instance.projectName, row.service]
      .filter(Boolean)
      .some((value) => String(value).toLowerCase().includes(query));
  });
}

export function sortIssueRows(rows: IssueRow[]) {
  return [...rows].sort((left, right) =>
    (severityRank[right.finding.severity] ?? 0) - (severityRank[left.finding.severity] ?? 0) ||
    new Date(right.finding.last_event_at).getTime() - new Date(left.finding.last_event_at).getTime()
  );
}

export function findingCountLabel(value: number, exact: boolean) {
  return exact ? String(value) : `${value}+`;
}

export function buildSignalRows(instances: InstanceModel[], issueRows: IssueRow[]): SignalRow[] {
  const issueByEvent = new Map<string, HubFinding>();
  for (const row of issueRows) {
    for (const eventID of row.finding.event_ids) {
      issueByEvent.set(eventID, row.finding);
    }
  }
  return instances.flatMap((instance) =>
    instance.data.timeline.data.map((event) => ({
      event,
      instance,
      issue: issueByEvent.get(event.id),
      service: serviceForEvent(event)
    }))
  ).sort((left, right) => new Date(right.event.event_time).getTime() - new Date(left.event.event_time).getTime());
}

export function filterSignalRows(rows: SignalRow[], filters: FilterState) {
  const query = filters.query.trim().toLowerCase();
  return rows.filter((row) => {
    if (filters.severity !== "all" && row.event.severity !== filters.severity) return false;
    if (!query) return true;
    return signalSearchValues(row).some((value) => value.toLowerCase().includes(query));
  });
}

export function buildBrowserScriptRows(instances: InstanceModel[]): BrowserScriptRow[] {
  return instances.flatMap((instance) => {
    const allowedDomains = new Set<string>();
    const allowedHashes = new Set<string>();
    const allowedTagManagers = new Set<string>();
    for (const entry of instance.data.allowlist.data) {
      if (entry.status !== "active") continue;
      const value = entry.value.trim().toLowerCase();
      switch (entry.kind) {
        case "domain": allowedDomains.add(value); break;
        case "sha256":
        case "inline_hash": allowedHashes.add(value); break;
        case "tag_manager_id": allowedTagManagers.add(value); break;
      }
    }
    return instance.data.browserScripts.data.map((script) => ({
      instance,
      script,
      allowlisted:
        (script.domain ? allowedDomains.has(script.domain.toLowerCase()) : false) ||
        (script.sha256 ? allowedHashes.has(script.sha256.toLowerCase()) : false) ||
        (script.tag_manager_ids ?? []).some((id) => allowedTagManagers.has(id.toLowerCase()))
    }));
  }).sort((left, right) => new Date(right.script.event_time).getTime() - new Date(left.script.event_time).getTime());
}

export function buildAllowlistRows(instances: InstanceModel[]): AllowlistRow[] {
  return instances.flatMap((instance) =>
    instance.data.allowlist.data.map((entry) => ({ instance, entry }))
  ).sort((left, right) => new Date(right.entry.updated_at).getTime() - new Date(left.entry.updated_at).getTime());
}

export function browserScriptLabel(script: BrowserScriptRow["script"]) {
  if (script.tag_manager && script.tag_manager_ids?.length) {
    return `Tag manager: ${script.tag_manager_ids.join(", ")}`;
  }
  if (script.domain) {
    return script.domain;
  }
  if (script.inline_preview) {
    return `inline: ${compactInlineScriptPreview(script.inline_preview, 88)}`;
  }
  if (script.sha256) {
    return `inline ${script.sha256.slice(0, 12)}...`;
  }
  return script.target || "browser script";
}

export function compactInlineScriptPreview(value: string, limit = 160) {
  const compact = value.replace(/\s+/g, " ").trim();
  if (compact.length <= limit) return compact;
  return `${compact.slice(0, Math.max(0, limit - 3)).trim()}...`;
}

export function summarizeEstate(
  instances: InstanceModel[],
  issueRows: IssueRow[],
  signalRows: SignalRow[],
  filters: FilterState
): DashboardStats {
  const openRows = issueRows.filter((row) => row.finding.status === "open");
  const canUseSummary = !filters.query.trim() && ["all", "critical", "high", "medium"].includes(filters.severity);
  const criticalIssues = canUseSummary && ["all", "critical"].includes(filters.severity)
    ? instances.reduce((total, instance) => total + instance.criticalFindings, 0)
    : openRows.filter((row) => row.finding.severity === "critical").length;
  const highIssues = canUseSummary && ["all", "high"].includes(filters.severity)
    ? instances.reduce((total, instance) => total + instance.highFindings, 0)
    : openRows.filter((row) => row.finding.severity === "high").length;
  const affectedCompanies = canUseSummary
    ? new Set(instances.filter((instance) => openFindingCountForFilter(instance, filters.severity) > 0).map((instance) => instance.companySlug)).size
    : new Set(openRows.map((row) => row.instance.companySlug)).size;
  return {
    affectedCompanies,
    coverageProblems: instances.filter((instance) => instance.coverageWarnings > 0 || instance.collectors.some(collectorIsProblem)).length,
    criticalIssues,
    findingCountsExact: canUseSummary && instances.every((instance) => instance.findingCountsExact),
    highIssues,
    offlineNodes: instances.filter((instance) => instance.activeAgentCount === 0 || instance.staleAgents > 0).length,
    signals: signalRows.length
  };
}

function openFindingCountForFilter(instance: InstanceModel, severity: string) {
  switch (severity) {
    case "critical": return instance.criticalFindings;
    case "high": return instance.highFindings;
    case "medium": return instance.mediumFindings;
    default: return instance.openFindings;
  }
}

export function serviceFromCollector(key: string) {
  switch (key) {
    case "files": return "Files";
    case "database": return "Database";
    case "logs": return "Logs";
    case "browser": return "Browser";
    case "config": return "Config";
    default: return titleCase(key);
  }
}

export function collectorLabel(event: TimelineEvent) {
  if (event.type.startsWith("db.")) return "DB collector";
  if (event.type.startsWith("file.")) return "Files collector";
  if (event.type.startsWith("log.")) return "Logs collector";
  if (event.type.startsWith("browser.")) return "Browser collector";
  if (event.type.includes("config")) return "Config collector";
  if (event.type.startsWith("agent.")) return "Agent";
  return event.labels.collector || "Hub";
}

export function signalTypeLabel(event: TimelineEvent) {
  const type = event.type;
  if (type.includes("entity") && type.includes("db")) return "Database change";
  if (type.startsWith("db.")) return "Database check";
  if (type.startsWith("log.")) return "Log scan";
  if (type.includes("file") && type.includes("added")) return "File added";
  if (type.startsWith("file.")) return "File changed";
  if (type.includes("script")) return "Browser script";
  if (type.includes("coverage")) return "Coverage warning";
  if (type.startsWith("agent.")) return "Agent signal";
  return titleCase(type.replace(/[._-]/g, " "));
}

export function nodeSubtitle(instance: InstanceModel) {
  return `${environmentLabel(instance.environmentName)} · ${appKindLabel(instance.appKind)}`;
}

export function nodeLabel(instance: InstanceModel) {
  const name = instance.appName.trim();
  const normalized = name.toLowerCase();
  const env = environmentLabel(instance.environmentName);
  if (name && normalized !== "main-web" && normalized !== "main web") {
    return env && env !== "production" ? `${name} (${env})` : name;
  }
  return `${env} ${appKindLabel(instance.appKind)}`.trim();
}

export function issueStatusLabel(status: string, reason = "") {
  if (status === "acknowledged" && reason === "baseline_accepted") {
    return "Baseline";
  }
  switch (status) {
    case "open": return "New";
    case "acknowledged": return "Acknowledged";
    case "resolved": return "Fixed";
    case "false_positive": return "False positive";
    default: return titleCase(status.replace(/[_-]/g, " "));
  }
}

export function recommendedAction(row: IssueRow, rule?: RuleDefinition) {
  const guidance = operatorActionGuidance(row.finding);
  if (guidance.primaryAction) {
    return guidance.primaryAction;
  }
  if (rule?.action_hints?.length) {
    return friendlyActionHints(rule.action_hints).join(" ");
  }
  switch (row.service) {
    case "Browser": return "Check whether the script came from a known plugin, tag manager, checkout provider, or marketing tool. Allow it only after confirming it is expected.";
    case "Database": return "Review the account or option change, confirm it with the site owner, and remove unauthorized access before marking fixed.";
    case "Logs": return "Review the access or PHP error log signal, then confirm whether it matches normal site traffic or a maintenance window.";
    case "Files": return "Compare the changed file with a known deploy or CMS update. Treat executable files in uploads as suspicious.";
    case "Config": return "Fix the collector or site configuration, then wait for a clean scan.";
    default: return "Review the linked signals, confirm ownership, and update the issue status.";
  }
}

export function severityTone(value: string) {
  switch (value) {
    case "critical": return "critical";
    case "high": return "high";
    case "medium": return "medium";
    case "low": return "low";
    default: return "info";
  }
}

export function statusTone(value: string) {
  const lower = value.toLowerCase();
  if (["critical", "missing", "failed", "new"].includes(lower)) return "critical";
  if (["warning", "stale", "required", "triaged", "acknowledged", "medium"].includes(lower)) return "warning";
  if (["healthy", "fresh", "fixed", "ok", "enabled", "active", "completed", "baseline"].includes(lower)) return "healthy";
  if (["disabled", "optional"].includes(lower)) return "neutral";
  return "neutral";
}

function friendlyActionHints(hints: string[]) {
  const labels = hints.map((hint) => {
    switch (hint) {
      case "acknowledge": return "Acknowledge it after confirming the change is expected.";
      case "mark_false_positive": return "Mark it false positive only when the signal is noisy or irrelevant.";
      case "inspect_timeline": return "Review the linked timeline first.";
      case "inspect_database": return "Check the affected database entity.";
      case "inspect_files": return "Compare the changed files with the expected release or runtime path.";
      case "inspect_deployment": return "Check whether a deployment window explains it.";
      case "allow_browser_script": return "Allowlist the script only after confirming ownership.";
      default: return titleCase(hint.replace(/[_-]/g, " ")) + ".";
    }
  });
  return Array.from(new Set(labels));
}

export function viewSubtitle(view: ViewKey, filters: FilterState, estate: EstateModel) {
  const company = filters.company === "all" ? "all companies" : estate.companies.find((item) => item.companySlug === filters.company)?.companyName ?? filters.company;
  switch (view) {
    case "overview": return `What needs attention right now · ${company}`;
    case "nodes": return "Monitored runtime targets";
    case "issues": return "Working queue";
    case "issue": return "Issue investigation";
    case "traffic": return "Live requests, clients, paths and network context";
    case "bots": return "Bots, crawlers and automated clients";
    case "rules": return "IP blocks, allowlists, detection rule overrides and maintenance windows";
    case "signals": return "Raw events for investigation";
    case "browser": return "Scripts the browser collector found on monitored pages, and the ones you allowed";
    case "deployments": return "Release markers and rollout context";
    case "settings": return "Your profile, triage defaults, the estate and who can sign in";
  }
}

function worstStatus(instances: InstanceModel[]): "critical" | "warning" | "healthy" {
  if (instances.some((instance) => instance.status === "critical")) return "critical";
  if (instances.some((instance) => instance.status === "warning")) return "warning";
  return "healthy";
}

function statusRank(status: string) {
  switch (status) {
    case "critical": return 3;
    case "warning": return 2;
    case "healthy": return 1;
    default: return 0;
  }
}

export function serviceForFinding(finding: HubFinding, rule?: RuleDefinition) {
  const text = [finding.rule_id, finding.title, finding.summary, finding.description, rule?.category].filter(Boolean).join(" ").toLowerCase();
  if (text.includes("browser") || text.includes("script") || text.includes("tag-manager")) return "Browser";
  if (text.includes("database") || text.includes("db.") || text.includes("wordpress user") || text.includes("employee")) return "Database";
  if (text.includes("log.") || text.includes("access log") || text.includes("php error")) return "Logs";
  if (text.includes("file")) return "Files";
  if (text.includes("config") || text.includes("coverage")) return "Config";
  if (text.includes("agent")) return "Agent";
  return "Web";
}

export function serviceForEvent(event: TimelineEvent) {
  if (event.type.startsWith("browser.")) return "Browser";
  if (event.type.startsWith("db.")) return "Database";
  if (event.type.startsWith("log.")) return "Logs";
  if (event.type.startsWith("file.")) return "Files";
  if (event.type.includes("config") || event.type.includes("coverage")) return "Config";
  if (event.type.startsWith("agent.")) return "Agent";
  return "Web";
}

function signalSearchValues(row: SignalRow) {
  return [
    row.event.type,
    row.event.message,
    row.event.target,
    row.event.host,
    row.event.hostname,
    row.event.agent,
    row.event.severity,
    row.service,
    collectorLabel(row.event),
    signalTypeLabel(row.event),
    row.instance.companyName,
    row.instance.companySlug,
    row.instance.projectName,
    row.instance.projectSlug,
    row.instance.environmentName,
    row.instance.appName,
    row.instance.appKind,
    row.issue?.title,
    row.issue?.summary,
    row.issue?.description,
    row.issue?.rule_id,
    row.issue?.status,
    ...Object.values(row.event.labels),
    ...payloadSearchValues(row.event.payload)
  ].filter((value): value is string => typeof value === "string" && value.trim() !== "").map((value) => value.toLowerCase());
}

function payloadSearchValues(value: unknown): string[] {
  if (typeof value === "string") return [value];
  if (typeof value === "number" || typeof value === "boolean") return [String(value)];
  if (Array.isArray(value)) return value.flatMap(payloadSearchValues);
  if (value && typeof value === "object") return Object.values(value as Record<string, unknown>).flatMap(payloadSearchValues);
  return [];
}

function environmentLabel(value: string) {
  const lower = value.toLowerCase();
  if (lower === "prod" || lower === "production") return "production";
  if (lower === "stage" || lower === "staging") return "staging";
  if (lower === "dev" || lower === "development") return "development";
  if (lower === "local") return "local";
  return value;
}

function appKindLabel(kind: string) {
  switch (kind) {
    case "wordpress-multisite": return "WordPress Network";
    case "wordpress": return "WordPress";
    case "prestashop": return "PrestaShop";
    case "mautic": return "Mautic";
    case "yii2-rbac": return "Yii2 RBAC";
    case "laravel": return "Laravel";
    case "static": return "Static site";
    case "react": return "React";
    case "nodejs": return "Node.js";
    case "pressprout": return "Pressprout";
    case "go": return "Go";
    case "generic-php": return "Generic PHP";
    default: return titleCase(kind || "app");
  }
}
