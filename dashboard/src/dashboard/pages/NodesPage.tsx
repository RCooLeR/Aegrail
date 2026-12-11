import { Button, Card } from "@rcooler/react-ui";
import { type ReactNode, useEffect, useState } from "react";
import type { InstanceModel } from "../../estate";
import type { CoverageRecord } from "../../types";
import { findingCountLabel, nodeLabel, nodeSubtitle } from "../model/viewModels";
import type { IssueRow } from "../types";
import { formatRelative } from "../utils/time";
import { EmptyState, MiniBlock, Panel, ResponsiveTable, SeverityPill, StatusPill } from "../components/common";
import { CollectorBadges, ServiceGrid } from "../components/summary";
import { UiIcon } from "../components/UiIcon";

export function NodesPage({
  actionLoading,
  instances,
  issueRows,
  onIssue,
  onStatus
}: {
  actionLoading: boolean;
  instances: InstanceModel[];
  issueRows: IssueRow[];
  onIssue: (row: IssueRow) => void;
  onStatus: (row: IssueRow, status: string) => void;
}) {
  const [selectedNodeKey, setSelectedNodeKey] = useState("");
  const selected = instances.find((instance) => instance.key === selectedNodeKey) ?? instances[0];

  useEffect(() => {
    if (!selected || selected.key !== selectedNodeKey) {
      setSelectedNodeKey(selected?.key ?? "");
    }
  }, [selected, selectedNodeKey]);

  return (
    <>
      <Panel title="Nodes" action={<span className="mu sm">{instances.length} shown · select a row for its detail</span>}>
        <ResponsiveTable caption="Nodes">
          <thead>
            <tr>
              <th>Node</th>
              <th>Company / Site</th>
              <th>Status</th>
              <th>Services</th>
              <th>Agents</th>
              <th>Open findings</th>
              <th className="ar">Last scan</th>
            </tr>
          </thead>
          <tbody>
            {instances.map((instance) => (
              <tr className={`go${selected?.key === instance.key ? " sel" : ""}`} key={instance.key} onClick={() => setSelectedNodeKey(instance.key)}>
                <td>
                  <button className="link-cell" type="button" aria-pressed={selected?.key === instance.key} onClick={(event) => { event.stopPropagation(); setSelectedNodeKey(instance.key); }}>
                    {nodeLabel(instance)}
                    <small>{nodeSubtitle(instance)}</small>
                  </button>
                </td>
                <td>{instance.companyName}<small>{instance.projectName}</small></td>
                <td><StatusPill value={instance.status} /><small>{instance.statusReason}</small></td>
                <td><CollectorBadges collectors={instance.collectors} /></td>
                <td className="num">{instance.activeAgentCount}/{instance.agentCount} online</td>
                <td>
                  <strong>{findingCountLabel(instance.openFindings, instance.findingCountsExact)}</strong>
                  <small>{openFindingBreakdown(instance)}</small>
                </td>
                <td className="ar mu">{formatRelative(instance.lastSignalAt)}</td>
              </tr>
            ))}
            {instances.length === 0 && (
              <tr><td colSpan={7}><EmptyState title="No nodes match the current filters" /></td></tr>
            )}
          </tbody>
        </ResponsiveTable>
      </Panel>
      {selected && (
        <>
          <Card title={`${nodeLabel(selected)} · ${selected.projectName}`} actions={<StatusPill value={selected.status} />}>
            <div className="panel-body">
              <div className="facts">
                <MiniBlock label="Company" value={selected.companyName} />
                <MiniBlock label="Site" value={selected.projectName} />
                <MiniBlock label="App" value={selected.appName} />
                <MiniBlock label="Last scan" value={formatRelative(selected.lastSignalAt)} />
                <MiniBlock label="Status reason" value={selected.statusReason} />
                <MiniBlock
                  label="Open findings"
                  value={`${findingCountLabel(selected.openFindings, selected.findingCountsExact)} (${openFindingBreakdown(selected)})`}
                />
              </div>
            </div>
          </Card>
          <Panel title="Services">
            <ServiceGrid instance={selected} issueRows={issueRows.filter((row) => row.instance.key === selected.key)} />
          </Panel>
          <Panel title="Agent config">
            <AgentConfigSummary coverage={selected.latestCoverage} />
          </Panel>
          <Panel title="Open issues">
            <NodeIssueList
              actionLoading={actionLoading}
              rows={issueRows.filter((row) => row.instance.key === selected.key && row.finding.status === "open").slice(0, 6)}
              onIssue={onIssue}
              onStatus={onStatus}
            />
          </Panel>
        </>
      )}
    </>
  );
}

function openFindingBreakdown(instance: InstanceModel) {
  const otherFindings = Math.max(
    0,
    instance.openFindings - instance.criticalFindings - instance.highFindings - instance.mediumFindings
  );
  const counts = [
    `${instance.criticalFindings} critical`,
    `${instance.highFindings} high`,
    `${instance.mediumFindings} medium`
  ];
  if (otherFindings > 0) {
    counts.push(`${otherFindings} low/info`);
  }
  if (!instance.findingCountsExact) {
    counts.push("loaded minimum");
  }
  return counts.join(" / ");
}

type SafeFileIgnore = {
  path: string;
  risk: string;
  scope: string;
};

function AgentConfigSummary({ coverage }: { coverage?: CoverageRecord }) {
  const config = coverageConfig(coverage);
  if (!coverage || !config) {
    return <EmptyState title="No agent config coverage yet" />;
  }

  const files = section(config, "files");
  const logs = section(config, "logs");
  const databases = section(config, "databases");
  const browser = section(config, "browser");
  const ignoredPaths = fileIgnores(files);
  const profiles = stringList(files.profiles);
  const databaseNames = stringList(databases.names);
  const databaseProfiles = stringList(databases.profiles);
  const logKinds = stringList(logs.kinds);
  const highRiskIgnores = ignoredPaths.filter((item) => item.risk === "high").length;
  const block = (title: string, value: string, detail: ReactNode) => (
    <div className="stack" style={{ gap: 2 }}>
      <div className="kvr" style={{ borderTop: 0 }}><span className="b grow">{title}</span><span className="v">{value}</span></div>
      <div className="mu sm">{detail}</div>
    </div>
  );

  return (
    <div className="stack">
      <div className="g2">
        {block("Files", `${enabledLabel(files.enabled)} · ${profiles.join(", ") || "no profile"}`, (
          <>
            {numberValue(files.extra_paths)} extra path(s), {numberValue(files.exclude_patterns)} ignore rule(s)
            {highRiskIgnores > 0 && <span className="risk-high"> · {highRiskIgnores} high-risk ignore{highRiskIgnores === 1 ? "" : "s"}</span>}
          </>
        ))}
        {block(
          "Database",
          `${enabledLabel(databases.enabled)} · ${databaseNames.join(", ") || "no database"}`,
          `${databaseProfiles.join(", ") || "no profile"}; DSN env ${databases.all_dsn_env_configured === false ? "missing" : "configured"}; ${databases.all_persistent === false ? "one-shot" : "persistent"} connections`
        )}
        {block("Logs", `${enabledLabel(logs.enabled)} · ${numberValue(logs.count)} file(s)`, logKinds.join(", ") || "no log kinds")}
        {block("Browser", `${enabledLabel(browser.enabled)} · ${numberValue(browser.urls)} URL(s)`, `${browser.rendered ? "rendered" : "basic"} crawl, max ${numberValue(browser.max_pages)} page(s)`)}
      </div>
      <div>
        <div className="b">Ignored by agent</div>
        {ignoredPaths.length > 0 ? (
          ignoredPaths.map((item, index) => (
            <div className={`row${index === 0 ? " f" : ""}`} key={`${item.scope}:${item.path}`}>
              <span className="mono grow" style={{ overflowWrap: "anywhere" }}>{item.path}</span>
              <span className="mu sm">{ignoreScopeLabel(item.scope)}</span>
              <StatusPill value={`${item.risk || "medium"} risk`} tone={item.risk === "high" ? "critical" : item.risk === "low" ? "neutral" : "warning"} />
            </div>
          ))
        ) : (
          <div className="mu sm">No file ignore paths reported by this agent.</div>
        )}
      </div>
    </div>
  );
}

function coverageConfig(record?: CoverageRecord) {
  const value = record?.payload.coverage;
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return undefined;
  }
  return value as Record<string, unknown>;
}

function section(config: Record<string, unknown>, key: string) {
  const value = config[key];
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return {} as Record<string, unknown>;
  }
  return value as Record<string, unknown>;
}

function fileIgnores(files: Record<string, unknown>): SafeFileIgnore[] {
  const value = files.ignored_paths;
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => {
    if (!item || typeof item !== "object") return [];
    const record = item as Record<string, unknown>;
    const path = typeof record.path === "string" ? record.path.trim() : "";
    if (!path) return [];
    return [{
      path,
      risk: typeof record.risk === "string" && record.risk.trim() ? record.risk.trim() : "medium",
      scope: typeof record.scope === "string" && record.scope.trim() ? record.scope.trim() : "unknown"
    }];
  });
}

function stringList(value: unknown) {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string" && item.trim().length > 0);
}

function numberValue(value: unknown) {
  return typeof value === "number" && Number.isFinite(value) ? value : 0;
}

function enabledLabel(value: unknown) {
  return value === false ? "disabled" : value === true ? "enabled" : "unknown";
}

function ignoreScopeLabel(scope: string) {
  switch (scope) {
    case "site_relative":
      return "site path";
    case "site_root":
      return "whole site";
    case "outside_site_root":
      return "outside site root";
    default:
      return scope || "unknown";
  }
}

function NodeIssueList({
  actionLoading,
  rows,
  onIssue,
  onStatus
}: {
  actionLoading: boolean;
  rows: IssueRow[];
  onIssue: (row: IssueRow) => void;
  onStatus: (row: IssueRow, status: string) => void;
}) {
  if (rows.length === 0) {
    return <EmptyState title="No open issues" />;
  }

  return (
    <div>
      {rows.map((row, index) => (
        <div className={`row wrap${index === 0 ? " f" : ""}`} key={`${row.instance.key}:${row.finding.id}`}>
          <SeverityPill value={row.finding.severity} />
          <div className="grow" style={{ minWidth: 200 }}>
            <button className="link-cell" type="button" onClick={() => onIssue(row)}>{row.finding.title}</button>
            <div className="mu sm">{row.service} · {formatRelative(row.finding.last_event_at)}</div>
          </div>
          <div className="cell-actions">
            <Button disabled={actionLoading} onClick={() => onStatus(row, "acknowledged")}><UiIcon name="check" />Acknowledge</Button>
            <Button disabled={actionLoading} onClick={() => onStatus(row, "resolved")}><UiIcon name="wrench" />Fixed</Button>
            <Button disabled={actionLoading} onClick={() => onStatus(row, "false_positive")}><UiIcon name="close" />False positive</Button>
          </div>
        </div>
      ))}
    </div>
  );
}
