import { Button, ButtonLink, Card, IconBadge, Tabs } from "@rcooler/react-ui";
import type { ReactNode } from "react";
import { useEffect, useState } from "react";
import { loadModelAnalysisReportsForFinding, loadTimelineEventsByID } from "../../api";
import type { ApiScope, ModelAnalysisReport, RuleDefinition } from "../../types";
import { modelPresetLabel } from "../config/modelPresets";
import { basePath } from "../config/navigation";
import { collectorLabel, issueStatusLabel, nodeLabel, recommendedAction, serviceForEvent, signalTypeLabel } from "../model/viewModels";
import type { IssueRow, SignalRow } from "../types";
import { fileIgnorePathCandidate, firstMetadataString, metadataNumber, metadataString, metadataStringList, operatorActionGuidance } from "../utils/metadata";
import { copyIssueBrief, exportIssueBrief } from "../utils/reports";
import {
  type AnalysisLine,
  isModelAnalysisHTML,
  parseModelAnalysisSections,
  sanitizeModelAnalysisHTML,
  splitCodeTokens
} from "../utils/modelAnalysis";
import { formatDate, formatRelative } from "../utils/time";
import { EmptyState, ErrorState, InlineAlert, LoadingBlock, MiniBlock, Panel, ResponsiveTable, SeverityPill, StatusPill } from "../components/common";
import { Spinner, UiIcon } from "../components/UiIcon";

type IssueDetailTab = "overview" | "evidence" | "timeline" | "comments" | "related" | "report" | "analysis";

export function IssueDetailPage({
  actionLoading,
  issueRows,
  onAllowScript,
  onBack,
  onGenerateAnalysis,
  onIgnoreFilePath,
  onIssue,
  onStatus,
  row,
  rowLookupError,
  rowLoading,
  rule,
  selectedModel,
  signalRows
}: {
  actionLoading: boolean;
  issueRows: IssueRow[];
  onAllowScript: (row: IssueRow) => void;
  onBack: () => void;
  onGenerateAnalysis: (row: IssueRow) => Promise<ModelAnalysisReport | undefined>;
  onIgnoreFilePath: (row: IssueRow) => void;
  onIssue: (row: IssueRow) => void;
  onStatus: (row: IssueRow, status: string) => void;
  row?: IssueRow;
  rowLookupError: string;
  rowLoading: boolean;
  rule?: RuleDefinition;
  selectedModel: string;
  signalRows: SignalRow[];
}) {
  const [activeTab, setActiveTab] = useState<IssueDetailTab>("overview");
  const [hydratedLinkedSignals, setHydratedLinkedSignals] = useState<SignalRow[]>([]);
  const [linkedTimelineLoading, setLinkedTimelineLoading] = useState(false);
  const [linkedTimelineError, setLinkedTimelineError] = useState("");
  const [reports, setReports] = useState<ModelAnalysisReport[]>([]);
  const [reportsLoading, setReportsLoading] = useState(false);
  const [reportsError, setReportsError] = useState("");
  const linkedEventIDsForLoad = new Set(row?.finding.event_ids ?? []);
  const cachedLinkedEventIDs = new Set(
    row
      ? signalRows
          .filter((signal) => signal.instance.key === row.instance.key && linkedEventIDsForLoad.has(signal.event.id))
          .map((signal) => signal.event.id)
      : []
  );
  const missingLinkedEventIDs = row?.finding.event_ids.filter((eventID) => !cachedLinkedEventIDs.has(eventID)) ?? [];
  const linkedTimelineLoadKey = row
    ? [
        issueScopeKey(row.instance.scope),
        row.finding.id,
        [...row.finding.event_ids].sort().join("\u0002"),
        [...missingLinkedEventIDs].sort().join("\u0002")
      ].join("\u0001")
    : "";
  const reportsLoadKey = row ? [issueScopeKey(row.instance.scope), row.finding.id].join("\u0001") : "";

  useEffect(() => {
    if (!row) {
      setHydratedLinkedSignals([]);
      setLinkedTimelineLoading(false);
      setLinkedTimelineError("");
      return;
    }
    setHydratedLinkedSignals([]);
    setLinkedTimelineError("");
    if (!missingLinkedEventIDs.length) {
      setLinkedTimelineLoading(false);
      return;
    }

    let cancelled = false;
    setLinkedTimelineLoading(true);
    loadTimelineEventsByID(row.instance.scope, missingLinkedEventIDs)
      .then((events) => {
        if (cancelled) {
          return;
        }
        setHydratedLinkedSignals(events.map((event) => ({
          event,
          instance: row.instance,
          issue: row.finding,
          service: serviceForEvent(event)
        })));
      })
      .catch((error) => {
        if (!cancelled) {
          setLinkedTimelineError(error instanceof Error ? error.message : String(error));
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLinkedTimelineLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [linkedTimelineLoadKey]);

  useEffect(() => {
    if (!row) {
      setReports([]);
      setReportsLoading(false);
      setReportsError("");
      return;
    }
    let cancelled = false;
    setReports([]);
    setReportsLoading(true);
    setReportsError("");
    loadModelAnalysisReportsForFinding(row.instance.scope, row.finding)
      .then((items) => {
        if (!cancelled) setReports(items);
      })
      .catch((error) => {
        if (!cancelled) setReportsError(error instanceof Error ? error.message : String(error));
      })
      .finally(() => {
        if (!cancelled) setReportsLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [reportsLoadKey]);

  if (!row) {
    return (
      <>
        <div><BackToIssues onBack={onBack} /></div>
        <Card title="Issue detail">
          {rowLoading
            ? <LoadingBlock title="Loading issue" />
            : rowLookupError
              ? <ErrorState message={rowLookupError} title="Issue not found" />
              : <EmptyState title="Issue not found" />}
        </Card>
      </>
    );
  }

  const { finding, instance, service } = row;
  const ignorePath = fileIgnorePathCandidate(finding.metadata);
  const linkedEventIDs = new Set(finding.event_ids);
  const linkedSignals = mergeLinkedSignals(
    signalRows.filter((signal) => signal.instance.key === instance.key && linkedEventIDs.has(signal.event.id)),
    hydratedLinkedSignals,
    finding.event_ids
  );
  const relatedIssues = issueRows
    .filter((candidate) => candidate.finding.id !== finding.id)
    .filter((candidate) =>
      candidate.instance.key === instance.key ||
      candidate.finding.rule_id === finding.rule_id ||
      (candidate.instance.companySlug === instance.companySlug && candidate.instance.projectSlug === instance.projectSlug && candidate.service === service)
    )
    .slice(0, 8);
  const selectedRow = row;
  async function generateAnalysis() {
    const report = await onGenerateAnalysis(selectedRow);
    if (!report) return;
    setReports((current) => [report, ...current.filter((item) => item.id !== report.id)]);
  }

  const tabs: Array<{ key: IssueDetailTab; label: string }> = [
    { key: "overview", label: "Overview" },
    { key: "evidence", label: `Evidence (${finding.event_ids.length})` },
    { key: "timeline", label: `Timeline (${linkedSignals.length})` },
    { key: "comments", label: "Comments" },
    { key: "related", label: `Related issues (${relatedIssues.length})` },
    { key: "report", label: "Report" },
    { key: "analysis", label: "LLM analysis" }
  ];
  const tone = finding.severity === "critical" || finding.severity === "high" ? "bad" : finding.severity === "medium" ? "warn" : undefined;

  return (
    <>
      <div><BackToIssues onBack={onBack} /></div>
      <section className="card stack" style={{ gap: 14 }}>
        <div className="hd" style={{ alignItems: "flex-start", flexWrap: "nowrap" }}>
          <IconBadge icon={finding.severity === "critical" ? "flame" : "warning"} {...(tone ? { tone } : {})} />
          <div className="grow stack" style={{ gap: 6 }}>
            <div className="hd" style={{ gap: 6 }}>
              <SeverityPill value={finding.severity} />
              <StatusPill value={issueStatusLabel(finding.status, finding.status_reason)} />
            </div>
            <h1 className="h1">{finding.title}</h1>
            <div className="mu">{finding.summary || finding.description || rule?.title || "No summary was returned."}</div>
          </div>
        </div>
        <div className="hd" style={{ gap: 8 }}>
          <Button variant="primary" disabled={actionLoading} onClick={() => onStatus(row, "acknowledged")}>
            {actionLoading ? <Spinner /> : <UiIcon name="check" />}
            Acknowledge
          </Button>
          <Button disabled={actionLoading} onClick={() => onStatus(row, "resolved")}><UiIcon name="wrench" />Fixed</Button>
          <Button disabled={actionLoading} onClick={() => onStatus(row, "false_positive")}><UiIcon name="close" />False positive</Button>
          {ignorePath && <Button disabled={actionLoading} onClick={() => onIgnoreFilePath(row)}><UiIcon name="eye-off" />Ignore directory</Button>}
          {service === "Browser" && <Button disabled={actionLoading} onClick={() => onAllowScript(row)}><UiIcon name="shield" />Allow script</Button>}
          <Button variant="ghost" onClick={() => setActiveTab("report")}><UiIcon name="document" />Report</Button>
        </div>
      </section>

      <BasicDetails row={row} rule={rule} />

      <Tabs
        label="Issue detail"
        items={tabs.map((tab) => ({ key: tab.key, label: tab.label, current: activeTab === tab.key, onSelect: () => setActiveTab(tab.key) }))}
      />

      {activeTab === "overview" && <OverviewTab row={row} rule={rule} />}
      {activeTab === "evidence" && <EvidenceTab linkedSignals={linkedSignals} loading={linkedTimelineLoading} onSignal={() => setActiveTab("timeline")} row={row} rule={rule} />}
      {activeTab === "timeline" && <TimelineTab error={linkedTimelineError} linkedSignals={linkedSignals} loading={linkedTimelineLoading} totalLinkedSignals={finding.event_ids.length} />}
      {activeTab === "comments" && <CommentsTab row={row} />}
      {activeTab === "related" && <RelatedIssuesTab onIssue={onIssue} rows={relatedIssues} />}
      {activeTab === "report" && <ReportTab actionLoading={actionLoading} error={reportsError} loading={reportsLoading} modelValue={selectedModel} onGenerate={() => void generateAnalysis()} reports={reports} row={row} rule={rule} />}
      {activeTab === "analysis" && <AnalysisTab actionLoading={actionLoading} error={reportsError} loading={reportsLoading} modelValue={selectedModel} onGenerate={() => void generateAnalysis()} reports={reports} />}
    </>
  );
}

/** Back to the queue: a real link to the Issues page; a plain click stays in the app. */
function BackToIssues({ onBack }: { onBack: () => void }) {
  return (
    <ButtonLink
      variant="ghost"
      href={`${basePath}/issues`}
      onClick={(event) => {
        if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        onBack();
      }}
    >
      <UiIcon name="chevron-left" />
      Issues
    </ButtonLink>
  );
}

function BasicDetails({ row, rule }: { row: IssueRow; rule?: RuleDefinition }) {
  const { finding, instance, service } = row;
  const account = firstMetadataString(finding.metadata, ["email", "account_display", "login", "email_masked", "login_masked"]);
  const risk = riskSummary(finding.metadata);
  return (
    <section className="card facts" aria-label="Facts">
      <MiniBlock label="Company" value={instance.companyName} />
      <MiniBlock label="Site" value={instance.projectName} />
      <MiniBlock label="Node" value={nodeLabel(instance)} />
      <MiniBlock label="Service" value={service} />
      <MiniBlock label="Rule" value={rule?.title ?? finding.rule_id} />
      <MiniBlock label="Confidence" value={finding.confidence} />
      <MiniBlock label="First seen" value={formatDate(finding.first_event_at)} />
      <MiniBlock label="Last seen" value={formatDate(finding.last_event_at)} />
      {account && <MiniBlock label="Account" value={account} />}
      {risk && <MiniBlock label="Risk" value={risk} />}
    </section>
  );
}

/** A label and its value on one line of a card (kit .kvr). */
function Fact({ label, value, first }: { label: string; value: ReactNode; first?: boolean }) {
  return (
    <div className="kvr" style={first ? { borderTop: 0 } : undefined}>
      <span className="mu grow">{label}</span>
      <span className="v">{value}</span>
    </div>
  );
}

function OverviewTab({ row, rule }: { row: IssueRow; rule?: RuleDefinition }) {
  const { finding } = row;
  return (
    <div className="split">
      <OperatorActionPanel row={row} rule={rule} />
      <div className="stack">
        <Panel title="Rule context">
          <div>
            <Fact first label="Rule ID" value={<span className="mono">{finding.rule_id}</span>} />
            <Fact label="Rule version" value={finding.rule_version} />
            <Fact label="Category" value={rule?.category ?? "unknown"} />
            <Fact label="Evidence types" value={rule?.evidence_types?.join(", ") || "—"} />
          </div>
        </Panel>
        <Panel title="Status">
          <div>
            <Fact first label="Status" value={issueStatusLabel(finding.status, finding.status_reason)} />
            <Fact label="Reason" value={finding.status_reason || "—"} />
            <Fact label="Actor" value={finding.status_actor || "—"} />
            <Fact label="Updated" value={finding.status_updated_at ? formatDate(finding.status_updated_at) : "—"} />
          </div>
        </Panel>
      </div>
    </div>
  );
}

function OperatorActionPanel({ row, rule }: { row: IssueRow; rule?: RuleDefinition }) {
  const guidance = operatorActionGuidance(row.finding);
  const steps = guidance.actions.length ? guidance.actions : [recommendedAction(row, rule)];
  return (
    <Panel title="Recommended action">
      {guidance.actions.length > 0 && <div className="mu">{recommendedAction(row, rule)}</div>}
      <div>
        {steps.map((step, index) => (
          <div className={`row${index === 0 ? " f" : ""}`} key={step} style={{ alignItems: "flex-start" }}>
            <span className="stn">{index + 1}</span>
            <span className="grow" style={{ paddingTop: 5 }}>{step}</span>
          </div>
        ))}
      </div>
      {(guidance.safeToAcknowledgeWhen || guidance.escalateWhen) && (
        <div>
          {guidance.safeToAcknowledgeWhen && <Fact label="Acknowledge when" value={guidance.safeToAcknowledgeWhen} />}
          {guidance.escalateWhen && <Fact label="Escalate when" value={guidance.escalateWhen} />}
        </div>
      )}
    </Panel>
  );
}

function EvidenceTab({
  linkedSignals,
  loading,
  onSignal,
  row,
  rule
}: {
  linkedSignals: SignalRow[];
  loading: boolean;
  onSignal: (eventID: string) => void;
  row: IssueRow;
  rule?: RuleDefinition;
}) {
  const { finding } = row;
  const account = firstMetadataString(finding.metadata, ["email", "account_display", "login", "email_masked", "login_masked"]);
  const changedFiles = metadataStringList(finding.metadata, "files");
  const omittedFiles = metadataNumber(finding.metadata, "omitted_file_count");
  const fileGroup = metadataString(finding.metadata, "file_group_root");
  const visibleEventIDs = finding.event_ids.slice(0, 50);
  const omittedEventIDs = Math.max(0, finding.event_ids.length - visibleEventIDs.length);
  const linkedSignalByID = new Map(linkedSignals.map((signal) => [signal.event.id, signal]));
  const handleSignal = (eventID: string) => {
    onSignal(eventID);
    window.setTimeout(() => {
      document.getElementById(signalAnchorID(eventID))?.scrollIntoView({ behavior: "smooth", block: "center" });
    }, 0);
  };
  return (
    <div className="split">
      <div className="stack">
        <Panel title="Evidence summary">
          <div>
            <Fact first label="Linked signals" value={finding.event_ids.length} />
            <Fact label="Rule evidence" value={rule?.evidence_types?.join(", ") || "—"} />
            {account && <Fact label="Account" value={account} />}
            {fileGroup && <Fact label="File group" value={<span className="mono">{fileGroup}</span>} />}
          </div>
        </Panel>
        {changedFiles.length > 0 && (
          <Panel title="Changed files">
            <ul className="plain-list mono tall">
              {changedFiles.map((file) => <li key={file}>{file}</li>)}
            </ul>
            {omittedFiles > 0 && <p className="note">+ {omittedFiles} more file(s) in this group</p>}
          </Panel>
        )}
      </div>
      <Panel title={`Signal IDs (${finding.event_ids.length})`}>
        <div>
          {visibleEventIDs.map((eventID) => {
            const signal = linkedSignalByID.get(eventID);
            return signal ? (
              <button className="dr" key={eventID} type="button" onClick={() => handleSignal(eventID)}>
                <IconBadge icon="pulse" />
                <div className="grow" style={{ minWidth: 0 }}>
                  <div className="mono ell">{eventID}</div>
                  <div className="mu sm">{signalTypeLabel(signal.event)} · {formatRelative(signal.event.event_time)}</div>
                </div>
                <UiIcon name="chevron-right" />
              </button>
            ) : (
              <div className="dr" key={eventID}>
                <IconBadge icon="pulse" />
                <div className="grow" style={{ minWidth: 0 }}>
                  <div className="mono ell">{eventID}</div>
                  <div className="mu sm">{loading ? "Loading signal details…" : "The Hub returned no signal for this scope"}</div>
                </div>
              </div>
            );
          })}
          {omittedEventIDs > 0 && <p className="note">+ {omittedEventIDs} more linked signal(s)</p>}
          {finding.event_ids.length === 0 && <EmptyState title="No linked signal IDs" />}
        </div>
      </Panel>
    </div>
  );
}

function TimelineTab({
  error,
  linkedSignals,
  loading,
  totalLinkedSignals
}: {
  error: string;
  linkedSignals: SignalRow[];
  loading: boolean;
  totalLinkedSignals: number;
}) {
  if (!linkedSignals.length) {
    return (
      <Panel title="Linked timeline">
        {loading ? <LoadingBlock title="Loading linked timeline signals" /> : <EmptyState title={totalLinkedSignals ? "No linked timeline signals returned" : "No linked timeline signals"} />}
        {error && <InlineAlert message={error} />}
      </Panel>
    );
  }
  const timelineSignals = [...linkedSignals].sort((left, right) => new Date(left.event.event_time).getTime() - new Date(right.event.event_time).getTime());
  return (
    <Panel title="Linked timeline">
      {loading && <p className="note">Loading older linked signals…</p>}
      {error && <InlineAlert message={error} />}
      <ResponsiveTable caption="Linked timeline">
        <thead>
          <tr>
            <th>Time</th>
            <th>Type</th>
            <th>Collector</th>
            <th>Service</th>
            <th>Summary</th>
          </tr>
        </thead>
        <tbody>
          {timelineSignals.map((signal) => (
            <tr key={`${signal.instance.key}:${signal.event.id}`}>
              <td id={signalAnchorID(signal.event.id)} className="num" title={formatDate(signal.event.event_time)}>{formatRelative(signal.event.event_time)}</td>
              <td><strong>{signalTypeLabel(signal.event)}</strong></td>
              <td>{collectorLabel(signal.event)}</td>
              <td>{signal.service}</td>
              <td><TimelineSummaryCell signal={signal} /></td>
            </tr>
          ))}
        </tbody>
      </ResponsiveTable>
    </Panel>
  );
}

function TimelineSummaryCell({ signal }: { signal: SignalRow }) {
  const remote = timelineRemoteLabel(signal);
  return (
    <>
      <strong>{signal.event.message || signal.event.type}</strong>
      {remote && <div style={{ marginTop: 4 }}><StatusPill value={`IP ${remote}`} tone="neutral" /></div>}
      <small className="code-inline">{signal.event.target}</small>
    </>
  );
}

function mergeLinkedSignals(cached: SignalRow[], hydrated: SignalRow[], eventIDs: string[]) {
  const wanted = new Set(eventIDs);
  const byID = new Map<string, SignalRow>();
  for (const signal of cached) {
    if (wanted.has(signal.event.id)) {
      byID.set(signal.event.id, signal);
    }
  }
  for (const signal of hydrated) {
    if (wanted.has(signal.event.id) && !byID.has(signal.event.id)) {
      byID.set(signal.event.id, signal);
    }
  }
  return eventIDs.map((eventID) => byID.get(eventID)).filter((signal): signal is SignalRow => Boolean(signal));
}

function signalAnchorID(eventID: string) {
  return `signal-${eventID}`;
}

function timelineRemoteLabel(signal: SignalRow) {
  if (signal.event.type !== "log.access" && signal.event.type !== "log.php_error") {
    return "";
  }
  return payloadText(signal.event.payload, "remote_addr") || payloadText(signal.event.payload, "remote_addr_sha256");
}

function payloadText(payload: Record<string, unknown>, key: string) {
  const value = payload[key];
  if (typeof value !== "string") {
    return "";
  }
  return value.trim();
}

function CommentsTab({ row }: { row: IssueRow }) {
  const { finding } = row;
  const hasTriageNote = finding.status_note || finding.status_reason || finding.status_actor;
  return (
    <Panel title="Comments">
      {hasTriageNote ? (
        <div className="analysis-card">
          <div className="hd"><span className="b">{finding.status_actor || "Aegrail"}</span><span className="mu sm sp">{finding.status_updated_at ? formatDate(finding.status_updated_at) : ""}</span></div>
          <div>{finding.status_note || finding.status_reason || "Status updated."}</div>
        </div>
      ) : (
        <EmptyState title="No comments yet" />
      )}
    </Panel>
  );
}

function RelatedIssuesTab({ onIssue, rows }: { onIssue: (row: IssueRow) => void; rows: IssueRow[] }) {
  return (
    <Panel title="Related issues">
      {rows.length === 0 ? <EmptyState title="No related issues" /> : (
        <div>
          {rows.map((row) => {
            const tone = row.finding.severity === "critical" || row.finding.severity === "high" ? "bad" : row.finding.severity === "medium" ? "warn" : undefined;
            return (
              <button className="dr" key={`${row.instance.key}:${row.finding.id}`} type="button" onClick={() => onIssue(row)}>
                <IconBadge icon={row.finding.severity === "critical" ? "flame" : "warning"} {...(tone ? { tone } : {})} />
                <div className="grow" style={{ minWidth: 0 }}>
                  <div className="b ell">{row.finding.title}</div>
                  <div className="mu sm ell">{row.instance.companyName} · {row.instance.projectName} · {nodeLabel(row.instance)} · {formatRelative(row.finding.last_event_at)}</div>
                </div>
                <SeverityPill value={row.finding.severity} />
              </button>
            );
          })}
        </div>
      )}
    </Panel>
  );
}

function ReportTab({
  actionLoading,
  error,
  loading,
  modelValue,
  onGenerate,
  reports,
  row,
  rule
}: {
  actionLoading: boolean;
  error: string;
  loading: boolean;
  modelValue: string;
  onGenerate: () => void;
  reports: ModelAnalysisReport[];
  row: IssueRow;
  rule?: RuleDefinition;
}) {
  const [copyState, setCopyState] = useState("");
  const latestReport = preferredReport(reports);
  const guidance = operatorActionGuidance(row.finding);

  async function handleCopy() {
    setCopyState("");
    try {
      await copyIssueBrief(row, rule, latestReport);
      setCopyState("Copied");
    } catch (error) {
      setCopyState(error instanceof Error ? error.message : String(error));
    }
  }

  const action = (
    <>
      <Button onClick={() => void handleCopy()}><UiIcon name="copy" />Copy</Button>
      <Button onClick={() => exportIssueBrief(row, rule, latestReport)}><UiIcon name="download" />Download</Button>
      <Button disabled={actionLoading} onClick={onGenerate}>{actionLoading ? <Spinner /> : <UiIcon name="bolt" />}Generate analysis</Button>
    </>
  );

  return (
    <div className="split">
      <Panel title="Issue brief" action={action}>
        <div>
          <Fact first label="Status" value={issueStatusLabel(row.finding.status, row.finding.status_reason)} />
          <Fact label="Company" value={row.instance.companyName} />
          <Fact label="Site" value={row.instance.projectName} />
          <Fact label="Node" value={nodeLabel(row.instance)} />
          <Fact label="Primary action" value={guidance.primaryAction || recommendedAction(row, rule)} />
          {guidance.safeToAcknowledgeWhen && <Fact label="Acknowledge when" value={guidance.safeToAcknowledgeWhen} />}
          {guidance.escalateWhen && <Fact label="Escalate when" value={guidance.escalateWhen} />}
        </div>
        {copyState && <p className="note" role="status">{copyState}</p>}
      </Panel>
      <Panel title="Model section" action={<span className="mu sm">{modelPresetLabel(modelValue)}</span>}>
        {error && <InlineAlert message={error} />}
        {loading && !latestReport ? <LoadingBlock title="Loading model analysis" /> : latestReport ? (
          <ReportCard report={latestReport} />
        ) : (
          <EmptyState title="No model analysis yet" description="The brief still includes deterministic Hub guidance." />
        )}
      </Panel>
    </div>
  );
}

function ReportCard({ report, details }: { report: ModelAnalysisReport; details?: boolean }) {
  return (
    <div className="analysis-card">
      <div className="hd">
        <span className="b">{report.model_name || report.model_provider || "Model report"}</span>
        <span className="mu sm sp">{report.status} · {formatDate(report.generated_at)}</span>
      </div>
      {report.error && <InlineAlert message={report.error} />}
      {details && (
        <div>
          <Fact first label="Findings" value={report.source_finding_ids.join(", ") || "none"} />
          <Fact label="Evidence bundle" value={report.evidence_bundle_sha256 ? <span className="mono">{report.evidence_bundle_sha256.slice(0, 12)}…</span> : "missing"} />
          <Fact label="Performance" value={`${report.total_duration_millis ? `${report.total_duration_millis} ms` : "n/a"} · ${report.prompt_eval_count || 0}+${report.eval_count || 0} tokens`} />
        </div>
      )}
      {report.analysis ? <AnalysisOutput analysis={report.analysis} /> : <div className="mu">No analysis body was returned.</div>}
    </div>
  );
}

function AnalysisTab({ actionLoading, error, loading, modelValue, onGenerate, reports }: { actionLoading: boolean; error: string; loading: boolean; modelValue: string; onGenerate: () => void; reports: ModelAnalysisReport[] }) {
  const action = (
    <>
      <span className="mu sm">{modelPresetLabel(modelValue)}</span>
      <Button variant="primary" disabled={actionLoading} onClick={onGenerate}>{actionLoading ? <Spinner /> : <UiIcon name="bolt" />}Generate analysis</Button>
    </>
  );
  return (
    <Panel title="LLM analysis" action={action}>
      <div className="mu sm">Advisory only: written by the Hub's local model from this issue's evidence.</div>
      {error && <InlineAlert message={error} />}
      {loading && !reports.length ? <LoadingBlock title="Loading analysis history" /> : !reports.length ? (
        <EmptyState title="No analysis yet" />
      ) : (
        reports.map((report) => <ReportCard details key={report.id} report={report} />)
      )}
    </Panel>
  );
}

function preferredReport(reports: ModelAnalysisReport[]) {
  return reports.find((report) => report.status === "completed" && report.analysis) ?? reports[0];
}

function issueScopeKey(scope: ApiScope) {
  return [scope.baseUrl, scope.org, scope.project, scope.environment, scope.app].join("\u0000");
}

function AnalysisOutput({ analysis }: { analysis: string }) {
  if (isModelAnalysisHTML(analysis)) {
    return <div className="analysis-output" dangerouslySetInnerHTML={{ __html: sanitizeModelAnalysisHTML(analysis) }} />;
  }
  return (
    <div className="analysis-output">
      {parseModelAnalysisSections(analysis).map((section) => (
        <section className="analysis-section" key={section.title}>
          <h5>{section.title}</h5>
          <div className="analysis-body">
            {renderAnalysisSectionLines(section.title, section.lines)}
          </div>
        </section>
      ))}
    </div>
  );
}

function renderAnalysisLine(value: string) {
  return splitCodeTokens(value).map((part, index) => {
    if (/^`[^`]+`$/.test(part)) {
      return <code key={`token-${index}`}>{part.slice(1, -1)}</code>;
    }
    return part;
  });
}

function renderAnalysisSectionLines(sectionTitle: string, lines: AnalysisLine[]) {
  const nodes: ReactNode[] = [];
  let listBuffer: ReactNode[] = [];
  let kvBuffer: Array<{ key: string; value: string }> = [];

  const flushList = (keyPrefix: string) => {
    if (!listBuffer.length) {
      return;
    }
    nodes.push(
      <ul className="analysis-list" key={`${keyPrefix}-list`}>
        {listBuffer}
      </ul>
    );
    listBuffer = [];
  };

  const flushKV = (keyPrefix: string) => {
    if (!kvBuffer.length) {
      return;
    }
    nodes.push(
      <dl className="analysis-kv" key={`${keyPrefix}-kv`}>
        {kvBuffer.map((entry, entryIndex) => [
          <dt key={`${keyPrefix}-dt-${entryIndex}`}>{entry.key}</dt>,
          <dd key={`${keyPrefix}-dd-${entryIndex}`}>{renderAnalysisLine(entry.value)}</dd>
        ])}
      </dl>
    );
    kvBuffer = [];
  };

  lines.forEach((line, index) => {
    if (line.kind === "list") {
      flushKV(`section-${sectionTitle}-${index}`);
      listBuffer.push(<li key={`${sectionTitle}-li-${index}`}>{renderAnalysisLine(line.content)}</li>);
      return;
    }
    if (line.kind === "kv") {
      flushList(`section-${sectionTitle}-${index}`);
      kvBuffer.push({ key: line.key, value: line.value });
      return;
    }

    if (!line.content.trim()) {
      return;
    }

    flushList(`section-${sectionTitle}-${index}`);
    flushKV(`section-${sectionTitle}-${index}`);
    nodes.push(<p key={`${sectionTitle}-text-${index}`}>{renderAnalysisLine(line.content)}</p>);
  });
  flushList(`section-${sectionTitle}-tail`);
  flushKV(`section-${sectionTitle}-tail`);

  if (!nodes.length) {
    nodes.push(<p key={`${sectionTitle}-empty`}>No details available.</p>);
  }
  return <>{nodes}</>;
}

function riskSummary(metadata: Record<string, unknown>) {
  const risk = metadata.risk;
  if (!risk || typeof risk !== "object" || Array.isArray(risk)) {
    return "";
  }
  const riskMap = risk as Record<string, unknown>;
  const score = riskMap.score;
  const band = riskMap.band;
  if (typeof score !== "number" || typeof band !== "string") {
    return "";
  }
  return `${score} / ${band}`;
}
