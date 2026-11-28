import { Chip } from "@rcooler/react-ui";
import { collectorLabel, nodeLabel, signalTypeLabel } from "../model/viewModels";
import type { SignalRow } from "../types";
import { formatDate, formatRelative } from "../utils/time";
import { EmptyState, Panel, ResponsiveTable, SeverityPill, StatusPill } from "../components/common";

export function SignalsPage({ rows }: { rows: SignalRow[] }) {
  const serviceCounts = summarizeServices(rows);
  return (
    <Panel title="Signals" action={<SignalSummary counts={serviceCounts} total={rows.length} />}>
      <ResponsiveTable caption="Signals">
        <thead>
          <tr>
            <th>Time</th>
            <th>Site</th>
            <th>Signal</th>
            <th>Source</th>
            <th>Severity</th>
            <th>Target</th>
            <th>Linked issue</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={`${row.instance.key}:${row.event.id}`}>
              <td className="num" title={formatDate(row.event.event_time)}>
                <strong>{formatRelative(row.event.event_time)}</strong>
                <small>{formatRelative(row.event.received_time)} received</small>
              </td>
              <td style={{ minWidth: 160 }}><SiteIdentity row={row} /></td>
              <td style={{ minWidth: 220 }}>
                <StatusPill value={signalTypeLabel(row.event)} tone="neutral" />
                <div className="b" style={{ marginTop: 4 }}>{row.event.message || signalTypeLabel(row.event)}</div>
                <small className="code-inline">{row.event.type}</small>
              </td>
              <td>
                <div className="hd" style={{ gap: 4 }}>
                  <Chip>{row.service}</Chip>
                  <Chip>{collectorLabel(row.event)}</Chip>
                </div>
                <small>{nodeLabel(row.instance)}</small>
              </td>
              <td><SeverityPill value={row.event.severity} /></td>
              <td style={{ minWidth: 180 }}>
                <span className="code-inline">{signalTarget(row)}</span>
                <small>{signalContext(row)}</small>
              </td>
              <td style={{ minWidth: 180 }}>
                {row.issue ? (
                  <>
                    <SeverityPill value={row.issue.severity} />
                    <small>{row.issue.title}</small>
                  </>
                ) : (
                  <span className="mu">No issue</span>
                )}
              </td>
            </tr>
          ))}
          {rows.length === 0 && <tr><td colSpan={7}><EmptyState title="No signals match the current filters" /></td></tr>}
        </tbody>
      </ResponsiveTable>
    </Panel>
  );
}

function SignalSummary({ counts, total }: { counts: Array<[string, number]>; total: number }) {
  return (
    <div className="hd" style={{ gap: 6 }} aria-label="Signal counts">
      <Chip tone="accent">{total} total</Chip>
      {counts.slice(0, 4).map(([service, count]) => (
        <Chip key={service}>{service}: {count}</Chip>
      ))}
    </div>
  );
}

function SiteIdentity({ row }: { row: SignalRow }) {
  const iconURL = row.instance.iconUrls[0] ?? "";
  const initials = siteInitials(row.instance.projectName);
  return (
    <div className="hd" style={{ gap: 10, flexWrap: "nowrap" }}>
      <span className="site-ic" aria-hidden="true">
        <span>{initials}</span>
        {iconURL && <img src={iconURL} alt="" loading="lazy" onError={(event) => event.currentTarget.remove()} />}
      </span>
      <span style={{ minWidth: 0 }}>
        <span className="b">{row.instance.projectName}</span>
        <small>{row.instance.companyName}</small>
      </span>
    </div>
  );
}

function summarizeServices(rows: SignalRow[]) {
  const counts = new Map<string, number>();
  for (const row of rows) {
    counts.set(row.service, (counts.get(row.service) ?? 0) + 1);
  }
  return Array.from(counts.entries()).sort((left, right) => right[1] - left[1] || left[0].localeCompare(right[0]));
}

function signalTarget(row: SignalRow) {
  return firstText(
    payloadText(row.event.payload, "url_redacted"),
    payloadText(row.event.payload, "domain"),
    payloadText(row.event.payload, "relative_path"),
    payloadText(row.event.payload, "table"),
    row.event.target,
    row.event.host,
    row.event.hostname
  ) || "—";
}

function signalContext(row: SignalRow) {
  return firstText(
    payloadText(row.event.payload, "page_host"),
    payloadText(row.event.payload, "page_url"),
    payloadText(row.event.payload, "final_url"),
    payloadText(row.event.payload, "database"),
    payloadText(row.event.payload, "hash"),
    row.event.agent
  );
}

function payloadText(payload: Record<string, unknown>, key: string) {
  const value = payload[key];
  if (typeof value !== "string") return "";
  return value.trim();
}

function firstText(...values: Array<string | undefined>) {
  return values.find((value) => value && value.trim())?.trim() ?? "";
}

function siteInitials(value: string) {
  const parts = value.split(/[\s._-]+/).filter(Boolean);
  if (parts.length === 0) return "?";
  return parts.slice(0, 2).map((part) => part[0]?.toUpperCase()).join("");
}
