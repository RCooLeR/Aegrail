import { Select } from "@rcooler/react-ui";
import { useMemo, useState } from "react";
import type { InstanceModel } from "../../estate";
import type { TrafficBotsScopeData, TrafficTimeframe, TrafficUserAgentDetailState } from "../types";
import { aggregateBots, type AggregatedTrafficUserAgent } from "../model/traffic";
import { TrafficUserAgentDetailPanel } from "../components/TrafficDetailPanel";
import { TrafficTimeframeSelect } from "../components/TrafficTimeframeSelect";
import { EmptyState, InlineAlert, LoadingBlock, MetricCard, Panel, ResponsiveTable, StatusPill } from "../components/common";
import { formatRelative } from "../utils/time";
import { trafficTimeframeLabel } from "../utils/trafficTimeframes";

type BotFilter = "all" | "ai" | "rag" | "search" | "seo" | "social" | "monitors" | "tools" | "suspicious" | "other";
type Selection = { instance: InstanceModel; row: AggregatedTrafficUserAgent };

export function BotsPage({
  data,
  detail,
  detailError,
  detailLoading,
  error,
  loading,
  onClose,
  onTimeframe,
  onUserAgent,
  query,
  timeframe
}: {
  data: TrafficBotsScopeData[];
  detail: TrafficUserAgentDetailState | null;
  detailError: string;
  detailLoading: boolean;
  error: string;
  loading: boolean;
  onClose: () => void;
  onTimeframe: (timeframe: TrafficTimeframe) => void;
  onUserAgent: (instance: InstanceModel, hash: string) => Promise<void>;
  query: string;
  timeframe: TrafficTimeframe;
}) {
  const summary = useMemo(() => aggregateBots(data), [data]);
  const [filter, setFilter] = useState<BotFilter>("all");
  const [selection, setSelection] = useState<Selection | null>(null);
  const search = query.trim().toLowerCase();
  const rows = summary.bots.filter((row) => {
    if (search && ![row.user_agent, row.family, row.known_actor, row.actor_type]
      .some((value) => value?.toLowerCase().includes(search))) return false;
    return filter === "all" || botCategory(row) === filter;
  });
  const knownActors = summary.bots.filter((bot) => bot.known_actor).length;
  const highRisk = summary.bots.filter((bot) => bot.risk_score >= 70).length;

  function select(row: AggregatedTrafficUserAgent, instance = row.origins[0]?.instance) {
    if (!instance) return;
    setSelection({ instance, row });
    void onUserAgent(instance, row.hash);
  }

  function close() {
    setSelection(null);
    onClose();
  }

  const approx = summary.row_counts_approximate ? " (approx.)" : "";
  return (
    <>
      <div className="hd"><TrafficTimeframeSelect loading={loading} onChange={onTimeframe} value={timeframe} /></div>
      {error && <InlineAlert message={error} />}
      {loading && data.length === 0 && <LoadingBlock title={`Loading bots and crawlers from the ${trafficTimeframeLabel(timeframe).toLowerCase()}`} />}
      <section className="g4" aria-label="Bot and crawler summary">
        <MetricCard
          label="Automation requests"
          value={formatCount(summary.bot_requests)}
          note={`${formatCount(summary.total_clients)} ${summary.scope_count > 1 ? "client-scope entries" : "automation clients"}`}
        />
        <MetricCard label="Known represented" value={formatCount(knownActors)} note="identified crawlers and tools" tone={knownActors ? "ok" : undefined} />
        <MetricCard label="High-risk represented" value={formatCount(highRisk)} note="risk score 70 or more" tone={highRisk ? "danger" : undefined} />
        <MetricCard
          label="Error requests"
          value={formatCount(summary.error_requests)}
          note={`${formatCount(summary.verified_requests)} cached verified · ${formatCount(summary.scope_count)} app scopes`}
          tone={summary.error_requests ? "warning" : undefined}
        />
      </section>
      <p className="note">
        {summary.totals_complete
          ? "Request, verification and error metrics use server aggregate totals for all matching automation. "
          : "Some scopes do not provide aggregate totals, so their metrics fall back to represented rows. "}
        The table merges {formatCount(summary.returned)} server-returned rows into {formatCount(summary.bots.length)} represented signatures{summary.truncated ? " and is truncated" : summary.page_metadata_complete ? "" : "; truncation is unknown for compatibility responses"}.
        {summary.scope_count > 1 && " Client-scope entries sum per-app distinct clients, so the same signature may be counted once per app."}
        {summary.row_counts_approximate && " Merged table row counts are approximate because an app may omit a signature from its top list."}
        {" "}Cached verification confirms provider identity only; it never makes a bot or IP trusted.
      </p>

      <Panel
        title="Bot and crawler activity"
        action={(
          <div className="inline-field">
            <span className="mu sm">{rows.length} of {summary.bots.length} represented</span>
            <Select aria-label="Filter bot signatures" onChange={(event) => setFilter(event.target.value as BotFilter)} value={filter}>
              <option value="all">All automation</option>
              <option value="ai">AI crawlers</option>
              <option value="rag">RAG agents</option>
              <option value="search">Search engines</option>
              <option value="seo">SEO crawlers</option>
              <option value="social">Social previews</option>
              <option value="monitors">Monitors</option>
              <option value="tools">Tools / scripts</option>
              <option value="suspicious">Suspicious</option>
              <option value="other">Other automation</option>
            </Select>
          </div>
        )}
      >
        <ResponsiveTable caption="Bots and crawlers">
          <thead>
            <tr>
              <th>Bot / crawler</th>
              <th>Classification</th>
              <th className="ar">Requests{approx}</th>
              <th className="ar">Cached verified{approx}</th>
              <th className="ar">IPs{approx}</th>
              <th className="ar">Errors{approx}</th>
              <th>Risk</th>
              <th className="ar">Last seen</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr className={selection?.row.hash === row.hash ? "sel" : ""} key={row.hash}>
                <td style={{ minWidth: 240 }}>
                  <button className="link-cell" onClick={() => select(row)} type="button">
                    {row.known_actor || row.family || "Unidentified bot"}
                    <small className="code-inline">{row.user_agent || "Empty user-agent header"}</small>
                  </button>
                  <small>{row.origins.length} app scope{row.origins.length === 1 ? "" : "s"}</small>
                </td>
                <td>
                  <StatusPill value={categoryLabel(botCategory(row))} tone={row.risk_score >= 70 ? "critical" : row.known_actor ? "healthy" : "warning"} />
                  <small>{humanize(row.actor_type || "automation")}</small>
                </td>
                <td className="ar">{rankedValue(formatCount(row.requests), summary.row_counts_approximate)}</td>
                <td className="ar">
                  {rankedValue(formatCount(row.verified_requests ?? 0), summary.row_counts_approximate)}
                  <small>{percentage(row.verified_requests ?? 0, row.requests)}</small>
                </td>
                <td className="ar">{rankedValue(formatCount(row.unique_ips), row.unique_ips_approximate || summary.row_counts_approximate)}</td>
                <td className="ar">{rankedValue(formatCount(row.error_requests), summary.row_counts_approximate)}<small>{percentage(row.error_requests, row.requests)}</small></td>
                <td><StatusPill value={String(row.risk_score)} tone={riskTone(row.risk_score)} /></td>
                <td className="ar mu">{formatRelative(row.last_seen)}</td>
              </tr>
            ))}
            {rows.length === 0 && (
              <tr><td colSpan={8}><EmptyState title={summary.bots.length ? "No bots match the current filters" : "No bots or crawlers detected"} /></td></tr>
            )}
          </tbody>
        </ResponsiveTable>
      </Panel>

      {data.length > 0 && (
        <p className="note">
          {trafficTimeframeLabel(timeframe)} · {summary.scope_count} deduplicated app scope{summary.scope_count === 1 ? "" : "s"} · Values marked ~ are represented approximations.
        </p>
      )}
      {selection && (
        <TrafficUserAgentDetailPanel
          detailState={detail}
          error={detailError}
          hash={selection.row.hash}
          instance={selection.instance}
          loading={detailLoading}
          onClose={close}
          onOrigin={(instance) => select(selection.row, instance)}
          origins={selection.row.origins}
        />
      )}
    </>
  );
}

function formatCount(value: number) {
  return new Intl.NumberFormat().format(value);
}

function percentage(value: number, total: number) {
  return total > 0 ? `${(value / total * 100).toFixed(1)}%` : "0%";
}

function rankedValue(value: string, approximate: boolean) {
  return approximate ? `~ ${value}` : value;
}

function humanize(value: string) {
  return value.replace(/[_-]+/g, " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function riskTone(score: number) {
  if (score >= 70) return "critical";
  if (score >= 40) return "warning";
  return "neutral";
}

function botCategory(row: AggregatedTrafficUserAgent): Exclude<BotFilter, "all"> {
  const actorType = row.actor_type.toLowerCase();
  const identity = [row.known_actor, row.family, row.user_agent].filter(Boolean).join(" ").toLowerCase();
  if (actorType === "rag") return "rag";
  if (/openai|gptbot|anthropic|claude|perplexity|cohere|amazon quick|diffbot|you\.com|youbot|omgili/.test(identity)) return "ai";
  if (actorType === "monitor") return "monitors";
  if (row.is_tool || actorType === "tool") return "tools";
  if (actorType === "malicious" || row.risk_score >= 70) return "suspicious";
  if (/ahrefs|semrush|\bmoz\b|majestic|mj12|screaming frog|sitebulb|blex|dataforseo|addsearch/.test(identity)) return "seo";
  if (/\bmeta\b|facebook|facebot|bytedance|bytespider|linkedin|twitter|pinterest/.test(identity)) return "social";
  if (/google|bing|duckduckgo|yahoo|yandex|baidu|applebot|\bask\b|teoma|aolbot/.test(identity)) return "search";
  return "other";
}

function categoryLabel(category: Exclude<BotFilter, "all">) {
  switch (category) {
    case "ai": return "AI crawler";
    case "rag": return "RAG agent";
    case "search": return "Search engine";
    case "seo": return "SEO crawler";
    case "social": return "Social preview";
    case "monitors": return "Monitor";
    case "tools": return "Tool / script";
    case "suspicious": return "Suspicious";
    default: return "Other automation";
  }
}
