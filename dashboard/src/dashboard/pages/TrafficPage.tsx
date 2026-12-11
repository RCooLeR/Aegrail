import { Chip, Progress } from "@rcooler/react-ui";
import { useMemo, useState } from "react";
import { Area, AreaChart, CartesianGrid, Tooltip, XAxis, YAxis } from "recharts";
import type { InstanceModel } from "../../estate";
import type { TrafficIPDetailState, TrafficScopeData, TrafficTimeframe, TrafficUserAgentDetailState } from "../types";
import {
  aggregateTraffic,
  trafficScopeLabel,
  type AggregatedTrafficIP,
  type AggregatedTrafficUserAgent
} from "../model/traffic";
import { dashboardLocale, formatBytes, formatCount } from "../utils/formatting";
import { formatRelative } from "../utils/time";
import { LiveTrafficPanel } from "../components/LiveTrafficPanel";
import { TrafficIPDetailPanel, TrafficUserAgentDetailPanel } from "../components/TrafficDetailPanel";
import { TrafficTimeframeSelect } from "../components/TrafficTimeframeSelect";
import { EmptyState, InlineAlert, LoadingBlock, MetricCard, Panel, ResponsiveTable, StatusPill } from "../components/common";
import { UiIcon } from "../components/UiIcon";
import { trafficTimeframeLabel } from "../utils/trafficTimeframes";

type SelectedIP = { instance: InstanceModel; row: AggregatedTrafficIP };
type SelectedUserAgent = { instance: InstanceModel; row: AggregatedTrafficUserAgent };

export function TrafficPage({
  active,
  canManagePolicy,
  data,
  error,
  ipDetail,
  ipDetailError,
  ipDetailLoading,
  isNodeFiltered,
  loading,
  onCloseIP,
  onCloseUserAgent,
  onIP,
  onPolicy,
  onTimeframe,
  onUserAgent,
  policyLoading,
  query,
  targets,
  timeframe,
  userAgentDetail,
  userAgentDetailError,
  userAgentDetailLoading
}: {
  active: boolean;
  canManagePolicy: boolean;
  data: TrafficScopeData[];
  error: string;
  ipDetail: TrafficIPDetailState | null;
  ipDetailError: string;
  ipDetailLoading: boolean;
  isNodeFiltered: boolean;
  loading: boolean;
  onCloseIP: () => void;
  onCloseUserAgent: () => void;
  onIP: (instance: InstanceModel, ip: string) => Promise<void>;
  onPolicy: (instance: InstanceModel, ip: string, policy: "neutral" | "trusted" | "blocked", reason: string) => Promise<unknown>;
  onTimeframe: (timeframe: TrafficTimeframe) => void;
  onUserAgent: (instance: InstanceModel, hash: string) => Promise<void>;
  policyLoading: boolean;
  query: string;
  targets: InstanceModel[];
  timeframe: TrafficTimeframe;
  userAgentDetail: TrafficUserAgentDetailState | null;
  userAgentDetailError: string;
  userAgentDetailLoading: boolean;
}) {
  const traffic = useMemo(() => aggregateTraffic(data), [data]);
  const [selectedIP, setSelectedIP] = useState<SelectedIP | null>(null);
  const [selectedUserAgent, setSelectedUserAgent] = useState<SelectedUserAgent | null>(null);
  const search = query.trim().toLowerCase();
  const ips = traffic.top_ips.filter((row) => !search || [row.ip, row.recognized_provider, row.manual_policy]
    .some((value) => value?.toLowerCase().includes(search)));
  const paths = traffic.top_paths.filter((row) => !search || row.path.toLowerCase().includes(search));
  const userAgents = traffic.top_user_agents.filter((row) => !search || [row.user_agent, row.family, row.known_actor, row.actor_type]
    .some((value) => value?.toLowerCase().includes(search)));

  function selectIP(row: AggregatedTrafficIP, instance = row.origins[0]?.instance) {
    if (!instance) return;
    onCloseUserAgent();
    setSelectedUserAgent(null);
    setSelectedIP({ instance, row });
    void onIP(instance, row.ip);
  }

  function selectLiveIP(instance: InstanceModel, ip: string) {
    const existing = traffic.top_ips.find((item) => item.ip === ip);
    if (existing) {
      selectIP(existing, instance);
      return;
    }
    const syntheticRow: AggregatedTrafficIP = {
      blocked: false,
      error_requests: 0,
      first_seen: "",
      ip,
      last_seen: "",
      manual_policy: "neutral",
      origins: [{ instance, requests: 1 }],
      provider_verified: false,
      requests: 1,
      total_bytes: 0,
      trusted: false
    };
    selectIP(syntheticRow, instance);
  }

  function selectUserAgent(row: AggregatedTrafficUserAgent, instance = row.origins[0]?.instance) {
    if (!instance) return;
    onCloseIP();
    setSelectedIP(null);
    setSelectedUserAgent({ instance, row });
    void onUserAgent(instance, row.hash);
  }

  function closeIP() {
    setSelectedIP(null);
    onCloseIP();
  }

  function closeUserAgent() {
    setSelectedUserAgent(null);
    onCloseUserAgent();
  }

  const approx = traffic.ranking_counts_approximate ? " (approx.)" : "";
  return (
    <>
      <div className="hd"><TrafficTimeframeSelect loading={loading} onChange={onTimeframe} value={timeframe} /></div>
      {error && <InlineAlert message={error} />}
      {loading && data.length === 0 && <LoadingBlock title={`Loading traffic from the ${trafficTimeframeLabel(timeframe).toLowerCase()}`} />}
      <LiveTrafficPanel
        active={active}
        canManagePolicy={canManagePolicy}
        isNodeFiltered={isNodeFiltered}
        onInspectIP={selectLiveIP}
        onPolicy={onPolicy}
        policyLoading={policyLoading}
        query={query}
        targets={targets}
        timeframe={timeframe}
      />
      <section className="g4" aria-label="Traffic summary">
        <MetricCard
          label="Requests"
          value={formatCount(traffic.total_requests)}
          note={`${formatCount(traffic.unique_ips_approximate ? traffic.represented_ips : traffic.reported_unique_ips)} ${traffic.unique_ips_approximate ? "IPs represented" : "unique IPs"}`}
        />
        <MetricCard label="Bot requests" value={formatCount(traffic.bot_requests)} note={`${percentage(traffic.bot_requests, traffic.total_requests)} of requests`} tone={traffic.bot_requests ? "warning" : undefined} />
        <MetricCard label="Error requests" value={formatCount(traffic.error_requests)} note={`${percentage(traffic.error_requests, traffic.total_requests)} · 4xx and 5xx`} tone={traffic.error_requests ? "danger" : "ok"} />
        <MetricCard label="Transferred" value={formatBytes(traffic.total_bytes)} note={`across ${formatCount(traffic.scope_count)} app scope${traffic.scope_count === 1 ? "" : "s"}`} />
      </section>
      {traffic.unique_ips_approximate && (
        <p className="note">
          IPs represented is the union of the scoped top-IP lists, not a sum of per-app unique counts. The complete estate-wide unique-IP total may be higher.
        </p>
      )}
      {data.length > 0 && (
        <p className="note">
          Top IP, path and user-agent tables are represented rankings built from each app&apos;s truncated top list.
          {traffic.ranking_counts_approximate && " In this merged view, row request, error and byte counts are approximate because entries omitted by an app cannot be included."}
        </p>
      )}

      <Panel
        title="Request volume"
        action={(
          <div className="legend">
            <Chip><span className="sw" style={{ background: "var(--ac)" }} />Requests</Chip>
            <Chip><span className="sw" style={{ background: "var(--wr)" }} />Bots</Chip>
            <Chip><span className="sw" style={{ background: "var(--bd)" }} />Errors</Chip>
          </div>
        )}
      >
        {traffic.timeline.length > 0 ? (
          <div className="chart-box" role="img" aria-label="Requests, bot requests and error requests over the selected timeframe">
            <AreaChart
              data={traffic.timeline}
              margin={{ left: -12, right: 8, top: 8 }}
              responsive
              style={{ height: "100%", width: "100%" }}
            >
              <defs>
                <linearGradient id="trafficRequests" x1="0" x2="0" y1="0" y2="1">
                  <stop offset="5%" stopColor="var(--ac)" stopOpacity={0.28} />
                  <stop offset="95%" stopColor="var(--ac)" stopOpacity={0.02} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" vertical={false} />
              <XAxis dataKey="start" minTickGap={28} tickFormatter={(value) => formatChartTime(String(value), traffic.timeline_bucket)} tickLine={false} />
              <YAxis allowDecimals={false} tickLine={false} width={52} />
              <Tooltip labelFormatter={(value) => formatChartLabel(String(value))} />
              <Area dataKey="requests" fill="url(#trafficRequests)" name="Requests" stroke="var(--ac)" strokeWidth={2} type="monotone" />
              <Area dataKey="bot_requests" fill="transparent" name="Bots" stroke="var(--wr)" strokeWidth={1.5} type="monotone" />
              <Area dataKey="error_requests" fill="transparent" name="Errors" stroke="var(--bd)" strokeWidth={1.5} type="monotone" />
            </AreaChart>
          </div>
        ) : <EmptyState title="No request activity in this window" />}
      </Panel>

      <div className="split">
        <Panel title="Top paths" action={<span className="mu sm">{Math.min(paths.length, 25)} represented</span>}>
          <ResponsiveTable caption="Top paths">
            <thead><tr><th>Path</th><th className="ar">Requests{approx}</th><th className="ar">Errors{approx}</th></tr></thead>
            <tbody>
              {paths.slice(0, 25).map((row) => (
                <tr key={row.path}>
                  <td><code>{row.path}</code><small>{row.scope_count} scope{row.scope_count === 1 ? "" : "s"}</small></td>
                  <td className="ar">{rankedValue(formatCount(row.requests), traffic.ranking_counts_approximate)}</td>
                  <td className="ar">{rankedValue(formatCount(row.error_requests), traffic.ranking_counts_approximate)}</td>
                </tr>
              ))}
              {paths.length === 0 && <tr><td colSpan={3}><EmptyState title="No paths match" /></td></tr>}
            </tbody>
          </ResponsiveTable>
        </Panel>
        <Panel title="HTTP status">
          <div>
            {traffic.status_codes.map((status, index) => {
              const percent = traffic.total_requests > 0 ? status.requests / traffic.total_requests * 100 : 0;
              return (
                <div className="kvr" key={status.status_code} style={index === 0 ? { borderTop: 0 } : undefined}>
                  <StatusPill tone={statusTone(status.status_code)} value={String(status.status_code)} />
                  <Progress
                    className={`grow bar-${statusTone(status.status_code)}`}
                    label={`Share of HTTP ${status.status_code}`}
                    value={Math.max(percent, status.requests ? 1.5 : 0)}
                    valueText={`${percent.toFixed(1)} percent`}
                  />
                  <span className="num ar" style={{ minWidth: 92 }}>{formatCount(status.requests)}<small className="mu"> · {percent.toFixed(percent < 1 ? 1 : 0)}%</small></span>
                </div>
              );
            })}
            {traffic.status_codes.length === 0 && <EmptyState title="No status codes recorded" />}
          </div>
        </Panel>
      </div>

      <Panel title="Top IP addresses" action={<span className="mu sm">{ips.length} represented · select one for network detail and policy</span>}>
        <ResponsiveTable caption="Top IP addresses">
          <thead><tr><th>IP / identity</th><th className="ar">Requests{approx}</th><th className="ar">Errors{approx}</th><th className="ar">Transferred{approx}</th><th>Policy</th><th className="ar">Last seen</th></tr></thead>
          <tbody>
            {ips.map((row) => (
              <tr className={selectedIP?.row.ip === row.ip ? "sel" : ""} key={row.ip}>
                <td>
                  <button className="link-cell" onClick={() => selectIP(row)} type="button">
                    <span className="code-inline">{row.ip}</span>
                    <small>{row.recognized_provider || `${row.origins.length} scope${row.origins.length === 1 ? "" : "s"}`}</small>
                  </button>
                  {row.provider_verified && <StatusPill tone="neutral" icon="check" value="Verified identity" />}
                </td>
                <td className="ar">{rankedValue(formatCount(row.requests), traffic.ranking_counts_approximate)}</td>
                <td className="ar">{rankedValue(formatCount(row.error_requests), traffic.ranking_counts_approximate)}<small>{percentage(row.error_requests, row.requests)}</small></td>
                <td className="ar">{rankedValue(formatBytes(row.total_bytes), traffic.ranking_counts_approximate)}</td>
                <td><StatusPill tone={policyTone(row.manual_policy)} value={policyLabel(row.manual_policy)} /></td>
                <td className="ar mu">{formatRelative(row.last_seen)}</td>
              </tr>
            ))}
            {ips.length === 0 && <tr><td colSpan={6}><EmptyState title="No IP addresses match" /></td></tr>}
          </tbody>
        </ResponsiveTable>
      </Panel>

      <Panel title="Top user agents" action={<span className="mu sm">{Math.min(userAgents.length, 25)} represented</span>}>
        <ResponsiveTable caption="Top user agents">
          <thead><tr><th>Client</th><th>Type</th><th className="ar">Requests{approx}</th><th className="ar">IPs{approx}</th><th>Risk</th></tr></thead>
          <tbody>
            {userAgents.slice(0, 25).map((row) => (
              <tr className={selectedUserAgent?.row.hash === row.hash ? "sel" : ""} key={row.hash}>
                <td style={{ minWidth: 240 }}>
                  <button className="link-cell" onClick={() => selectUserAgent(row)} type="button">
                    {row.known_actor || row.family || "Unknown client"}
                    <small className="code-inline">{row.user_agent || "Empty user-agent header"}</small>
                  </button>
                </td>
                <td>
                  <StatusPill
                    tone={row.actor_type === "malicious" ? "critical" : row.is_bot ? "warning" : "neutral"}
                    {...(row.is_bot || row.is_tool || row.actor_type === "malicious" ? { icon: "bot" as const } : {})}
                    value={row.actor_type === "malicious" ? "Suspicious automation" : row.is_bot ? "Bot" : row.is_tool ? "Tool" : "Client"}
                  />
                </td>
                <td className="ar">{rankedValue(formatCount(row.requests), traffic.ranking_counts_approximate)}</td>
                <td className="ar">{rankedValue(formatCount(row.unique_ips), row.unique_ips_approximate || traffic.ranking_counts_approximate)}</td>
                <td><StatusPill tone={riskTone(row.risk_score)} value={String(row.risk_score)} /></td>
              </tr>
            ))}
            {userAgents.length === 0 && <tr><td colSpan={5}><EmptyState title="No user agents match" /></td></tr>}
          </tbody>
        </ResponsiveTable>
      </Panel>

      {data.length > 0 && (
        <p className="note">
          <UiIcon name="clock" small /> {trafficTimeframeLabel(timeframe)} · {traffic.scope_count} deduplicated app scope{traffic.scope_count === 1 ? "" : "s"} · {data.map(({ instance }) => trafficScopeLabel(instance)).join("; ")}
        </p>
      )}

      {selectedIP && (
        <TrafficIPDetailPanel
          canManagePolicy={canManagePolicy}
          detailState={ipDetail}
          error={ipDetailError}
          instance={selectedIP.instance}
          ip={selectedIP.row.ip}
          loading={ipDetailLoading}
          onClose={closeIP}
          onOrigin={(instance) => selectIP(selectedIP.row, instance)}
          onPolicy={onPolicy}
          origins={selectedIP.row.origins}
          policyLoading={policyLoading}
        />
      )}
      {selectedUserAgent && (
        <TrafficUserAgentDetailPanel
          detailState={userAgentDetail}
          error={userAgentDetailError}
          hash={selectedUserAgent.row.hash}
          instance={selectedUserAgent.instance}
          loading={userAgentDetailLoading}
          onClose={closeUserAgent}
          onOrigin={(instance) => selectUserAgent(selectedUserAgent.row, instance)}
          origins={selectedUserAgent.row.origins}
        />
      )}
    </>
  );
}

function percentage(value: number, total: number) {
  return total > 0 ? `${(value / total * 100).toFixed(1)}%` : "0%";
}

function rankedValue(value: string, approximate: boolean) {
  return approximate ? `~ ${value}` : value;
}

function formatChartTime(value: string, bucket: string) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  if (bucket === "day") {
    return new Intl.DateTimeFormat(dashboardLocale, { month: "short", day: "numeric" }).format(date);
  }
  if (bucket === "hour" || bucket === "6 hours") {
    return new Intl.DateTimeFormat(dashboardLocale, { month: "short", day: "numeric", hour: "2-digit" }).format(date);
  }
  return new Intl.DateTimeFormat(dashboardLocale, { hour: "2-digit", minute: "2-digit" }).format(date);
}

function formatChartLabel(value: string) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : new Intl.DateTimeFormat(dashboardLocale, { dateStyle: "medium", timeStyle: "short" }).format(date);
}

function statusTone(status: number) {
  if (status >= 500) return "critical";
  if (status >= 400) return "warning";
  if (status >= 200 && status < 300) return "healthy";
  return "neutral";
}

function policyTone(policy: string) {
  if (policy === "trusted") return "healthy";
  if (policy === "blocked") return "critical";
  if (policy === "mixed") return "warning";
  return "neutral";
}

function policyLabel(policy: string) {
  if (policy === "trusted") return "Trusted";
  if (policy === "blocked") return "Blocked";
  if (policy === "mixed") return "Mixed";
  return "Neutral";
}

function riskTone(score: number) {
  if (score >= 70) return "critical";
  if (score >= 40) return "warning";
  return "neutral";
}
