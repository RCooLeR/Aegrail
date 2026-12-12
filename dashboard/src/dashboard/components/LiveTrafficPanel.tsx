import { Button, Field, Input, Modal, Select } from "@rcooler/react-ui";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { loadTrafficRequests, mapWithConcurrency } from "../../api";
import type { InstanceModel } from "../../estate";
import type { TrafficLiveRequest } from "../../types";
import type { TrafficTimeframe } from "../types";
import { formatBytes } from "../utils/formatting";
import { formatDate, formatRelative } from "../utils/time";
import { trafficTimeRange } from "../utils/trafficTimeframes";
import { EmptyState, InlineAlert, MiniBlock, Panel, ResponsiveTable, StatusPill } from "./common";
import { Spinner, UiIcon } from "./UiIcon";

type LiveRequestRow = {
  instance: InstanceModel;
  request: TrafficLiveRequest;
};

const livePollIntervalMs = 10_000;

export function LiveTrafficPanel({
  active,
  canManagePolicy,
  isNodeFiltered,
  onInspectIP,
  onPolicy,
  policyLoading,
  query,
  targets,
  timeframe
}: {
  active: boolean;
  canManagePolicy: boolean;
  isNodeFiltered: boolean;
  onInspectIP: (instance: InstanceModel, ip: string) => void;
  onPolicy: (instance: InstanceModel, ip: string, policy: "neutral" | "trusted" | "blocked", reason: string) => Promise<unknown>;
  policyLoading: boolean;
  query: string;
  targets: InstanceModel[];
  timeframe: TrafficTimeframe;
}) {
  const [actionFilter, setActionFilter] = useState("all");
  const [searchInput, setSearchInput] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [paused, setPaused] = useState(false);
  const [rows, setRows] = useState<LiveRequestRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [lastUpdatedAt, setLastUpdatedAt] = useState<Date | null>(null);
  const [busyIP, setBusyIP] = useState("");
  const [selectedRequest, setSelectedRequest] = useState<LiveRequestRow | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const inFlightRef = useRef(false);
  const rowsByScopeRef = useRef<Map<string, { rows: LiveRequestRow[]; lastSuccessAt: Date }>>(new Map());
  const errorsByScopeRef = useRef<Map<string, string>>(new Map());

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedSearch(searchInput), 250);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  const effectiveSearch = (debouncedSearch.trim() || query.trim()).trim();

  // When no single node is selected, query each unique (baseUrl, org, project, environment)
  // once with app="" instead of fanning out 18+ separate queries across the same environment.
  const queryTargets = useMemo(() => {
    if (isNodeFiltered) {
      return targets.map((instance) => ({
        includeApp: true,
        instance,
        scopeKey: [
          instance.scope.baseUrl,
          instance.scope.org,
          instance.scope.project,
          instance.scope.environment,
          instance.scope.app
        ].join("\u0000")
      }));
    }
    const seen = new Set<string>();
    const list: Array<{ includeApp: boolean; instance: InstanceModel; scopeKey: string }> = [];
    for (const instance of targets) {
      const envKey = [
        instance.scope.baseUrl,
        instance.scope.org,
        instance.scope.project,
        instance.scope.environment
      ].join("\u0000");
      if (seen.has(envKey)) continue;
      seen.add(envKey);
      list.push({ includeApp: false, instance, scopeKey: envKey });
    }
    return list;
  }, [isNodeFiltered, targets]);

  const queryTargetsSignature = useMemo(
    () => queryTargets.map((item) => item.scopeKey).sort().join("\u0001"),
    [queryTargets]
  );

  const instanceByScopeAndApp = useMemo(() => {
    const map = new Map<string, InstanceModel>();
    for (const instance of targets) {
      map.set(
        [
          instance.scope.baseUrl,
          instance.scope.org,
          instance.scope.project,
          instance.scope.environment,
          instance.scope.app
        ].join("\u0000"),
        instance
      );
    }
    return map;
  }, [targets]);

  const queryTargetsRef = useRef(queryTargets);
  queryTargetsRef.current = queryTargets;
  const instanceByScopeAndAppRef = useRef(instanceByScopeAndApp);
  instanceByScopeAndAppRef.current = instanceByScopeAndApp;

  const publishMergedRows = useCallback(() => {
    const merged: LiveRequestRow[] = [];
    const seenIDs = new Set<string>();
    let newestSuccess: Date | null = null;
    for (const entry of rowsByScopeRef.current.values()) {
      if (!newestSuccess || entry.lastSuccessAt > newestSuccess) {
        newestSuccess = entry.lastSuccessAt;
      }
      for (const row of entry.rows) {
        if (seenIDs.has(row.request.event_id)) continue;
        seenIDs.add(row.request.event_id);
        merged.push(row);
      }
    }
    merged.sort((left, right) => {
      const diff = new Date(right.request.event_time).getTime() - new Date(left.request.event_time).getTime();
      return diff !== 0 ? diff : right.request.event_id.localeCompare(left.request.event_id);
    });
    setRows(merged.slice(0, 150));
    if (newestSuccess) {
      setLastUpdatedAt(newestSuccess);
    }
    setError(Array.from(new Set(errorsByScopeRef.current.values())).join(" "));
  }, []);

  const fetchLiveRequests = useCallback(async (silent = false) => {
    const currentTargets = queryTargetsRef.current;
    if (currentTargets.length === 0) {
      rowsByScopeRef.current.clear();
      errorsByScopeRef.current.clear();
      setRows([]);
      setError("");
      return;
    }
    if (silent && inFlightRef.current) {
      return;
    }
    if (!silent) {
      abortRef.current?.abort();
    }
    const controller = new AbortController();
    abortRef.current = controller;
    inFlightRef.current = true;
    if (!silent) {
      setLoading(true);
      rowsByScopeRef.current.clear();
      errorsByScopeRef.current.clear();
      setError("");
    }
    const range = trafficTimeRange(timeframe);
    const activeScopeKeys = new Set(currentTargets.map((item) => item.scopeKey));
    for (const key of Array.from(rowsByScopeRef.current.keys())) {
      if (!activeScopeKeys.has(key)) {
        rowsByScopeRef.current.delete(key);
        errorsByScopeRef.current.delete(key);
      }
    }
    try {
      await mapWithConcurrency(
        currentTargets,
        3,
        async ({ includeApp, instance, scopeKey }) => {
          try {
            const response = await loadTrafficRequests(
              instance.scope,
              range,
              {
                action: actionFilter,
                includeApp,
                limit: 100,
                q: effectiveSearch
              },
              controller.signal
            );
            if (controller.signal.aborted) {
              return;
            }
            const lookup = instanceByScopeAndAppRef.current;
            const scopeRows: LiveRequestRow[] = (response.requests ?? []).map((request) => {
              const matchedInstance = request.app_slug
                ? lookup.get(
                    [
                      instance.scope.baseUrl,
                      instance.scope.org,
                      instance.scope.project,
                      instance.scope.environment,
                      request.app_slug
                    ].join("\u0000")
                  ) ?? instance
                : instance;
              return { instance: matchedInstance, request };
            });
            rowsByScopeRef.current.set(scopeKey, { rows: scopeRows, lastSuccessAt: new Date() });
            errorsByScopeRef.current.delete(scopeKey);
            publishMergedRows();
          } catch (err) {
            if (controller.signal.aborted) {
              return;
            }
            errorsByScopeRef.current.set(scopeKey, err instanceof Error ? err.message : String(err));
            publishMergedRows();
          }
        },
        controller.signal
      );
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        inFlightRef.current = false;
        setLoading(false);
      }
    }
  }, [actionFilter, effectiveSearch, publishMergedRows, queryTargetsSignature, timeframe]);

  useEffect(() => {
    if (!active) return;
    void fetchLiveRequests(false);
    return () => {
      abortRef.current?.abort();
    };
  }, [active, fetchLiveRequests]);

  useEffect(() => {
    if (!active || paused) return;
    const interval = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        void fetchLiveRequests(true);
      }
    }, livePollIntervalMs);
    return () => window.clearInterval(interval);
  }, [active, fetchLiveRequests, paused]);

  async function toggleBlockIP(row: LiveRequestRow) {
    const ip = row.request.ip?.trim();
    if (!ip) return;
    const nextPolicy = row.request.blocked ? "neutral" : "blocked";
    const reason = nextPolicy === "blocked" ? "Blocked from live traffic view" : "Unblocked from live traffic view";
    setBusyIP(ip);
    try {
      await onPolicy(row.instance, ip, nextPolicy, reason);
      setRows((current) => current.map((item) => {
        if (item.request.ip !== ip || item.instance.scope.org !== row.instance.scope.org) {
          return item;
        }
        return {
          ...item,
          request: {
            ...item.request,
            blocked: nextPolicy === "blocked",
            manual_policy: nextPolicy,
            trusted: false
          }
        };
      }));
      setSelectedRequest((current) => current && current.request.ip === ip
        ? {
            ...current,
            request: {
              ...current.request,
              blocked: nextPolicy === "blocked",
              manual_policy: nextPolicy,
              trusted: false
            }
          }
        : current);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyIP("");
    }
  }

  return (
    <>
      <Panel
        title="Live traffic"
        action={(
          <div className="hd sp">
            <StatusPill
              tone={paused ? "neutral" : "healthy"}
              value={paused ? "Paused" : "Live · 10s"}
            />
            <span className="mu sm">
              {rows.length} request{rows.length === 1 ? "" : "s"}
              {lastUpdatedAt ? ` · updated ${formatRelative(lastUpdatedAt.toISOString())}` : ""}
            </span>
          </div>
        )}
      >
        <div className="stack">
          <div className="hd wrap" style={{ alignItems: "flex-end", gap: 12 }}>
            <Field label="Gate action">
              {(control) => (
                <Select
                  {...control}
                  value={actionFilter}
                  onChange={(event) => setActionFilter(event.target.value)}
                >
                  <option value="all">Any action</option>
                  <option value="allowed">Allowed</option>
                  <option value="waf">WAF / Gate events</option>
                  <option value="waf_detected">WAF Detected</option>
                  <option value="waf_blocked">WAF Blocked / Rejected</option>
                  <option value="errors">Errors (4xx / 5xx)</option>
                  <option value="bots">Bots &amp; crawlers</option>
                </Select>
              )}
            </Field>
            <Field label="Search address, route or request ID" className="grow">
              {(control) => (
                <Input
                  {...control}
                  type="search"
                  value={searchInput}
                  onChange={(event) => setSearchInput(event.target.value)}
                  placeholder="IP address, host, path, user-agent, or request ID"
                />
              )}
            </Field>
            <div className="hd sp">
              <Button variant="ghost" onClick={() => setPaused((value) => !value)}>
                {paused ? "Resume" : "Pause"}
              </Button>
              <Button variant="ghost" disabled={loading} onClick={() => void fetchLiveRequests(false)}>
                {loading ? <Spinner small /> : <UiIcon name="refresh" small />}
                Refresh
              </Button>
            </div>
          </div>

          {error && <InlineAlert message={error} />}

          <ResponsiveTable caption="Live traffic requests">
            <thead>
              <tr>
                <th>Time</th>
                <th>Address</th>
                <th>Request</th>
                <th>User-Agent</th>
                <th>HTTP status</th>
                <th>Gate action</th>
                <th>Request ID</th>
                {canManagePolicy && <th className="ar">Action</th>}
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => {
                const { request } = row;
                const ip = request.ip || "";
                const hostLabel = request.host || request.app_name || row.instance.appName;
                const uaDisplay = formatUserAgentDisplay(request);
                const gateDisplay = formatGateAction(request);
                const isBusy = policyLoading || (busyIP !== "" && busyIP === ip);
                return (
                  <tr key={request.event_id}>
                    <td className="mu" style={{ whiteSpace: "nowrap" }} title={formatDate(request.event_time)}>
                      {formatRelative(request.event_time)}
                    </td>
                    <td style={{ whiteSpace: "nowrap" }}>
                      {ip ? (
                        <button
                          className="link-cell"
                          type="button"
                          onClick={() => onInspectIP(row.instance, ip)}
                        >
                          <span className="code-inline">{ip}</span>
                          <small>
                            {request.recognized_provider || (request.remote_is_tor ? "Tor exit node" : request.manual_policy !== "neutral" ? request.manual_policy : "Click for IP detail")}
                          </small>
                        </button>
                      ) : (
                        <span className="mu">—</span>
                      )}
                    </td>
                    <td style={{ maxWidth: 320 }}>
                      <button
                        className="link-cell"
                        type="button"
                        onClick={() => setSelectedRequest(row)}
                        style={{ textAlign: "left" }}
                      >
                        <span className="mono" style={{ overflowWrap: "anywhere" }}>
                          <strong>{request.method || "REQ"}</strong> {request.path || "/"}
                        </span>
                        <small>{hostLabel}{request.query_redacted ? `?${request.query_redacted}` : ""}</small>
                      </button>
                    </td>
                    <td style={{ maxWidth: 260 }} title={request.user_agent || undefined}>
                      <div style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                        {uaDisplay}
                      </div>
                      {request.user_agent && uaDisplay !== request.user_agent && (
                        <small className="mu" style={{ display: "block", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          {request.user_agent}
                        </small>
                      )}
                    </td>
                    <td>
                      {request.status_code ? (
                        <StatusPill tone={httpStatusTone(request.status_code)} value={String(request.status_code)} />
                      ) : (
                        <span className="mu">—</span>
                      )}
                    </td>
                    <td style={{ whiteSpace: "nowrap" }}>
                      <div className="hd sp">
                        <StatusPill tone={gateDisplay.tone} value={gateDisplay.label} />
                        {request.is_bot && <span className="mu sm">· Crawler</span>}
                        {!request.is_bot && request.is_tool && <span className="mu sm">· Tool</span>}
                        {request.remote_is_tor && <span className="mu sm">· Tor</span>}
                        {request.blocked && <span className="mu sm">· Blocked IP</span>}
                        {request.trusted && <span className="mu sm">· Trusted IP</span>}
                      </div>
                    </td>
                    <td style={{ whiteSpace: "nowrap" }}>
                      <button
                        className="link-cell"
                        type="button"
                        onClick={() => setSelectedRequest(row)}
                        title={request.request_id || request.event_id}
                      >
                        <span className="code-inline">{shortID(request.request_id || request.event_id)}</span>
                      </button>
                    </td>
                    {canManagePolicy && (
                      <td className="ar" style={{ whiteSpace: "nowrap" }}>
                        {ip ? (
                          <Button
                            {...(request.blocked ? { variant: "ghost" as const } : {})}
                            disabled={isBusy}
                            onClick={() => void toggleBlockIP(row)}
                          >
                            {busyIP === ip ? <Spinner small /> : null}
                            {request.blocked ? "Unblock" : "Block"}
                          </Button>
                        ) : (
                          <span className="mu">—</span>
                        )}
                      </td>
                    )}
                  </tr>
                );
              })}
              {rows.length === 0 && !loading && (
                <tr>
                  <td colSpan={canManagePolicy ? 8 : 7}>
                    <EmptyState
                      title="No live requests match the current filters"
                      description="Try broadening the timeframe, switching Gate action to Any action, or clearing the search."
                    />
                  </td>
                </tr>
              )}
              {rows.length === 0 && loading && (
                <tr>
                  <td colSpan={canManagePolicy ? 8 : 7}>
                    <div className="mu sm" style={{ padding: "16px 0", textAlign: "center" }}>
                      <Spinner small /> Loading live requests...
                    </div>
                  </td>
                </tr>
              )}
            </tbody>
          </ResponsiveTable>
        </div>
      </Panel>

      {selectedRequest && (
        <Modal
          open
          size="lg"
          closeLabel="Close request details"
          onClose={() => setSelectedRequest(null)}
          title={(
            <span className="mono">
              {selectedRequest.request.method || "REQ"} {selectedRequest.request.path || "/"}
            </span>
          )}
        >
          <div className="stack">
            <div className="facts">
              <MiniBlock label="Time" value={formatDate(selectedRequest.request.event_time)} />
              <MiniBlock
                label="HTTP status"
                value={selectedRequest.request.status_code ? String(selectedRequest.request.status_code) : "—"}
              />
              <MiniBlock label="Gate action" value={formatGateAction(selectedRequest.request).label} />
              <MiniBlock
                label="Response size"
                value={selectedRequest.request.response_bytes ? formatBytes(selectedRequest.request.response_bytes) : "0 B"}
              />
            </div>

            <div className="stack" style={{ gap: 6 }}>
              <DetailLine first label="Host / site" value={selectedRequest.request.host || selectedRequest.request.app_name || selectedRequest.instance.appName} />
              <DetailLine label="Client IP" value={selectedRequest.request.ip || "—"} mono />
              <DetailLine label="IP policy" value={selectedRequest.request.manual_policy || "neutral"} />
              <DetailLine label="Recognized provider" value={selectedRequest.request.recognized_provider || "Not recognized"} />
              <DetailLine label="Scheme / protocol" value={[selectedRequest.request.scheme, selectedRequest.request.protocol].filter(Boolean).join(" · ") || "—"} />
              <DetailLine label="Path" value={selectedRequest.request.path || "/"} mono />
              {selectedRequest.request.query_redacted && (
                <DetailLine label="Query (redacted)" value={selectedRequest.request.query_redacted} mono />
              )}
              {selectedRequest.request.referer_redacted && (
                <DetailLine label="Referer (redacted)" value={selectedRequest.request.referer_redacted} mono />
              )}
              {selectedRequest.request.request_duration_ms !== undefined && (
                <DetailLine label="Duration" value={`${selectedRequest.request.request_duration_ms.toFixed(1)} ms`} />
              )}
              <DetailLine label="User-Agent" value={selectedRequest.request.user_agent || "—"} mono />
              <DetailLine label="Client classification" value={[selectedRequest.request.known_actor, selectedRequest.request.user_agent_family, selectedRequest.request.actor_type].filter(Boolean).join(" · ") || "—"} />
              {selectedRequest.request.waf_rule_id ? (
                <DetailLine label="WAF rule ID" value={String(selectedRequest.request.waf_rule_id)} mono />
              ) : null}
              {selectedRequest.request.waf_class && (
                <DetailLine label="WAF class" value={selectedRequest.request.waf_class} />
              )}
              <DetailLine label="Event type" value={selectedRequest.request.event_type} mono />
              <DetailLine label="Request / Event ID" value={selectedRequest.request.request_id || selectedRequest.request.event_id} mono />
            </div>

            <div className="hd sp" style={{ justifyContent: "flex-end" }}>
              {selectedRequest.request.ip && (
                <Button
                  variant="ghost"
                  onClick={() => {
                    const target = selectedRequest;
                    setSelectedRequest(null);
                    onInspectIP(target.instance, target.request.ip!);
                  }}
                >
                  Inspect IP history
                </Button>
              )}
              {canManagePolicy && selectedRequest.request.ip && (
                <Button
                  disabled={policyLoading || busyIP === selectedRequest.request.ip}
                  onClick={() => void toggleBlockIP(selectedRequest)}
                >
                  {selectedRequest.request.blocked ? "Unblock IP" : "Block IP"}
                </Button>
              )}
            </div>
          </div>
        </Modal>
      )}
    </>
  );
}

function DetailLine({ first, label, mono, value }: { first?: boolean; label: string; mono?: boolean; value: string }) {
  return (
    <div className="kvr" style={first ? { borderTop: 0 } : undefined}>
      <span className="mu" style={{ minWidth: 150 }}>{label}</span>
      <span className={mono ? "mono" : ""} style={{ overflowWrap: "anywhere", textAlign: "right" }}>{value}</span>
    </div>
  );
}

function formatUserAgentDisplay(request: TrafficLiveRequest) {
  if (request.known_actor) return request.known_actor;
  if (request.user_agent_family && request.user_agent_family !== "unknown") return request.user_agent_family;
  if (request.user_agent) return request.user_agent;
  return "—";
}

function formatGateAction(request: TrafficLiveRequest): { label: string; tone: string } {
  switch (request.gate_action) {
    case "waf_blocked":
      return { label: request.waf_rule_id ? `WAF Blocked #${request.waf_rule_id}` : "WAF Blocked", tone: "critical" };
    case "waf_rejected":
      return { label: request.waf_rule_id ? `Rejected #${request.waf_rule_id}` : "Rejected", tone: request.status_code === 403 ? "critical" : "warning" };
    case "waf_lockout":
      return { label: "WAF Lockout", tone: "critical" };
    case "waf_detected":
      return { label: request.waf_rule_id ? `WAF Detected #${request.waf_rule_id}` : "WAF Detected", tone: "warning" };
    default:
      return { label: "Allowed", tone: "healthy" };
  }
}

function httpStatusTone(status: number) {
  if (status >= 500) return "critical";
  if (status >= 400) return "warning";
  if (status >= 200 && status < 300) return "healthy";
  return "neutral";
}

function shortID(id: string) {
  if (id.length <= 24) return id;
  return `${id.slice(0, 20)}...`;
}
