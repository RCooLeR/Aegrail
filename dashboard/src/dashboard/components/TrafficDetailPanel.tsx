// The detail of one IP address or one user agent from the Traffic and Bots pages, in web-kit's
// modal dialog (focus kept inside; Escape, the close button and the backdrop close it).
import { Button, Field, Modal, Select, TextArea } from "@rcooler/react-ui";
import { useEffect, useState, type ReactNode } from "react";
import type { InstanceModel } from "../../estate";
import type { TrafficIPDetail, TrafficUserAgentDetail } from "../../types";
import type { TrafficOrigin } from "../model/traffic";
import type { TrafficIPDetailState, TrafficUserAgentDetailState } from "../types";
import { formatDate, formatRelative } from "../utils/time";
import { EmptyState, InlineAlert, LoadingBlock, MiniBlock, Notice, ResponsiveTable, StatusPill } from "./common";
import { Spinner } from "./UiIcon";

type OriginProps = {
  instance: InstanceModel;
  onOrigin: (instance: InstanceModel) => void;
  origins: TrafficOrigin[];
};

export function TrafficIPDetailPanel({
  canManagePolicy,
  detailState,
  error,
  instance,
  ip,
  loading,
  onClose,
  onOrigin,
  onPolicy,
  origins,
  policyLoading
}: {
  canManagePolicy: boolean;
  detailState: TrafficIPDetailState | null;
  error: string;
  instance: InstanceModel;
  ip: string;
  loading: boolean;
  onClose: () => void;
  onOrigin: (instance: InstanceModel) => void;
  onPolicy: (instance: InstanceModel, ip: string, policy: "neutral" | "trusted" | "blocked", reason: string) => Promise<unknown>;
  origins: TrafficOrigin[];
  policyLoading: boolean;
}) {
  const [reason, setReason] = useState("");

  useEffect(() => {
    setReason(detailState?.detail.policy.reason ?? "");
  }, [detailState?.detail.policy.reason, detailState?.detail.policy.policy]);

  const detail = detailState?.detail;
  const manualPolicy = detail?.policy.policy ?? "neutral";

  return (
    <Modal open size="lg" closeLabel="Close details" onClose={onClose} title={<span className="mono">{ip}</span>}>
      <div className="stack" aria-live="polite">
        <OriginPicker instance={instance} onOrigin={onOrigin} origins={origins} />
        {loading && <LoadingBlock title="Looking up IP details" />}
        {error && <InlineAlert message={error} />}
        {!loading && detail && (
          <>
            <Notice tone={manualPolicy === "blocked" ? "bad" : manualPolicy === "trusted" ? "ok" : "warn"}>
              <div className="b">{policyLabel(manualPolicy)}</div>
              <div className="sm">{policyDescription(manualPolicy)}</div>
            </Notice>

            <div className="facts">
              <MiniBlock label="Requests" value={formatCount(detail.requests)} />
              <MiniBlock label="Errors" value={formatCount(detail.error_requests)} />
              <MiniBlock label="Transferred" value={formatBytes(detail.total_bytes)} />
              <MiniBlock label="Last seen" value={formatRelative(detail.last_seen)} />
            </div>

            <DetailSection title="Network intelligence">
              <div>
                <DetailItem first label="Network" value={humanize(detail.intel.network_class)} />
                <DetailItem label="Lookup" value={humanize(detail.intel.lookup_status)} />
                <DetailItem label="Reverse DNS" value={detail.intel.reverse_dns.join(", ") || "No hostname found"} />
                <DetailItem label="DNS confirmed" value={detail.intel.dns_verified ? "Yes" : "No"} />
                <DetailItem label="Provider" value={detail.intel.recognized_provider || "Not recognized"} />
                <DetailItem label="Provider identity" value={detail.intel.provider_verified ? "Verified by forward-confirmed DNS" : "Not verified"} />
              </div>
              {detail.intel.provider_verified && (
                <p className="note">Verified provider identity identifies the network owner. It does not mark this IP as trusted.</p>
              )}
              {detail.intel.last_error && <InlineAlert message={detail.intel.last_error} />}
            </DetailSection>

            <DetailSection title="Manual policy">
              <p className="note">
                Only an explicit Trusted policy labels this address as trusted. Policy labels do not suppress findings or enforce network rules.
              </p>
              <Field label="Reason">
                {(control) => (
                  <TextArea
                    {...control}
                    disabled={!canManagePolicy || policyLoading}
                    maxLength={2000}
                    onChange={(event) => setReason(event.target.value)}
                    placeholder="Why is this policy appropriate?"
                    value={reason}
                  />
                )}
              </Field>
              <div className="sg" role="group" aria-label="IP policy">
                {(["neutral", "trusted", "blocked"] as const).map((policy) => (
                  <Button
                    aria-pressed={manualPolicy === policy}
                    on={manualPolicy === policy}
                    disabled={!canManagePolicy || policyLoading || (
                      manualPolicy === policy && reason.trim() === (detail.policy.reason ?? "").trim()
                    )}
                    key={policy}
                    onClick={() => void onPolicy(instance, detail.ip, policy, reason)}
                  >
                    {policyLoading && manualPolicy !== policy && <Spinner small />}
                    {policyLabel(policy)}
                  </Button>
                ))}
              </div>
              {!canManagePolicy && <p className="note">Operator access is required to change policy.</p>}
              {detail.policy.updated_by && (
                <p className="note">
                  Last changed by {detail.policy.updated_by}{detail.policy.updated_at ? `, ${formatRelative(detail.policy.updated_at)}` : ""}.
                </p>
              )}
            </DetailSection>

            <Breakdown detail={detail} />
          </>
        )}
        {!loading && !error && !detail && <EmptyState title="No IP details loaded" />}
      </div>
    </Modal>
  );
}

export function TrafficUserAgentDetailPanel({
  detailState,
  error,
  instance,
  loading,
  onClose,
  onOrigin,
  origins
}: {
  detailState: TrafficUserAgentDetailState | null;
  error: string;
  hash: string;
  instance: InstanceModel;
  loading: boolean;
  onClose: () => void;
  onOrigin: (instance: InstanceModel) => void;
  origins: TrafficOrigin[];
}) {
  const detail = detailState?.detail;
  return (
    <Modal open size="lg" closeLabel="Close details" onClose={onClose} title={detail?.known_actor || detail?.family || "Client details"}>
      <div className="stack" aria-live="polite">
        <OriginPicker instance={instance} onOrigin={onOrigin} origins={origins} />
        {loading && <LoadingBlock title="Loading user-agent details" />}
        {error && <InlineAlert message={error} />}
        {!loading && detail && (
          <>
            <div className="hd" style={{ gap: 6 }}>
              <StatusPill
                value={detail.actor_type === "malicious" ? "Suspicious automation" : detail.is_bot ? "Bot / crawler" : detail.is_tool ? "Automation tool" : "Browser / client"}
                tone={detail.actor_type === "malicious" ? "critical" : detail.is_bot ? "warning" : "neutral"}
              />
              {detail.known_actor && <StatusPill value={detail.known_actor} tone="healthy" />}
              <StatusPill value={`Risk ${detail.risk_score}`} tone={detail.risk_score >= 70 ? "critical" : detail.risk_score >= 40 ? "warning" : "neutral"} />
            </div>
            <pre className="code">{detail.user_agent || "Empty user-agent header"}</pre>
            <div className="facts">
              <MiniBlock label="Requests" value={formatCount(detail.requests)} />
              <MiniBlock label="Unique IPs" value={formatCount(detail.unique_ips)} />
              <MiniBlock label="Errors" value={formatCount(detail.error_requests)} />
              <MiniBlock label="Last seen" value={formatRelative(detail.last_seen)} />
            </div>
            <DetailSection title="Client analysis">
              <div>
                <DetailItem first label="Family" value={detail.family || "Unknown"} />
                <DetailItem label="Actor type" value={humanize(detail.actor_type)} />
                <DetailItem label="Browser" value={versionedLabel(detail.browser_family, detail.browser_version)} />
                <DetailItem label="Operating system" value={versionedLabel(detail.os_family, detail.os_version)} />
                <DetailItem label="Device" value={detail.device_family || "Unknown"} />
                <DetailItem label="SHA-256" value={<span className="mono">{detail.hash}</span>} />
              </div>
            </DetailSection>
            <UserAgentBreakdown detail={detail} />
          </>
        )}
        {!loading && !error && !detail && <EmptyState title="No user-agent details loaded" />}
      </div>
    </Modal>
  );
}

function DetailSection({ children, title }: { children: ReactNode; title: string }) {
  return (
    <section className="stack" style={{ gap: 8 }}>
      <h3 className="h2">{title}</h3>
      {children}
    </section>
  );
}

function OriginPicker({ instance, onOrigin, origins }: OriginProps) {
  return (
    <Field label="Scope">
      {(control) => (
        <Select
          {...control}
          onChange={(event) => {
            const next = origins.find((origin) => origin.instance.key === event.target.value);
            if (next) onOrigin(next.instance);
          }}
          value={instance.key}
        >
          {origins.map((origin) => (
            <option key={origin.instance.key} value={origin.instance.key}>
              {scopeLabel(origin.instance)} · {formatCount(origin.requests)} requests
            </option>
          ))}
        </Select>
      )}
    </Field>
  );
}

function DetailItem({ first, label, value }: { first?: boolean; label: string; value: ReactNode }) {
  return (
    <div className="kvr" style={first ? { borderTop: 0 } : undefined}>
      <span className="mu grow">{label}</span>
      <span className="v">{value}</span>
    </div>
  );
}

function Breakdown({ detail }: { detail: TrafficIPDetail }) {
  return (
    <>
      <StatusBreakdown statusCodes={detail.status_codes} total={detail.requests} />
      <DetailSection title="Top paths">
        <ResponsiveTable caption="Top paths">
          <thead><tr><th>Path</th><th className="ar">Requests</th><th className="ar">Errors</th></tr></thead>
          <tbody>
            {detail.top_paths.slice(0, 8).map((path) => (
              <tr key={path.path}><td><code>{path.path}</code></td><td className="ar">{formatCount(path.requests)}</td><td className="ar">{formatCount(path.error_requests)}</td></tr>
            ))}
          </tbody>
        </ResponsiveTable>
      </DetailSection>
      <DetailSection title="Top user agents">
        <ResponsiveTable caption="Top user agents">
          <thead><tr><th>Client</th><th className="ar">Requests</th><th>Risk</th></tr></thead>
          <tbody>
            {detail.user_agents.slice(0, 8).map((client) => (
              <tr key={client.hash}>
                <td><strong>{client.known_actor || client.family || "Unknown client"}</strong><small>{client.user_agent || "Empty user-agent header"}</small></td>
                <td className="ar">{formatCount(client.requests)}</td>
                <td><StatusPill value={String(client.risk_score)} tone={client.risk_score >= 70 ? "critical" : client.risk_score >= 40 ? "warning" : "neutral"} /></td>
              </tr>
            ))}
          </tbody>
        </ResponsiveTable>
      </DetailSection>
      <RecentRequests requests={detail.recent_requests} />
    </>
  );
}

function UserAgentBreakdown({ detail }: { detail: TrafficUserAgentDetail }) {
  return (
    <>
      <StatusBreakdown statusCodes={detail.status_codes} total={detail.requests} />
      <DetailSection title="Top IPs">
        <ResponsiveTable caption="Top IPs">
          <thead><tr><th>IP</th><th className="ar">Requests</th><th>Policy</th></tr></thead>
          <tbody>
            {detail.top_ips.slice(0, 8).map((ip) => (
              <tr key={ip.ip}>
                <td><code>{ip.ip}</code></td>
                <td className="ar">{formatCount(ip.requests)}</td>
                <td><StatusPill value={policyLabel(ip.manual_policy)} tone={policyTone(ip.manual_policy)} /></td>
              </tr>
            ))}
          </tbody>
        </ResponsiveTable>
      </DetailSection>
      <DetailSection title="Top paths">
        <ResponsiveTable caption="Top paths">
          <thead><tr><th>Path</th><th className="ar">Requests</th><th className="ar">Errors</th></tr></thead>
          <tbody>
            {detail.top_paths.slice(0, 8).map((path) => (
              <tr key={path.path}><td><code>{path.path}</code></td><td className="ar">{formatCount(path.requests)}</td><td className="ar">{formatCount(path.error_requests)}</td></tr>
            ))}
          </tbody>
        </ResponsiveTable>
      </DetailSection>
      <RecentRequests requests={detail.recent_requests} />
    </>
  );
}

function StatusBreakdown({ statusCodes, total }: { statusCodes: TrafficIPDetail["status_codes"]; total: number }) {
  return (
    <DetailSection title="HTTP status">
      <div className="hd" style={{ gap: 6 }}>
        {statusCodes.map((item) => (
          <StatusPill
            key={item.status_code}
            tone={item.status_code >= 500 ? "critical" : item.status_code >= 400 ? "warning" : item.status_code >= 200 && item.status_code < 300 ? "healthy" : "neutral"}
            value={`${item.status_code}: ${formatCount(item.requests)} (${total ? (item.requests / total * 100).toFixed(1) : "0"}%)`}
          />
        ))}
        {statusCodes.length === 0 && <span className="note">No status-code breakdown available.</span>}
      </div>
    </DetailSection>
  );
}

function RecentRequests({ requests }: { requests: TrafficIPDetail["recent_requests"] }) {
  return (
    <DetailSection title="Recent requests">
      <ResponsiveTable caption="Recent requests">
        <thead><tr><th>Time</th><th>Request</th><th>Status</th></tr></thead>
        <tbody>
          {requests.slice(0, 12).map((request) => (
            <tr key={request.event_id}>
              <td className="num" title={formatDate(request.event_time)}>{formatRelative(request.event_time)}</td>
              <td><strong>{request.method}</strong><small className="code-inline">{request.path}</small></td>
              <td>{request.status_code || "—"}</td>
            </tr>
          ))}
        </tbody>
      </ResponsiveTable>
    </DetailSection>
  );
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
  if (policy === "mixed") return "Mixed policy";
  return "Neutral";
}

function policyDescription(policy: string) {
  if (policy === "trusted") return "Manually labeled trusted; findings remain unchanged.";
  if (policy === "blocked") return "Marked blocked for triage; enforce it in your proxy or firewall.";
  return "No manual trust decision has been made.";
}

function scopeLabel(instance: InstanceModel) {
  return `${instance.companyName} · ${instance.projectName} · ${instance.environmentName} · ${instance.appName}`;
}

function humanize(value?: string) {
  if (!value) return "Unknown";
  return value.replace(/[_-]+/g, " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function versionedLabel(family?: string, version?: string) {
  if (!family && !version) return "Unknown";
  return [family, version].filter(Boolean).join(" ");
}

function formatCount(value: number) {
  return new Intl.NumberFormat().format(value);
}

export function formatBytes(value: number) {
  if (!Number.isFinite(value) || value <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const index = Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1);
  const scaled = value / 1024 ** index;
  return `${scaled.toLocaleString(undefined, { maximumFractionDigits: index === 0 ? 0 : 1 })} ${units[index]}`;
}
