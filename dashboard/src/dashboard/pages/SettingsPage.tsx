import { SecurityPanel, type LinkResult } from "@rcooler/react-signin";
import { Button, Field, Select, Tabs, TextArea } from "@rcooler/react-ui";
import { type FormEvent, useEffect, useState } from "react";
import {
  createInventoryCompany,
  createInventoryNode,
  createInventorySite,
  createHubUser,
  createAPIToken,
  defaultScope,
  deletePushSubscription,
  loadAPITokens,
  loadDeadLetterNotifications,
  loadHubUsers,
  loadPushNotificationConfig,
  retryDeadLetterNotification,
  revokeAPIToken,
  savePushSubscription,
  type DeadLetterNotificationRecord,
  type HubAPITokenRecord,
  updateInventoryAgent,
  updateInventoryApp,
  updateInventoryCompany,
  updateInventoryEnvironment,
  updateInventoryHost,
  updateInventoryProject,
  updateInventoryService,
  updateHubUser,
  resetHubUserAuthenticator,
  signInClient
} from "../../api";
import type { InstanceModel } from "../../estate";
import type { Agent, ApiScope, Host, HubUser, InventoryEnvironment, InventoryOrganization, InventoryProject, MonitoredApp, NodeProvisioning, PushNotificationConfig, Service } from "../../types";
import { autoModelValue, modelPresets } from "../config/modelPresets";
import type { ActionState, SiteRow } from "../types";
import { dashboardLocale } from "../utils/formatting";
import { formatDate, formatRelative } from "../utils/time";
import { upsertUser } from "../utils/users";
import { EmptyState, InlineAlert, InlineSuccess, LoadingBlock, MiniBlock, Panel, ResponsiveTable, StatusPill, TextInput } from "../components/common";
import { InventorySummary } from "../components/summary";
import { Spinner, UiIcon } from "../components/UiIcon";
import { aegrailSecurityLabels } from "../components/AuthGate";

type SettingsTab = "profile" | "security" | "scope" | "triage" | "companies" | "sites" | "nodes" | "users" | "integrations" | "inventory";

const tabs: Array<{ key: SettingsTab; label: string }> = [
  { key: "profile", label: "Profile" },
  { key: "security", label: "Sign-in security" },
  { key: "scope", label: "Hub scope" },
  { key: "triage", label: "Triage" },
  { key: "companies", label: "Companies" },
  { key: "sites", label: "Sites" },
  { key: "nodes", label: "Nodes" },
  { key: "users", label: "Users" },
  { key: "integrations", label: "Tokens & Outbox" },
  { key: "inventory", label: "Inventory" }
];

const appKindOptions = [
  { value: "wordpress", label: "WordPress" },
  { value: "wordpress-multisite", label: "WordPress network" },
  { value: "prestashop", label: "PrestaShop" },
  { value: "mautic", label: "Mautic" },
  { value: "yii2-rbac", label: "Yii2 RBAC" },
  { value: "laravel", label: "Laravel" },
  { value: "static", label: "Static site" },
  { value: "react", label: "React" },
  { value: "nodejs", label: "Node.js" },
  { value: "pressprout", label: "Pressprout" },
  { value: "go", label: "Go" },
  { value: "generic-php", label: "Generic PHP" }
];

export function SettingsPage({
  actionState,
  allInstances,
  allSites,
  draftScope,
  inventory,
  linkResult,
  loading,
  onActionChange,
  onRefresh,
  onSessionEnded,
  onScopeChange,
  onScopeSubmit,
  scope,
  user
}: {
  actionState: ActionState;
  allInstances: InstanceModel[];
  allSites: SiteRow[];
  draftScope: ApiScope;
  inventory: InventoryOrganization[];
  linkResult: LinkResult | null;
  loading: boolean;
  onActionChange: (state: ActionState) => void;
  onRefresh: () => void;
  onSessionEnded: (reason: "authenticator_on" | "signed_out") => void;
  onScopeChange: (scope: ApiScope) => void;
  onScopeSubmit: (event: FormEvent<HTMLFormElement>) => void;
  scope: ApiScope;
  user?: HubUser;
}) {
  const [activeTab, setActiveTab] = useState<SettingsTab>(linkResult ? "security" : "profile");

  return (
    <div className="stack">
      <Tabs
        label="Settings"
        items={tabs.map((tab) => ({ key: tab.key, label: tab.label, current: activeTab === tab.key, onSelect: () => setActiveTab(tab.key) }))}
      />

      {activeTab === "profile" && <ProfileSettings scope={scope} user={user} />}
      {activeTab === "security" && (
        <SecurityPanel
          client={signInClient(scope)}
          appName="Aegrail"
          intro={user ? user.email + ": password and authenticator code, or the linked Google account." : undefined}
          labels={aegrailSecurityLabels}
          locale={dashboardLocale}
          linkResult={linkResult}
          onSessionEnded={onSessionEnded}
        />
      )}
      {activeTab === "scope" && (
        <Panel title="Hub scope">
          <form className="form" onSubmit={onScopeSubmit}>
            <TextInput label="Hub base URL" value={draftScope.baseUrl} placeholder="Relative to current origin" onChange={(baseUrl) => onScopeChange({ ...draftScope, baseUrl })} />
            <TextInput label="Company slug" value={draftScope.org} onChange={(org) => onScopeChange({ ...draftScope, org })} />
            <TextInput label="Site slug" value={draftScope.project} onChange={(project) => onScopeChange({ ...draftScope, project })} />
            <TextInput label="Environment" value={draftScope.environment} onChange={(environment) => onScopeChange({ ...draftScope, environment })} />
            <TextInput label="App" value={draftScope.app} onChange={(app) => onScopeChange({ ...draftScope, app })} />
            <div className="actions-row">
              <button className="btn pri" type="submit" disabled={loading}>{loading ? <Spinner /> : <UiIcon name="save" />} Save</button>
              <button className="btn" type="button" onClick={() => onScopeChange(defaultScope)}>Reset</button>
            </div>
          </form>
        </Panel>
      )}
      {activeTab === "triage" && (
        <Panel title="Triage defaults">
          <div className="form">
            <TextInput label="Actor" value={actionState.actor} onChange={(actor) => onActionChange({ ...actionState, actor })} />
            <Field label="LLM model" hint="The Hub's local Ollama model; reports are advisory.">
              {(control) => (
                <Select {...control} value={actionState.model} onChange={(event) => onActionChange({ ...actionState, model: event.target.value })}>
                  <option value={autoModelValue}>Auto ranked installed model</option>
                  {modelPresets.map((preset) => (
                    <option key={preset.value} value={preset.value}>
                      {preset.rank}. {preset.label} ({preset.size})
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            <div>
              {modelPresets.map((preset, index) => (
                <div className={`row${index === 0 ? " f" : ""}`} key={preset.value}>
                  <span className="stn ol">{preset.rank}</span>
                  <div className="grow">
                    <div className="b">{preset.label}</div>
                    <div className="mu sm">{preset.size} · {preset.bestUse}</div>
                  </div>
                </div>
              ))}
            </div>
            <TextInput label="Reason" value={actionState.reason} onChange={(reason) => onActionChange({ ...actionState, reason })} />
            <Field label="Note">
              {(control) => <TextArea {...control} rows={4} value={actionState.note} onChange={(event) => onActionChange({ ...actionState, note: event.target.value })} />}
            </Field>
          </div>
        </Panel>
      )}
      {activeTab === "companies" && <CompaniesSettings instances={allInstances} inventory={inventory} onRefresh={onRefresh} scope={scope} />}
      {activeTab === "sites" && <SitesSettings inventory={inventory} onRefresh={onRefresh} scope={scope} sites={allSites} />}
      {activeTab === "nodes" && <NodesSettings instances={allInstances} inventory={inventory} onRefresh={onRefresh} scope={scope} />}
      {activeTab === "users" && <UserAccessManager currentUser={user} scope={scope} />}
      {activeTab === "integrations" && <IntegrationsSettings scope={scope} />}
      {activeTab === "inventory" && (
        <Panel title="Inventory">
          <InventorySummary organizations={inventory} />
          <InventoryTree organizations={inventory} />
        </Panel>
      )}
    </div>
  );
}

function ProfileSettings({ scope, user }: { scope: ApiScope; user?: HubUser }) {
  return (
    <div className="g2">
      <Panel title="Profile" action={user ? <StatusPill value={user.access_level} tone="accent" icon="key" /> : undefined}>
        {user ? (
          <div className="facts">
            <MiniBlock label="User" value={user.display_name || user.email} />
            <MiniBlock label="Email" value={user.email} />
            <MiniBlock label="Status" value={user.status} />
            <MiniBlock
              label="Two-factor sign-in"
              value={user.two_factor_enabled
                ? <StatusPill value="On" tone="healthy" icon="check" />
                : <StatusPill value={user.two_factor_required ? "Required" : "Off"} tone="warning" />}
            />
            <MiniBlock
              label="Google account"
              value={user.identity_linked ? <StatusPill value="Linked" tone="healthy" icon="check" /> : <StatusPill value="Not linked" />}
            />
            <MiniBlock label="Last sign-in" value={user.last_login_at ? formatRelative(user.last_login_at) : "never"} />
          </div>
        ) : (
          <EmptyState title="No signed-in user loaded" />
        )}
        <p className="note">Current dashboard scope: {scope.org} · {scope.project} · {scope.environment} · {scope.app || "all apps"}</p>
      </Panel>
      <PushNotificationSettings scope={scope} />
    </div>
  );
}

function PushNotificationSettings({ scope }: { scope: ApiScope }) {
  const [config, setConfig] = useState<PushNotificationConfig | null>(null);
  const [supported, setSupported] = useState(false);
  const [permission, setPermission] = useState<NotificationPermission>("default");
  const [subscribed, setSubscribed] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  async function refresh() {
    setLoading(true);
    setError("");
    try {
      const nextConfig = await loadPushNotificationConfig(scope);
      setConfig(nextConfig);
      const canPush = browserPushSupported();
      setSupported(canPush);
      setPermission(canPush ? Notification.permission : "denied");
      if (canPush) {
        const registration = await navigator.serviceWorker.getRegistration("/dashboard/");
        const subscription = await registration?.pushManager.getSubscription();
        setSubscribed(Boolean(subscription));
      } else {
        setSubscribed(false);
      }
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void refresh();
  }, [scope.baseUrl]);

  async function enablePush() {
    setSaving(true);
    setError("");
    setMessage("");
    try {
      if (!config?.enabled || !config.public_key) {
        throw new Error("Browser push is not configured on this Hub");
      }
      if (!browserPushSupported()) {
        throw new Error("This browser cannot receive push notifications from this page");
      }
      const nextPermission = Notification.permission === "granted" ? "granted" : await Notification.requestPermission();
      setPermission(nextPermission);
      if (nextPermission !== "granted") {
        throw new Error("Browser notification permission was not granted");
      }
      await navigator.serviceWorker.register("/dashboard/aegrail-sw.js", { scope: "/dashboard/" });
      const registration = await navigator.serviceWorker.ready;
      const existing = await registration.pushManager.getSubscription();
      const subscription = existing ?? await registration.pushManager.subscribe({
        applicationServerKey: urlBase64ToUint8Array(config.public_key),
        userVisibleOnly: true
      });
      await savePushSubscription(scope, pushSubscriptionPayload(subscription));
      setSubscribed(true);
      setMessage("Push notifications are enabled for this browser.");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setSaving(false);
    }
  }

  async function disablePush() {
    setSaving(true);
    setError("");
    setMessage("");
    try {
      const registration = await navigator.serviceWorker.getRegistration("/dashboard/");
      const subscription = await registration?.pushManager.getSubscription();
      if (subscription) {
        const endpoint = subscription.endpoint;
        await subscription.unsubscribe();
        await deletePushSubscription(scope, endpoint);
      }
      setSubscribed(false);
      setMessage("Push notifications are disabled for this browser.");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setSaving(false);
    }
  }

  const disabledReason = pushDisabledReason(config, supported, permission);
  return (
    <Panel title="Push notifications">
      {error && <InlineAlert message={error} />}
      {message && <InlineSuccess message={message} />}
      {loading ? <LoadingBlock /> : (
        <div className="stack">
          <div className="facts">
            <MiniBlock label="Hub push" value={config?.enabled ? "configured" : "disabled"} />
            <MiniBlock label="Browser" value={supported ? "supported" : "unsupported"} />
            <MiniBlock label="Permission" value={permission} />
            <MiniBlock label="This browser" value={subscribed ? "subscribed" : "not subscribed"} />
          </div>
          {disabledReason && <p className="note">{disabledReason}</p>}
          <div className="actions-row">
            <button className="btn pri" type="button" disabled={saving || Boolean(disabledReason) || subscribed} onClick={() => void enablePush()}>
              {saving ? <Spinner /> : <UiIcon name="bell" />}
              Enable
            </button>
            <button className="btn" type="button" disabled={saving || !subscribed} onClick={() => void disablePush()}>
              Disable
            </button>
          </div>
        </div>
      )}
    </Panel>
  );
}

function browserPushSupported() {
  return typeof window !== "undefined" &&
    window.isSecureContext &&
    "Notification" in window &&
    "serviceWorker" in navigator &&
    "PushManager" in window;
}

function pushDisabledReason(config: PushNotificationConfig | null, supported: boolean, permission: NotificationPermission) {
  if (!config?.enabled) {
    return "Browser push is not configured on this Hub.";
  }
  if (!supported) {
    return "Browser push requires HTTPS or localhost and a browser with Service Worker support.";
  }
  if (permission === "denied") {
    return "Browser notifications are blocked for this site.";
  }
  return "";
}

function pushSubscriptionPayload(subscription: PushSubscription): PushSubscriptionJSON {
  const payload = subscription.toJSON();
  if (!payload.endpoint || !payload.keys?.p256dh || !payload.keys.auth) {
    throw new Error("Browser returned an incomplete push subscription");
  }
  return payload;
}

function urlBase64ToUint8Array(value: string) {
  const padding = "=".repeat((4 - value.length % 4) % 4);
  const base64 = (value + padding).replace(/-/g, "+").replace(/_/g, "/");
  const raw = window.atob(base64);
  const output = new Uint8Array(raw.length);
  for (let index = 0; index < raw.length; index += 1) {
    output[index] = raw.charCodeAt(index);
  }
  return output;
}

function CompaniesSettings({ instances, inventory, onRefresh, scope }: { instances: InstanceModel[]; inventory: InventoryOrganization[]; onRefresh: () => void; scope: ApiScope }) {
  return (
    <div className="stack">
      <CompanyProvisioner onRefresh={onRefresh} scope={scope} />
      <CompaniesOverview instances={instances} inventory={inventory} onRefresh={onRefresh} scope={scope} />
    </div>
  );
}

function SitesSettings({ inventory, onRefresh, scope, sites }: { inventory: InventoryOrganization[]; onRefresh: () => void; scope: ApiScope; sites: SiteRow[] }) {
  return (
    <div className="stack">
      <SiteProvisioner onRefresh={onRefresh} scope={scope} />
      <SitesOverview inventory={inventory} onRefresh={onRefresh} scope={scope} sites={sites} />
    </div>
  );
}

function NodesSettings({ instances, inventory, onRefresh, scope }: { instances: InstanceModel[]; inventory: InventoryOrganization[]; onRefresh: () => void; scope: ApiScope }) {
  return (
    <div className="stack">
      <NodeProvisioner onRefresh={onRefresh} scope={scope} />
      <NodesInventoryEditor inventory={inventory} onRefresh={onRefresh} scope={scope} />
      <NodesOverview instances={instances} />
    </div>
  );
}

function CompanyProvisioner({ onRefresh, scope }: { onRefresh: () => void; scope: ApiScope }) {
  const [form, setForm] = useState({ name: "", slug: "" });
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError("");
    setMessage("");
    try {
      const organization = await createInventoryCompany(scope, form);
      setMessage(`Company created: ${organization.name}`);
      setForm({ name: "", slug: "" });
      onRefresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Panel title="Create company">
      {error && <InlineAlert message={error} />}
      {message && <InlineSuccess message={message} />}
      <form className="form-grid" onSubmit={submit}>
        <TextInput label="Company slug" value={form.slug} onChange={(slug) => setForm((current) => ({ ...current, slug }))} />
        <TextInput label="Display name" value={form.name} onChange={(name) => setForm((current) => ({ ...current, name }))} />
        <button className="btn pri" type="submit" disabled={saving}>{saving ? <Spinner /> : <UiIcon name="save" />} Create</button>
      </form>
    </Panel>
  );
}

function SiteProvisioner({ onRefresh, scope }: { onRefresh: () => void; scope: ApiScope }) {
  const [form, setForm] = useState({
    app: scope.app || scope.project || "frontend",
    app_name: "",
    environment: scope.environment || "production",
    kind: "wordpress",
    org: scope.org,
    project: scope.project,
    project_name: "",
    service: "frontend"
  });
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError("");
    setMessage("");
    try {
      const result = await createInventorySite(scope, form);
      setMessage(`Site created: ${result.project.name} / ${result.environment.slug} / ${result.app.slug}`);
      onRefresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Panel title="Create site">
      {error && <InlineAlert message={error} />}
      {message && <InlineSuccess message={message} />}
      <form className="form-grid" onSubmit={submit}>
        <TextInput label="Company slug" value={form.org} onChange={(org) => setForm((current) => ({ ...current, org }))} />
        <TextInput label="Site slug" value={form.project} onChange={(project) => setForm((current) => ({ ...current, project }))} />
        <TextInput label="Site name" value={form.project_name} onChange={(project_name) => setForm((current) => ({ ...current, project_name }))} />
        <TextInput label="Environment" value={form.environment} onChange={(environment) => setForm((current) => ({ ...current, environment }))} />
        <TextInput label="App slug" value={form.app} onChange={(app) => setForm((current) => ({ ...current, app }))} />
        <label>Kind<select className="in" value={form.kind} onChange={(event) => setForm((current) => ({ ...current, kind: event.target.value }))}>
          {appKindOptions.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
        </select></label>
        <TextInput label="Service" value={form.service} onChange={(service) => setForm((current) => ({ ...current, service }))} />
        <button className="btn pri" type="submit" disabled={saving}>{saving ? <Spinner /> : <UiIcon name="save" />} Create</button>
      </form>
    </Panel>
  );
}

function NodeProvisioner({ onRefresh, scope }: { onRefresh: () => void; scope: ApiScope }) {
  const [form, setForm] = useState({
    agent_id: "",
    app: scope.app || scope.project || "frontend",
    environment: scope.environment || "production",
    host: "",
    hostname: "",
    interval: "30s",
    org: scope.org,
    project: scope.project,
    queue_dir: "/var/lib/aegrail/queue",
    region: "",
    service: "frontend",
    state_dir: "/var/lib/aegrail/state"
  });
  const [provisioning, setProvisioning] = useState<NodeProvisioning | null>(null);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const [copied, setCopied] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError("");
    setCopied(false);
    try {
      const result = await createInventoryNode(scope, form);
      setProvisioning(result);
      onRefresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setSaving(false);
    }
  }

  async function copyConfig() {
    if (!provisioning) {
      return;
    }
    await navigator.clipboard.writeText(provisioning.sample_config);
    setCopied(true);
  }

  return (
    <Panel title="Create node">
      {error && <InlineAlert message={error} />}
      <form className="form-grid" onSubmit={submit}>
        <TextInput label="Company slug" value={form.org} onChange={(org) => setForm((current) => ({ ...current, org }))} />
        <TextInput label="Site slug" value={form.project} onChange={(project) => setForm((current) => ({ ...current, project }))} />
        <TextInput label="Environment" value={form.environment} onChange={(environment) => setForm((current) => ({ ...current, environment }))} />
        <TextInput label="App" value={form.app} onChange={(app) => setForm((current) => ({ ...current, app }))} />
        <TextInput label="Service" value={form.service} onChange={(service) => setForm((current) => ({ ...current, service }))} />
        <TextInput label="Node slug" value={form.host} onChange={(host) => setForm((current) => ({ ...current, host }))} />
        <TextInput label="Hostname" value={form.hostname} onChange={(hostname) => setForm((current) => ({ ...current, hostname }))} />
        <TextInput label="Node ID" value={form.agent_id} placeholder="Generated when empty" onChange={(agent_id) => setForm((current) => ({ ...current, agent_id }))} />
        <TextInput label="Queue dir" value={form.queue_dir} onChange={(queue_dir) => setForm((current) => ({ ...current, queue_dir }))} />
        <TextInput label="State dir" value={form.state_dir} onChange={(state_dir) => setForm((current) => ({ ...current, state_dir }))} />
        <TextInput label="Interval" value={form.interval} onChange={(interval) => setForm((current) => ({ ...current, interval }))} />
        <button className="btn pri" type="submit" disabled={saving}>{saving ? <Spinner /> : <UiIcon name="key" />} Create & generate config</button>
      </form>
      {provisioning && (
        <div className="stack">
          <div className="facts">
            <MiniBlock label="Node ID" value={provisioning.node_id} />
            <MiniBlock label="Protocol" value={provisioning.agent.wire_protocol || "aegrail-wire-v1"} />
            <MiniBlock label="Fingerprint" value={provisioning.agent.fingerprint} />
          </div>
          <div className="actions-row">
            <button className="btn" type="button" onClick={copyConfig}><UiIcon name="copy" /> Copy config</button>
            {copied && <InlineSuccess message="Config copied." />}
          </div>
          <pre className="code scrolling">{provisioning.sample_config}</pre>
        </div>
      )}
    </Panel>
  );
}

function CompaniesOverview({ instances, inventory, onRefresh, scope }: { instances: InstanceModel[]; inventory: InventoryOrganization[]; onRefresh: () => void; scope: ApiScope }) {
  const groups = inventory.map((organization) => {
    const companyInstances = instances.filter((instance) => instance.companySlug === organization.slug);
    return {
      activeAgents: companyInstances.reduce((sum, instance) => sum + instance.activeAgentCount, 0),
      agents: companyInstances.reduce((sum, instance) => sum + instance.agentCount, 0),
      issues: companyInstances.reduce((sum, instance) => sum + instance.openFindings, 0),
      nodes: companyInstances.length,
      organization,
      sites: organization.projects.length,
      status: companyInstances.some((instance) => instance.status === "critical")
        ? "critical"
        : companyInstances.some((instance) => instance.status === "warning")
          ? "warning"
          : "healthy"
    };
  });

  return (
    <Panel title="Companies">
      <ResponsiveTable>
        <thead>
          <tr>
            <th>Company</th>
            <th>Status</th>
            <th>Sites</th>
            <th>Nodes</th>
            <th>Agents</th>
            <th>Open issues</th>
            <th>Updated</th>
          </tr>
        </thead>
        <tbody>
          {groups.map((row) => (
            <EditableCompanyRow key={row.organization.id} onRefresh={onRefresh} row={row} scope={scope} />
          ))}
          {groups.length === 0 && (
            <tr><td colSpan={7}><EmptyState title="No companies registered" /></td></tr>
          )}
        </tbody>
      </ResponsiveTable>
    </Panel>
  );
}

function EditableCompanyRow({
  onRefresh,
  row,
  scope
}: {
  onRefresh: () => void;
  row: {
    activeAgents: number;
    agents: number;
    issues: number;
    nodes: number;
    organization: InventoryOrganization;
    sites: number;
    status: string;
  };
  scope: ApiScope;
}) {
  const [form, setForm] = useState({ name: row.organization.name, slug: row.organization.slug });
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setForm({ name: row.organization.name, slug: row.organization.slug });
  }, [row.organization.name, row.organization.slug]);

  async function save() {
    setSaving(true);
    setError("");
    try {
      await updateInventoryCompany(scope, row.organization, form);
      onRefresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setSaving(false);
    }
  }

  return (
    <tr>
      <td>
        <div className="edit-stack">
          <TextInput label="Display name" value={form.name} onChange={(name) => setForm((current) => ({ ...current, name }))} />
          <TextInput label="Slug" value={form.slug} onChange={(slug) => setForm((current) => ({ ...current, slug }))} />
          {error && <InlineAlert message={error} />}
        </div>
      </td>
      <td><StatusPill value={row.status} /></td>
      <td>{row.sites}</td>
      <td>{row.nodes}</td>
      <td>{row.activeAgents}/{row.agents}</td>
      <td>{row.issues}</td>
      <td>
        <div className="cell-actions">
          <small>{formatRelative(row.organization.updated_at)}</small>
          <button className="btn" type="button" disabled={saving} onClick={() => void save()}>
            {saving ? <Spinner /> : <UiIcon name="save" />}
            Save
          </button>
        </div>
      </td>
    </tr>
  );
}

function SitesOverview({ inventory, onRefresh, scope, sites }: { inventory: InventoryOrganization[]; onRefresh: () => void; scope: ApiScope; sites: SiteRow[] }) {
  const rows = inventory.flatMap((organization) =>
    organization.projects.flatMap((project) =>
      project.environments.flatMap((environment) =>
        environment.apps.map((app) => ({
          app,
          environment,
          organization,
          project,
          services: app.services ?? []
        }))
      )
    )
  );

  return (
    <Panel title="Sites">
      <ResponsiveTable>
        <thead>
          <tr>
            <th>Company / Site</th>
            <th>Environment</th>
            <th>App</th>
            <th>Service</th>
            <th>State</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <EditableSiteRow
              key={`${row.organization.id}:${row.project.id}:${row.environment.id}:${row.app.id}`}
              onRefresh={onRefresh}
              row={row}
              scope={scope}
              state={sites.find((site) => site.companySlug === row.organization.slug && site.projectSlug === row.project.slug)}
            />
          ))}
          {rows.length === 0 && (
            <tr><td colSpan={6}><EmptyState title="No sites registered" /></td></tr>
          )}
        </tbody>
      </ResponsiveTable>
    </Panel>
  );
}

function EditableSiteRow({
  onRefresh,
  row,
  scope,
  state
}: {
  onRefresh: () => void;
  row: {
    app: MonitoredApp;
    environment: InventoryEnvironment;
    organization: InventoryOrganization;
    project: InventoryProject;
    services: Service[];
  };
  scope: ApiScope;
  state?: SiteRow;
}) {
  const firstService = row.services[0];
  const [projectForm, setProjectForm] = useState({ name: row.project.name, slug: row.project.slug });
  const [environmentForm, setEnvironmentForm] = useState({ name: row.environment.name, slug: row.environment.slug });
  const [appForm, setAppForm] = useState({ kind: row.app.kind, name: row.app.name, slug: row.app.slug });
  const [serviceForm, setServiceForm] = useState({
    name: firstService?.name ?? "",
    role: firstService?.role ?? "",
    slug: firstService?.slug ?? ""
  });
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setProjectForm({ name: row.project.name, slug: row.project.slug });
    setEnvironmentForm({ name: row.environment.name, slug: row.environment.slug });
    setAppForm({ kind: row.app.kind, name: row.app.name, slug: row.app.slug });
    setServiceForm({
      name: firstService?.name ?? "",
      role: firstService?.role ?? "",
      slug: firstService?.slug ?? ""
    });
  }, [firstService?.name, firstService?.role, firstService?.slug, row.app.kind, row.app.name, row.app.slug, row.environment.name, row.environment.slug, row.project.name, row.project.slug]);

  async function save() {
    setSaving(true);
    setError("");
    try {
      await updateInventoryProject(scope, row.project, projectForm);
      await updateInventoryEnvironment(scope, row.environment, environmentForm);
      await updateInventoryApp(scope, row.app, appForm);
      if (firstService) {
        await updateInventoryService(scope, firstService, serviceForm);
      }
      onRefresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setSaving(false);
    }
  }

  return (
    <tr>
      <td>
        <strong>{row.organization.name}</strong>
        <small>{row.organization.slug}</small>
        <div className="edit-stack">
          <TextInput label="Site name" value={projectForm.name} onChange={(name) => setProjectForm((current) => ({ ...current, name }))} />
          <TextInput label="Site slug" value={projectForm.slug} onChange={(slug) => setProjectForm((current) => ({ ...current, slug }))} />
        </div>
      </td>
      <td>
        <div className="edit-stack">
          <TextInput label="Environment name" value={environmentForm.name} onChange={(name) => setEnvironmentForm((current) => ({ ...current, name }))} />
          <TextInput label="Environment slug" value={environmentForm.slug} onChange={(slug) => setEnvironmentForm((current) => ({ ...current, slug }))} />
        </div>
      </td>
      <td>
        <div className="edit-stack">
          <TextInput label="App name" value={appForm.name} onChange={(name) => setAppForm((current) => ({ ...current, name }))} />
          <TextInput label="App slug" value={appForm.slug} onChange={(slug) => setAppForm((current) => ({ ...current, slug }))} />
          <label>Kind<select className="in" value={appForm.kind} onChange={(event) => setAppForm((current) => ({ ...current, kind: event.target.value }))}>
            {appKindOptions.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
          </select></label>
        </div>
      </td>
      <td>
        {firstService ? (
          <div className="edit-stack">
            <TextInput label="Service name" value={serviceForm.name} onChange={(name) => setServiceForm((current) => ({ ...current, name }))} />
            <TextInput label="Service slug" value={serviceForm.slug} onChange={(slug) => setServiceForm((current) => ({ ...current, slug }))} />
            <TextInput label="Role" value={serviceForm.role} onChange={(role) => setServiceForm((current) => ({ ...current, role }))} />
          </div>
        ) : (
          <small>No service registered</small>
        )}
      </td>
      <td>
        {state ? (
          <>
            <StatusPill value={state.status} />
            <small>{state.openIssues} open / {state.instances.length} nodes</small>
            <small>Last signal {formatRelative(state.lastSignalAt)}</small>
          </>
        ) : (
          <StatusPill value="no signals" tone="neutral" />
        )}
        {error && <InlineAlert message={error} />}
      </td>
      <td>
        <button className="btn" type="button" disabled={saving} onClick={() => void save()}>
          {saving ? <Spinner /> : <UiIcon name="save" />}
          Save
        </button>
      </td>
    </tr>
  );
}

function NodesInventoryEditor({ inventory, onRefresh, scope }: { inventory: InventoryOrganization[]; onRefresh: () => void; scope: ApiScope }) {
  const rows = inventory.flatMap((organization) =>
    organization.projects.flatMap((project) =>
      project.environments.flatMap((environment) =>
        (environment.hosts ?? []).map((host) => ({
          environment,
          host,
          organization,
          project
        }))
      )
    )
  );

  return (
    <Panel title="Editable nodes">
      <ResponsiveTable>
        <thead>
          <tr>
            <th>Company / Site</th>
            <th>Node</th>
            <th>Agent</th>
            <th>Updated</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <EditableNodeRow key={row.host.id} onRefresh={onRefresh} row={row} scope={scope} />
          ))}
          {rows.length === 0 && (
            <tr><td colSpan={5}><EmptyState title="No nodes registered" /></td></tr>
          )}
        </tbody>
      </ResponsiveTable>
    </Panel>
  );
}

function EditableNodeRow({
  onRefresh,
  row,
  scope
}: {
  onRefresh: () => void;
  row: {
    environment: InventoryEnvironment;
    host: Host;
    organization: InventoryOrganization;
    project: InventoryProject;
  };
  scope: ApiScope;
}) {
  const firstAgent = row.host.agents?.[0];
  const [hostForm, setHostForm] = useState({
    hostname: row.host.hostname,
    region: row.host.region ?? "",
    slug: row.host.slug
  });
  const [agentForm, setAgentForm] = useState({
    agent_id: firstAgent?.agent_id ?? "",
    version: firstAgent?.version ?? ""
  });
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setHostForm({
      hostname: row.host.hostname,
      region: row.host.region ?? "",
      slug: row.host.slug
    });
    setAgentForm({
      agent_id: firstAgent?.agent_id ?? "",
      version: firstAgent?.version ?? ""
    });
  }, [firstAgent?.agent_id, firstAgent?.version, row.host.hostname, row.host.region, row.host.slug]);

  async function save() {
    setSaving(true);
    setError("");
    try {
      await updateInventoryHost(scope, row.host, {
        ...hostForm,
        labels: row.host.labels ?? {}
      });
      if (firstAgent) {
        await updateInventoryAgent(scope, firstAgent, agentForm);
      }
      onRefresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setSaving(false);
    }
  }

  return (
    <tr>
      <td>
        <strong>{row.organization.name}</strong>
        <small>{row.project.name} / {row.environment.slug}</small>
      </td>
      <td>
        <div className="edit-stack">
          <TextInput label="Node slug" value={hostForm.slug} onChange={(slug) => setHostForm((current) => ({ ...current, slug }))} />
          <TextInput label="Hostname" value={hostForm.hostname} onChange={(hostname) => setHostForm((current) => ({ ...current, hostname }))} />
          <TextInput label="Region" value={hostForm.region} onChange={(region) => setHostForm((current) => ({ ...current, region }))} />
          {row.host.labels && Object.keys(row.host.labels).length > 0 && <small>Labels: {Object.entries(row.host.labels).map(([key, value]) => `${key}=${value}`).join(", ")}</small>}
        </div>
      </td>
      <td>
        {firstAgent ? (
          <div className="edit-stack">
            <TextInput label="Node ID" value={agentForm.agent_id} onChange={(agent_id) => setAgentForm((current) => ({ ...current, agent_id }))} />
            <TextInput label="Version" value={agentForm.version} onChange={(version) => setAgentForm((current) => ({ ...current, version }))} />
            <small>{firstAgent.fingerprint}</small>
          </div>
        ) : (
          <small>No agent attached</small>
        )}
      </td>
      <td><small>{formatRelative(row.host.updated_at)}</small></td>
      <td>
        <div className="cell-actions">
          {error && <InlineAlert message={error} />}
          <button className="btn" type="button" disabled={saving} onClick={() => void save()}>
            {saving ? <Spinner /> : <UiIcon name="save" />}
            Save
          </button>
        </div>
      </td>
    </tr>
  );
}

function NodesOverview({ instances }: { instances: InstanceModel[] }) {
  return (
    <Panel title="Nodes">
      <ResponsiveTable>
        <thead>
          <tr>
            <th>Company / Site</th>
            <th>Environment / App</th>
            <th>Status</th>
            <th>Agents online</th>
            <th>Coverage warnings</th>
            <th>Open issues</th>
            <th>Last signal</th>
          </tr>
        </thead>
        <tbody>
          {instances.map((instance) => (
            <tr key={instance.key}>
              <td>{instance.companyName}<small>{instance.projectName}</small></td>
              <td>{instance.environmentName}<small>{instance.appName}</small></td>
              <td><StatusPill value={instance.status} /></td>
              <td>{instance.activeAgentCount}/{instance.agentCount}</td>
              <td>{instance.coverageWarnings}</td>
              <td>{instance.openFindings}</td>
              <td>{formatRelative(instance.lastSignalAt)}</td>
            </tr>
          ))}
          {instances.length === 0 && (
            <tr><td colSpan={7}><EmptyState title="No nodes registered" /></td></tr>
          )}
        </tbody>
      </ResponsiveTable>
    </Panel>
  );
}

function InventoryTree({ organizations }: { organizations: InventoryOrganization[] }) {
  if (organizations.length === 0) {
    return <EmptyState title="Inventory will appear once agents report" />;
  }
  return (
    <div className="inventory-tree">
      {organizations.map((organization) => (
        <details key={organization.id} open>
          <summary><strong>{organization.name}</strong> <small>{organization.slug}</small></summary>
          <ul>
            {organization.projects.map((project) => (
              <li key={project.id}>
                <strong>{project.name}</strong> <small>{project.slug}</small>
                <ul>
                  {project.environments.map((environment) => (
                    <li key={environment.id}>
                      <small>{environment.name}</small>: {environment.apps.map((app) => app.slug).join(", ") || "no apps"}
                    </li>
                  ))}
                </ul>
              </li>
            ))}
          </ul>
        </details>
      ))}
    </div>
  );
}

function UserAccessManager({ currentUser, scope }: { currentUser?: HubUser; scope: ApiScope }) {
  const [users, setUsers] = useState<HubUser[]>([]);
  const [loading, setLoading] = useState(false);
  const [savingID, setSavingID] = useState("");
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [form, setForm] = useState({
    access_level: "operator",
    display_name: "",
    email: "",
    password: "",
    status: "active",
    two_factor_required: true
  });
  const canManageOwners = currentUser?.access_level === "owner";
  const canManage = !currentUser || ["owner", "admin"].includes(currentUser.access_level);

  async function refreshUsers() {
    setLoading(true);
    setError("");
    try {
      setUsers(await loadHubUsers(scope));
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (canManage) {
      void refreshUsers();
    }
  }, [canManage, scope.baseUrl, scope.org, scope.project, scope.environment, scope.app]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSavingID("new");
    setError("");
    try {
      const created = await createHubUser(scope, form);
      setUsers((current) => upsertUser(current, created));
      setForm({ access_level: "operator", display_name: "", email: "", password: "", status: "active", two_factor_required: true });
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setSavingID("");
    }
  }

  async function saveUser(user: HubUser, patch: Partial<Pick<HubUser, "access_level" | "display_name" | "status" | "two_factor_required">>) {
    setSavingID(user.id);
    setError("");
    try {
      const next = { ...user, ...patch };
      const saved = await updateHubUser(scope, user, {
        access_level: next.access_level,
        display_name: next.display_name,
        status: next.status,
        two_factor_required: next.two_factor_required
      });
      setUsers((current) => upsertUser(current, saved));
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setSavingID("");
    }
  }

  async function resetAuthenticator(user: HubUser) {
    if (!window.confirm("Turn the authenticator off for " + user.email + "? Every session of the account ends; they sign in with the password and turn it on again.")) {
      return;
    }
    setSavingID(user.id);
    setError("");
    setMessage("");
    try {
      const reset = await resetHubUserAuthenticator(scope, user);
      setUsers((current) => upsertUser(current, reset));
      setMessage("Authenticator turned off for " + reset.email + ".");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setSavingID("");
    }
  }

  if (!canManage) {
    return <Panel title="Users"><EmptyState title="Admin access required" /></Panel>;
  }

  return (
    <div className="stack">
      <Panel title="Add user">
        <form className="form-grid" onSubmit={submit}>
          <TextInput label="Email" value={form.email} onChange={(email) => setForm((current) => ({ ...current, email }))} />
          <TextInput label="Name" value={form.display_name} onChange={(display_name) => setForm((current) => ({ ...current, display_name }))} />
          <label>Password<input className="in" minLength={12} required type="password" value={form.password} onChange={(event) => setForm((current) => ({ ...current, password: event.target.value }))} /></label>
          <label>Access<select className="in" value={form.access_level} onChange={(event) => setForm((current) => ({ ...current, access_level: event.target.value }))}>
            {canManageOwners && <option value="owner">Owner</option>}
            <option value="admin">Admin</option>
            <option value="operator">Operator</option>
            <option value="viewer">Viewer</option>
          </select></label>
          <label className="ck"><input checked readOnly type="checkbox" />Require 2FA</label>
          <button className="btn pri" type="submit" disabled={savingID === "new"}>{savingID === "new" ? <Spinner /> : <UiIcon name="plus" />} Add</button>
        </form>
      </Panel>

      <Panel title="Users">
        {error && <InlineAlert message={error} />}
        {message && <InlineSuccess message={message} />}
        {loading ? <LoadingBlock /> : (
          <ResponsiveTable>
            <thead>
              <tr><th>User</th><th>Access</th><th>Status</th><th>2FA</th><th>Google</th><th>Last sign-in</th><th /></tr>
            </thead>
            <tbody>
              {users.map((user) => (
                <tr key={user.id}>
                  <td><strong>{user.display_name || user.email}</strong><small>{user.email}</small></td>
                  <td><select className="in" disabled={!canManageOwners && user.access_level === "owner"} value={user.access_level} onChange={(event) => void saveUser(user, { access_level: event.target.value })}>
                    {(canManageOwners || user.access_level === "owner") && <option value="owner">Owner</option>}
                    <option value="admin">Admin</option>
                    <option value="operator">Operator</option>
                    <option value="viewer">Viewer</option>
                  </select></td>
                  <td><select className="in" disabled={!canManageOwners && user.access_level === "owner"} value={user.status} onChange={(event) => void saveUser(user, { status: event.target.value })}>
                    <option value="active">Active</option>
                    <option value="invited">Invited</option>
                    <option value="disabled">Disabled</option>
                  </select></td>
                  <td>
                    {user.two_factor_enabled
                      ? <StatusPill value="enabled" />
                      : user.two_factor_required
                        ? <StatusPill value="required" />
                        : <StatusPill value="optional" />}
                    {user.totp_enrolled_at && <small>On since {formatDate(user.totp_enrolled_at)}</small>}
                  </td>
                  <td>{user.identity_linked ? <StatusPill value="linked" /> : <small>not linked</small>}</td>
                  <td><small>{user.last_login_at ? formatDate(user.last_login_at) : "never"}</small></td>
                  <td>
                    {user.two_factor_enabled && (canManageOwners || user.access_level !== "owner") && (
                      <div className="cell-actions">
                        <button
                          className="btn"
                          type="button"
                          disabled={savingID === user.id}
                          onClick={() => void resetAuthenticator(user)}
                        >
                          <UiIcon name="close" />
                          Turn authenticator off
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              ))}
              {users.length === 0 && (
                <tr><td colSpan={7}><EmptyState title="No users yet" /></td></tr>
              )}
            </tbody>
          </ResponsiveTable>
        )}
      </Panel>
    </div>
  );
}

function IntegrationsSettings({ scope }: { scope: ApiScope }) {
  const [tokens, setTokens] = useState<HubAPITokenRecord[]>([]);
  const [deadLetters, setDeadLetters] = useState<DeadLetterNotificationRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [createdPlaintext, setCreatedPlaintext] = useState("");
  const [name, setName] = useState("");
  const [selectedScope, setSelectedScope] = useState("deployments:write");
  const [tokenOrg, setTokenOrg] = useState("");

  async function reload() {
    setLoading(true);
    setError("");
    try {
      const [loadedTokens, loadedDeadLetters] = await Promise.all([
        loadAPITokens(scope),
        loadDeadLetterNotifications(scope, 50)
      ]);
      setTokens(loadedTokens);
      setDeadLetters(loadedDeadLetters);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void reload();
  }, [scope.baseUrl]);

  async function handleCreateToken(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setNotice("");
    setCreatedPlaintext("");
    try {
      const created = await createAPIToken(scope, {
        name: name.trim(),
        scopes: [selectedScope],
        org: tokenOrg.trim() || undefined
      });
      setCreatedPlaintext(created.plaintext);
      setName("");
      setNotice(`Created API token "${created.token.name}". Copy the secret now; it will not be shown again.`);
      await reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleRevoke(id: string) {
    setError("");
    setNotice("");
    try {
      await revokeAPIToken(scope, id);
      setNotice("Revoked API token.");
      await reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleRetryDeadLetter(id: string) {
    setError("");
    setNotice("");
    try {
      await retryDeadLetterNotification(scope, id);
      setNotice("Requeued notification for immediate delivery.");
      await reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <div className="stack">
      {error && <InlineAlert message={error} />}
      {notice && <InlineSuccess message={notice} />}
      {createdPlaintext && (
        <Panel title="New API Token Secret (shown once)">
          <code style={{ wordBreak: "break-all" }}>{createdPlaintext}</code>
        </Panel>
      )}
      <Panel title="Create Scoped API Token">
        <form className="form" onSubmit={(e) => void handleCreateToken(e)}>
          <TextInput label="Token name" value={name} placeholder="github-actions-deploy" onChange={setName} />
          <Field label="Scope">
            {(control) => (
              <Select {...control} value={selectedScope} onChange={(e) => setSelectedScope(e.target.value)}>
                <option value="deployments:write">deployments:write (CI/CD markers)</option>
                <option value="reports:read">reports:read (Read-only reports)</option>
                <option value="gate:feed">gate:feed (AegrailGate IP policy feed)</option>
              </Select>
            )}
          </Field>
          <TextInput label="Restrict to company slug (optional)" value={tokenOrg} placeholder="All companies" onChange={setTokenOrg} />
          <div className="actions-row">
            <Button type="submit" disabled={!name.trim()}>Create token</Button>
          </div>
        </form>
      </Panel>
      <Panel title="API Tokens">
        {loading ? <LoadingBlock title="Loading API tokens..." /> : (
          <ResponsiveTable>
            <thead>
              <tr>
                <th>Name</th>
                <th>Prefix</th>
                <th>Scopes</th>
                <th>Company</th>
                <th>Last used</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {tokens.map((tok) => (
                <tr key={tok.id}>
                  <td>{tok.name}</td>
                  <td><code>{tok.token_prefix}…</code></td>
                  <td>{tok.scopes.join(", ")}</td>
                  <td>{tok.org || "Any"}</td>
                  <td>{tok.last_used_at ? formatRelative(tok.last_used_at) : "Never"}</td>
                  <td><StatusPill value={tok.revoked_at ? "revoked" : "active"} /></td>
                  <td>
                    {!tok.revoked_at && (
                      <button className="btn" type="button" onClick={() => void handleRevoke(tok.id)}>
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {tokens.length === 0 && (
                <tr><td colSpan={7}><EmptyState title="No API tokens yet" /></td></tr>
              )}
            </tbody>
          </ResponsiveTable>
        )}
      </Panel>
      <Panel title="Dead-Letter Notification Outbox">
        {loading ? <LoadingBlock title="Loading dead-letter queue..." /> : (
          <ResponsiveTable>
            <thead>
              <tr>
                <th>Transport</th>
                <th>Finding</th>
                <th>Attempts</th>
                <th>Last error</th>
                <th>Dead-lettered</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {deadLetters.map((item) => (
                <tr key={item.id}>
                  <td>{item.transport}</td>
                  <td><code>{item.finding_id.slice(0, 8)}</code></td>
                  <td>{item.attempt_count}</td>
                  <td><small>{item.last_error}</small></td>
                  <td>{formatDate(item.dead_lettered_at)}</td>
                  <td>
                    <button className="btn" type="button" onClick={() => void handleRetryDeadLetter(item.id)}>
                      Retry now
                    </button>
                  </td>
                </tr>
              ))}
              {deadLetters.length === 0 && (
                <tr><td colSpan={6}><EmptyState title="No dead-lettered notifications" /></td></tr>
              )}
            </tbody>
          </ResponsiveTable>
        )}
      </Panel>
    </div>
  );
}
