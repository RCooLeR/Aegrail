import { Button, Field, Input, Select, Tabs } from "@rcooler/react-ui";
import { type FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import {
  createMaintenanceWindow,
  createRuleOverride,
  deleteMaintenanceWindow,
  deleteRuleOverride,
  loadMaintenanceWindows,
  loadRuleOverrides,
  loadTrafficIPPolicies,
  updateOrgTrafficIPPolicy
} from "../../api";
import type {
  ApiScope,
  HubMaintenanceWindow,
  HubRuleOverride,
  InventoryOrganization,
  RuleDefinition,
  TrafficIPPolicy
} from "../../types";
import type { FilterState } from "../types";
import { formatDate, formatRelative } from "../utils/time";
import { EmptyState, InlineAlert, InlineSuccess, Panel, ResponsiveTable, SeverityPill, StatusPill } from "../components/common";
import { Spinner, UiIcon } from "../components/UiIcon";

type RulesTab = "ip-blocks" | "rule-overrides" | "maintenance";

const tabItems: Array<{ key: RulesTab; label: string }> = [
  { key: "ip-blocks", label: "IP blocks & allowlist" },
  { key: "rule-overrides", label: "Detection rules & overrides" },
  { key: "maintenance", label: "Maintenance windows" }
];

export function RulesPage({
  active,
  canManage,
  filters,
  inventory,
  rules,
  scope
}: {
  active: boolean;
  canManage: boolean;
  filters: FilterState;
  inventory: InventoryOrganization[];
  rules: RuleDefinition[];
  scope: ApiScope;
}) {
  const [activeTab, setActiveTab] = useState<RulesTab>("ip-blocks");

  return (
    <div className="stack">
      <Tabs
        label="Rules and blocks"
        items={tabItems.map((tab) => ({
          current: activeTab === tab.key,
          key: tab.key,
          label: tab.label,
          onSelect: () => setActiveTab(tab.key)
        }))}
      />

      {activeTab === "ip-blocks" && (
        <IPPoliciesSection
          active={active}
          canManage={canManage}
          defaultOrg={filters.company !== "all" ? filters.company : inventory[0]?.slug ?? scope.org}
          inventory={inventory}
          scope={scope}
        />
      )}

      {activeTab === "rule-overrides" && (
        <RuleOverridesSection
          active={active}
          canManage={canManage}
          inventory={inventory}
          rules={rules}
          scope={scope}
        />
      )}

      {activeTab === "maintenance" && (
        <MaintenanceWindowsSection
          active={active}
          canManage={canManage}
          inventory={inventory}
          scope={scope}
        />
      )}
    </div>
  );
}

function IPPoliciesSection({
  active,
  canManage,
  defaultOrg,
  inventory,
  scope
}: {
  active: boolean;
  canManage: boolean;
  defaultOrg: string;
  inventory: InventoryOrganization[];
  scope: ApiScope;
}) {
  const [orgSlug, setOrgSlug] = useState(defaultOrg);
  const [policies, setPolicies] = useState<TrafficIPPolicy[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [busyIP, setBusyIP] = useState("");
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [policyFilter, setPolicyFilter] = useState<"all" | "blocked" | "trusted">("all");
  const [search, setSearch] = useState("");
  const [newIP, setNewIP] = useState("");
  const [newPolicy, setNewPolicy] = useState<"blocked" | "trusted">("blocked");
  const [newReason, setNewReason] = useState("");

  useEffect(() => {
    if (!orgSlug && defaultOrg) {
      setOrgSlug(defaultOrg);
    }
  }, [defaultOrg, orgSlug]);

  const reload = useCallback(async () => {
    if (!orgSlug) return;
    setLoading(true);
    setError("");
    try {
      const list = await loadTrafficIPPolicies(scope, orgSlug, 2048);
      setPolicies(list);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [orgSlug, scope]);

  useEffect(() => {
    if (!active || !orgSlug) return;
    void reload();
  }, [active, orgSlug, reload]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return policies.filter((item) => {
      if (policyFilter !== "all" && item.policy !== policyFilter) return false;
      if (!q) return true;
      return [item.ip, item.policy, item.reason, item.updated_by]
        .filter(Boolean)
        .some((value) => String(value).toLowerCase().includes(q));
    });
  }, [policies, policyFilter, search]);

  async function handleAdd(event: FormEvent) {
    event.preventDefault();
    const ip = newIP.trim();
    if (!ip || !orgSlug) return;
    setSaving(true);
    setError("");
    setSuccess("");
    try {
      await updateOrgTrafficIPPolicy(scope, orgSlug, ip, newPolicy, newReason.trim() || `Marked ${newPolicy} from Rules & blocks`);
      setNewIP("");
      setNewReason("");
      setSuccess(`${ip} marked as ${newPolicy} for ${orgSlug}.`);
      await reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  }

  async function handleUpdatePolicy(ip: string, policy: "neutral" | "trusted" | "blocked", reason: string) {
    if (!orgSlug) return;
    setBusyIP(ip);
    setError("");
    setSuccess("");
    try {
      await updateOrgTrafficIPPolicy(scope, orgSlug, ip, policy, reason);
      setSuccess(policy === "neutral" ? `Removed manual policy for ${ip}.` : `Updated ${ip} to ${policy}.`);
      await reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyIP("");
    }
  }

  const blockedCount = policies.filter((item) => item.policy === "blocked").length;
  const trustedCount = policies.filter((item) => item.policy === "trusted").length;

  return (
    <div className="stack">
      {error && <InlineAlert message={error} />}
      {success && <InlineSuccess message={success} />}

      {canManage && (
        <Panel title="Add IP block or allowlist entry">
          <form className="stack" onSubmit={(event) => void handleAdd(event)}>
            <div className="hd wrap" style={{ alignItems: "flex-end", gap: 12 }}>
              <Field label="Company">
                {(control) => (
                  <Select {...control} value={orgSlug} onChange={(event) => setOrgSlug(event.target.value)}>
                    {inventory.map((org) => (
                      <option key={org.id} value={org.slug}>{org.name}</option>
                    ))}
                    {inventory.length === 0 && orgSlug && <option value={orgSlug}>{orgSlug}</option>}
                  </Select>
                )}
              </Field>
              <Field label="IP address">
                {(control) => (
                  <Input
                    {...control}
                    required
                    value={newIP}
                    onChange={(event) => setNewIP(event.target.value)}
                    placeholder="203.0.113.10 or 2001:db8::1"
                  />
                )}
              </Field>
              <Field label="Policy">
                {(control) => (
                  <Select
                    {...control}
                    value={newPolicy}
                    onChange={(event) => setNewPolicy(event.target.value as "blocked" | "trusted")}
                  >
                    <option value="blocked">Block (deny at edge)</option>
                    <option value="trusted">Trust (allowlist)</option>
                  </Select>
                )}
              </Field>
              <Field label="Reason" className="grow">
                {(control) => (
                  <Input
                    {...control}
                    value={newReason}
                    onChange={(event) => setNewReason(event.target.value)}
                    placeholder="Scanner, abuse, office egress, etc."
                  />
                )}
              </Field>
              <Button variant="primary" type="submit" disabled={saving || !newIP.trim() || !orgSlug}>
                {saving ? <Spinner small /> : <UiIcon name="shield" small />}
                Save policy
              </Button>
            </div>
            <p className="note">
              Blocked and trusted IP policies sync automatically to connected AegrailGate edges via the signed IP feed.
            </p>
          </form>
        </Panel>
      )}

      <Panel
        title="Active IP policies"
        action={(
          <div className="hd sp">
            <StatusPill tone="critical" value={`${blockedCount} blocked`} />
            <StatusPill tone="healthy" value={`${trustedCount} trusted`} />
            <Button variant="ghost" disabled={loading} onClick={() => void reload()}>
              {loading ? <Spinner small /> : <UiIcon name="refresh" small />}
              Refresh
            </Button>
          </div>
        )}
      >
        <div className="stack">
          <div className="hd wrap" style={{ alignItems: "flex-end", gap: 12 }}>
            {!canManage && (
              <Field label="Company">
                {(control) => (
                  <Select {...control} value={orgSlug} onChange={(event) => setOrgSlug(event.target.value)}>
                    {inventory.map((org) => (
                      <option key={org.id} value={org.slug}>{org.name}</option>
                    ))}
                  </Select>
                )}
              </Field>
            )}
            <Field label="Filter">
              {(control) => (
                <Select
                  {...control}
                  value={policyFilter}
                  onChange={(event) => setPolicyFilter(event.target.value as "all" | "blocked" | "trusted")}
                >
                  <option value="all">All policies ({policies.length})</option>
                  <option value="blocked">Blocked ({blockedCount})</option>
                  <option value="trusted">Trusted ({trustedCount})</option>
                </Select>
              )}
            </Field>
            <Field label="Search" className="grow">
              {(control) => (
                <Input
                  {...control}
                  type="search"
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                  placeholder="Filter by IP, reason, or operator"
                />
              )}
            </Field>
          </div>

          <ResponsiveTable caption="IP policies">
            <thead>
              <tr>
                <th>IP address</th>
                <th>Policy</th>
                <th>Reason</th>
                <th>Updated by</th>
                <th className="ar">Updated</th>
                {canManage && <th className="ar">Actions</th>}
              </tr>
            </thead>
            <tbody>
              {filtered.map((item) => (
                <tr key={item.ip}>
                  <td><span className="code-inline">{item.ip}</span></td>
                  <td>
                    <StatusPill
                      tone={item.policy === "blocked" ? "critical" : item.policy === "trusted" ? "healthy" : "neutral"}
                      value={item.policy === "blocked" ? "Blocked" : item.policy === "trusted" ? "Trusted" : "Neutral"}
                    />
                  </td>
                  <td>{item.reason || <span className="mu">—</span>}</td>
                  <td className="mu">{item.updated_by || "—"}</td>
                  <td className="ar mu" title={item.updated_at ? formatDate(item.updated_at) : undefined}>
                    {item.updated_at ? formatRelative(item.updated_at) : "—"}
                  </td>
                  {canManage && (
                    <td className="ar" style={{ whiteSpace: "nowrap" }}>
                      <div className="cell-actions" style={{ justifyContent: "flex-end" }}>
                        {item.policy === "blocked" ? (
                          <Button
                            variant="ghost"
                            disabled={busyIP === item.ip}
                            onClick={() => void handleUpdatePolicy(item.ip, "neutral", "Unblocked from Rules & blocks")}
                          >
                            {busyIP === item.ip && <Spinner small />}
                            Unblock
                          </Button>
                        ) : (
                          <>
                            <Button
                              variant="ghost"
                              disabled={busyIP === item.ip}
                              onClick={() => void handleUpdatePolicy(item.ip, "blocked", item.reason || "Blocked from Rules & blocks")}
                            >
                              Block
                            </Button>
                            <Button
                              variant="ghost"
                              disabled={busyIP === item.ip}
                              onClick={() => void handleUpdatePolicy(item.ip, "neutral", "Removed from Rules & blocks")}
                            >
                              Remove
                            </Button>
                          </>
                        )}
                      </div>
                    </td>
                  )}
                </tr>
              ))}
              {filtered.length === 0 && !loading && (
                <tr>
                  <td colSpan={canManage ? 6 : 5}>
                    <EmptyState
                      title="No active IP policies"
                      description="Add an IP above or block one directly from the Live traffic table."
                    />
                  </td>
                </tr>
              )}
            </tbody>
          </ResponsiveTable>
        </div>
      </Panel>
    </div>
  );
}

function RuleOverridesSection({
  active,
  canManage,
  inventory,
  rules,
  scope
}: {
  active: boolean;
  canManage: boolean;
  inventory: InventoryOrganization[];
  rules: RuleDefinition[];
  scope: ApiScope;
}) {
  const [overrides, setOverrides] = useState<HubRuleOverride[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [deletingID, setDeletingID] = useState("");
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [ruleSearch, setRuleSearch] = useState("");

  const [ruleID, setRuleID] = useState(rules[0]?.id ?? "*");
  const [action, setAction] = useState<"mute" | "override_severity">("mute");
  const [overrideSeverity, setOverrideSeverity] = useState("low");
  const [orgSlug, setOrgSlug] = useState("");
  const [projectSlug, setProjectSlug] = useState("");
  const [appSlug, setAppSlug] = useState("");
  const [expiryPreset, setExpiryPreset] = useState("never");
  const [reason, setReason] = useState("");

  const reload = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setOverrides(await loadRuleOverrides(scope));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [scope]);

  useEffect(() => {
    if (!active) return;
    void reload();
  }, [active, reload]);

  const sortedRules = useMemo(
    () => [...rules].sort((left, right) => left.id.localeCompare(right.id)),
    [rules]
  );

  const selectedOrg = inventory.find((org) => org.slug === orgSlug);
  const projects = selectedOrg?.projects ?? [];
  const selectedProject = projects.find((project) => project.slug === projectSlug);
  const apps = useMemo(
    () => (selectedProject?.environments ?? []).flatMap((env) => env.apps),
    [selectedProject]
  );

  const filteredRules = useMemo(() => {
    const q = ruleSearch.trim().toLowerCase();
    if (!q) return sortedRules;
    return sortedRules.filter((rule) =>
      [rule.id, rule.title, rule.category, ...rule.platforms, ...rule.evidence_types]
        .some((value) => value.toLowerCase().includes(q))
    );
  }, [ruleSearch, sortedRules]);

  async function handleCreate(event: FormEvent) {
    event.preventDefault();
    if (!ruleID.trim()) return;
    setSaving(true);
    setError("");
    setSuccess("");
    let expiresAt: string | undefined;
    if (expiryPreset === "24h") {
      expiresAt = new Date(Date.now() + 24 * 3600 * 1000).toISOString();
    } else if (expiryPreset === "7d") {
      expiresAt = new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString();
    } else if (expiryPreset === "30d") {
      expiresAt = new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString();
    }
    try {
      await createRuleOverride(scope, {
        action,
        ...(appSlug ? { app: appSlug } : {}),
        ...(expiresAt ? { expires_at: expiresAt } : {}),
        ...(orgSlug ? { org: orgSlug } : {}),
        ...(action === "override_severity" ? { override_severity: overrideSeverity } : {}),
        ...(projectSlug ? { project: projectSlug } : {}),
        ...(reason.trim() ? { reason: reason.trim() } : {}),
        rule_id: ruleID.trim()
      });
      setReason("");
      setSuccess(`Saved ${action === "mute" ? "mute" : "severity"} override for ${ruleID.trim()}.`);
      await reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  }

  async function handleDelete(id: string) {
    setDeletingID(id);
    setError("");
    setSuccess("");
    try {
      await deleteRuleOverride(scope, id);
      setSuccess("Deleted rule override.");
      await reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setDeletingID("");
    }
  }

  return (
    <div className="stack">
      {error && <InlineAlert message={error} />}
      {success && <InlineSuccess message={success} />}

      {canManage && (
        <Panel title="Create rule override">
          <form className="stack" onSubmit={(event) => void handleCreate(event)}>
            <div className="hd wrap" style={{ alignItems: "flex-end", gap: 12 }}>
              <Field label="Rule" className="grow">
                {(control) => (
                  <Select {...control} value={ruleID} onChange={(event) => setRuleID(event.target.value)}>
                    <option value="*">* (All rules)</option>
                    {sortedRules.map((rule) => (
                      <option key={rule.id} value={rule.id}>{rule.id} — {rule.title}</option>
                    ))}
                  </Select>
                )}
              </Field>
              <Field label="Action">
                {(control) => (
                  <Select
                    {...control}
                    value={action}
                    onChange={(event) => setAction(event.target.value as "mute" | "override_severity")}
                  >
                    <option value="mute">Mute (suppress findings)</option>
                    <option value="override_severity">Override severity</option>
                  </Select>
                )}
              </Field>
              {action === "override_severity" && (
                <Field label="New severity">
                  {(control) => (
                    <Select {...control} value={overrideSeverity} onChange={(event) => setOverrideSeverity(event.target.value)}>
                      <option value="info">Info</option>
                      <option value="low">Low</option>
                      <option value="medium">Medium</option>
                      <option value="high">High</option>
                      <option value="critical">Critical</option>
                    </Select>
                  )}
                </Field>
              )}
              <Field label="Expires">
                {(control) => (
                  <Select {...control} value={expiryPreset} onChange={(event) => setExpiryPreset(event.target.value)}>
                    <option value="never">Never</option>
                    <option value="24h">24 hours</option>
                    <option value="7d">7 days</option>
                    <option value="30d">30 days</option>
                  </Select>
                )}
              </Field>
            </div>

            <div className="hd wrap" style={{ alignItems: "flex-end", gap: 12 }}>
              <Field label="Company scope">
                {(control) => (
                  <Select
                    {...control}
                    value={orgSlug}
                    onChange={(event) => {
                      setOrgSlug(event.target.value);
                      setProjectSlug("");
                      setAppSlug("");
                    }}
                  >
                    <option value="">All companies</option>
                    {inventory.map((org) => <option key={org.id} value={org.slug}>{org.name}</option>)}
                  </Select>
                )}
              </Field>
              <Field label="Site scope">
                {(control) => (
                  <Select
                    {...control}
                    disabled={!orgSlug}
                    value={projectSlug}
                    onChange={(event) => {
                      setProjectSlug(event.target.value);
                      setAppSlug("");
                    }}
                  >
                    <option value="">All sites</option>
                    {projects.map((project) => <option key={project.id} value={project.slug}>{project.name}</option>)}
                  </Select>
                )}
              </Field>
              <Field label="Node / App scope">
                {(control) => (
                  <Select
                    {...control}
                    disabled={!projectSlug}
                    value={appSlug}
                    onChange={(event) => setAppSlug(event.target.value)}
                  >
                    <option value="">All nodes</option>
                    {apps.map((app) => <option key={app.id} value={app.slug}>{app.name}</option>)}
                  </Select>
                )}
              </Field>
              <Field label="Reason" className="grow">
                {(control) => (
                  <Input
                    {...control}
                    value={reason}
                    onChange={(event) => setReason(event.target.value)}
                    placeholder="Why should this rule be muted or adjusted?"
                  />
                )}
              </Field>
              <Button variant="primary" type="submit" disabled={saving || !ruleID}>
                {saving ? <Spinner small /> : <UiIcon name="save" small />}
                Add override
              </Button>
            </div>
          </form>
        </Panel>
      )}

      <Panel
        title="Active rule overrides"
        action={(
          <div className="hd sp">
            <span className="mu sm">{overrides.length} active</span>
            <Button variant="ghost" disabled={loading} onClick={() => void reload()}>
              {loading ? <Spinner small /> : <UiIcon name="refresh" small />}
              Refresh
            </Button>
          </div>
        )}
      >
        <ResponsiveTable caption="Rule overrides">
          <thead>
            <tr>
              <th>Rule ID</th>
              <th>Action</th>
              <th>Scope</th>
              <th>Reason</th>
              <th>Expires</th>
              <th>Created by</th>
              {canManage && <th className="ar">Actions</th>}
            </tr>
          </thead>
          <tbody>
            {overrides.map((item) => (
              <tr key={item.id}>
                <td><span className="code-inline">{item.rule_id}</span></td>
                <td>
                  {item.action === "mute" ? (
                    <StatusPill tone="warning" value="Muted" />
                  ) : (
                    <div className="hd sp">
                      <span className="mu sm">Severity →</span>
                      <SeverityPill value={item.override_severity || "info"} />
                    </div>
                  )}
                </td>
                <td>{formatScopeSummary(item.org, item.project, item.environment, item.app)}</td>
                <td>{item.reason || <span className="mu">—</span>}</td>
                <td className="mu">{item.expires_at ? formatDate(item.expires_at) : "Never"}</td>
                <td className="mu">{item.created_by || "—"}</td>
                {canManage && (
                  <td className="ar">
                    <Button
                      variant="ghost"
                      disabled={deletingID === item.id}
                      onClick={() => void handleDelete(item.id)}
                    >
                      {deletingID === item.id && <Spinner small />}
                      Delete
                    </Button>
                  </td>
                )}
              </tr>
            ))}
            {overrides.length === 0 && !loading && (
              <tr>
                <td colSpan={canManage ? 7 : 6}>
                  <EmptyState title="No rule overrides configured" description="All detection rules are running with their default severities." />
                </td>
              </tr>
            )}
          </tbody>
        </ResponsiveTable>
      </Panel>

      <Panel
        title="Detection rules catalog"
        action={(
          <div className="hd sp" style={{ minWidth: 260 }}>
            <Input
              type="search"
              value={ruleSearch}
              onChange={(event) => setRuleSearch(event.target.value)}
              placeholder="Search rules by ID, title, category"
            />
          </div>
        )}
      >
        <ResponsiveTable caption="Detection rules">
          <thead>
            <tr>
              <th>Rule</th>
              <th>Category</th>
              <th>Platforms</th>
              <th>Evidence</th>
              {canManage && <th className="ar">Action</th>}
            </tr>
          </thead>
          <tbody>
            {filteredRules.map((rule) => (
              <tr key={rule.id}>
                <td>
                  <strong>{rule.title}</strong>
                  <small className="code-inline">{rule.id} · v{rule.version}</small>
                </td>
                <td><StatusPill tone="neutral" value={rule.category} /></td>
                <td className="mu sm">{rule.platforms.join(", ") || "all"}</td>
                <td className="mu sm">{rule.evidence_types.join(", ") || "—"}</td>
                {canManage && (
                  <td className="ar">
                    <Button
                      variant="ghost"
                      onClick={() => {
                        setRuleID(rule.id);
                        window.scrollTo({ behavior: "smooth", top: 0 });
                      }}
                    >
                      Override
                    </Button>
                  </td>
                )}
              </tr>
            ))}
            {filteredRules.length === 0 && (
              <tr>
                <td colSpan={canManage ? 5 : 4}>
                  <EmptyState title="No detection rules match" />
                </td>
              </tr>
            )}
          </tbody>
        </ResponsiveTable>
      </Panel>
    </div>
  );
}

function MaintenanceWindowsSection({
  active,
  canManage,
  inventory,
  scope
}: {
  active: boolean;
  canManage: boolean;
  inventory: InventoryOrganization[];
  scope: ApiScope;
}) {
  const [windows, setWindows] = useState<HubMaintenanceWindow[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [deletingID, setDeletingID] = useState("");
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const [label, setLabel] = useState("");
  const [orgSlug, setOrgSlug] = useState("");
  const [startsAt, setStartsAt] = useState(() => toLocalDateTimeInput(new Date()));
  const [endsAt, setEndsAt] = useState(() => toLocalDateTimeInput(new Date(Date.now() + 2 * 3600 * 1000)));

  const reload = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setWindows(await loadMaintenanceWindows(scope));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [scope]);

  useEffect(() => {
    if (!active) return;
    void reload();
  }, [active, reload]);

  async function handleCreate(event: FormEvent) {
    event.preventDefault();
    if (!label.trim() || !startsAt || !endsAt) return;
    setSaving(true);
    setError("");
    setSuccess("");
    try {
      await createMaintenanceWindow(scope, {
        ends_at: new Date(endsAt).toISOString(),
        label: label.trim(),
        ...(orgSlug ? { org: orgSlug } : {}),
        starts_at: new Date(startsAt).toISOString()
      });
      setLabel("");
      setSuccess("Created maintenance window.");
      await reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  }

  async function handleDelete(id: string) {
    setDeletingID(id);
    setError("");
    setSuccess("");
    try {
      await deleteMaintenanceWindow(scope, id);
      setSuccess("Deleted maintenance window.");
      await reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setDeletingID("");
    }
  }

  const now = Date.now();

  return (
    <div className="stack">
      {error && <InlineAlert message={error} />}
      {success && <InlineSuccess message={success} />}

      {canManage && (
        <Panel title="Schedule maintenance window">
          <form className="hd wrap" style={{ alignItems: "flex-end", gap: 12 }} onSubmit={(event) => void handleCreate(event)}>
            <Field label="Label" className="grow">
              {(control) => (
                <Input
                  {...control}
                  required
                  value={label}
                  onChange={(event) => setLabel(event.target.value)}
                  placeholder="Planned deploy or upgrade window"
                />
              )}
            </Field>
            <Field label="Company">
              {(control) => (
                <Select {...control} value={orgSlug} onChange={(event) => setOrgSlug(event.target.value)}>
                  <option value="">All companies</option>
                  {inventory.map((org) => <option key={org.id} value={org.slug}>{org.name}</option>)}
                </Select>
              )}
            </Field>
            <Field label="Starts">
              {(control) => (
                <Input
                  {...control}
                  type="datetime-local"
                  required
                  value={startsAt}
                  onChange={(event) => setStartsAt(event.target.value)}
                />
              )}
            </Field>
            <Field label="Ends">
              {(control) => (
                <Input
                  {...control}
                  type="datetime-local"
                  required
                  value={endsAt}
                  onChange={(event) => setEndsAt(event.target.value)}
                />
              )}
            </Field>
            <Button variant="primary" type="submit" disabled={saving || !label.trim()}>
              {saving ? <Spinner small /> : <UiIcon name="clock" small />}
              Add window
            </Button>
          </form>
        </Panel>
      )}

      <Panel
        title="Maintenance windows"
        action={(
          <Button variant="ghost" disabled={loading} onClick={() => void reload()}>
            {loading ? <Spinner small /> : <UiIcon name="refresh" small />}
            Refresh
          </Button>
        )}
      >
        <ResponsiveTable caption="Maintenance windows">
          <thead>
            <tr>
              <th>Label</th>
              <th>Scope</th>
              <th>Status</th>
              <th>Starts</th>
              <th>Ends</th>
              <th>Created by</th>
              {canManage && <th className="ar">Actions</th>}
            </tr>
          </thead>
          <tbody>
            {windows.map((item) => {
              const startMs = new Date(item.starts_at).getTime();
              const endMs = new Date(item.ends_at).getTime();
              const status = now >= startMs && now <= endMs ? "Active" : now < startMs ? "Scheduled" : "Ended";
              const tone = status === "Active" ? "warning" : status === "Scheduled" ? "accent" : "neutral";
              return (
                <tr key={item.id}>
                  <td><strong>{item.label}</strong></td>
                  <td>{formatScopeSummary(item.org, item.project, item.environment, item.app)}</td>
                  <td><StatusPill tone={tone} value={status} /></td>
                  <td className="mu">{formatDate(item.starts_at)}</td>
                  <td className="mu">{formatDate(item.ends_at)}</td>
                  <td className="mu">{item.created_by || "—"}</td>
                  {canManage && (
                    <td className="ar">
                      <Button
                        variant="ghost"
                        disabled={deletingID === item.id}
                        onClick={() => void handleDelete(item.id)}
                      >
                        {deletingID === item.id && <Spinner small />}
                        Delete
                      </Button>
                    </td>
                  )}
                </tr>
              );
            })}
            {windows.length === 0 && !loading && (
              <tr>
                <td colSpan={canManage ? 7 : 6}>
                  <EmptyState title="No maintenance windows scheduled" />
                </td>
              </tr>
            )}
          </tbody>
        </ResponsiveTable>
      </Panel>
    </div>
  );
}

function formatScopeSummary(org?: string, project?: string, environment?: string, app?: string) {
  const parts = [org, project, environment, app].filter(Boolean);
  return parts.length > 0 ? parts.join(" / ") : "Global";
}

function toLocalDateTimeInput(date: Date) {
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}
