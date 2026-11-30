import { Button, Select, Tabs } from "@rcooler/react-ui";
import { useState } from "react";
import { browserScriptLabel } from "../model/viewModels";
import type { AllowlistRow, BrowserScriptRow } from "../types";
import { formatCount } from "../utils/formatting";
import { formatRelative } from "../utils/time";
import { EmptyState, InlineAlert, MetricCard, Panel, ResponsiveTable, SeverityPill, StatusPill } from "../components/common";
import { Spinner, UiIcon } from "../components/UiIcon";

type ScriptFilter = "all" | "unallowlisted" | "tag-managers" | "inline";
type ScriptTab = "scripts" | "allowlist";

export function BrowserScriptsPage({
  actionLoading,
  allowlistRows,
  onAllowScript,
  onAllowScripts,
  onUpdateEntries,
  onUpdateEntry,
  scriptRows
}: {
  actionLoading: boolean;
  allowlistRows: AllowlistRow[];
  onAllowScript: (row: BrowserScriptRow) => Promise<void>;
  onAllowScripts: (rows: BrowserScriptRow[]) => Promise<void>;
  onUpdateEntries: (rows: AllowlistRow[], status: string) => Promise<void>;
  onUpdateEntry: (row: AllowlistRow, status: string) => Promise<void>;
  scriptRows: BrowserScriptRow[];
}) {
  const [tab, setTab] = useState<ScriptTab>("scripts");
  const [filter, setFilter] = useState<ScriptFilter>("unallowlisted");
  const [error, setError] = useState("");
  const [selectedScriptKeys, setSelectedScriptKeys] = useState<Set<string>>(() => new Set());
  const [selectedAllowlistKeys, setSelectedAllowlistKeys] = useState<Set<string>>(() => new Set());

  const filteredScripts = scriptRows.filter((row) => {
    switch (filter) {
      case "unallowlisted":
        return !row.allowlisted;
      case "tag-managers":
        return row.script.tag_manager;
      case "inline":
        return isInlineScript(row.script);
      default:
        return true;
    }
  });
  const displayedScripts = filteredScripts.slice(0, 200);
  const selectedScriptRows = displayedScripts.filter((row) => selectedScriptKeys.has(scriptRowKey(row)));
  const allowableScriptRows = selectedScriptRows.filter((row) => !row.allowlisted);
  const allVisibleScriptsSelected = displayedScripts.length > 0 && selectedScriptRows.length === displayedScripts.length;
  const selectedAllowlistRows = allowlistRows.filter((row) => selectedAllowlistKeys.has(allowlistRowKey(row)));
  const allAllowlistRowsSelected = allowlistRows.length > 0 && selectedAllowlistRows.length === allowlistRows.length;

  async function handleAllow(row: BrowserScriptRow) {
    setError("");
    try {
      await onAllowScript(row);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    }
  }

  async function handleEntry(row: AllowlistRow, status: string) {
    setError("");
    try {
      await onUpdateEntry(row, status);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    }
  }

  async function handleBulkAllow() {
    setError("");
    try {
      await onAllowScripts(allowableScriptRows);
      setSelectedScriptKeys(new Set());
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    }
  }

  async function handleBulkEntry(status: string) {
    setError("");
    try {
      await onUpdateEntries(selectedAllowlistRows, status);
      setSelectedAllowlistKeys(new Set());
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    }
  }

  function toggleScript(row: BrowserScriptRow, checked: boolean) {
    setSelectedScriptKeys((current) => {
      const next = new Set(current);
      const key = scriptRowKey(row);
      if (checked) {
        next.add(key);
      } else {
        next.delete(key);
      }
      return next;
    });
  }

  function toggleVisibleScripts(checked: boolean) {
    setSelectedScriptKeys((current) => {
      const next = new Set(current);
      for (const row of displayedScripts) {
        const key = scriptRowKey(row);
        if (checked) {
          next.add(key);
        } else {
          next.delete(key);
        }
      }
      return next;
    });
  }

  function toggleAllowlistEntry(row: AllowlistRow, checked: boolean) {
    setSelectedAllowlistKeys((current) => {
      const next = new Set(current);
      const key = allowlistRowKey(row);
      if (checked) {
        next.add(key);
      } else {
        next.delete(key);
      }
      return next;
    });
  }

  function toggleAllAllowlistEntries(checked: boolean) {
    setSelectedAllowlistKeys((current) => {
      const next = new Set(current);
      for (const row of allowlistRows) {
        const key = allowlistRowKey(row);
        if (checked) {
          next.add(key);
        } else {
          next.delete(key);
        }
      }
      return next;
    });
  }

  const newScripts = scriptRows.filter((row) => !row.allowlisted).length;
  const allowedScripts = scriptRows.length - newScripts;
  const pages = new Set(scriptRows.map((row) => row.script.page_url || row.script.final_url).filter(Boolean)).size;
  const sites = new Set(scriptRows.map((row) => `${row.instance.companySlug}/${row.instance.projectSlug}`)).size;
  const inactiveEntries = allowlistRows.filter((row) => row.entry.status !== "active").length;

  return (
    <>
      {error && <InlineAlert message={error} />}
      <section className="g4" aria-label="Browser script summary">
        <MetricCard label="New scripts" value={newScripts} note="not on the allowlist" tone={newScripts > 0 ? "warning" : "ok"} />
        <MetricCard label="Allowed" value={allowedScripts} note="matched an allowlist entry" />
        <MetricCard label="Pages with scripts" value={pages} note={`on ${sites} site${sites === 1 ? "" : "s"}`} />
        <MetricCard label="Allowlist entries" value={allowlistRows.length} note={`${inactiveEntries} not active`} />
      </section>

      <Tabs
        label="Browser scripts"
        items={[
          { key: "scripts", label: `Scripts (${scriptRows.length})`, current: tab === "scripts", onSelect: () => setTab("scripts") },
          { key: "allowlist", label: `Allowlist (${allowlistRows.length})`, current: tab === "allowlist", onSelect: () => setTab("allowlist") }
        ]}
      />

      {tab === "scripts" && (
        <Panel
          title="Browser scripts"
          action={(
            <Select aria-label="Which scripts" value={filter} onChange={(event) => setFilter(event.target.value as ScriptFilter)}>
              <option value="unallowlisted">Not allow-listed</option>
              <option value="all">All recent scripts</option>
              <option value="tag-managers">Tag managers</option>
              <option value="inline">Inline scripts</option>
            </Select>
          )}
        >
          <div className="selbar" role="group" aria-label="Selected scripts">
            <span className="b">{selectedScriptRows.length} selected</span>
            <Button disabled={actionLoading || allowableScriptRows.length === 0} onClick={() => void handleBulkAllow()}>
              {actionLoading ? <Spinner /> : <UiIcon name="check" />}
              Allow selected
            </Button>
            {selectedScriptRows.length > 0 && (
              <Button variant="ghost" disabled={actionLoading} onClick={() => setSelectedScriptKeys(new Set())}>Clear</Button>
            )}
            {filteredScripts.length > displayedScripts.length && <small className="note">Showing the first {displayedScripts.length} of {filteredScripts.length}.</small>}
          </div>
          <ResponsiveTable caption="Browser scripts">
            <thead>
              <tr>
                <th className="ck-cell">
                  <input
                    aria-label="Select all visible scripts"
                    checked={allVisibleScriptsSelected}
                    disabled={displayedScripts.length === 0}
                    onChange={(event) => toggleVisibleScripts(event.target.checked)}
                    type="checkbox"
                  />
                </th>
                <th>Severity</th>
                <th>Script</th>
                <th>Page</th>
                <th>Company / Site</th>
                <th>Status</th>
                <th className="ar">Seen</th>
                <th><span className="sr">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {displayedScripts.map((row) => {
                const checked = selectedScriptKeys.has(scriptRowKey(row));
                return (
                  <tr className={checked ? "sel" : ""} key={`${row.instance.key}:${row.script.event_id}`}>
                    <td className="ck-cell">
                      <input
                        aria-label={`Select ${browserScriptLabel(row.script)}`}
                        checked={checked}
                        onChange={(event) => toggleScript(row, event.target.checked)}
                        type="checkbox"
                      />
                    </td>
                    <td><SeverityPill value={row.script.severity} /></td>
                    <td style={{ minWidth: 260, maxWidth: 420 }}>
                      <span className="code-inline b">{browserScriptLabel(row.script)}</span>
                      <small>{browserScriptMeta(row.script)} · {row.instance.appName}</small>
                      {row.script.inline_preview && (
                        <pre className="code scrolling" style={{ marginTop: 6 }}>{row.script.inline_preview}{row.script.inline_preview_truncated ? "\n…" : ""}</pre>
                      )}
                    </td>
                    <td style={{ minWidth: 200 }}><span className="code-inline">{row.script.page_url || row.script.final_url || "—"}</span></td>
                    <td style={{ minWidth: 160 }}>{row.instance.companyName}<small>{row.instance.projectName}</small></td>
                    <td>{row.allowlisted ? <StatusPill value="Allowed" tone="healthy" icon="check" /> : <StatusPill value="New" tone="warning" />}</td>
                    <td className="ar mu">{formatRelative(row.script.event_time)}</td>
                    <td>
                      {!row.allowlisted && (
                        <Button variant="ghost" disabled={actionLoading} onClick={() => void handleAllow(row)}>
                          {actionLoading ? <Spinner /> : <UiIcon name="check" />}
                          Allow
                        </Button>
                      )}
                    </td>
                  </tr>
                );
              })}
              {filteredScripts.length === 0 && (
                <tr><td colSpan={8}><EmptyState title="No browser scripts match" /></td></tr>
              )}
            </tbody>
          </ResponsiveTable>
        </Panel>
      )}

      {tab === "allowlist" && (
        <Panel title="Script allowlist" action={<span className="mu sm">entries apply to the company or site shown</span>}>
          <div className="selbar" role="group" aria-label="Selected allowlist entries">
            <span className="b">{selectedAllowlistRows.length} selected</span>
            <Button disabled={actionLoading || selectedAllowlistRows.length === 0} onClick={() => void handleBulkEntry("revoked")}>
              {actionLoading ? <Spinner /> : <UiIcon name="close" />}
              Revoke
            </Button>
            <Button disabled={actionLoading || selectedAllowlistRows.length === 0} onClick={() => void handleBulkEntry("active")}>
              <UiIcon name="check" />
              Reinstate
            </Button>
            {selectedAllowlistRows.length > 0 && (
              <Button variant="ghost" disabled={actionLoading} onClick={() => setSelectedAllowlistKeys(new Set())}>Clear</Button>
            )}
          </div>
          <ResponsiveTable caption="Script allowlist">
            <thead>
              <tr>
                <th className="ck-cell">
                  <input
                    aria-label="Select all allowlist entries"
                    checked={allAllowlistRowsSelected}
                    disabled={allowlistRows.length === 0}
                    onChange={(event) => toggleAllAllowlistEntries(event.target.checked)}
                    type="checkbox"
                  />
                </th>
                <th>Kind</th>
                <th>Value</th>
                <th>Page scope</th>
                <th>Company / Site</th>
                <th>Reason</th>
                <th>Approved by</th>
                <th>Status</th>
                <th className="ar">Updated</th>
                <th><span className="sr">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {allowlistRows.map((row) => {
                const checked = selectedAllowlistKeys.has(allowlistRowKey(row));
                return (
                  <tr className={checked ? "sel" : ""} key={`${row.instance.key}:${row.entry.id}`}>
                    <td className="ck-cell">
                      <input
                        aria-label={`Select ${row.entry.value}`}
                        checked={checked}
                        onChange={(event) => toggleAllowlistEntry(row, event.target.checked)}
                        type="checkbox"
                      />
                    </td>
                    <td><StatusPill value={row.entry.kind} tone="neutral" /></td>
                    <td style={{ minWidth: 200, maxWidth: 320 }}><span className="code-inline">{row.entry.value}</span></td>
                    <td><span className="code-inline">{row.entry.page_url || "all pages"}</span></td>
                    <td style={{ minWidth: 160 }}>{row.instance.companyName}<small>{row.instance.projectName}</small></td>
                    <td>{row.entry.reason || "—"}</td>
                    <td>{row.entry.approved_by || "—"}</td>
                    <td><StatusPill value={row.entry.status} /></td>
                    <td className="ar mu">{formatRelative(row.entry.updated_at)}</td>
                    <td>
                      {row.entry.status === "active" ? (
                        <Button variant="ghost" disabled={actionLoading} onClick={() => void handleEntry(row, "revoked")}>
                          <UiIcon name="close" />
                          Revoke
                        </Button>
                      ) : (
                        <Button variant="ghost" disabled={actionLoading} onClick={() => void handleEntry(row, "active")}>
                          <UiIcon name="check" />
                          Reinstate
                        </Button>
                      )}
                    </td>
                  </tr>
                );
              })}
              {allowlistRows.length === 0 && (
                <tr><td colSpan={10}><EmptyState title="No allowlist entries yet" /></td></tr>
              )}
            </tbody>
          </ResponsiveTable>
        </Panel>
      )}
    </>
  );
}

function browserScriptMeta(script: BrowserScriptRow["script"]) {
  if (isInlineScript(script)) {
    const parts = ["inline script"];
    if (script.inline_bytes) parts.push(`${formatCount(script.inline_bytes)} bytes`);
    if (script.sha256) parts.push(`sha256 ${script.sha256.slice(0, 12)}…`);
    return parts.join(" · ");
  }
  return script.url_redacted ?? script.url ?? script.target;
}

function isInlineScript(script: BrowserScriptRow["script"]) {
  return script.source_type === "inline" || Boolean(script.inline_preview) || (!script.url && !script.url_redacted && Boolean(script.sha256));
}

function scriptRowKey(row: BrowserScriptRow) {
  return `${row.instance.key}:${row.script.event_id}`;
}

function allowlistRowKey(row: AllowlistRow) {
  return `${row.instance.key}:${row.entry.id}`;
}
