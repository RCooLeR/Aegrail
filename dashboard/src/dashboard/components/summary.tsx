// Small summaries shared by the Nodes and Settings pages: a node's services, its collectors as
// chips, and the counts of the registered inventory.
import { Plate } from "@rcooler/react-ui";
import type { CollectorState, InstanceModel } from "../../estate";
import type { InventoryOrganization } from "../../types";
import { serviceFromCollector } from "../model/viewModels";
import type { IssueRow } from "../types";
import { formatRelative } from "../utils/time";
import { kitTone, MetricCard, StatusPill } from "./common";

const serviceIcon = {
  files: "document",
  database: "database",
  logs: "list",
  browser: "monitor",
  config: "sliders"
} as const;

/** One tile per collector of a node: state, what it last saw and its open issues. */
export function ServiceGrid({ instance, issueRows }: { instance: InstanceModel; issueRows: IssueRow[] }) {
  return (
    <div className="g3">
      {instance.collectors.map((collector) => {
        const service = serviceFromCollector(collector.key);
        const openIssues = issueRows.filter((row) => row.service === service && row.finding.status === "open").length;
        const tone = collector.status === "disabled" ? undefined : kitTone(collector.status);
        return (
          <Plate
            key={collector.key}
            icon={serviceIcon[collector.key as keyof typeof serviceIcon] ?? "layers"}
            {...(tone ? { tone } : {})}
            title={service}
            detail={`${collector.detail} · last scan ${formatRelative(collector.lastSeenAt)} · ${openIssues} open`}
            aside={<StatusPill value={collector.status} />}
          />
        );
      })}
    </div>
  );
}

/** A node's collectors as chips, disabled ones without colour. */
export function CollectorBadges({ collectors }: { collectors: CollectorState[] }) {
  return (
    <div className="hd" style={{ gap: 6 }}>
      {collectors.map((collector) => (
        <StatusPill key={collector.key} value={collector.label} tone={collector.status === "disabled" ? "neutral" : collector.status} />
      ))}
    </div>
  );
}

/** Counts of the registered companies, sites and nodes. */
export function InventorySummary({ organizations }: { organizations: InventoryOrganization[] }) {
  const sites = organizations.reduce((total, organization) => total + organization.projects.length, 0);
  const nodes = organizations.reduce((total, organization) =>
    total + organization.projects.reduce((projectTotal, project) =>
      projectTotal + project.environments.reduce((environmentTotal, environment) => environmentTotal + Math.max(environment.apps.length, 1), 0),
      0
    ),
    0
  );
  return (
    <div className="g3">
      <MetricCard label="Companies" value={organizations.length} />
      <MetricCard label="Sites" value={sites} />
      <MetricCard label="Nodes" value={nodes} />
    </div>
  );
}
