import { Button, Field, Input, Select } from "@rcooler/react-ui";
import type { EstateModel } from "../../estate";
import { filterInstances, nodeLabel } from "../model/viewModels";
import type { FilterState, SiteRow } from "../types";
import { UiIcon } from "./UiIcon";

export function GlobalFilters({
  allSites,
  estate,
  filters,
  onChange,
  onReset
}: {
  allSites: SiteRow[];
  estate: EstateModel;
  filters: FilterState;
  onChange: (patch: Partial<FilterState>) => void;
  onReset: () => void;
}) {
  const sites = filters.company === "all" ? allSites : allSites.filter((site) => site.companySlug === filters.company);
  const nodes = [...filterInstances(estate.instances, { ...filters, site: filters.site, node: "all", severity: "all", query: "" })]
    .sort((left, right) => nodeLabel(left).localeCompare(nodeLabel(right)));
  const labelCounts = new Map<string, number>();
  for (const instance of nodes) {
    const label = nodeLabel(instance);
    labelCounts.set(label, (labelCounts.get(label) ?? 0) + 1);
  }
  const active = [filters.company, filters.site, filters.node, filters.severity].some((value) => value !== "all") || filters.query.trim() !== "";
  return (
    <section className="card filters" aria-label="Filters">
      <Field label="Company">
        {(control) => (
          <Select {...control} value={filters.company} onChange={(event) => onChange({ company: event.target.value })}>
            <option value="all">All companies</option>
            {estate.companies.map((company) => <option key={company.companySlug} value={company.companySlug}>{company.companyName}</option>)}
          </Select>
        )}
      </Field>
      <Field label="Site">
        {(control) => (
          <Select {...control} value={filters.site} onChange={(event) => onChange({ site: event.target.value })}>
            <option value="all">All sites</option>
            {sites.map((site) => <option key={site.key} value={site.key}>{site.projectName}</option>)}
          </Select>
        )}
      </Field>
      <Field label="Node">
        {(control) => (
          <Select {...control} value={filters.node} onChange={(event) => onChange({ node: event.target.value })}>
            <option value="all">All nodes</option>
            {nodes.map((instance) => {
              const base = nodeLabel(instance);
              const text = (labelCounts.get(base) ?? 0) > 1 ? `${base} · ${instance.projectName}` : base;
              return <option key={instance.key} value={instance.key}>{text}</option>;
            })}
          </Select>
        )}
      </Field>
      <Field label="Severity">
        {(control) => (
          <Select {...control} value={filters.severity} onChange={(event) => onChange({ severity: event.target.value })}>
            <option value="all">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </Select>
        )}
      </Field>
      <Field label="Search" className="grow">
        {(control) => (
          <Input {...control} type="search" value={filters.query} onChange={(event) => onChange({ query: event.target.value })} placeholder="Project, issue, signal" />
        )}
      </Field>
      <Button variant="ghost" disabled={!active} onClick={onReset}>
        <UiIcon name="close" />
        Reset
      </Button>
    </section>
  );
}
