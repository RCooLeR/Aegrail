import { Card, IconBadge, type Tone } from "@rcooler/react-ui";
import type { CSSProperties } from "react";
import type { CompanyModel, InstanceModel } from "../../estate";
import { buildSiteRows, companiesFromInstances, findingCountLabel, summarizeUniqueAgents } from "../model/viewModels";
import type { DashboardStats } from "../types";
import { formatRelative } from "../utils/time";
import { EmptyState, MetricCard, StatusPill } from "../components/common";
import { UiIcon } from "../components/UiIcon";

const statusTone: Record<string, Tone | undefined> = { critical: "bad", warning: "warn", healthy: "ok" };
const siteColumns = { "--cols": "minmax(140px,2fr) 104px 52px 60px 52px" } as CSSProperties;

export function OverviewPage({
  onCompany,
  stats,
  visibleInstances
}: {
  onCompany: (company: CompanyModel) => void;
  stats: DashboardStats;
  visibleInstances: InstanceModel[];
}) {
  const companies = [...companiesFromInstances(visibleInstances)].sort(compareCompaniesBySeverity);
  const shownCompanies = companies.slice(0, 6);
  const moreCompanies = companies.slice(6);
  const exact = stats.findingCountsExact;

  return (
    <>
      <section className="g4" aria-label="Dashboard status">
        <MetricCard label="Critical" value={findingCountLabel(stats.criticalIssues, exact)} note="open findings" tone={stats.criticalIssues > 0 ? "danger" : "ok"} />
        <MetricCard label="High" value={findingCountLabel(stats.highIssues, exact)} note="open findings" tone={stats.highIssues > 0 ? "warning" : "ok"} />
        <MetricCard label="Agents offline" value={stats.offlineNodes} note="nodes with an agent offline or stale" tone={stats.offlineNodes > 0 ? "warning" : undefined} />
        <MetricCard label="Coverage gaps" value={stats.coverageProblems} note="collectors stale or failing" tone={stats.coverageProblems > 0 ? "warning" : undefined} />
      </section>

      <div className="hd">
        <h2 className="h2">Companies</h2>
        <span className="mu sm">
          worst first · {findingCountLabel(stats.affectedCompanies, exact)} with open issues · {stats.signals} recent signals
        </span>
      </div>

      {companies.length === 0 ? (
        <Card><EmptyState title="No companies match the current filters" /></Card>
      ) : (
        <div className="g2">
          {shownCompanies.map((company) => <CompanyCard company={company} key={company.companySlug} onCompany={onCompany} />)}
        </div>
      )}

      {moreCompanies.length > 0 && (
        <Card title="More companies" actions={<span className="mu sm">{moreCompanies.length} more</span>}>
          {moreCompanies.map((company) => {
            const tone = statusTone[company.status];
            return (
              <button className="dr" key={company.companySlug} type="button" onClick={() => onCompany(company)}>
                <IconBadge icon="building" {...(tone ? { tone } : {})} />
                <div className="grow">
                  <div className="b">{company.companyName}</div>
                  <div className="mu sm">{company.siteCount} sites · {company.instances.length} nodes</div>
                </div>
                <StatusPill value={company.status} />
              </button>
            );
          })}
        </Card>
      )}
    </>
  );
}

function CompanyCard({ company, onCompany }: { company: CompanyModel; onCompany: (company: CompanyModel) => void }) {
  const agents = summarizeUniqueAgents(company.instances);
  const allSites = [...buildSiteRows(company.instances)].sort(compareSitesBySeverity);
  const sites = allSites.slice(0, 12);
  const hiddenSites = allSites.length - sites.length;
  const tone = statusTone[company.status];
  return (
    <section className="card stack" style={{ gap: 12 }}>
      <div className="hd" style={{ flexWrap: "nowrap" }}>
        <IconBadge icon="building" {...(tone ? { tone } : {})} />
        <div className="grow" style={{ minWidth: 0 }}>
          <h2 className="h2 ell">
            <button className="link-cell" type="button" onClick={() => onCompany(company)}>{company.companyName}</button>
          </h2>
          <div className="mu sm ell">{company.statusReason}</div>
        </div>
        <StatusPill value={company.status} icon={company.status === "critical" ? "warning" : company.status === "healthy" ? "check" : undefined} />
      </div>
      <div className="metrics mu sm">
        <span><b>{findingCountLabel(company.openFindings, company.findingCountsExact)}</b> open</span>
        <span><b>{findingCountLabel(company.criticalFindings, company.findingCountsExact)}</b> critical</span>
        <span><b>{company.siteCount}</b> sites</span>
        <span><b>{company.instances.length}</b> nodes</span>
        <span><b>{agents.active}/{agents.total}</b> agents</span>
        <span>last signal <b>{formatRelative(company.lastSignalAt)}</b></span>
      </div>
      <div className="scroll" role="table" aria-label={`${company.companyName} sites`}>
        <div className="tr f th" role="row" style={siteColumns}>
          <span role="columnheader">Site</span>
          <span role="columnheader">Status</span>
          <span role="columnheader" className="ar">Nodes</span>
          <span role="columnheader" className="ar">Agents</span>
          <span role="columnheader" className="ar">Issues</span>
        </div>
        {sites.map((site) => (
          <div className="tr" role="row" style={siteColumns} key={site.key}>
            <span role="cell" className="ell b">{site.projectName}</span>
            <span role="cell"><StatusPill value={site.status} /></span>
            <span role="cell" className="ar num">{site.instances.length}</span>
            <span role="cell" className="ar num">{site.agentActive}/{site.agentCount}</span>
            <span role="cell" className="ar num">{findingCountLabel(site.openIssues, site.findingCountsExact)}</span>
          </div>
        ))}
      </div>
      <div className="hd">
        {hiddenSites > 0 ? <span className="mu sm">+{hiddenSites} more sites</span> : <span />}
        <button className="btn gh sp" type="button" onClick={() => onCompany(company)}>
          Show nodes
          <UiIcon name="chevron-right" />
        </button>
      </div>
    </section>
  );
}

function compareCompaniesBySeverity(left: CompanyModel, right: CompanyModel) {
  return severityRank(right.status) - severityRank(left.status) ||
    right.criticalFindings - left.criticalFindings ||
    right.openFindings - left.openFindings ||
    left.companyName.localeCompare(right.companyName);
}

function severityRank(status: string) {
  switch (status) {
    case "critical": return 3;
    case "warning": return 2;
    case "healthy": return 1;
    default: return 0;
  }
}

function compareSitesBySeverity(left: ReturnType<typeof buildSiteRows>[number], right: ReturnType<typeof buildSiteRows>[number]) {
  return severityRank(right.status) - severityRank(left.status) ||
    right.criticalIssues - left.criticalIssues ||
    right.openIssues - left.openIssues ||
    left.projectName.localeCompare(right.projectName);
}
