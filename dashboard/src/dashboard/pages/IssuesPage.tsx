import { Button, Progress, Segmented, Select } from "@rcooler/react-ui";
import { useEffect, useMemo, useRef, useState } from "react";
import type { RuleDefinition } from "../../types";
import { EmptyState, InlineAlert, Panel, ResponsiveTable, SeverityPill, StatusPill } from "../components/common";
import { Spinner, UiIcon } from "../components/UiIcon";
import { issueStatusLabel, nodeLabel } from "../model/viewModels";
import type { IssueQueuePageSize, IssueRow } from "../types";
import { formatRelative } from "../utils/time";

const issueQueuePageSizes: IssueQueuePageSize[] = [25, 50, 100, 250, 500, "all"];
const virtualIssueRowHeight = 96;
const issueStatusOptions = [
  { value: "open", label: "New" },
  { value: "all", label: "All" },
  { value: "acknowledged", label: "Acknowledged" },
  { value: "resolved", label: "Fixed" },
  { value: "false_positive", label: "False positive" }
] as const;
type IssueStatusFilter = (typeof issueStatusOptions)[number]["value"];

function isIssueStatusFilter(value: string): value is IssueStatusFilter {
  return issueStatusOptions.some((option) => option.value === value);
}
const virtualIssueOverscan = 8;

export function IssuesPage({
  actionLoading,
  error,
  issueRows,
  loadedCount,
  loading,
  matchedTotal,
  matchedTotalExact,
  onNext,
  onPrevious,
  onIssue,
  onBulkStatus,
  onPageSize,
  onStatus,
  onStatusFilter,
  page,
  pageCount,
  pageSize,
  queueKey,
  ruleByID,
  selectedIssue,
  status
}: {
  actionLoading: boolean;
  error: string;
  issueRows: IssueRow[];
  loadedCount: number;
  loading: boolean;
  matchedTotal: number;
  matchedTotalExact: boolean;
  onNext: () => Promise<void>;
  onPrevious: () => void;
  onIssue: (row: IssueRow) => void;
  onBulkStatus: (rows: IssueRow[], status: string) => Promise<void>;
  onPageSize: (pageSize: IssueQueuePageSize) => void;
  onStatus: (row: IssueRow, status: string) => void;
  onStatusFilter: (status: string) => void;
  page: number;
  pageCount: number;
  pageSize: IssueQueuePageSize;
  queueKey: string;
  ruleByID: Map<string, RuleDefinition>;
  selectedIssue?: IssueRow;
  status: string;
}) {
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());
  const showAll = pageSize === "all";
  const selectedRows = useMemo(
    () => issueRows.filter((row) => selectedKeys.has(issueRowKey(row))),
    [issueRows, selectedKeys]
  );
  const allVisibleSelected = !showAll && issueRows.length > 0 && issueRows.every((row) => selectedKeys.has(issueRowKey(row)));
  const firstMatch = issueRows.length > 0 ? (showAll ? 1 : page * pageSize + 1) : 0;
  const lastMatch = issueRows.length > 0 ? firstMatch + issueRows.length - 1 : 0;

  useEffect(() => {
    setSelectedKeys(new Set());
  }, [page, queueKey]);

  function toggleRow(row: IssueRow, checked: boolean) {
    setSelectedKeys((current) => {
      const next = new Set(current);
      const key = issueRowKey(row);
      if (checked) {
        next.add(key);
      } else {
        next.delete(key);
      }
      return next;
    });
  }

  function toggleVisible(checked: boolean) {
    if (showAll) {
      return;
    }
    setSelectedKeys((current) => {
      const next = new Set(current);
      for (const row of issueRows) {
        const key = issueRowKey(row);
        if (checked) {
          next.add(key);
        } else {
          next.delete(key);
        }
      }
      return next;
    });
  }

  async function handleBulkStatus(nextStatus: string) {
    try {
      await onBulkStatus(selectedRows, nextStatus);
      setSelectedKeys(new Set());
    } catch {
      // The controller already exposes the error in the global action banner.
    }
  }

  const tableProps: IssueQueueTableProps = {
    actionLoading,
    allVisibleSelected,
    issueRows,
    loading,
    onIssue,
    onStatus,
    onToggleRow: toggleRow,
    onToggleVisible: toggleVisible,
    ruleByID,
    selectedIssue,
    selectedKeys,
    selectAllEnabled: !showAll
  };

  return (
    <Panel
      title="Issue queue"
      action={(
        <div className="inline-field">
          <label className="mu sm b" htmlFor="issue-page-size">Per page</label>
          <Select
            id="issue-page-size"
            value={String(pageSize)}
            onChange={(event) => onPageSize(parseIssueQueuePageSize(event.target.value))}
          >
            {issueQueuePageSizes.map((value) => (
              <option key={value} value={value}>{value === "all" ? "Show all" : value}</option>
            ))}
          </Select>
        </div>
      )}
    >
      <Segmented
        label="Status"
        options={issueStatusOptions}
        value={isIssueStatusFilter(status) ? status : "open"}
        onChange={onStatusFilter}
      />
      {error && <InlineAlert message={error} />}
      {showAll && loading && (
        <div className="stack" style={{ gap: 6 }} aria-live="polite">
          <span className="hd" style={{ gap: 8 }}>
            <Spinner small />
            {matchedTotalExact
              ? `Loading all issues: ${loadedCount} of ${matchedTotal}`
              : `Loading all issues: ${loadedCount} loaded`}
          </span>
          {matchedTotalExact && matchedTotal > 0 && (
            <Progress label="Issues loaded" value={Math.min(loadedCount, matchedTotal)} max={matchedTotal} valueText={`${loadedCount} of ${matchedTotal}`} />
          )}
          <small className="note">Changing the filter or page size cancels this load.</small>
        </div>
      )}
      <div className="selbar" role="group" aria-label="Selected issues">
        <span className="b">{selectedRows.length} selected</span>
        <Button disabled={actionLoading || selectedRows.length === 0} onClick={() => void handleBulkStatus("acknowledged")}>
          {actionLoading ? <Spinner /> : <UiIcon name="check" />}
          Acknowledge
        </Button>
        <Button disabled={actionLoading || selectedRows.length === 0} onClick={() => void handleBulkStatus("resolved")}>
          <UiIcon name="wrench" />
          Fixed
        </Button>
        <Button disabled={actionLoading || selectedRows.length === 0} onClick={() => void handleBulkStatus("false_positive")}>
          <UiIcon name="close" />
          False positive
        </Button>
        {selectedRows.length > 0 && (
          <Button variant="ghost" disabled={actionLoading} onClick={() => setSelectedKeys(new Set())}>
            Clear
          </Button>
        )}
        {showAll && <small className="note">Select all is off in Show all mode; single rows can still be selected.</small>}
      </div>
      {showAll
        ? <VirtualizedIssueQueueTable {...tableProps} resetKey={queueKey} />
        : <StandardIssueQueueTable {...tableProps} />}
      <div className="hd" aria-label="Issue pagination">
        <span className="mu sm">{issueRangeLabel(showAll, loading, loadedCount, firstMatch, lastMatch, matchedTotal, matchedTotalExact)}</span>
        {showAll ? (
          <span className="mu sm sp">{loading ? "Loading all matches" : "All matches"}</span>
        ) : (
          <div className="hd sp" style={{ gap: 8 }}>
            <Button disabled={page === 0 || loading} onClick={onPrevious}>
              <UiIcon name="chevron-left" />
              Previous
            </Button>
            <span className="mu sm num">{matchedTotalExact && matchedTotal === 0 ? "No pages" : `Page ${page + 1} of ${pageCount}`}</span>
            <Button disabled={loading || !matchedTotalExact || page >= pageCount - 1} onClick={() => void onNext()}>
              {loading && <Spinner />}
              Next
              <UiIcon name="chevron-right" />
            </Button>
          </div>
        )}
      </div>
    </Panel>
  );
}

type IssueQueueTableProps = {
  actionLoading: boolean;
  allVisibleSelected: boolean;
  issueRows: IssueRow[];
  loading: boolean;
  onIssue: (row: IssueRow) => void;
  onStatus: (row: IssueRow, status: string) => void;
  onToggleRow: (row: IssueRow, checked: boolean) => void;
  onToggleVisible: (checked: boolean) => void;
  ruleByID: Map<string, RuleDefinition>;
  selectedIssue?: IssueRow;
  selectedKeys: Set<string>;
  selectAllEnabled: boolean;
};

function StandardIssueQueueTable(props: IssueQueueTableProps) {
  return (
    <ResponsiveTable caption="Issues">
      <IssueTableHead {...props} />
      <tbody>
        {props.issueRows.map((row) => <IssueTableRow key={issueRowKey(row)} {...props} row={row} />)}
        {props.issueRows.length === 0 && <IssueTableEmpty loading={props.loading} />}
      </tbody>
    </ResponsiveTable>
  );
}

function VirtualizedIssueQueueTable(props: IssueQueueTableProps & { resetKey: string }) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const viewportHeight = scrollRef.current?.clientHeight ?? 640;
  const visibleCapacity = Math.ceil(viewportHeight / virtualIssueRowHeight) + virtualIssueOverscan * 2;
  const rawStart = Math.max(0, Math.floor(scrollTop / virtualIssueRowHeight) - virtualIssueOverscan);
  const start = Math.min(rawStart, Math.max(0, props.issueRows.length - visibleCapacity));
  const end = Math.min(props.issueRows.length, start + visibleCapacity);
  const visibleRows = props.issueRows.slice(start, end);
  const topSpace = start * virtualIssueRowHeight;
  const bottomSpace = Math.max(0, (props.issueRows.length - end) * virtualIssueRowHeight);

  useEffect(() => {
    setScrollTop(0);
    if (scrollRef.current) {
      scrollRef.current.scrollTop = 0;
    }
  }, [props.resetKey]);

  return (
    <div
      aria-busy={props.loading}
      aria-label="All matching issues"
      className="issue-virtual-scroll"
      onScroll={(event) => setScrollTop(event.currentTarget.scrollTop)}
      ref={scrollRef}
      role="region"
      tabIndex={0}
    >
      <table className="tbl">
        <IssueTableHead {...props} />
        <tbody>
          {topSpace > 0 && <VirtualSpacer height={topSpace} />}
          {visibleRows.map((row) => <IssueTableRow key={issueRowKey(row)} {...props} row={row} virtual />)}
          {bottomSpace > 0 && <VirtualSpacer height={bottomSpace} />}
          {props.issueRows.length === 0 && <IssueTableEmpty loading={props.loading} />}
        </tbody>
      </table>
    </div>
  );
}

function IssueTableHead({ allVisibleSelected, issueRows, onToggleVisible, selectAllEnabled }: IssueQueueTableProps) {
  return (
    <thead>
      <tr>
        <th className="ck-cell">
          <input
            aria-label={selectAllEnabled ? "Select all visible issues" : "Select all is off in Show all mode"}
            checked={selectAllEnabled && allVisibleSelected}
            disabled={!selectAllEnabled || issueRows.length === 0}
            onChange={(event) => onToggleVisible(event.target.checked)}
            type="checkbox"
          />
        </th>
        <th>Severity</th>
        <th>Issue</th>
        <th>Company / Site</th>
        <th>Node</th>
        <th>Service</th>
        <th>Status</th>
        <th className="ar">Last seen</th>
      </tr>
    </thead>
  );
}

function IssueTableRow({
  onIssue,
  onToggleRow,
  row,
  ruleByID,
  selectedIssue,
  selectedKeys,
  virtual = false
}: IssueQueueTableProps & { row: IssueRow; virtual?: boolean }) {
  const checked = selectedKeys.has(issueRowKey(row));
  const classes = ["go", checked || selectedIssue?.finding.id === row.finding.id ? "sel" : "", virtual ? "issue-virtual-row" : ""].filter(Boolean).join(" ");
  return (
    <tr className={classes} onClick={() => onIssue(row)}>
      <td className="ck-cell" onClick={(event) => event.stopPropagation()}>
        <input
          aria-label={`Select ${row.finding.title}`}
          checked={checked}
          onChange={(event) => onToggleRow(row, event.target.checked)}
          type="checkbox"
        />
      </td>
      <td><SeverityPill value={row.finding.severity} /></td>
      <td style={{ minWidth: 260 }}>
        <button className="link-cell clamp" type="button" onClick={(event) => { event.stopPropagation(); onIssue(row); }}>
          {row.finding.title}
        </button>
        <small className="clamp">{ruleByID.get(row.finding.rule_id)?.category ?? row.finding.rule_id}</small>
      </td>
      <td style={{ minWidth: 160 }}>{row.instance.companyName}<small>{row.instance.projectName}</small></td>
      <td>{nodeLabel(row.instance)}</td>
      <td>{row.service}</td>
      <td><StatusPill value={issueStatusLabel(row.finding.status, row.finding.status_reason)} /></td>
      <td className="ar mu">{formatRelative(row.finding.last_event_at)}</td>
    </tr>
  );
}

function IssueTableEmpty({ loading }: { loading: boolean }) {
  return (
    <tr><td colSpan={8}><EmptyState title={loading ? "Loading matching issues…" : "No issues match"} /></td></tr>
  );
}

function VirtualSpacer({ height }: { height: number }) {
  return <tr aria-hidden="true" className="issue-virtual-spacer"><td colSpan={8} style={{ height }} /></tr>;
}

function issueRangeLabel(
  showAll: boolean,
  loading: boolean,
  loadedCount: number,
  firstMatch: number,
  lastMatch: number,
  matchedTotal: number,
  matchedTotalExact: boolean
) {
  if (showAll) {
    if (loading) {
      return matchedTotalExact
        ? `Loading ${loadedCount} of ${matchedTotal} matching issues`
        : `Loading all matching issues (${loadedCount} loaded)`;
    }
    if (matchedTotalExact) {
      return matchedTotal > 0 ? `Showing all ${matchedTotal} matching issues` : "No matching issues";
    }
    return `${lastMatch} matching issues loaded; exact total unavailable`;
  }
  if (!matchedTotalExact) {
    return "Exact matching issue total unavailable";
  }
  return matchedTotal > 0
    ? `Showing ${firstMatch}-${lastMatch} of ${matchedTotal} matching issues`
    : "No matching issues";
}

function parseIssueQueuePageSize(value: string): IssueQueuePageSize {
  if (value === "all") {
    return "all";
  }
  const parsed = Number(value);
  return parsed === 25 || parsed === 50 || parsed === 100 || parsed === 250 || parsed === 500 ? parsed : 50;
}

function issueRowKey(row: IssueRow) {
  return `${row.instance.key}:${row.finding.id}`;
}
