"use client";

import React from "react";
import type {
  ComponentRegistryResponse,
  IncidentListResponse,
  IncidentStatus,
  OpsMetricsResponse,
  Playbook,
  PlaybookOutcome,
  PlaybookOutcomeStatus,
  Policy,
  PolicyEvaluationStatus,
  RuleKnowledgeResponse,
  SeverityLevel,
} from "@/types/audit";
import {
  fetchDefensibilityMarkdown,
  fetchDigestMarkdown,
} from "@/lib/api";

export interface OpsPanelProps {
  metrics: OpsMetricsResponse | null;
  rules: RuleKnowledgeResponse | null;
  incidents: IncidentListResponse | null;
  components: ComponentRegistryResponse | null;
  playbooks: Playbook[] | null;
  outcomes: PlaybookOutcome[] | null;
  policies: Policy[] | null;
  token: string | null;
  days: number;
  onDaysChange: (days: number) => void;
  onRefresh: () => void;
  isLoading: boolean;
  error: string | null;
  onClose: () => void;
}

const SEVERITY_GLYPHS: Record<SeverityLevel, string> = {
  critical: "◆",
  serious: "▲",
  moderate: "■",
  minor: "◇",
};

const INCIDENT_STATUS_COLORS: Record<
  IncidentStatus,
  { fg: string; bg: string }
> = {
  open: { fg: "var(--accent-critical)", bg: "var(--accent-critical-tint)" },
  resolved: { fg: "var(--accent-verify)", bg: "var(--accent-verify-tint)" },
};

const SEVERITY_COLORS: Record<SeverityLevel, { fg: string; bg: string }> = {
  critical: { fg: "var(--accent-critical)", bg: "var(--accent-critical-tint)" },
  serious: { fg: "var(--accent-warn)", bg: "var(--accent-warn-tint)" },
  moderate: { fg: "var(--accent-info)", bg: "var(--accent-info-tint)" },
  minor: { fg: "var(--ink-muted)", bg: "var(--bg-subtle)" },
};

const OUTCOME_STATUS_COLORS: Record<
  PlaybookOutcomeStatus,
  { fg: string; bg: string }
> = {
  applied: { fg: "var(--accent-info)", bg: "var(--accent-info-tint)" },
  verified_fixed: { fg: "var(--accent-verify)", bg: "var(--accent-verify-tint)" },
  recurred: { fg: "var(--accent-critical)", bg: "var(--accent-critical-tint)" },
  dismissed: { fg: "var(--ink-muted)", bg: "var(--bg-subtle)" },
};

const POLICY_STATUS_COLORS: Record<
  PolicyEvaluationStatus,
  { fg: string; bg: string }
> = {
  pass: { fg: "var(--accent-verify)", bg: "var(--accent-verify-tint)" },
  warn: { fg: "var(--accent-warn)", bg: "var(--accent-warn-tint)" },
  fail: { fg: "var(--accent-critical)", bg: "var(--accent-critical-tint)" },
};

const WINDOW_OPTIONS = [7, 30, 90] as const;

function formatUsd(value: number | null | undefined): string {
  if (value === null || value === undefined) {
    return "—";
  }
  return `$${value.toFixed(value < 1 ? 4 : 2)}`;
}

function formatPct(value: number | null | undefined): string {
  if (value === null || value === undefined) {
    return "—";
  }
  return `${(value * 100).toFixed(1)}%`;
}

function formatDurationMs(value: number | null | undefined): string {
  if (value === null || value === undefined) {
    return "—";
  }
  if (value >= 60_000) {
    return `${(value / 60_000).toFixed(1)}m`;
  }
  return `${Math.round(value)}ms`;
}

function formatHours(value: number | null | undefined): string {
  if (value === null || value === undefined) {
    return "—";
  }
  if (value >= 48) {
    return `${(value / 24).toFixed(1)}d`;
  }
  return `${value.toFixed(1)}h`;
}

function formatTimestamp(iso: string | null): string {
  if (!iso) {
    return "—";
  }
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) {
    return iso;
  }
  return new Date(parsed).toISOString().replace("T", " ").slice(0, 16) + "Z";
}

function MetricCard({
  label,
  value,
  hint,
}: {
  label: string;
  value: string;
  hint?: string;
}) {
  return (
    <div className="rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 py-2.5">
      <dt className="font-mono text-[10px] font-bold uppercase tracking-[0.06em] text-[var(--ink-muted)]">
        {label}
      </dt>
      <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-[var(--ink-primary)]">
        {value}
      </dd>
      {hint ? (
        <dd className="mt-0.5 font-mono text-[10px] text-[var(--ink-muted)]">
          {hint}
        </dd>
      ) : null}
    </div>
  );
}

/**
 * Operational Intelligence panel: org-scoped metrics window (audit effort,
 * monitor reliability, cost) plus the accumulated rule knowledge layer.
 */
interface PlaybookRowStats {
  byStatus: Record<string, number>;
  holdsRate: number | null;
  total: number;
}

function playbookStats(
  playbookId: string,
  outcomes: PlaybookOutcome[] | null,
): PlaybookRowStats {
  const byStatus: Record<string, number> = {};
  let total = 0;
  for (const outcome of outcomes ?? []) {
    if (outcome.playbook_id !== playbookId) {
      continue;
    }
    total += 1;
    byStatus[outcome.status] = (byStatus[outcome.status] ?? 0) + 1;
  }
  const resolved =
    (byStatus.verified_fixed ?? 0) + (byStatus.recurred ?? 0);
  return {
    byStatus,
    holdsRate:
      resolved > 0 ? (byStatus.verified_fixed ?? 0) / resolved : null,
    total,
  };
}

export function OpsPanel({
  metrics,
  rules,
  incidents,
  components,
  playbooks,
  outcomes,
  policies,
  token,
  days,
  onDaysChange,
  onRefresh,
  isLoading,
  error,
  onClose,
}: OpsPanelProps) {
  const [expandedPlaybookId, setExpandedPlaybookId] = React.useState<
    string | null
  >(null);
  const [expandedPolicyId, setExpandedPolicyId] = React.useState<
    string | null
  >(null);
  const [downloadingReport, setDownloadingReport] = React.useState<
    "digest" | "defensibility" | null
  >(null);
  const [reportError, setReportError] = React.useState<string | null>(null);
  const audits = metrics?.audits ?? null;

  async function downloadReport(kind: "digest" | "defensibility") {
    if (!token || downloadingReport) {
      return;
    }
    setDownloadingReport(kind);
    setReportError(null);
    try {
      const markdown =
        kind === "digest"
          ? await fetchDigestMarkdown(token, days)
          : await fetchDefensibilityMarkdown(token, days);
      const blob = new Blob([markdown], {
        type: "text/markdown;charset=utf-8",
      });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `servicecore-${kind}-${days}d.md`;
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      URL.revokeObjectURL(url);
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Report download failed.";
      setReportError(message);
    } finally {
      setDownloadingReport(null);
    }
  }
  const monitors = metrics?.monitors ?? null;

  return (
    <section
      id="workbench-ops-panel"
      aria-label="Operational intelligence"
      className="rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-4 space-y-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-xs font-mono font-semibold uppercase tracking-wide text-[var(--ink-primary)]">
            Operational Intelligence
          </h2>
          <p className="text-[11px] font-mono text-[var(--ink-muted)]">
            {metrics
              ? `Last ${metrics.window_days}d · generated ${formatTimestamp(metrics.generated_at_utc)}`
              : "Aggregated audit & monitor telemetry"}
            {metrics && (metrics.audits_capped || metrics.monitors_capped)
              ? " · scan window capped"
              : ""}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div
            className="flex items-center gap-1"
            role="group"
            aria-label="Metrics window"
          >
            {WINDOW_OPTIONS.map((option) => (
              <button
                key={option}
                type="button"
                onClick={() => onDaysChange(option)}
                aria-pressed={days === option}
                className={`min-h-[44px] lg:min-h-[28px] px-2.5 rounded border font-mono text-[11px] font-semibold ${
                  days === option
                    ? "border-[var(--accent-verify)] bg-[var(--accent-verify-tint)] text-[var(--accent-verify)]"
                    : "border-[var(--border-hairline)] bg-[var(--bg-surface)] text-[var(--ink-primary)] hover:bg-[var(--bg-subtle)]"
                }`}
              >
                {option}d
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={onRefresh}
            disabled={isLoading}
            className="min-h-[44px] lg:min-h-[28px] px-2.5 rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] font-mono text-[11px] font-semibold text-[var(--ink-primary)] hover:bg-[var(--bg-subtle)] disabled:opacity-40"
          >
            {isLoading ? "Loading..." : "Refresh"}
          </button>
          <button
            type="button"
            onClick={onClose}
            className="min-h-[44px] lg:min-h-[28px] px-2.5 rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] font-mono text-[11px] font-semibold text-[var(--ink-primary)] hover:bg-[var(--bg-subtle)]"
          >
            Close
          </button>
        </div>
      </div>

      {error ? (
        <div
          role="alert"
          className="rounded border border-[var(--accent-critical)] bg-[var(--accent-critical-tint)] px-3 py-2 font-mono text-xs text-[var(--accent-critical)]"
        >
          {error}
        </div>
      ) : null}

      {isLoading && !metrics ? (
        <p className="font-mono text-xs text-[var(--ink-muted)]">Loading metrics…</p>
      ) : null}

      {audits ? (
        <div>
          <h3 className="mb-2 font-mono text-[10px] font-bold uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            Audit Operations — effort &amp; cost
          </h3>
          <dl className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-2">
            <MetricCard label="Audits" value={String(audits.audits_created)} />
            <MetricCard
              label="Findings"
              value={String(audits.total_findings)}
              hint={`${audits.pending_findings} pending · ${audits.reviewed_findings} reviewed`}
            />
            <MetricCard
              label="Review completion"
              value={formatPct(audits.review_completion_rate)}
            />
            <MetricCard
              label="Mean scan"
              value={formatDurationMs(audits.mean_scan_duration_ms)}
            />
            <MetricCard
              label="LLM cost"
              value={formatUsd(audits.total_llm_cost_usd)}
              hint={`mean ${formatUsd(audits.mean_llm_cost_per_audit_usd)}/audit`}
            />
            <MetricCard
              label="Audit revenue"
              value={formatUsd(audits.total_audit_price_usd)}
            />
            <MetricCard
              label="Gross margin"
              value={
                audits.mean_gross_margin_pct === null
                  ? "—"
                  : `${audits.mean_gross_margin_pct.toFixed(1)}%`
              }
            />
            <MetricCard
              label="Cost / audit"
              value={formatUsd(metrics?.cost_per_audit_usd)}
            />
          </dl>
        </div>
      ) : null}

      {monitors ? (
        <div>
          <h3 className="mb-2 font-mono text-[10px] font-bold uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            Monitor Reliability — service health
          </h3>
          <dl className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-2">
            <MetricCard
              label="Monitors"
              value={String(monitors.monitors_total)}
            />
            <MetricCard
              label="Runs"
              value={String(monitors.runs_in_window)}
              hint={`${monitors.successful_runs} ok · ${monitors.failed_runs} failed`}
            />
            <MetricCard
              label="Success rate"
              value={formatPct(monitors.success_rate)}
            />
            <MetricCard
              label="Regressions"
              value={String(monitors.total_new_regressions)}
              hint={`${monitors.total_fixed} fixed`}
            />
            <MetricCard
              label="Median time to fix"
              value={formatHours(monitors.median_hours_to_resolution)}
              hint="approximate"
            />
            <MetricCard
              label="Unresolved"
              value={String(monitors.unresolved_regressions)}
              hint="open regression episodes"
            />
          </dl>
        </div>
      ) : null}

      {incidents ? (
        <div>
          <h3 className="mb-2 font-mono text-[10px] font-bold uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            Incident History — regression episodes ({incidents.total}
            {incidents.monitors_capped ? ", monitor scan capped" : ""})
          </h3>
          {incidents.incidents.length === 0 ? (
            <p className="font-mono text-xs text-[var(--ink-muted)]">
              No incidents in this window — monitors have not reported
              regressions.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[640px] border-collapse font-mono text-xs">
                <thead>
                  <tr className="border-b-2 border-[var(--ink-primary)] text-left text-[10px] font-bold uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 pr-3">Target</th>
                    <th className="py-2 pr-3">Opened</th>
                    <th className="py-2 pr-3 text-right">Regressions</th>
                    <th className="py-2 pr-3 text-right">Fixed</th>
                    <th className="py-2 pr-3 text-right">Duration</th>
                    <th className="py-2 text-right">Resolved</th>
                  </tr>
                </thead>
                <tbody>
                  {incidents.incidents.map((incident) => {
                    const colors = INCIDENT_STATUS_COLORS[incident.status];
                    return (
                      <tr
                        key={incident.incident_id}
                        className="border-b border-[var(--border-hairline)]"
                      >
                        <td className="py-2 pr-3">
                          <span
                            className="inline-block rounded border px-1.5 py-0.5 text-[10px] font-bold uppercase"
                            style={{
                              color: colors.fg,
                              backgroundColor: colors.bg,
                              borderColor: colors.fg,
                            }}
                          >
                            {incident.status === "open" ? "● OPEN" : "RESOLVED"}
                          </span>
                        </td>
                        <td className="py-2 pr-3 max-w-[220px] truncate text-[var(--ink-primary)]">
                          {incident.target_url}
                        </td>
                        <td className="py-2 pr-3 text-[var(--ink-muted)]">
                          {formatTimestamp(incident.opened_at_utc)}
                        </td>
                        <td className="py-2 pr-3 text-right tabular-nums">
                          {incident.new_regressions}
                        </td>
                        <td className="py-2 pr-3 text-right tabular-nums">
                          {incident.fixed_count}
                        </td>
                        <td className="py-2 pr-3 text-right tabular-nums">
                          {formatHours(incident.duration_hours)}
                        </td>
                        <td className="py-2 text-right text-[var(--ink-muted)]">
                          {formatTimestamp(incident.resolved_at_utc)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : null}

      {rules ? (
        <div>
          <h3 className="mb-2 font-mono text-[10px] font-bold uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            Service Knowledge — rules ({rules.audits_scanned} audits
            {rules.capped ? ", capped" : ""})
          </h3>
          {rules.rules.length === 0 ? (
            <p className="font-mono text-xs text-[var(--ink-muted)]">
              No rule knowledge yet — run audits to accumulate detection
              history.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[640px] border-collapse font-mono text-xs">
                <thead>
                  <tr className="border-b-2 border-[var(--ink-primary)] text-left text-[10px] font-bold uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                    <th className="py-2 pr-3">Rule</th>
                    <th className="py-2 pr-3">Severity</th>
                    <th className="py-2 pr-3 text-right">Findings</th>
                    <th className="py-2 pr-3 text-right">Audits</th>
                    <th className="py-2 pr-3">Review mix</th>
                    <th className="py-2 text-right">Last seen</th>
                  </tr>
                </thead>
                <tbody>
                  {rules.rules.map((rule) => {
                    const colors = SEVERITY_COLORS[rule.severity];
                    const reviewMix = Object.entries(rule.by_review_status)
                      .map(([status, count]) => `${status} ${count}`)
                      .join(" · ");
                    return (
                      <tr
                        key={`${rule.rule_id}:${rule.severity}`}
                        className="border-b border-[var(--border-hairline)]"
                      >
                        <td className="py-2 pr-3 font-semibold text-[var(--ink-primary)]">
                          {rule.rule_id}
                        </td>
                        <td className="py-2 pr-3">
                          <span
                            className="inline-block rounded border px-1.5 py-0.5 text-[10px] font-bold"
                            style={{
                              color: colors.fg,
                              backgroundColor: colors.bg,
                              borderColor: colors.fg,
                            }}
                          >
                            {SEVERITY_GLYPHS[rule.severity]}{" "}
                            {rule.severity.toUpperCase()}
                          </span>
                        </td>
                        <td className="py-2 pr-3 text-right tabular-nums">
                          {rule.total_findings}
                        </td>
                        <td className="py-2 pr-3 text-right tabular-nums">
                          {rule.audits_affected}
                        </td>
                        <td className="py-2 pr-3 text-[var(--ink-soft)]">
                          {reviewMix || "—"}
                        </td>
                        <td className="py-2 text-right text-[var(--ink-muted)]">
                          {formatTimestamp(rule.last_seen_at_utc)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : null}

      {components ? (
        <div>
          <h3 className="mb-2 font-mono text-[10px] font-bold uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            Component Registry — recurring fingerprints ({components.total}
            {components.capped ? ", scan capped" : ""})
          </h3>
          {components.components.length === 0 ? (
            <p className="font-mono text-xs text-[var(--ink-muted)]">
              No component fingerprints yet — run audits to build the
              cross-audit registry.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[640px] border-collapse font-mono text-xs">
                <thead>
                  <tr className="border-b-2 border-[var(--ink-primary)] text-left text-[10px] font-bold uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                    <th className="py-2 pr-3">Fingerprint</th>
                    <th className="py-2 pr-3">Rules</th>
                    <th className="py-2 pr-3 text-right">Audits</th>
                    <th className="py-2 pr-3 text-right">Pages</th>
                    <th className="py-2 text-right">Last seen</th>
                  </tr>
                </thead>
                <tbody>
                  {components.components.map((entry) => (
                    <tr
                      key={entry.component_fingerprint}
                      className="border-b border-[var(--border-hairline)]"
                    >
                      <td className="py-2 pr-3 max-w-[260px] truncate font-semibold text-[var(--ink-primary)]">
                        {entry.component_fingerprint}
                      </td>
                      <td className="py-2 pr-3 text-[var(--ink-soft)]">
                        {entry.rule_ids.join(", ")}
                      </td>
                      <td className="py-2 pr-3 text-right tabular-nums">
                        {entry.audits_affected}
                      </td>
                      <td className="py-2 pr-3 text-right tabular-nums">
                        {entry.pages_affected}
                      </td>
                      <td className="py-2 text-right text-[var(--ink-muted)]">
                        {formatTimestamp(entry.last_seen_at_utc)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : null}

      {playbooks ? (
        <div>
          <h3 className="mb-2 font-mono text-[10px] font-bold uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            Playbooks — remediation runbooks ({playbooks.length})
          </h3>
          {playbooks.length === 0 ? (
            <p className="font-mono text-xs text-[var(--ink-muted)]">
              No playbooks available.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] border-collapse font-mono text-xs">
                <thead>
                  <tr className="border-b-2 border-[var(--ink-primary)] text-left text-[10px] font-bold uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                    <th className="py-2 pr-3">Rule</th>
                    <th className="py-2 pr-3">Title</th>
                    <th className="py-2 pr-3">Source</th>
                    <th className="py-2 pr-3 text-right">Ver</th>
                    <th className="py-2 pr-3">Outcomes</th>
                    <th className="py-2 text-right">Holds rate</th>
                  </tr>
                </thead>
                <tbody>
                  {playbooks.map((playbook) => {
                    const stats = playbookStats(playbook.playbook_id, outcomes);
                    const expanded = expandedPlaybookId === playbook.playbook_id;
                    return (
                      <React.Fragment key={playbook.playbook_id}>
                        <tr
                          className="border-b border-[var(--border-hairline)] cursor-pointer hover:bg-[var(--bg-subtle)]"
                          onClick={() =>
                            setExpandedPlaybookId(
                              expanded ? null : playbook.playbook_id,
                            )
                          }
                        >
                          <td className="py-2 pr-3 font-semibold text-[var(--ink-primary)]">
                            {playbook.rule_id}
                          </td>
                          <td className="py-2 pr-3 max-w-[220px] truncate text-[var(--ink-soft)]">
                            {playbook.title}
                          </td>
                          <td className="py-2 pr-3">
                            <span
                              className="inline-block rounded border px-1.5 py-0.5 text-[10px] font-bold uppercase"
                              style={
                                playbook.source === "org"
                                  ? {
                                      color: "var(--accent-info)",
                                      backgroundColor:
                                        "var(--accent-info-tint)",
                                      borderColor: "var(--accent-info)",
                                    }
                                  : {
                                      color: "var(--ink-muted)",
                                      backgroundColor: "var(--bg-subtle)",
                                      borderColor: "var(--ink-muted)",
                                    }
                              }
                            >
                              {playbook.source}
                            </span>
                          </td>
                          <td className="py-2 pr-3 text-right tabular-nums">
                            v{playbook.version}
                          </td>
                          <td className="py-2 pr-3">
                            {stats.total === 0 ? (
                              <span className="text-[var(--ink-muted)]">—</span>
                            ) : (
                              <span className="inline-flex flex-wrap gap-1">
                                {(
                                  [
                                    "applied",
                                    "verified_fixed",
                                    "recurred",
                                    "dismissed",
                                  ] as PlaybookOutcomeStatus[]
                                ).map((status) => {
                                  const count = stats.byStatus[status] ?? 0;
                                  if (count === 0) {
                                    return null;
                                  }
                                  const colors = OUTCOME_STATUS_COLORS[status];
                                  return (
                                    <span
                                      key={status}
                                      className="inline-block rounded border px-1 py-0.5 text-[9px] font-bold uppercase"
                                      style={{
                                        color: colors.fg,
                                        backgroundColor: colors.bg,
                                        borderColor: colors.fg,
                                      }}
                                      title={status.replace("_", " ")}
                                    >
                                      {status === "verified_fixed"
                                        ? "fixed"
                                        : status === "applied"
                                          ? "applied"
                                          : status}
                                      {" "}
                                      {count}
                                    </span>
                                  );
                                })}
                              </span>
                            )}
                          </td>
                          <td className="py-2 text-right tabular-nums">
                            {formatPct(stats.holdsRate)}
                          </td>
                        </tr>
                        {expanded ? (
                          <tr className="border-b border-[var(--border-hairline)]">
                            <td colSpan={6} className="py-3 pr-3">
                              <p className="text-[var(--ink-soft)]">
                                {playbook.summary}
                              </p>
                              <p className="mt-1 text-[10px] text-[var(--ink-muted)]">
                                {playbook.wcag_criterion} ·{" "}
                                {playbook.aoda_section} · {playbook.steps.length}{" "}
                                steps
                                {!playbook.enabled ? " · disabled" : ""}
                              </p>
                              <ol className="mt-2 list-decimal space-y-0.5 pl-5 text-[var(--ink-soft)]">
                                {playbook.steps.map((step, index) => (
                                  <li key={index}>{step}</li>
                                ))}
                              </ol>
                            </td>
                          </tr>
                        ) : null}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : null}

      {policies ? (
        <div>
          <h3 className="mb-2 font-mono text-[10px] font-bold uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            Policies — org assertion sets ({policies.length})
          </h3>
          {policies.length === 0 ? (
            <p className="font-mono text-xs text-[var(--ink-muted)]">
              No policies configured — verdicts appear here once org policies
              are created (ADR-003).
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[560px] border-collapse font-mono text-xs">
                <thead>
                  <tr className="border-b-2 border-[var(--ink-primary)] text-left text-[10px] font-bold uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                    <th className="py-2 pr-3">Name</th>
                    <th className="py-2 pr-3 text-right">Ver</th>
                    <th className="py-2 pr-3 text-right">Clauses</th>
                    <th className="py-2 pr-3">Flags</th>
                    <th className="py-2 text-right">Updated</th>
                  </tr>
                </thead>
                <tbody>
                  {policies.map((policy) => {
                    const expanded = expandedPolicyId === policy.policy_id;
                    return (
                      <React.Fragment key={policy.policy_id}>
                        <tr
                          className="border-b border-[var(--border-hairline)] cursor-pointer hover:bg-[var(--bg-subtle)]"
                          onClick={() =>
                            setExpandedPolicyId(
                              expanded ? null : policy.policy_id,
                            )
                          }
                        >
                          <td className="py-2 pr-3 font-semibold text-[var(--ink-primary)]">
                            {policy.name}
                            {policy.is_default ? (
                              <span className="ml-2 rounded border border-[var(--accent-info)] bg-[var(--accent-info-tint)] px-1 py-0.5 text-[9px] font-bold uppercase text-[var(--accent-info)]">
                                default
                              </span>
                            ) : null}
                          </td>
                          <td className="py-2 pr-3 text-right tabular-nums">
                            v{policy.version}
                          </td>
                          <td className="py-2 pr-3 text-right tabular-nums">
                            {policy.rules.length}
                          </td>
                          <td className="py-2 pr-3">
                            {!policy.enabled ? (
                              <span className="text-[10px] font-bold uppercase text-[var(--ink-muted)]">
                                disabled
                              </span>
                            ) : (
                              <span className="text-[var(--ink-muted)]">—</span>
                            )}
                          </td>
                          <td className="py-2 text-right text-[var(--ink-muted)]">
                            {formatTimestamp(policy.updated_at_utc)}
                          </td>
                        </tr>
                        {expanded ? (
                          <tr className="border-b border-[var(--border-hairline)]">
                            <td colSpan={5} className="py-3 pr-3">
                              {policy.description ? (
                                <p className="text-[var(--ink-soft)]">
                                  {policy.description}
                                </p>
                              ) : null}
                              <ul className="mt-2 space-y-1">
                                {policy.rules.map((rule, index) => (
                                  <li
                                    key={index}
                                    className="font-mono text-[11px] text-[var(--ink-soft)]"
                                  >
                                    <span className="font-semibold text-[var(--ink-primary)]">
                                      {rule.rule_id ?? "* (any rule)"}
                                    </span>
                                    {" — max "}
                                    {rule.max_open_severity}
                                    {rule.required
                                      ? ""
                                      : " · informational"}
                                    {rule.blocks_export
                                      ? " · blocks export"
                                      : ""}
                                  </li>
                                ))}
                              </ul>
                            </td>
                          </tr>
                        ) : null}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : null}

      <div className="space-y-2">
        <h3 className="text-[11px] font-mono font-semibold uppercase tracking-wide text-[var(--ink-muted)]">
          Reports — markdown exports (last {days}d)
        </h3>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void downloadReport("digest")}
            disabled={!token || downloadingReport !== null}
            className="min-h-[44px] lg:min-h-[28px] px-2.5 rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] font-mono text-[11px] font-semibold text-[var(--ink-primary)] hover:bg-[var(--bg-subtle)] disabled:opacity-40"
          >
            {downloadingReport === "digest"
              ? "Downloading…"
              : "Digest ↓"}
          </button>
          <button
            type="button"
            onClick={() => void downloadReport("defensibility")}
            disabled={!token || downloadingReport !== null}
            className="min-h-[44px] lg:min-h-[28px] px-2.5 rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] font-mono text-[11px] font-semibold text-[var(--ink-primary)] hover:bg-[var(--bg-subtle)] disabled:opacity-40"
          >
            {downloadingReport === "defensibility"
              ? "Downloading…"
              : "Defensibility ↓"}
          </button>
          {reportError ? (
            <p className="font-mono text-[11px] text-[var(--accent-critical)]">
              {reportError}
            </p>
          ) : null}
        </div>
      </div>
    </section>
  );
}
