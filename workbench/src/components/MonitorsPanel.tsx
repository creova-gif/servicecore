"use client";

import React, { useState } from "react";
import type {
  MonitorHealthResponse,
  MonitorRunRecord,
  MonitorSchedule,
} from "@/types/audit";

export interface MonitorsPanelProps {
  monitors: MonitorSchedule[];
  latestMonitorRuns: Record<string, MonitorRunRecord | undefined>;
  monitorTargetUrl: string;
  onMonitorTargetUrlChange: (value: string) => void;
  monitorCadenceHours: number;
  onMonitorCadenceHoursChange: (value: number) => void;
  monitorCrawl: boolean;
  onMonitorCrawlChange: (checked: boolean) => void;
  monitorWebhookUrl: string;
  onMonitorWebhookUrlChange: (value: string) => void;
  monitorWebhookSecretRef: string;
  onMonitorWebhookSecretRefChange: (value: string) => void;
  isCreatingMonitor: boolean;
  onCreateMonitor: (event: React.FormEvent<HTMLFormElement>) => void;
  dueWebhookUrl: string;
  onDueWebhookUrlChange: (value: string) => void;
  isRunningDueMonitors: boolean;
  runningMonitorId: string | null;
  updatingMonitorId: string | null;
  deletingMonitorId: string | null;
  monitorRuns: Record<string, MonitorRunRecord[]>;
  monitorHealth: Record<string, MonitorHealthResponse | undefined>;
  expandedRunsMonitorId: string | null;
  loadingRunsMonitorId: string | null;
  onRunDueMonitors: () => void;
  onRunMonitor: (monitor: MonitorSchedule) => void;
  onToggleMonitor: (monitor: MonitorSchedule) => void;
  onDeleteMonitor: (monitor: MonitorSchedule) => void;
  onToggleMonitorRuns: (monitor: MonitorSchedule) => void;
  onClose: () => void;
}

function formatRunTimestamp(iso: string): string {
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) {
    return iso;
  }
  return new Date(parsed).toISOString().replace("T", " ").slice(0, 19) + "Z";
}

function formatNextRun(m: MonitorSchedule): string {
  if (!m.enabled) {
    return "paused";
  }
  if (!m.last_run_at_utc) {
    return "due now";
  }
  const last = Date.parse(m.last_run_at_utc);
  if (Number.isNaN(last)) {
    return "";
  }
  const remainingMs = last + m.cadence_hours * 3600_000 - Date.now();
  if (remainingMs <= 0) {
    return "due now";
  }
  const hours = Math.floor(remainingMs / 3600_000);
  const minutes = Math.floor((remainingMs % 3600_000) / 60_000);
  if (hours >= 48) {
    return `next ~${Math.floor(hours / 24)}d`;
  }
  return hours > 0 ? `next ~${hours}h` : `next ~${minutes}m`;
}

function formatSchedule(m: MonitorSchedule): string {
  if (m.cadence_hours === 24) {
    return "daily";
  }
  if (m.cadence_hours === 168) {
    return "weekly";
  }
  return `every ${m.cadence_hours}h`;
}

function formatLastRun(iso: string | null): string {
  if (!iso) {
    return "Never";
  }
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) {
    return iso;
  }
  const d = new Date(parsed);
  const weekday = d.toLocaleDateString("en-US", {
    weekday: "short",
    timeZone: "UTC",
  });
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const mm = String(d.getUTCMinutes()).padStart(2, "0");
  return `${weekday} ${hh}:${mm}Z`;
}

type MonitorRowState = "ok" | "regress" | "failed" | "paused" | "never";

function deriveMonitorState(
  m: MonitorSchedule,
  run: MonitorRunRecord | undefined,
): MonitorRowState {
  if (!m.enabled) {
    return "paused";
  }
  if (!run) {
    return "never";
  }
  if (run.run_outcome === "failed") {
    return "failed";
  }
  if (
    (run.new_regressions_count ?? 0) > 0 ||
    run.alert_outcome === "delivered" ||
    run.alert_outcome === "delivered_unsigned"
  ) {
    return "regress";
  }
  return "ok";
}

const STATE_LABEL: Record<MonitorRowState, string> = {
  ok: "● OK",
  regress: "▲ REGRESS",
  failed: "✕ FAILED",
  paused: "❚❚ PAUSED",
  never: "○ NEVER",
};

const STATE_CLASS: Record<MonitorRowState, string> = {
  ok: "text-[var(--accent-verify-deep)]",
  regress: "text-[var(--accent-critical)]",
  failed: "text-[var(--accent-critical)]",
  paused: "text-[var(--ink-muted)]",
  never: "text-[var(--ink-muted)]",
};

/**
 * Recurring monitors management panel for scheduling, listing, and triggering
 * automated accessibility re-scans.
 */
export function MonitorsPanel({
  monitors,
  latestMonitorRuns,
  monitorTargetUrl,
  onMonitorTargetUrlChange,
  monitorCadenceHours,
  onMonitorCadenceHoursChange,
  monitorCrawl,
  onMonitorCrawlChange,
  monitorWebhookUrl,
  onMonitorWebhookUrlChange,
  monitorWebhookSecretRef,
  onMonitorWebhookSecretRefChange,
  isCreatingMonitor,
  onCreateMonitor,
  dueWebhookUrl,
  onDueWebhookUrlChange,
  isRunningDueMonitors,
  runningMonitorId,
  updatingMonitorId,
  deletingMonitorId,
  monitorRuns,
  monitorHealth,
  expandedRunsMonitorId,
  loadingRunsMonitorId,
  onRunDueMonitors,
  onRunMonitor,
  onToggleMonitor,
  onDeleteMonitor,
  onToggleMonitorRuns,
  onClose,
}: MonitorsPanelProps) {
  const [confirmingDeleteId, setConfirmingDeleteId] = useState<string | null>(
    null,
  );

  return (
    <div id="workbench-monitors-panel" className="px-4 lg:px-6 pt-4">
      <section
        aria-label="Recurring monitors"
        className="rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-4 space-y-3"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-xs font-mono font-semibold uppercase tracking-wide text-[var(--ink-primary)]">
            Recurring Monitors ({monitors.length})
          </h2>
          <button
            type="button"
            onClick={onClose}
            className="min-h-[44px] lg:min-h-[28px] px-2.5 rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] font-mono text-[11px] font-semibold text-[var(--ink-primary)] hover:bg-[var(--bg-subtle)]"
          >
            Close
          </button>
        </div>

        <form
          onSubmit={onCreateMonitor}
          className="flex flex-wrap items-center gap-2 border-b border-[var(--border-hairline)] pb-3"
          aria-label="Create recurring monitor"
        >
          <label htmlFor="monitor-target-url" className="sr-only">
            Monitor target URL
          </label>
          <input
            id="monitor-target-url"
            type="url"
            required
            value={monitorTargetUrl}
            onChange={(e) => onMonitorTargetUrlChange(e.target.value)}
            placeholder="https://example.com"
            disabled={isCreatingMonitor}
            className="min-h-[44px] lg:min-h-[32px] flex-1 min-w-[200px] rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 py-1 font-mono text-xs text-[var(--ink-primary)] placeholder:text-[var(--ink-muted)]"
          />
          <label
            htmlFor="monitor-cadence-hours"
            className="inline-flex items-center gap-1.5 text-xs font-mono text-[var(--ink-muted)]"
          >
            Every
            <input
              id="monitor-cadence-hours"
              type="number"
              min={1}
              max={720}
              value={monitorCadenceHours}
              onChange={(e) =>
                onMonitorCadenceHoursChange(
                  Math.max(1, Number(e.target.value) || 24),
                )
              }
              disabled={isCreatingMonitor}
              className="min-h-[44px] lg:min-h-[32px] w-16 rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2 py-1 font-mono text-xs text-[var(--ink-primary)] tabular-nums"
            />
            h
          </label>
          <label className="inline-flex items-center gap-1.5 text-xs font-mono text-[var(--ink-primary)] cursor-pointer select-none">
            <input
              type="checkbox"
              checked={monitorCrawl}
              onChange={(e) => onMonitorCrawlChange(e.target.checked)}
              disabled={isCreatingMonitor}
              className="h-3.5 w-3.5 rounded border-[var(--border-hairline)] accent-[var(--accent-verify)]"
            />
            Crawl
          </label>
          <label htmlFor="monitor-webhook-url" className="sr-only">
            Alert webhook URL
          </label>
          <input
            id="monitor-webhook-url"
            type="url"
            value={monitorWebhookUrl}
            onChange={(e) => onMonitorWebhookUrlChange(e.target.value)}
            placeholder="Alert webhook (optional)"
            disabled={isCreatingMonitor}
            className="min-h-[44px] lg:min-h-[32px] flex-1 min-w-[180px] rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 py-1 font-mono text-xs text-[var(--ink-primary)] placeholder:text-[var(--ink-muted)]"
          />
          <label htmlFor="monitor-webhook-secret-ref" className="sr-only">
            Webhook secret reference
          </label>
          <input
            id="monitor-webhook-secret-ref"
            type="text"
            value={monitorWebhookSecretRef}
            onChange={(e) => onMonitorWebhookSecretRefChange(e.target.value)}
            placeholder="Secret ref (e.g. ACME_INCIDENTS)"
            disabled={isCreatingMonitor}
            pattern="[A-Z0-9_]+"
            className="min-h-[44px] lg:min-h-[32px] w-44 rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 py-1 font-mono text-xs text-[var(--ink-primary)] placeholder:text-[var(--ink-muted)]"
          />
          <button
            type="submit"
            disabled={isCreatingMonitor || !monitorTargetUrl.trim()}
            className="min-h-[44px] lg:min-h-[32px] px-3 py-1 rounded bg-[var(--accent-verify)] text-white text-xs font-semibold hover:opacity-90 disabled:opacity-40"
          >
            {isCreatingMonitor ? "Adding..." : "Add Monitor"}
          </button>
        </form>

        <div
          className="flex flex-wrap items-center gap-2 border-b border-[var(--border-hairline)] pb-3"
          role="group"
          aria-label="Run due monitors"
        >
          <span className="font-mono text-[11px] font-semibold uppercase tracking-wide text-[var(--ink-muted)]">
            Run Due Monitors
          </span>
          <label htmlFor="monitor-due-webhook-url" className="sr-only">
            Optional webhook URL for due monitors
          </label>
          <input
            id="monitor-due-webhook-url"
            type="url"
            value={dueWebhookUrl}
            onChange={(e) => onDueWebhookUrlChange(e.target.value)}
            placeholder="Optional webhook URL (https://...)"
            disabled={isRunningDueMonitors}
            className="min-h-[44px] lg:min-h-[32px] flex-1 min-w-[200px] rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 py-1 font-mono text-xs text-[var(--ink-primary)] placeholder:text-[var(--ink-muted)]"
          />
          <button
            type="button"
            onClick={onRunDueMonitors}
            disabled={isRunningDueMonitors || runningMonitorId !== null}
            className="min-h-[44px] lg:min-h-[32px] px-3 py-1 rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] font-mono text-xs font-semibold text-[var(--ink-primary)] hover:bg-[var(--bg-subtle)] disabled:opacity-40"
          >
            {isRunningDueMonitors ? "Running Due..." : "Run Due"}
          </button>
        </div>

        {monitors.length === 0 ? (
          <p className="text-xs font-mono text-[var(--ink-muted)]">
            No recurring monitors configured yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <div className="min-w-[780px]">
              <div
                className="flex items-center gap-3 border-b-2 border-[var(--ink-primary)] px-4 py-2.5 font-mono text-[10px] font-bold uppercase tracking-[0.06em] text-[var(--ink-muted)]"
                role="row"
              >
                <span className="flex-[1.6] min-w-[180px]">Target</span>
                <span className="flex-1 min-w-[90px]">Schedule</span>
                <span className="flex-[1.2] min-w-[110px]">Last run</span>
                <span className="flex-[1.2] min-w-[110px]">Delta</span>
                <span className="flex-[0.9] min-w-[90px]">State</span>
                <span className="flex-none min-w-[240px] text-right">
                  Actions
                </span>
              </div>
              {monitors.map((m) => {
                const isRunning = runningMonitorId === m.monitor_id;
                const isUpdating = updatingMonitorId === m.monitor_id;
                const isDeleting = deletingMonitorId === m.monitor_id;
                const isBusy =
                  runningMonitorId !== null ||
                  updatingMonitorId !== null ||
                  deletingMonitorId !== null;
                const latestRun = latestMonitorRuns[m.monitor_id];
                const state = deriveMonitorState(m, latestRun);
                const highlighted =
                  state === "regress" || state === "failed";
                return (
                  <div key={m.monitor_id}>
                    <div
                      className={`flex flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3 text-xs ${
                        highlighted
                          ? "bg-[var(--accent-critical-tint)]"
                          : ""
                      }`}
                    >
                      <div className="flex-[1.6] min-w-[180px] space-y-1">
                        <span className="block truncate font-sans font-semibold text-[var(--ink-primary)]">
                          {m.target_url}
                        </span>
                        <div className="flex flex-wrap items-center gap-1.5">
                          {m.crawl ? (
                            <span className="rounded border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--ink-primary)]">
                              Crawl
                            </span>
                          ) : null}
                          {m.webhook_url ? (
                            <span className="rounded border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--ink-primary)]">
                              Alerts
                              {m.webhook_secret_ref ? " (signed)" : ""}
                            </span>
                          ) : null}
                          {m.baseline_audit_id ? (
                            <span className="rounded border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--ink-muted)]">
                              Baseline {m.baseline_audit_id}
                            </span>
                          ) : null}
                        </div>
                      </div>
                      <span className="flex-1 min-w-[90px]">
                        <span className="block font-mono text-[11px] text-[var(--ink-soft)]">
                          {formatSchedule(m)}
                        </span>
                        <span className="block font-mono text-[10px] text-[var(--ink-muted)]">
                          {formatNextRun(m)}
                        </span>
                      </span>
                      <span
                        className="flex-[1.2] min-w-[110px] font-mono text-[11px] text-[var(--ink-soft)]"
                        title={m.last_run_at_utc ?? undefined}
                      >
                        {formatLastRun(m.last_run_at_utc)}
                      </span>
                      <span className="flex-[1.2] min-w-[110px] font-mono text-[11px]">
                        {latestRun &&
                        latestRun.new_regressions_count != null ? (
                          latestRun.new_regressions_count > 0 ? (
                            <span className="font-bold text-[var(--accent-critical)]">
                              ▲ +{latestRun.new_regressions_count} NEW
                            </span>
                          ) : (latestRun.fixed_count ?? 0) > 0 ? (
                            <span className="font-bold text-[var(--accent-verify-deep)]">
                              ▼ −{latestRun.fixed_count} fixed
                            </span>
                          ) : (
                            <span className="text-[var(--ink-muted)]">
                              — unchanged
                            </span>
                          )
                        ) : latestRun &&
                          (latestRun.alert_outcome === "delivered" ||
                            latestRun.alert_outcome ===
                              "delivered_unsigned") ? (
                          <span className="font-bold text-[var(--accent-critical)]">
                            ▲ regression
                          </span>
                        ) : (
                          <span className="text-[var(--ink-muted)]">—</span>
                        )}
                      </span>
                      <span
                        className={`flex-[0.9] min-w-[90px] font-mono text-[11px] font-bold ${STATE_CLASS[state]}`}
                      >
                        {STATE_LABEL[state]}
                      </span>
                      <div className="flex flex-1 flex-wrap items-center justify-end gap-1.5 min-w-[240px]">
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => onToggleMonitor(m)}
                          className="min-h-[44px] lg:min-h-[28px] px-3 py-1 rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] font-mono text-[11px] font-semibold text-[var(--ink-primary)] hover:bg-[var(--bg-subtle)] disabled:opacity-40"
                        >
                          {isUpdating
                            ? m.enabled
                              ? "Pausing..."
                              : "Resuming..."
                            : m.enabled
                              ? "Pause"
                              : "Resume"}
                        </button>
                        {confirmingDeleteId === m.monitor_id ? (
                          <>
                            <button
                              type="button"
                              aria-label={`Confirm delete monitor ${m.target_url}`}
                              disabled={isBusy}
                              onClick={() => {
                                setConfirmingDeleteId(null);
                                onDeleteMonitor(m);
                              }}
                              className="min-h-[44px] lg:min-h-[28px] px-3 py-1 rounded border border-[var(--accent-critical)] bg-[var(--accent-critical)] font-mono text-[11px] font-semibold text-white hover:opacity-90 disabled:opacity-40"
                            >
                              Confirm
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => setConfirmingDeleteId(null)}
                              className="min-h-[44px] lg:min-h-[28px] px-3 py-1 rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] font-mono text-[11px] font-semibold text-[var(--ink-primary)] hover:bg-[var(--bg-subtle)] disabled:opacity-40"
                            >
                              Cancel
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => setConfirmingDeleteId(m.monitor_id)}
                            className="min-h-[44px] lg:min-h-[28px] px-3 py-1 rounded border border-[var(--accent-critical)] bg-[var(--bg-surface)] font-mono text-[11px] font-semibold text-[var(--accent-critical)] hover:bg-[var(--accent-critical-tint)] disabled:opacity-40"
                          >
                            {isDeleting ? "Deleting..." : "Delete"}
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => onRunMonitor(m)}
                          className="min-h-[44px] lg:min-h-[28px] px-3 py-1 rounded border border-[var(--accent-verify)] bg-[var(--accent-verify-tint)] font-mono text-[11px] font-semibold text-[var(--accent-verify)] hover:bg-[var(--accent-verify-line)] disabled:opacity-40"
                        >
                          {isRunning ? "Running..." : "Run Now"}
                        </button>
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => onToggleMonitorRuns(m)}
                          aria-expanded={expandedRunsMonitorId === m.monitor_id}
                          className="min-h-[44px] lg:min-h-[28px] px-3 py-1 rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] font-mono text-[11px] font-semibold text-[var(--ink-primary)] hover:bg-[var(--bg-subtle)] disabled:opacity-40"
                        >
                          {loadingRunsMonitorId === m.monitor_id
                            ? "Loading..."
                            : expandedRunsMonitorId === m.monitor_id
                              ? "Hide History"
                              : "History"}
                        </button>
                      </div>
                    </div>
                    {expandedRunsMonitorId === m.monitor_id ? (
                      <div className="border-t border-[var(--border-hairline)] px-4 py-2">
                        {(() => {
                          const health = monitorHealth[m.monitor_id];
                          if (!health) {
                            return null;
                          }
                          return (
                            <dl className="mb-2 flex flex-wrap items-center gap-x-4 gap-y-1 rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 py-2 font-mono text-[11px]">
                              <div className="flex items-center gap-1.5">
                                <dt className="text-[var(--ink-muted)]">
                                  Runs
                                </dt>
                                <dd className="tabular-nums text-[var(--ink-primary)]">
                                  {health.total_runs}
                                </dd>
                              </div>
                              <div className="flex items-center gap-1.5">
                                <dt className="text-[var(--ink-muted)]">
                                  Success
                                </dt>
                                <dd className="tabular-nums text-[var(--ink-primary)]">
                                  {health.success_rate === null
                                    ? "—"
                                    : `${(health.success_rate * 100).toFixed(0)}%`}
                                </dd>
                              </div>
                              <div className="flex items-center gap-1.5">
                                <dt className="text-[var(--ink-muted)]">
                                  Regressions
                                </dt>
                                <dd className="tabular-nums text-[var(--ink-primary)]">
                                  {health.total_new_regressions}
                                </dd>
                              </div>
                              <div className="flex items-center gap-1.5">
                                <dt className="text-[var(--ink-muted)]">
                                  Fixed
                                </dt>
                                <dd className="tabular-nums text-[var(--ink-primary)]">
                                  {health.total_fixed}
                                </dd>
                              </div>
                              <div className="flex items-center gap-1.5">
                                <dt className="text-[var(--ink-muted)]">
                                  Last outcome
                                </dt>
                                <dd
                                  className={
                                    health.last_outcome === "failed"
                                      ? "font-bold text-[var(--accent-critical)]"
                                      : health.last_outcome === "success"
                                        ? "font-bold text-[var(--accent-verify-deep)]"
                                        : "text-[var(--ink-primary)]"
                                  }
                                >
                                  {health.last_outcome ?? "—"}
                                </dd>
                              </div>
                            </dl>
                          );
                        })()}
                        {(monitorRuns[m.monitor_id] ?? []).length === 0 ? (
                          <p className="font-mono text-[11px] text-[var(--ink-muted)]">
                            No recorded runs yet.
                          </p>
                        ) : (
                          <ul className="space-y-1">
                            {(monitorRuns[m.monitor_id] ?? []).map((run) => (
                              <li
                                key={run.run_id}
                                className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-[var(--ink-muted)]"
                              >
                                <span className="tabular-nums">
                                  {formatRunTimestamp(run.run_at_utc)}
                                </span>
                                <span
                                  className={
                                    run.run_outcome === "failed"
                                      ? "rounded border border-[var(--accent-critical)] px-1.5 py-0.5 text-[var(--accent-critical)]"
                                      : "rounded border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5"
                                  }
                                >
                                  {run.run_outcome}
                                </span>
                                {run.alert_outcome !== "none" ? (
                                  <span className="rounded border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5">
                                    alert: {run.alert_outcome}
                                  </span>
                                ) : null}
                                {run.new_regressions_count != null ? (
                                  <span className="rounded border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5">
                                    {run.new_regressions_count > 0
                                      ? `+${run.new_regressions_count} regressions`
                                      : run.fixed_count != null &&
                                          run.fixed_count > 0
                                        ? `-${run.fixed_count} fixed`
                                        : "no delta"}
                                  </span>
                                ) : null}
                                {run.pruned ? (
                                  <span className="italic">audit pruned</span>
                                ) : run.audit_id ? (
                                  <span className="tabular-nums">
                                    audit: {run.audit_id}
                                  </span>
                                ) : null}
                                {run.error_detail ? (
                                  <span className="truncate text-[var(--accent-critical)]">
                                    {run.error_detail}
                                  </span>
                                ) : null}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    ) : null}
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
