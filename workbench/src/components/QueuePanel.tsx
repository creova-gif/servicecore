"use client";

import React from "react";
import type {
  FindingEvidence,
  FindingReview,
  ReviewStatus,
  SeverityLevel,
  WorkbenchViewState,
} from "@/types/audit";

export type QueueFilter = "ALL" | ReviewStatus;

export interface QueueCounts {
  total: number;
  pending: number;
  approved: number;
  edited: number;
  rejected: number;
  signed: number;
}

export function assertNever(value: never): never {
  throw new Error(`Unhandled discriminated union member: ${String(value)}`);
}

export function getSeverityMeta(severity: SeverityLevel): {
  label: string;
  className: string;
} {
  switch (severity) {
    case "critical":
      return {
        label: "◆ CRITICAL",
        className:
          "border-[var(--accent-critical)] text-[var(--accent-critical)] bg-[var(--accent-critical-tint)]",
      };
    case "serious":
      return {
        label: "▲ SERIOUS",
        className:
          "border-[var(--accent-warn)] text-[var(--accent-warn)] bg-[var(--accent-warn-tint)]",
      };
    case "moderate":
      return {
        label: "■ MODERATE",
        className:
          "border-[var(--accent-info)] text-[var(--accent-info)] bg-[var(--accent-info-tint)]",
      };
    case "minor":
      return {
        label: "◇ MINOR",
        className:
          "border-[var(--border-hairline)] text-[var(--ink-muted)] bg-[var(--bg-surface)]",
      };
    default:
      return assertNever(severity);
  }
}

export function getStatusMeta(status: ReviewStatus): {
  label: string;
  className: string;
} {
  switch (status) {
    case "PENDING":
      return {
        label: "PENDING",
        className:
          "border-[var(--accent-warn)] text-[var(--accent-warn)] bg-[var(--accent-warn-tint)]",
      };
    case "APPROVED":
      return {
        label: "APPROVED",
        className:
          "border-[var(--accent-verify)] text-[var(--accent-verify)] bg-[var(--accent-verify-tint)]",
      };
    case "EDITED":
      return {
        label: "EDITED",
        className:
          "border-[var(--accent-verify)] text-[var(--accent-verify)] bg-[var(--accent-verify-tint)]",
      };
    case "REJECTED":
      return {
        label: "REJECTED",
        className:
          "border-[var(--border-hairline)] text-[var(--ink-muted)] bg-[var(--bg-subtle)]",
      };
    default:
      return assertNever(status);
  }
}

export interface QueuePanelProps {
  counts: QueueCounts;
  progressPct: number;
  filter: QueueFilter;
  onFilterChange: (filter: QueueFilter) => void;
  searchQuery: string;
  onSearchQueryChange: (query: string) => void;
  viewState: WorkbenchViewState;
  filteredFindings: FindingEvidence[];
  reviewById: Map<string, FindingReview>;
  activeFindingId: string | null;
  onSelectFinding: (findingId: string) => void;
  onCloseDrawer: () => void;
  closeButtonRef?: React.RefObject<HTMLButtonElement | null>;
  pendingBoundCount: number;
  onBulkApproveBound: () => void;
  isBulkApproving?: boolean;
  severityCounts?: Record<SeverityLevel, number>;
  severityFilter?: SeverityLevel | "ALL";
  onSeverityFilterChange?: (severity: SeverityLevel | "ALL") => void;
}

/**
 * Triage queue panel displaying signing progress, status filter pills, search input,
 * and selectable findings for both the desktop sidebar and mobile drawer.
 */
export function QueuePanel({
  counts,
  progressPct,
  filter,
  onFilterChange,
  searchQuery,
  onSearchQueryChange,
  viewState,
  filteredFindings,
  reviewById,
  activeFindingId,
  onSelectFinding,
  onCloseDrawer,
  closeButtonRef,
  pendingBoundCount,
  onBulkApproveBound,
  isBulkApproving = false,
  severityCounts,
  severityFilter = "ALL",
  onSeverityFilterChange,
}: QueuePanelProps) {
  return (
    <div className="flex h-full flex-col bg-[var(--bg-surface)] border-r border-[var(--border-hairline)]">
      <div className="flex items-center justify-between border-b border-[var(--border-hairline)] px-4 py-3">
        <div>
          <h2 className="text-base font-semibold tracking-tight text-[var(--ink-primary)]">
            Triage Queue
          </h2>
          <p className="text-xs text-[var(--ink-muted)] font-mono tabular-nums">
            {counts.signed}/{counts.total} signed · {counts.pending} pending
          </p>
        </div>
        <button
          ref={closeButtonRef}
          type="button"
          onClick={onCloseDrawer}
          className="lg:hidden min-h-[44px] min-w-[44px] inline-flex items-center justify-center rounded border border-[var(--border-hairline)] text-sm font-medium text-[var(--ink-primary)] hover:bg-[var(--bg-subtle)]"
          aria-label="Close queue drawer"
        >
          Close
        </button>
      </div>

      {/* Progress bar */}
      <div className="px-4 py-2 border-b border-[var(--border-hairline)]">
        <div
          role="progressbar"
          aria-label="Triage signing progress"
          aria-valuenow={counts.signed}
          aria-valuemin={0}
          aria-valuemax={counts.total}
          className="h-2 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]"
        >
          <div
            className="h-full transition-all duration-200"
            style={{
              width: `${progressPct}%`,
              backgroundColor:
                counts.pending === 0
                  ? "var(--accent-verify)"
                  : "var(--accent-warn)",
            }}
          />
        </div>
      </div>

      {severityCounts && counts.total > 0 ? (
        <div className="border-b border-[var(--border-hairline)] px-4 py-2">
          <div className="mb-1 flex items-baseline justify-between gap-2">
            <span className="font-mono text-[10px] font-bold tracking-[0.08em] text-[var(--ink-primary)]">
              FINDINGS BY SEVERITY — {counts.total} TOTAL
            </span>
            <span className="font-mono text-[10px] text-[var(--ink-muted)]">
              automated detections, not violations
            </span>
          </div>
          <div
            role="img"
            aria-label={`Severity distribution: ${(
              ["critical", "serious", "moderate", "minor"] as const
            )
              .map((sev) => `${sev} ${severityCounts[sev]}`)
              .join(", ")}`}
            className="flex h-2.5 w-full overflow-hidden rounded-sm border border-[var(--ink-primary)]"
          >
            {(
              [
                ["critical", "var(--accent-critical)"],
                ["serious", "var(--accent-warn)"],
                ["moderate", "var(--accent-info)"],
                ["minor", "var(--ink-muted)"],
              ] as const
            ).map(([sev, color]) =>
              severityCounts[sev] > 0 ? (
                <div
                  key={sev}
                  style={{
                    flexGrow: severityCounts[sev],
                    backgroundColor: color,
                  }}
                />
              ) : null,
            )}
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-1 font-mono text-[10px] tabular-nums">
            <button
              type="button"
              onClick={() => onSeverityFilterChange?.("ALL")}
              className={`min-h-[44px] lg:min-h-[24px] rounded border px-1.5 py-0.5 font-semibold ${
                severityFilter === "ALL"
                  ? "border-[var(--ink-primary)] bg-[var(--ink-primary)] text-[var(--bg-surface)]"
                  : "border-[var(--border-hairline)] text-[var(--ink-muted)] hover:bg-[var(--bg-subtle)]"
              }`}
            >
              ALL {counts.total}
            </button>
            {(
              [
                ["critical", "◆", "var(--accent-critical)", "var(--accent-critical-tint)"],
                ["serious", "▲", "var(--accent-warn)", "var(--accent-warn-tint)"],
                ["moderate", "■", "var(--accent-info)", "var(--accent-info-tint)"],
                ["minor", "◇", "var(--ink-muted)", "var(--bg-subtle)"],
              ] as const
            ).map(([sev, glyph, color, tint]) => {
              const active = severityFilter === sev;
              return (
                <button
                  key={sev}
                  type="button"
                  onClick={() => onSeverityFilterChange?.(sev)}
                  aria-pressed={active}
                  className="min-h-[44px] lg:min-h-[24px] rounded border px-1.5 py-0.5"
                  style={{
                    borderColor: active ? color : "var(--border-hairline)",
                    color: active ? color : "var(--ink-muted)",
                    backgroundColor: active ? tint : "transparent",
                    fontWeight: active ? 700 : 400,
                  }}
                >
                  {glyph} {severityCounts[sev]}
                </button>
              );
            })}
          </div>
        </div>
      ) : null}

      {/* Filter pills */}
      <div
        className="flex flex-wrap gap-1.5 border-b border-[var(--border-hairline)] px-4 py-2.5"
        role="group"
        aria-label="Filter findings by review status"
      >
        {(
          [
            { key: "ALL", label: "All", count: counts.total },
            { key: "PENDING", label: "Pending", count: counts.pending },
            { key: "APPROVED", label: "Approved", count: counts.approved },
            { key: "EDITED", label: "Edited", count: counts.edited },
            { key: "REJECTED", label: "Rejected", count: counts.rejected },
          ] as const
        ).map((pill) => {
          const active = filter === pill.key;
          return (
            <button
              key={pill.key}
              type="button"
              onClick={() => onFilterChange(pill.key)}
              className={`min-h-[44px] lg:min-h-[28px] px-2.5 py-1 rounded text-xs font-medium border transition-colors tabular-nums ${
                active
                  ? "bg-[var(--ink-primary)] text-[var(--bg-surface)] border-[var(--ink-primary)]"
                  : "bg-[var(--bg-surface)] text-[var(--ink-muted)] border-[var(--border-hairline)] hover:bg-[var(--bg-subtle)]"
              }`}
            >
              {pill.label} ({pill.count})
            </button>
          );
        })}
      </div>

      {pendingBoundCount > 0 ? (
        <div className="border-b border-[var(--border-hairline)] px-4 py-2">
          <button
            type="button"
            disabled={isBulkApproving}
            onClick={onBulkApproveBound}
            className="w-full min-h-[44px] lg:min-h-[32px] px-3 py-1.5 rounded bg-[var(--accent-verify)] text-white text-xs font-semibold hover:opacity-90 disabled:opacity-40 transition-opacity tabular-nums"
          >
            {isBulkApproving
              ? "Approving..."
              : `Approve All Bound (${pendingBoundCount})`}
          </button>
        </div>
      ) : null}

      {/* Search input */}
      <div className="flex items-center gap-1.5 border-b border-[var(--border-hairline)] px-4 py-2">
        <input
          type="search"
          value={searchQuery}
          onChange={(e) => onSearchQueryChange(e.target.value)}
          placeholder="Search rule, WCAG, selector, engine..."
          aria-label="Search findings by rule, WCAG, selector, or engine"
          className="min-h-[44px] lg:min-h-[28px] w-full rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 py-1 font-mono text-xs text-[var(--ink-primary)] placeholder:text-[var(--ink-muted)]"
        />
        {searchQuery ? (
          <button
            type="button"
            onClick={() => onSearchQueryChange("")}
            className="min-h-[44px] lg:min-h-[28px] shrink-0 rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-2 py-1 font-mono text-xs text-[var(--ink-muted)] hover:bg-[var(--bg-subtle)] hover:text-[var(--ink-primary)]"
          >
            Clear
          </button>
        ) : null}
      </div>

      {/* Queue list */}
      <div className="flex-1 overflow-y-auto divide-y divide-[var(--border-hairline)]">
        {viewState === "loading" ? (
          <div className="p-4 space-y-3" aria-label="Loading findings queue">
            <div className="text-xs font-mono text-[var(--ink-muted)]">
              Stage 2/3 · Deduplicating &amp; synthesizing patches...
            </div>
            {[0, 1, 2, 3].map((idx) => (
              <div
                key={idx}
                className="p-3 rounded border border-[var(--border-hairline)] space-y-2"
              >
                <div className="h-4 w-2/3 rounded skeleton-shimmer" />
                <div className="h-3 w-1/2 rounded skeleton-shimmer" />
              </div>
            ))}
          </div>
        ) : filteredFindings.length === 0 ? (
          <div className="p-6 text-sm text-[var(--ink-muted)]">
            No findings match the current filter.
          </div>
        ) : (
          filteredFindings.map((finding) => {
            const rev = reviewById.get(finding.finding_id);
            const status = rev?.status ?? "PENDING";
            const statusMeta = getStatusMeta(status);
            const sevMeta = getSeverityMeta(finding.severity);
            const isSelected = activeFindingId === finding.finding_id;

            return (
              <button
                key={finding.finding_id}
                type="button"
                onClick={() => onSelectFinding(finding.finding_id)}
                aria-current={isSelected ? "true" : undefined}
                className={`w-full text-left px-4 py-3 transition-colors min-h-[44px] ${
                  isSelected
                    ? "bg-[var(--accent-verify-tint)] border-l-2 border-l-[var(--accent-verify)]"
                    : "bg-[var(--bg-surface)] hover:bg-[var(--bg-canvas)]"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-[var(--ink-primary)] truncate">
                    {finding.rule_id}
                  </span>
                  <span
                    className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${statusMeta.className}`}
                  >
                    {statusMeta.label}
                  </span>
                </div>
                <div className="mt-1 flex items-center justify-between gap-2 text-xs text-[var(--ink-muted)]">
                  <span className="truncate">{finding.wcag_criterion}</span>
                  <span
                    className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium ${sevMeta.className}`}
                  >
                    {sevMeta.label}
                  </span>
                </div>
                <div className="mt-1 flex items-center justify-between text-[11px] font-mono text-[var(--ink-muted)] tabular-nums">
                  <span className="truncate">{finding.source}</span>
                  {finding.affected_pages ? (
                    <span>{finding.affected_pages} pages</span>
                  ) : null}
                </div>
              </button>
            );
          })
        )}
      </div>
    </div>
  );
}
