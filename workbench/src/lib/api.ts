import type {
  AuditBundle,
  AuditEvent,
  AuditImpactResponse,
  ComponentRegistryResponse,
  CrawlGraph,
  DiffReport,
  DueMonitorsResult,
  IncidentListResponse,
  MonitorHealthResponse,
  MonitorRunRecord,
  MonitorRunResult,
  MonitorSchedule,
  OpsMetricsResponse,
  Playbook,
  PlaybookOutcome,
  PlaybookOutcomeListResponse,
  Policy,
  PolicyEvaluation,
  PublishGitHubResponse,
  ReviewStatus,
  RuleKnowledgeResponse,
} from "@/types/audit";

export interface DevTokenResponse {
  token: string;
  org_id: string;
}

export interface CreateAuditOptions {
  crawl?: boolean;
  maxPages?: number;
  maxPdfs?: number;
  signal?: AbortSignal;
}

export interface CreateMonitorOptions {
  cadenceHours?: number;
  crawl?: boolean;
  maxPages?: number;
  maxPdfs?: number;
  webhookUrl?: string;
  webhookSecretRef?: string;
  signal?: AbortSignal;
}

export interface RunDueMonitorsOptions {
  webhookUrl?: string;
  signal?: AbortSignal;
}

export interface PatchFindingReviewPayload {
  status: Exclude<ReviewStatus, "PENDING">;
  rejection_reason?: string | null;
  edited_after_snippet?: string | null;
}

export interface BulkReviewFindingsOptions {
  findingIds?: string[];
  rejectionReason?: string | null;
}

export interface ExportAuditResponse {
  audit_id: string;
  evidence_digest: string;
  html_report: string;
  github_issues_markdown: string;
}

/**
 * Error thrown when the ServiceCore API returns a non-2xx response.
 */
export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

/**
 * Resolve the configured ServiceCore FastAPI base URL without trailing slash.
 */
export function getApiBaseUrl(): string {
  const raw =
    process.env.NEXT_PUBLIC_SERVICECORE_API_URL ?? "http://localhost:8000";
  return raw.replace(/\/+$/, "");
}

async function parseErrorDetail(res: Response): Promise<string> {
  try {
    const data: unknown = await res.json();
    if (
      typeof data === "object" &&
      data !== null &&
      "detail" in data &&
      typeof (data as { detail: unknown }).detail === "string"
    ) {
      return (data as { detail: string }).detail;
    }
  } catch {
    // Ignore non-JSON error bodies and fall back to status text.
  }
  return res.statusText || `HTTP ${res.status}`;
}

async function requestJson<T>(
  path: string,
  init: RequestInit & { token?: string } = {},
): Promise<T> {
  const { token, headers, ...rest } = init;
  const mergedHeaders = new Headers(headers);
  if (!mergedHeaders.has("Content-Type") && rest.body !== undefined) {
    mergedHeaders.set("Content-Type", "application/json");
  }
  if (token) {
    mergedHeaders.set("Authorization", `Bearer ${token}`);
  }

  const res = await fetch(`${getApiBaseUrl()}${path}`, {
    ...rest,
    headers: mergedHeaders,
  });

  if (!res.ok) {
    const detail = await parseErrorDetail(res);
    throw new ApiError(res.status, detail);
  }

  return (await res.json()) as T;
}

/**
 * Mint a local development bearer token when SERVICECORE_DEV_MODE=1 is enabled.
 */
export async function bootstrapDevToken(
  signal?: AbortSignal,
): Promise<DevTokenResponse> {
  return requestJson<DevTokenResponse>("/dev/token", {
    method: "POST",
    signal,
  });
}

/**
 * Fetch all AuditBundles belonging to the authenticated tenant.
 */
export async function fetchAudits(
  token: string,
  signal?: AbortSignal,
): Promise<AuditBundle[]> {
  return requestJson<AuditBundle[]>("/audits", {
    method: "GET",
    token,
    signal,
  });
}

/**
 * Trigger a new accessibility/compliance scan and persist the resulting AuditBundle.
 */
export async function createAudit(
  targetUrl: string,
  token: string,
  options?: CreateAuditOptions,
): Promise<AuditBundle> {
  const payload: Record<string, unknown> = { target_url: targetUrl };
  if (options?.crawl !== undefined) {
    payload.crawl = options.crawl;
  }
  if (options?.maxPages !== undefined) {
    payload.max_pages = options.maxPages;
  }
  if (options?.maxPdfs !== undefined) {
    payload.max_pdfs = options.maxPdfs;
  }
  return requestJson<AuditBundle>("/audits", {
    method: "POST",
    token,
    body: JSON.stringify(payload),
    signal: options?.signal,
  });
}

/**
 * Persist a human-in-the-loop review decision (and optional edited snippet) for a finding.
 */
export async function patchFindingReview(
  token: string,
  auditId: string,
  findingId: string,
  payload: PatchFindingReviewPayload,
): Promise<AuditBundle> {
  return requestJson<AuditBundle>(
    `/audits/${encodeURIComponent(auditId)}/findings/${encodeURIComponent(findingId)}`,
    {
      method: "PATCH",
      token,
      body: JSON.stringify(payload),
    },
  );
}

/**
 * Bulk-review multiple findings (or all pending bound findings) in a single request.
 */
export async function bulkReviewFindings(
  auditId: string,
  status: "APPROVED" | "REJECTED",
  token: string,
  options?: BulkReviewFindingsOptions,
): Promise<AuditBundle> {
  const payload: Record<string, unknown> = { status };
  if (options?.findingIds !== undefined) {
    payload.finding_ids = options.findingIds;
  }
  if (options?.rejectionReason !== undefined) {
    payload.rejection_reason = options.rejectionReason;
  }
  return requestJson<AuditBundle>(
    `/audits/${encodeURIComponent(auditId)}/findings/bulk-review`,
    {
      method: "POST",
      token,
      body: JSON.stringify(payload),
    },
  );
}

/**
 * Sign and export a certified AuditBundle, returning its SHA-256 digest and artifacts.
 */
export async function exportAudit(
  token: string,
  auditId: string,
): Promise<ExportAuditResponse> {
  return requestJson<ExportAuditResponse>(
    `/audits/${encodeURIComponent(auditId)}/export`,
    {
      method: "POST",
      token,
    },
  );
}

/**
 * Export and download a certified AuditBundle PDF, returning the PDF Blob and X-Evidence-Digest header.
 */
export async function exportAuditPdf(
  auditId: string,
  token: string,
): Promise<{ blob: Blob; digest: string | null }> {
  const res = await fetch(
    `${getApiBaseUrl()}/audits/${encodeURIComponent(auditId)}/export/pdf`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
      },
    },
  );

  if (!res.ok) {
    const detail = await parseErrorDetail(res);
    throw new ApiError(res.status, detail);
  }

  const blob = await res.blob();
  const digest = res.headers.get("X-Evidence-Digest");
  return { blob, digest };
}

/**
 * Fetch a component-level regression diff comparing the current audit against a baseline audit.
 */
export async function fetchAuditDiff(
  auditId: string,
  baselineId: string,
  token: string,
  signal?: AbortSignal,
): Promise<DiffReport> {
  return requestJson<DiffReport>(
    `/audits/${encodeURIComponent(auditId)}/diff?baseline_id=${encodeURIComponent(baselineId)}`,
    {
      method: "GET",
      token,
      signal,
    },
  );
}

/**
 * Publish certified audit findings as GitHub issues via the ServiceCore API.
 */
export async function publishAuditToGitHub(
  auditId: string,
  repo: string,
  githubToken: string,
  token: string,
): Promise<PublishGitHubResponse> {
  return requestJson<PublishGitHubResponse>(
    `/audits/${encodeURIComponent(auditId)}/publish/github`,
    {
      method: "POST",
      token,
      body: JSON.stringify({ repo, github_token: githubToken }),
    },
  );
}

/**
 * Fetch all recurring MonitorSchedules belonging to the authenticated tenant.
 */
export async function fetchMonitors(
  token: string,
  signal?: AbortSignal,
): Promise<MonitorSchedule[]> {
  return requestJson<MonitorSchedule[]>("/monitors", {
    method: "GET",
    token,
    signal,
  });
}

/**
 * Create a new recurring MonitorSchedule for a target URL.
 */
export async function createMonitor(
  targetUrl: string,
  token: string,
  options?: CreateMonitorOptions,
): Promise<MonitorSchedule> {
  const payload: Record<string, unknown> = { target_url: targetUrl };
  if (options?.cadenceHours !== undefined) {
    payload.cadence_hours = options.cadenceHours;
  }
  if (options?.crawl !== undefined) {
    payload.crawl = options.crawl;
  }
  if (options?.maxPages !== undefined) {
    payload.max_pages = options.maxPages;
  }
  if (options?.maxPdfs !== undefined) {
    payload.max_pdfs = options.maxPdfs;
  }
  if (options?.webhookUrl !== undefined) {
    payload.webhook_url = options.webhookUrl;
  }
  if (options?.webhookSecretRef !== undefined) {
    payload.webhook_secret_ref = options.webhookSecretRef;
  }
  return requestJson<MonitorSchedule>("/monitors", {
    method: "POST",
    token,
    body: JSON.stringify(payload),
    signal: options?.signal,
  });
}

/**
 * Execute a recurring MonitorSchedule immediately, returning the updated monitor,
 * new AuditBundle, and optional regression DiffReport against the prior baseline.
 */
export async function runMonitor(
  monitorId: string,
  token: string,
  signal?: AbortSignal,
): Promise<MonitorRunResult> {
  return requestJson<MonitorRunResult>(
    `/monitors/${encodeURIComponent(monitorId)}/run`,
    {
      method: "POST",
      token,
      signal,
    },
  );
}

/**
 * Trigger all due MonitorSchedules for the authenticated tenant, optionally
 * delivering a webhook notification, and return their MonitorRunResults.
 */
export async function runDueMonitors(
  token: string,
  options?: RunDueMonitorsOptions,
): Promise<DueMonitorsResult> {
  return requestJson<DueMonitorsResult>("/monitors/run-due", {
    method: "POST",
    token,
    body: JSON.stringify({ webhook_url: options?.webhookUrl || null }),
    signal: options?.signal,
  });
}

/**
 * Export a SARIF 2.1.0 report for an audit from the ServiceCore API.
 */
export async function exportAuditSarif(
  auditId: string,
  token: string,
): Promise<Record<string, unknown>> {
  return requestJson<Record<string, unknown>>(
    `/audits/${encodeURIComponent(auditId)}/export/sarif`,
    {
      method: "GET",
      token,
    },
  );
}

/**
 * Export an audit's findings and review decisions as CSV text.
 */
export async function exportAuditCsv(
  auditId: string,
  token: string,
): Promise<string> {
  const res = await fetch(
    `${getApiBaseUrl()}/audits/${encodeURIComponent(auditId)}/export/csv`,
    {
      method: "GET",
      headers: {
        Authorization: `Bearer ${token}`,
      },
    },
  );

  if (!res.ok) {
    const detail = await parseErrorDetail(res);
    throw new ApiError(res.status, detail);
  }

  return res.text();
}

async function requestText(
  path: string,
  token: string,
  signal?: AbortSignal,
): Promise<string> {
  const res = await fetch(`${getApiBaseUrl()}${path}`, {
    method: "GET",
    headers: { Authorization: `Bearer ${token}` },
    signal,
  });
  if (!res.ok) {
    const detail = await parseErrorDetail(res);
    throw new ApiError(res.status, detail);
  }
  return res.text();
}

/**
 * Fetch the org executive digest rendered as markdown.
 */
export async function fetchDigestMarkdown(
  token: string,
  days?: number,
  signal?: AbortSignal,
): Promise<string> {
  const query = days !== undefined ? `?days=${days}` : "";
  return requestText(`/digest/markdown${query}`, token, signal);
}

/**
 * Fetch the org defensibility report rendered as markdown.
 */
export async function fetchDefensibilityMarkdown(
  token: string,
  days?: number,
  signal?: AbortSignal,
): Promise<string> {
  const query = days !== undefined ? `?days=${days}` : "";
  return requestText(`/defensibility/markdown${query}`, token, signal);
}

/**
 * Fetch persisted MonitorRunRecords for a monitor, newest first.
 */
export async function fetchMonitorRuns(
  monitorId: string,
  token: string,
  options?: { limit?: number; offset?: number; signal?: AbortSignal },
): Promise<MonitorRunRecord[]> {
  const params = new URLSearchParams();
  if (options?.limit !== undefined) {
    params.set("limit", String(options.limit));
  }
  if (options?.offset !== undefined) {
    params.set("offset", String(options.offset));
  }
  const query = params.toString();
  return requestJson<MonitorRunRecord[]>(
    `/monitors/${encodeURIComponent(monitorId)}/runs${query ? `?${query}` : ""}`,
    {
      method: "GET",
      token,
      signal: options?.signal,
    },
  );
}

/**
 * Update a recurring MonitorSchedule (e.g. pause/resume or adjust cadence).
 * Pass `null` for webhook_url/webhook_secret_ref to clear the stored value.
 */
export async function updateMonitor(
  monitorId: string,
  updates: {
    enabled?: boolean;
    cadence_hours?: number;
    crawl?: boolean;
    webhook_url?: string | null;
    webhook_secret_ref?: string | null;
  },
  token: string,
): Promise<MonitorSchedule> {
  return requestJson<MonitorSchedule>(
    `/monitors/${encodeURIComponent(monitorId)}`,
    {
      method: "PATCH",
      token,
      body: JSON.stringify(updates),
    },
  );
}

/**
 * Delete a recurring MonitorSchedule by ID.
 */
export async function deleteMonitor(
  monitorId: string,
  token: string,
): Promise<{ deleted: boolean }> {
  return requestJson<{ deleted: boolean }>(
    `/monitors/${encodeURIComponent(monitorId)}`,
    {
      method: "DELETE",
      token,
    },
  );
}

/**
 * Delete an AuditBundle by ID.
 */
export async function deleteAudit(
  auditId: string,
  token: string,
): Promise<{ deleted: boolean }> {
  return requestJson<{ deleted: boolean }>(
    `/audits/${encodeURIComponent(auditId)}`,
    {
      method: "DELETE",
      token,
    },
  );
}

/**
 * Fetch aggregated operational metrics (reliability, effort, cost, recovery)
 * for the authenticated tenant over a trailing window.
 */
export async function fetchOpsMetrics(
  token: string,
  days = 30,
  signal?: AbortSignal,
): Promise<OpsMetricsResponse> {
  return requestJson<OpsMetricsResponse>(
    `/ops/metrics?days=${encodeURIComponent(String(days))}`,
    {
      method: "GET",
      token,
      signal,
    },
  );
}

/**
 * Fetch aggregated reliability telemetry for a single monitor.
 */
export async function fetchMonitorHealth(
  monitorId: string,
  token: string,
  signal?: AbortSignal,
): Promise<MonitorHealthResponse> {
  return requestJson<MonitorHealthResponse>(
    `/monitors/${encodeURIComponent(monitorId)}/health`,
    {
      method: "GET",
      token,
      signal,
    },
  );
}

/**
 * Fetch the org-scoped rule knowledge layer aggregated across audit history.
 */
export async function fetchKnowledgeRules(
  token: string,
  signal?: AbortSignal,
): Promise<RuleKnowledgeResponse> {
  return requestJson<RuleKnowledgeResponse>("/knowledge/rules", {
    method: "GET",
    token,
    signal,
  });
}

/**
 * Fetch derived incident history (regression episodes) for the tenant.
 */
export async function fetchIncidents(
  token: string,
  days = 90,
  signal?: AbortSignal,
): Promise<IncidentListResponse> {
  return requestJson<IncidentListResponse>(
    `/incidents?days=${encodeURIComponent(String(days))}&limit=50`,
    {
      method: "GET",
      token,
      signal,
    },
  );
}

/**
 * Fetch the effective playbook set (org rows + unshadowed builtins).
 */
export async function fetchPlaybooks(
  token: string,
  signal?: AbortSignal,
): Promise<Playbook[]> {
  return requestJson<Playbook[]>("/playbooks", {
    method: "GET",
    token,
    signal,
  });
}

/**
 * Fetch org-scoped playbook outcomes, optionally filtered.
 */
export async function fetchPlaybookOutcomes(
  token: string,
  filters?: { playbookId?: string; status?: string },
  signal?: AbortSignal,
): Promise<PlaybookOutcome[]> {
  const params = new URLSearchParams({ limit: "500" });
  if (filters?.playbookId) {
    params.set("playbook_id", filters.playbookId);
  }
  if (filters?.status) {
    params.set("status", filters.status);
  }
  return requestJson<PlaybookOutcome[]>(`/playbook-outcomes?${params.toString()}`, {
    method: "GET",
    token,
    signal,
  });
}

/**
 * Fetch per-playbook outcome stats and history.
 */
export async function fetchPlaybookOutcomeStats(
  playbookId: string,
  token: string,
  signal?: AbortSignal,
): Promise<PlaybookOutcomeListResponse> {
  return requestJson<PlaybookOutcomeListResponse>(
    `/playbooks/${encodeURIComponent(playbookId)}/outcomes`,
    {
      method: "GET",
      token,
      signal,
    },
  );
}

/**
 * Mark an open playbook outcome as dismissed (terminal).
 */
export async function dismissPlaybookOutcome(
  outcomeId: string,
  token: string,
): Promise<PlaybookOutcome> {
  return requestJson<PlaybookOutcome>(
    `/playbook-outcomes/${encodeURIComponent(outcomeId)}/dismiss`,
    {
      method: "POST",
      token,
    },
  );
}

/**
 * Fetch the persisted crawl graph for an audit (ADR-004). 404 when the audit
 * predates graph persistence or the bundle is missing.
 */
export async function fetchAuditGraph(
  auditId: string,
  token: string,
  signal?: AbortSignal,
): Promise<CrawlGraph> {
  return requestJson<CrawlGraph>(
    `/audits/${encodeURIComponent(auditId)}/graph`,
    {
      method: "GET",
      token,
      signal,
    },
  );
}

/**
 * Fetch the per-rule impact breakdown for an audit (ADR-004).
 */
export async function fetchAuditImpact(
  auditId: string,
  token: string,
  signal?: AbortSignal,
): Promise<AuditImpactResponse> {
  return requestJson<AuditImpactResponse>(
    `/audits/${encodeURIComponent(auditId)}/impact`,
    {
      method: "GET",
      token,
      signal,
    },
  );
}

/**
 * Fetch the cross-audit component-fingerprint registry (ADR-004).
 */
export async function fetchComponentRegistry(
  token: string,
  signal?: AbortSignal,
): Promise<ComponentRegistryResponse> {
  return requestJson<ComponentRegistryResponse>("/knowledge/components?limit=100", {
    method: "GET",
    token,
    signal,
  });
}

/**
 * Fetch org-authored policies (ADR-003), newest updated first.
 */
export async function fetchPolicies(
  token: string,
  signal?: AbortSignal,
): Promise<Policy[]> {
  return requestJson<Policy[]>("/policies", {
    method: "GET",
    token,
    signal,
  });
}

/**
 * Fetch policy verdicts recorded for one audit (ADR-003).
 */
export async function fetchAuditPolicyEvaluations(
  auditId: string,
  token: string,
  signal?: AbortSignal,
): Promise<PolicyEvaluation[]> {
  return requestJson<PolicyEvaluation[]>(
    `/audits/${encodeURIComponent(auditId)}/policy-evaluations`,
    {
      method: "GET",
      token,
      signal,
    },
  );
}

/**
 * Fetch immutable compliance audit trail events for an AuditBundle.
 */
export async function fetchAuditEvents(
  auditId: string,
  token: string,
  signal?: AbortSignal,
): Promise<AuditEvent[]> {
  return requestJson<AuditEvent[]>(
    `/audits/${encodeURIComponent(auditId)}/events`,
    {
      method: "GET",
      token,
      signal,
    },
  );
}
