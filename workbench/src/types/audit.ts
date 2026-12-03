export type ScannerSource = "axe-core" | "pypdf";

export type SeverityLevel = "critical" | "serious" | "moderate" | "minor";

export type PatchKind = "html_diff" | "pdf_tag_action";

export type ReviewStatus = "PENDING" | "APPROVED" | "REJECTED" | "EDITED";

export type WorkbenchViewState =
  | "loading"
  | "empty"
  | "error"
  | "success"
  | "partial";

export interface FindingEvidence {
  finding_id: string;
  source: ScannerSource;
  rule_id: string;
  severity: SeverityLevel;
  wcag_criterion: string;
  aoda_section: string;
  target_url: string;
  target_selector: string;
  raw_snippet: string;
  component_fingerprint: string;
  raw_scanner_sha256: string;
  description: string;
  affected_pages?: number;
}

export interface RemediationPatch {
  finding_id: string;
  rule_id: string;
  target_selector: string;
  patch_kind: PatchKind;
  before_snippet: string | null;
  after_snippet: string | null;
  pdf_remediation_steps: string[];
  wcag_criterion: string;
  aoda_section: string;
  component_fingerprint: string;
  synthesized_by: "claude" | "deterministic_template" | "human_edit";
}

export interface FindingReview {
  finding_id: string;
  status: ReviewStatus;
  rejection_reason: string | null;
  reviewer_id: string | null;
  signed_at_utc: string | null;
}

export interface AuditTelemetry {
  scan_duration_ms: number;
  llm_input_tokens: number;
  llm_output_tokens: number;
  llm_cost_usd: number;
  audit_price_usd: number;
  estimated_gross_margin_pct: number;
}

export interface AuditBundle {
  audit_id: string;
  org_id: string;
  target_url: string;
  created_at_utc: string;
  findings: FindingEvidence[];
  patches: RemediationPatch[];
  reviews: FindingReview[];
  reviewer_id: string | null;
  signed_at_utc: string | null;
  evidence_digest: string | null;
  telemetry: AuditTelemetry | null;
}

export type DiffStatus = "NEW_REGRESSION" | "FIXED" | "PERSISTENT";

export interface DiffItem {
  component_fingerprint: string;
  rule_id: string;
  status: DiffStatus;
  target_selector: string;
  target_url: string;
}

export interface DiffReport {
  baseline_audit_id: string;
  current_audit_id: string;
  new_regressions: DiffItem[];
  fixed: DiffItem[];
  persistent: DiffItem[];
}

export interface PublishedIssue {
  finding_id: string;
  issue_number: number;
  html_url: string;
  title: string;
}

export interface PublishGitHubResponse {
  audit_id: string;
  issues_created: number;
  issues: PublishedIssue[];
}

export interface MonitorSchedule {
  monitor_id: string;
  org_id: string;
  target_url: string;
  cadence_hours: number;
  crawl: boolean;
  max_pages: number;
  max_pdfs: number;
  baseline_audit_id: string | null;
  last_run_at_utc: string | null;
  enabled: boolean;
  webhook_url: string | null;
  webhook_secret_ref: string | null;
}

export type MonitorRunOutcome = "success" | "failed";
export type MonitorAlertOutcome = "none" | "delivered" | "delivered_unsigned" | "failed";

export interface MonitorRunRecord {
  run_id: string;
  org_id: string;
  monitor_id: string;
  run_at_utc: string;
  run_outcome: MonitorRunOutcome;
  audit_id: string | null;
  alert_outcome: MonitorAlertOutcome;
  pruned: boolean;
  error_detail: string | null;
  new_regressions_count: number | null;
  fixed_count: number | null;
}

export interface MonitorRunResult {
  monitor: MonitorSchedule;
  audit: AuditBundle | null;
  diff: DiffReport | null;
  run_record: MonitorRunRecord | null;
  error: string | null;
}

export interface DueMonitorsResult {
  results: MonitorRunResult[];
  truncated: boolean;
  remaining_due: number;
}

export interface AuditEvent {
  event_id: string;
  org_id: string;
  audit_id: string;
  actor_sub: string;
  action: string;
  detail: string;
  created_at_utc: string;
}

export interface OpsAuditMetrics {
  audits_created: number;
  total_findings: number;
  pending_findings: number;
  reviewed_findings: number;
  review_completion_rate: number | null;
  total_scan_duration_ms: number;
  mean_scan_duration_ms: number | null;
  total_llm_cost_usd: number;
  mean_llm_cost_per_audit_usd: number | null;
  total_audit_price_usd: number;
  mean_gross_margin_pct: number | null;
}

export interface OpsMonitorMetrics {
  monitors_total: number;
  runs_in_window: number;
  successful_runs: number;
  failed_runs: number;
  success_rate: number | null;
  total_new_regressions: number;
  total_fixed: number;
  median_hours_to_resolution: number | null;
  unresolved_regressions: number;
}

export interface OpsMetricsResponse {
  org_id: string;
  window_days: number;
  generated_at_utc: string;
  audits_capped: boolean;
  monitors_capped: boolean;
  audits: OpsAuditMetrics;
  monitors: OpsMonitorMetrics;
  cost_per_audit_usd: number | null;
}

export interface MonitorHealthEntry {
  run_id: string;
  audit_id: string | null;
  run_at_utc: string;
  run_outcome: MonitorRunOutcome;
  new_regressions_count: number | null;
  fixed_count: number | null;
}

export interface MonitorHealthResponse {
  monitor_id: string;
  org_id: string;
  target_url: string;
  enabled: boolean;
  total_runs: number;
  successful_runs: number;
  failed_runs: number;
  success_rate: number | null;
  total_new_regressions: number;
  total_fixed: number;
  last_run_at_utc: string | null;
  last_outcome: MonitorRunOutcome | null;
  recent_runs: MonitorHealthEntry[];
}

export interface RuleKnowledgeEntry {
  rule_id: string;
  severity: SeverityLevel;
  total_findings: number;
  audits_affected: number;
  by_review_status: Record<string, number>;
  last_seen_at_utc: string | null;
}

export interface RuleKnowledgeResponse {
  org_id: string;
  audits_scanned: number;
  capped: boolean;
  rules: RuleKnowledgeEntry[];
}

export type IncidentStatus = "open" | "resolved";

export interface IncidentRecord {
  incident_id: string;
  monitor_id: string;
  org_id: string;
  target_url: string;
  status: IncidentStatus;
  opened_at_utc: string;
  opened_run_id: string;
  resolved_at_utc: string | null;
  new_regressions: number;
  fixed_count: number;
  duration_hours: number | null;
}

export interface IncidentListResponse {
  org_id: string;
  window_days: number;
  generated_at_utc: string;
  monitors_capped: boolean;
  total: number;
  incidents: IncidentRecord[];
}

export type PlaybookSource = "builtin" | "org";

export interface Playbook {
  playbook_id: string;
  org_id: string;
  rule_id: string;
  title: string;
  summary: string;
  steps: string[];
  patch_kind_hint: PatchKind | null;
  wcag_criterion: string;
  aoda_section: string;
  source: PlaybookSource;
  version: number;
  enabled: boolean;
  created_at_utc: string;
  updated_at_utc: string;
}

export type PlaybookOutcomeStatus =
  | "applied"
  | "verified_fixed"
  | "recurred"
  | "dismissed";

export interface PlaybookOutcome {
  outcome_id: string;
  org_id: string;
  playbook_id: string;
  playbook_version: number;
  audit_id: string;
  monitor_id: string | null;
  component_fingerprint: string;
  rule_id: string;
  applied_at_utc: string;
  status: PlaybookOutcomeStatus;
  evidence_run_id: string | null;
  resolved_at_utc: string | null;
}

export interface PlaybookOutcomeStats {
  by_status: Record<string, number>;
  holds_rate: number | null;
}

export interface PlaybookOutcomeListResponse {
  playbook_id: string;
  org_id: string;
  total: number;
  stats: PlaybookOutcomeStats;
  outcomes: PlaybookOutcome[];
}

export type GraphNodeKind = "html_page" | "pdf";
export type GraphEdgeKind = "html_link" | "pdf_link";

export interface GraphNode {
  url: string;
  kind: GraphNodeKind;
  scanned: boolean;
}

export interface GraphEdge {
  source_url: string;
  target_url: string;
  kind: GraphEdgeKind;
}

export interface CrawlGraph {
  audit_id: string;
  org_id: string;
  root_url: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  crawled_at_utc: string;
}

export interface RuleImpactEntry {
  rule_id: string;
  findings: number;
  components: number;
  pages: number;
  worst_severity: SeverityLevel;
}

export interface AuditImpactResponse {
  audit_id: string;
  org_id: string;
  target_url: string;
  rules: RuleImpactEntry[];
}

export interface ComponentRegistryEntry {
  component_fingerprint: string;
  rule_ids: string[];
  audits_affected: number;
  pages_affected: number;
  last_seen_at_utc: string;
}

export interface ComponentRegistryResponse {
  org_id: string;
  total: number;
  capped: boolean;
  components: ComponentRegistryEntry[];
}

export type PolicyEvaluationStatus = "pass" | "warn" | "fail";
export type PolicyClauseStatus = "pass" | "fail";

export interface PolicyRule {
  rule_id: string | null;
  max_open_severity: SeverityLevel;
  required: boolean;
  blocks_export: boolean;
}

export interface Policy {
  policy_id: string;
  org_id: string;
  name: string;
  description: string;
  version: number;
  enabled: boolean;
  is_default: boolean;
  rules: PolicyRule[];
  created_at_utc: string;
  updated_at_utc: string;
}

export interface PolicyClauseResult {
  rule_id: string | null;
  max_open_severity: SeverityLevel;
  required: boolean;
  matched_findings: number;
  worst_severity: SeverityLevel | null;
  status: PolicyClauseStatus;
}

export interface PolicyEvaluation {
  evaluation_id: string;
  org_id: string;
  policy_id: string;
  policy_version: number;
  audit_id: string;
  monitor_id: string | null;
  status: PolicyEvaluationStatus;
  clause_results: PolicyClauseResult[];
  evaluated_at_utc: string;
}
