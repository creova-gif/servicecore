from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from servicecore.crawler import CrawlConfig, SiteCrawlScanner, extract_crawl_graph
from servicecore.exporter import (
    diff_bundles,
    export_github_issues,
    export_pdf,
    sign_bundle,
    verify_bundle,
)
from servicecore.ops import remove_audit_components
from servicecore.sarif import export_sarif
from servicecore.scanners import PdfUaInspector, ScannerBackend, WebAxeScanner
from servicecore.schemas import (
    SEVERITY_GLYPHS,
    AuditBundle,
    AuditEvent,
    AuditTelemetry,
    CrawlGraph,
    FindingEvidence,
    FindingReview,
    ScannerError,
    SSRFBlockedError,
    UnsignedFindingError,
)
from servicecore.store import SQLiteAuditStore, prune_audits, prune_monitor_runs
from servicecore.synthesizer import ClaudeSynthesizer, deduplicate_findings

__all__ = ["build_parser", "main", "run_audit"]


def _select_scanner(
    target: str,
    *,
    crawl: bool = False,
    max_pages: int = 5,
    max_pdfs: int = 5,
) -> ScannerBackend:
    if target.lower().split("?", 1)[0].endswith(".pdf"):
        return PdfUaInspector()
    if crawl:
        return SiteCrawlScanner(config=CrawlConfig(max_pages=max_pages, max_pdfs=max_pdfs))
    return WebAxeScanner()


def _estimate_llm_cost(input_tokens: int, output_tokens: int) -> float:
    return round((input_tokens * 3.0 + output_tokens * 15.0) / 1_000_000.0, 6)


_SEVERITY_TAGS = {"critical": "CRIT", "serious": "SER", "moderate": "MOD", "minor": "MIN"}
_SEVERITY_ANSI = {
    "critical": "38;5;166",
    "serious": "38;5;136",
    "moderate": "38;5;25",
    "minor": "38;5;59",
}
_VERDIGRIS_ANSI = "38;5;30"
_ANSI_RESET = "\x1b[0m"


def _color_enabled() -> bool:
    return (
        sys.stdout.isatty()
        and "NO_COLOR" not in os.environ
        and os.environ.get("TERM", "") != "dumb"
    )


def _paint(code: str, text: str) -> str:
    if not _color_enabled():
        return text
    return f"\x1b[{code}m{text}{_ANSI_RESET}"


def _print_scan_summary(bundle: AuditBundle) -> None:
    color = _color_enabled()
    tokens: list[str] = []
    for level, glyph in SEVERITY_GLYPHS.items():
        count = sum(1 for f in bundle.findings if f.severity == level)
        if color:
            tokens.append(f"\x1b[{_SEVERITY_ANSI[level]}m{glyph} {count}{_ANSI_RESET}")
        else:
            tokens.append(f"[{_SEVERITY_TAGS[level]}] {count}")
    digest = bundle.evidence_digest or ""
    short = f"{digest[:6]}…{digest[-4:]}" if len(digest) > 12 else (digest or "unsigned")
    status = "recorded" if bundle.evidence_digest else "pending sign-off"
    print("  ".join(tokens), file=sys.stderr)
    print(_paint(_VERDIGRIS_ANSI, f"digest {short} {status}"), file=sys.stderr)


def run_audit(
    target: str,
    *,
    scanner: ScannerBackend | None = None,
    synthesizer: ClaudeSynthesizer | None = None,
    audit_price_usd: float = 1500.0,
    reviewer_id: str | None = None,
    crawl: bool = False,
    max_pages: int = 5,
    max_pdfs: int = 5,
    graph_sink: list[CrawlGraph] | None = None,
) -> AuditBundle:
    """Execute end-to-end scan, deduplication, synthesis, and optional sign-off."""
    t0 = time.monotonic()
    active_scanner = scanner or _select_scanner(
        target,
        crawl=crawl,
        max_pages=max_pages,
        max_pdfs=max_pdfs,
    )
    raw_findings: list[FindingEvidence] = active_scanner.scan(target)
    deduped = deduplicate_findings(raw_findings)

    active_synth = synthesizer or ClaudeSynthesizer()
    patches, in_tok, out_tok = active_synth.synthesize(deduped)

    duration_ms = max(0, int((time.monotonic() - t0) * 1000))
    llm_cost = _estimate_llm_cost(in_tok, out_tok)
    margin_pct = round(((audit_price_usd - llm_cost) / audit_price_usd) * 100.0, 2)

    reviews = [FindingReview(finding_id=f.finding_id) for f in deduped]
    bundle = AuditBundle(
        audit_id=f"aud-{uuid.uuid4().hex[:12]}",
        target_url=target,
        findings=deduped,
        patches=patches,
        reviews=reviews,
        telemetry=AuditTelemetry(
            scan_duration_ms=duration_ms,
            llm_input_tokens=in_tok,
            llm_output_tokens=out_tok,
            llm_cost_usd=llm_cost,
            audit_price_usd=audit_price_usd,
            estimated_gross_margin_pct=margin_pct,
        ),
    )

    if reviewer_id:
        now = datetime.now(UTC)
        approved_reviews = [
            FindingReview(
                finding_id=f.finding_id,
                status="APPROVED",
                reviewer_id=reviewer_id,
                signed_at_utc=now,
            )
            for f in deduped
        ]
        bundle = sign_bundle(
            bundle.model_copy(update={"reviews": approved_reviews}),
            reviewer_id=reviewer_id,
            signed_at_utc=now,
        )
    if graph_sink is not None:
        graph_sink.append(extract_crawl_graph(active_scanner, bundle))
    return bundle


def build_parser() -> argparse.ArgumentParser:
    """Construct the ServiceCore CLI argument parser."""
    parser = argparse.ArgumentParser(prog="servicecore", description="ServiceCore compliance audit CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    audit_p = sub.add_parser("audit", help="Run accessibility/compliance audit on a URL or PDF")
    audit_p.add_argument("target", help="Target http(s) URL or local .pdf path")
    audit_p.add_argument("--out", type=Path, default=Path("bundle.json"), help="Output AuditBundle JSON path")
    audit_p.add_argument("--pdf", type=Path, default=None, help="Optional PDF report output path")
    audit_p.add_argument("--draft", action="store_true", help="Allow draft watermarked PDF without sign-off")
    audit_p.add_argument(
        "--format",
        choices=["json", "github-issues"],
        default="json",
        help="Stdout summary format",
    )
    audit_p.add_argument("--sign-reviewer", default=None, help="Auto-sign all findings as reviewer ID")
    audit_p.add_argument("--crawl", action="store_true", help="Crawl same-origin pages and linked PDFs")
    audit_p.add_argument("--max-pages", type=int, default=5, help="Maximum pages to crawl when --crawl is set")
    audit_p.add_argument("--max-pdfs", type=int, default=5, help="Maximum PDFs to inspect when --crawl is set")

    verify_p = sub.add_parser("verify", help="Verify canonical SHA-256 evidence_digest of an AuditBundle")
    verify_p.add_argument("bundle_path", type=Path, help="Path to AuditBundle JSON")

    diff_p = sub.add_parser("diff", help="Compare baseline and current AuditBundle snapshots")
    diff_p.add_argument("baseline_path", type=Path, help="Baseline AuditBundle JSON")
    diff_p.add_argument("current_path", type=Path, help="Current AuditBundle JSON")

    sarif_p = sub.add_parser("sarif", help="Export a signed AuditBundle to SARIF 2.1.0 JSON")
    sarif_p.add_argument("bundle_path", type=Path, help="Path to AuditBundle JSON")
    sarif_p.add_argument("--out", type=Path, default=None, help="Optional SARIF output path")

    monitors_p = sub.add_parser("monitors-run-due", help="Run all due scheduled monitors for an organization")
    monitors_p.add_argument("--db-path", required=True, type=Path, help="Path to SQLiteAuditStore database")
    monitors_p.add_argument("--org-id", required=True, help="Organization ID to run due monitors for")
    monitors_p.add_argument("--webhook-url", default=None, help="Optional webhook URL for regression alerts")
    monitors_p.add_argument("--max-runs", type=int, default=10, help="Max monitors to execute this invocation")
    monitors_p.add_argument("--dry-run", action="store_true", help="List due monitors without executing them")

    prune_p = sub.add_parser(
        "prune-audits",
        help="Delete unsigned, unreferenced audits older than a cutoff for an organization",
    )
    prune_p.add_argument("--db-path", required=True, type=Path, help="Path to SQLiteAuditStore database")
    prune_p.add_argument("--org-id", required=True, help="Organization ID to prune audits for")
    prune_p.add_argument(
        "--older-than",
        required=True,
        help="Cutoff as ISO-8601 timestamp or relative duration (e.g. 30d, 24h, 90m)",
    )

    prune_runs_p = sub.add_parser(
        "prune-monitor-runs",
        help="Delete monitor run-history rows older than a cutoff for an organization",
    )
    prune_runs_p.add_argument("--db-path", required=True, type=Path, help="Path to SQLiteAuditStore database")
    prune_runs_p.add_argument("--org-id", required=True, help="Organization ID to prune monitor runs for")
    prune_runs_p.add_argument(
        "--older-than",
        required=True,
        help="Cutoff as ISO-8601 timestamp or relative duration (e.g. 30d, 24h, 90m)",
    )

    replay_p = sub.add_parser(
        "alert-replay",
        help="Re-dispatch a recorded alert.delivered/alert.failed webhook payload by event ID",
    )
    replay_p.add_argument("event_id", help="AuditEvent event_id of the alert.* event to replay")
    replay_p.add_argument("--db-path", required=True, type=Path, help="Path to SQLiteAuditStore database")

    backup_p = sub.add_parser("backup", help="Create a verified online SQLite backup")
    backup_p.add_argument("--db-path", required=True, type=Path, help="Path to source SQLiteAuditStore database")
    backup_p.add_argument("--out", required=True, type=Path, help="Destination path for the SQLite backup")

    token_p = sub.add_parser(
        "token", help="Manage org bearer tokens via the admin API (onboarding/offboarding)"
    )
    token_sub = token_p.add_subparsers(dest="token_command", required=True)

    token_mint_p = token_sub.add_parser("mint", help="Mint a revocable org bearer token")
    token_mint_p.add_argument("--api-url", required=True, help="ServiceCore API base URL")
    token_mint_p.add_argument("--admin-key", required=True, help="SERVICECORE_ADMIN_KEY value")
    token_mint_p.add_argument("--org-id", required=True, help="Organization ID for the token")
    token_mint_p.add_argument("--sub", required=True, help="Subject (user/service identity)")
    token_mint_p.add_argument(
        "--ttl-seconds",
        type=int,
        default=7776000,
        help="Token lifetime in seconds (default 90d, max 366d)",
    )

    token_list_p = token_sub.add_parser("list", help="List issued tokens for an org")
    token_list_p.add_argument("--api-url", required=True, help="ServiceCore API base URL")
    token_list_p.add_argument("--admin-key", required=True, help="SERVICECORE_ADMIN_KEY value")
    token_list_p.add_argument("--org-id", required=True, help="Organization ID to list tokens for")

    token_revoke_p = token_sub.add_parser("revoke", help="Revoke an issued token by jti")
    token_revoke_p.add_argument("--api-url", required=True, help="ServiceCore API base URL")
    token_revoke_p.add_argument("--admin-key", required=True, help="SERVICECORE_ADMIN_KEY value")
    token_revoke_p.add_argument("--jti", required=True, help="Token jti to revoke")
    return parser


def _load_bundle(path: Path) -> AuditBundle:
    return AuditBundle.model_validate_json(path.read_text(encoding="utf-8"))


def _parse_older_than(value: str) -> datetime:
    """Parse --older-than as ISO-8601 timestamp or relative duration (30d/24h/90m)."""
    parsed: datetime | None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        parsed = None
    if parsed is not None:
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)

    if not value:
        raise ValueError("--older-than value must not be empty")

    unit_seconds = {"m": 60, "h": 3600, "d": 86400}
    suffix = value[-1].lower()
    if suffix in unit_seconds:
        try:
            amount = int(value[:-1])
        except ValueError as exc:
            raise ValueError(f"Invalid --older-than duration: {value}") from exc
        if amount <= 0:
            raise ValueError("--older-than duration must be positive")
        try:
            return datetime.now(UTC) - timedelta(seconds=amount * unit_seconds[suffix])
        except OverflowError as exc:
            raise ValueError(f"--older-than duration is too large: {value}") from exc
    raise ValueError(f"Invalid --older-than value: {value} (use ISO-8601 or e.g. 30d/24h/90m)")


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning POSIX exit codes."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "audit":
        try:
            bundle = run_audit(
                args.target,
                reviewer_id=args.sign_reviewer,
                crawl=args.crawl,
                max_pages=args.max_pages,
                max_pdfs=args.max_pdfs,
            )
        except ScannerError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        args.out.write_text(bundle.model_dump_json(indent=2), encoding="utf-8")
        if args.pdf is not None:
            try:
                export_pdf(bundle, args.pdf, draft=args.draft)
            except UnsignedFindingError as exc:
                print(f"BLOCKED: {exc}", file=sys.stderr)
                return 1
        if args.format == "github-issues":
            print(export_github_issues(bundle))
        else:
            t = bundle.telemetry
            margin = f"{t.estimated_gross_margin_pct:.2f}%" if t else "n/a"
            print(
                json.dumps(
                    {
                        "audit_id": bundle.audit_id,
                        "findings": len(bundle.findings),
                        "signed": bundle.evidence_digest is not None,
                        "estimated_gross_margin": margin,
                    }
                )
            )
        _print_scan_summary(bundle)
        return 0

    if args.command == "verify":
        try:
            bundle = _load_bundle(args.bundle_path)
        except (OSError, ValueError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        ok, reason = verify_bundle(bundle)
        if ok:
            print(f"VERIFIED {bundle.audit_id} sha256:{bundle.evidence_digest}")
            return 0
        print(f"ERROR: {reason}", file=sys.stderr)
        return 1

    if args.command == "diff":
        try:
            baseline = _load_bundle(args.baseline_path)
            current = _load_bundle(args.current_path)
        except (OSError, ValueError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        report = diff_bundles(baseline, current)
        print(report.model_dump_json(indent=2))
        return 0

    if args.command == "sarif":
        try:
            bundle = _load_bundle(args.bundle_path)
            sarif_doc = export_sarif(bundle)
            payload = json.dumps(sarif_doc, indent=2)
            if args.out is not None:
                args.out.write_text(payload, encoding="utf-8")
            else:
                print(payload)
        except (OSError, ValueError, UnsignedFindingError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        return 0

    if args.command == "monitors-run-due":
        # Deferred import to break circular dependency: servicecore.alerts imports run_audit from servicecore.cli.
        from servicecore.alerts import list_due_monitors, run_due_monitors

        if args.max_runs < 1:
            print("ERROR: --max-runs must be >= 1", file=sys.stderr)
            return 1
        try:
            store = SQLiteAuditStore(args.db_path)
            if args.dry_run:
                due = list_due_monitors(store, args.org_id)
                print(
                    json.dumps(
                        {
                            "due_count": len(due),
                            "monitors": [
                                {
                                    "monitor_id": m.monitor_id,
                                    "target_url": m.target_url,
                                    "cadence_hours": m.cadence_hours,
                                    "last_run_at_utc": (
                                        m.last_run_at_utc.isoformat()
                                        if m.last_run_at_utc is not None
                                        else None
                                    ),
                                }
                                for m in due
                            ],
                        }
                    )
                )
                return 0
            due_report = run_due_monitors(
                store,
                args.org_id,
                webhook_url=args.webhook_url,
                max_runs=args.max_runs,
            )
        except (SSRFBlockedError, ScannerError, OSError, ValueError, sqlite3.Error) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print(
            json.dumps(
                {
                    "monitors_run": len(due_report.results),
                    "truncated": due_report.truncated,
                    "remaining_due": due_report.remaining_due,
                    "audit_ids": [
                        r.audit.audit_id for r in due_report.results if r.audit is not None
                    ],
                    "failed": [
                        {"monitor_id": r.monitor.monitor_id, "error": r.error}
                        for r in due_report.results
                        if r.run_record is not None and r.run_record.run_outcome == "failed"
                    ],
                    "regressions_detected": sum(
                        len(r.diff.new_regressions) for r in due_report.results if r.diff
                    ),
                }
            )
        )
        return 0

    if args.command == "prune-audits":
        try:
            cutoff = _parse_older_than(args.older_than)
            store = SQLiteAuditStore(args.db_path)
            stats = prune_audits(
                store,
                args.org_id,
                cutoff,
                on_audit_deleted=lambda b: remove_audit_components(store, b),
            )
        except (OSError, ValueError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print(json.dumps({"org_id": args.org_id, "older_than": cutoff.isoformat(), **stats}))
        return 0

    if args.command == "prune-monitor-runs":
        try:
            cutoff = _parse_older_than(args.older_than)
            store = SQLiteAuditStore(args.db_path)
            stats = prune_monitor_runs(store, args.org_id, cutoff)
        except (OSError, ValueError, sqlite3.Error) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print(json.dumps({"org_id": args.org_id, "older_than": cutoff.isoformat(), **stats}))
        return 0

    if args.command == "alert-replay":
        # Deferred import to break circular dependency: servicecore.alerts imports run_audit from servicecore.cli.
        from servicecore.alerts import (
            MonitorRunFailedPayload,
            RegressionAlertPayload,
            _monitor_secret_env_name,
            dispatch_webhook_alert,
        )

        try:
            store = SQLiteAuditStore(args.db_path)
            event = store.get_event_by_id(args.event_id)
            if event is None:
                print(f"ERROR: event not found: {args.event_id}", file=sys.stderr)
                return 1
            if not event.action.startswith("alert."):
                print(f"ERROR: event {args.event_id} is not an alert.* event (action={event.action})", file=sys.stderr)
                return 1
            detail = json.loads(event.detail)
            event_kind = str(detail.get("event") or "monitor.regression")
            alert_payload: RegressionAlertPayload | MonitorRunFailedPayload
            if event_kind == "monitor_run.failed":
                alert_payload = MonitorRunFailedPayload.model_validate(
                    detail["payload"]
                )
            else:
                alert_payload = RegressionAlertPayload.model_validate(
                    detail["payload"]
                )
            webhook_url = str(detail["webhook_url"])
            secret_ref = detail.get("webhook_secret_ref")
            if isinstance(secret_ref, str) and secret_ref:
                secret = os.environ.get(
                    _monitor_secret_env_name(event.org_id, secret_ref)
                ) or None
                if secret is None:
                    print(
                        f"ERROR: webhook_secret_ref '{secret_ref}' is not resolvable "
                        f"({_monitor_secret_env_name(event.org_id, secret_ref)} unset); "
                        "refusing to replay unsigned",
                        file=sys.stderr,
                    )
                    return 1
            else:
                secret = os.environ.get("SERVICECORE_WEBHOOK_SECRET") or None
            delivered = dispatch_webhook_alert(
                webhook_url,
                alert_payload,
                signing_secret=secret,
                event=event_kind,
            )
            store.record_event(
                AuditEvent(
                    event_id=f"evt-{uuid.uuid4().hex[:12]}",
                    org_id=event.org_id,
                    audit_id=event.audit_id,
                    actor_sub="cli:alert-replay",
                    action="alert.delivered" if delivered else "alert.failed",
                    detail=json.dumps(
                        {
                            "replayed_event_id": event.event_id,
                            "webhook_url": webhook_url,
                            "attempts": 1,
                            "signed": secret is not None,
                        },
                        sort_keys=True,
                    ),
                    created_at_utc=datetime.now(UTC),
                )
            )
        except (OSError, ValueError, KeyError, SSRFBlockedError, sqlite3.Error, httpx.HTTPError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print(
            json.dumps(
                {
                    "event_id": event.event_id,
                    "action": event.action,
                    "audit_id": event.audit_id,
                    "webhook_url": webhook_url,
                    "delivered": delivered,
                    "signed": secret is not None,
                }
            )
        )
        return 0 if delivered else 1

    if args.command == "backup":
        if not args.db_path.exists():
            print(f"ERROR: Database not found: {args.db_path}", file=sys.stderr)
            return 1
        try:
            dest = SQLiteAuditStore(args.db_path).backup(args.out)
            payload = json.dumps({"backup_path": str(dest), "size_bytes": dest.stat().st_size})
        except (OSError, sqlite3.Error, RuntimeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print(payload)
        return 0

    if args.command == "token":
        base = args.api_url.rstrip("/")
        headers = {"X-ServiceCore-Admin-Key": args.admin_key}
        try:
            with httpx.Client(timeout=30.0) as client:
                if args.token_command == "mint":
                    resp = client.post(
                        f"{base}/admin/tokens",
                        headers=headers,
                        json={
                            "org_id": args.org_id,
                            "sub": args.sub,
                            "ttl_seconds": args.ttl_seconds,
                        },
                    )
                    resp.raise_for_status()
                    print(resp.text)
                    return 0
                if args.token_command == "list":
                    resp = client.get(
                        f"{base}/admin/tokens",
                        headers=headers,
                        params={"org_id": args.org_id},
                    )
                    resp.raise_for_status()
                    print(resp.text)
                    return 0
                if args.token_command == "revoke":
                    resp = client.delete(
                        f"{base}/admin/tokens/{args.jti}",
                        headers=headers,
                    )
                    resp.raise_for_status()
                    print(resp.text)
                    return 0
        except httpx.HTTPStatusError as exc:
            print(
                f"ERROR: API returned {exc.response.status_code}: {exc.response.text}",
                file=sys.stderr,
            )
            return 1
        except httpx.HTTPError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
