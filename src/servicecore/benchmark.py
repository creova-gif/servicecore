"""Deterministic golden-set benchmark for scanner/synthesizer regression gating.

Packaged inside ``servicecore`` so the API can embed benchmark scorecards in
the defensibility report. ``evals/`` re-exports this module for the CI gate.
"""

from __future__ import annotations

import io
import time
from dataclasses import dataclass
from typing import Any

from pypdf import PdfWriter
from pypdf.generic import ArrayObject, DictionaryObject, NameObject, TextStringObject

from servicecore.exporter import sign_bundle, verify_bundle
from servicecore.scanners import PdfUaInspector, WebAxeScanner
from servicecore.schemas import AuditBundle, FindingEvidence, FindingReview
from servicecore.synthesizer import ClaudeSynthesizer, deduplicate_findings

__all__ = [
    "BenchmarkResult",
    "BenchmarkSiteFixture",
    "build_smb_benchmark_corpus",
    "run_smb_benchmark",
]

SMB_BENCHMARK_CORPUS = "smb-accessibility-benchmark-v1"


@dataclass(frozen=True)
class BenchmarkSiteFixture:
    """Deterministic SMB site/PDF benchmark fixture with expected rule IDs."""

    name: str
    kind: str
    target_url: str
    expected_rule_ids: frozenset[str]
    html: str = ""
    axe_results: dict[str, Any] | None = None
    pdf_bytes: bytes = b""


def _make_untagged_pdf() -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=612, height=792)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _make_tagged_missing_alt_pdf() -> bytes:
    writer = PdfWriter()
    page = writer.add_blank_page(width=612, height=792)
    page[NameObject("/Tabs")] = NameObject("/S")

    fig = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/StructElem"),
            NameObject("/S"): NameObject("/Figure"),
        }
    )
    fig_ref = writer._add_object(fig)
    struct_root = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/StructTreeRoot"),
            NameObject("/K"): ArrayObject([fig_ref]),
        }
    )
    struct_ref = writer._add_object(struct_root)
    writer._root_object[NameObject("/StructTreeRoot")] = struct_ref
    writer._root_object[NameObject("/Lang")] = TextStringObject("en-CA")
    writer.add_metadata({"/Title": "SMB Accessibility Notice"})

    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def build_smb_benchmark_corpus() -> list[BenchmarkSiteFixture]:
    """Build 5 deterministic SMB web & PDF audit fixtures for precision/latency evals."""
    return [
        BenchmarkSiteFixture(
            name="smb-1-ontario-clinic",
            kind="html",
            target_url="https://clinic.example.ca",
            html="<html><body><img src='logo.png'><button></button></body></html>",
            axe_results={
                "violations": [
                    {
                        "id": "image-alt",
                        "impact": "critical",
                        "tags": ["wcag2a", "wcag111"],
                        "description": "Images must have alternate text",
                        "nodes": [{"target": ["img"], "html": "<img src='logo.png'>"}],
                    },
                    {
                        "id": "button-name",
                        "impact": "critical",
                        "tags": ["wcag2a", "wcag412"],
                        "description": "Buttons must have discernible text",
                        "nodes": [{"target": ["button"], "html": "<button></button>"}],
                    },
                ]
            },
            expected_rule_ids=frozenset({"image-alt", "button-name"}),
        ),
        BenchmarkSiteFixture(
            name="smb-2-saas-pricing",
            kind="html",
            target_url="https://saas.example.com/pricing",
            html="<html><body><p style='color:#aaa'>Low contrast</p></body></html>",
            axe_results={
                "violations": [
                    {
                        "id": "color-contrast",
                        "impact": "serious",
                        "tags": ["wcag2aa", "wcag143"],
                        "description": "Insufficient color contrast",
                        "nodes": [{"target": ["p"], "html": "<p style='color:#aaa'>Low contrast</p>"}],
                    }
                ]
            },
            expected_rule_ids=frozenset({"color-contrast"}),
        ),
        BenchmarkSiteFixture(
            name="smb-3-nonprofit-clean",
            kind="html",
            target_url="https://nonprofit.example.org",
            html="<html lang='en'><head><title>Clean</title></head><body><h1>Hi</h1></body></html>",
            axe_results={"violations": []},
            expected_rule_ids=frozenset(),
        ),
        BenchmarkSiteFixture(
            name="smb-4-municipal-untagged-pdf",
            kind="pdf",
            target_url="https://town.example.ca/budget.pdf",
            pdf_bytes=_make_untagged_pdf(),
            expected_rule_ids=frozenset(
                {
                    "PDF_UNTAGGED_DOCUMENT",
                    "PDF_MISSING_LANG",
                    "PDF_MISSING_TITLE",
                    "PDF_MISSING_TAB_ORDER",
                }
            ),
        ),
        BenchmarkSiteFixture(
            name="smb-5-lawfirm-figure-pdf",
            kind="pdf",
            target_url="https://law.example.ca/intake.pdf",
            pdf_bytes=_make_tagged_missing_alt_pdf(),
            expected_rule_ids=frozenset({"PDF_FIGURE_MISSING_ALT"}),
        ),
    ]


@dataclass(frozen=True)
class BenchmarkResult:
    """Aggregated precision, unverified-claim, and turnaround metrics."""

    sites_evaluated: int
    precision: float
    recall: float
    unverified_claims: int
    total_duration_ms: int


def run_smb_benchmark(
    fixtures: list[BenchmarkSiteFixture] | None = None,
    *,
    synthesizer: ClaudeSynthesizer | None = None,
) -> BenchmarkResult:
    """Run the deterministic 5-site SMB benchmark and verify 0 unverified claims."""
    corpus = fixtures if fixtures is not None else build_smb_benchmark_corpus()
    web_scanner = WebAxeScanner()
    pdf_inspector = PdfUaInspector()
    synth = synthesizer if synthesizer is not None else ClaudeSynthesizer()

    true_positives = 0
    predicted_total = 0
    expected_total = 0
    unverified_claims = 0

    t0 = time.monotonic()
    for item in corpus:
        findings: list[FindingEvidence]
        if item.kind == "html":
            findings = web_scanner.scan_html(item.html, item.target_url, axe_results=item.axe_results)
        else:
            findings = pdf_inspector.scan_bytes(item.pdf_bytes, item.target_url)

        deduped = deduplicate_findings(findings)
        patches, _, _ = synth.synthesize(deduped)

        evidence_ids = {f.finding_id for f in deduped}
        for patch in patches:
            if patch.finding_id not in evidence_ids:
                unverified_claims += 1

        reviews = [
            FindingReview(
                finding_id=f.finding_id,
                status="APPROVED",
                reviewer_id="eval-reviewer",
                signed_at_utc=AuditBundle(audit_id="tmp", target_url=item.target_url).created_at_utc,
            )
            for f in deduped
        ]
        bundle = sign_bundle(
            AuditBundle(
                audit_id=f"eval-{item.name}",
                target_url=item.target_url,
                findings=deduped,
                patches=patches,
                reviews=reviews,
            ),
            reviewer_id="eval-reviewer",
        )
        ok, _ = verify_bundle(bundle)
        if not ok:
            unverified_claims += 1

        predicted_rules = {f.rule_id for f in deduped}
        true_positives += len(predicted_rules & item.expected_rule_ids)
        predicted_total += len(predicted_rules)
        expected_total += len(item.expected_rule_ids)

    total_ms = max(0, int((time.monotonic() - t0) * 1000))
    precision = true_positives / predicted_total if predicted_total else 1.0
    recall = true_positives / expected_total if expected_total else 1.0
    return BenchmarkResult(
        sites_evaluated=len(corpus),
        precision=precision,
        recall=recall,
        unverified_claims=unverified_claims,
        total_duration_ms=total_ms,
    )
