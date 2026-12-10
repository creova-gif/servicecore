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

SMB_BENCHMARK_CORPUS = "smb-accessibility-benchmark-v2"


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


def _struct_elem(kind: str, *, alt: str | None = None, kids: list[Any] | None = None) -> DictionaryObject:
    elem = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/StructElem"),
            NameObject("/S"): NameObject(f"/{kind}"),
        }
    )
    if alt is not None:
        elem[NameObject("/Alt")] = TextStringObject(alt)
    if kids:
        elem[NameObject("/K")] = ArrayObject(kids)
    return elem


def _make_struct_pdf(elems: list[DictionaryObject]) -> bytes:
    """Tagged PDF with /Lang, /Title, and /Tabs /S — struct defects only."""
    writer = PdfWriter()
    page = writer.add_blank_page(width=612, height=792)
    page[NameObject("/Tabs")] = NameObject("/S")

    refs = [writer._add_object(e) for e in elems]
    struct_root = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/StructTreeRoot"),
            NameObject("/K"): ArrayObject(refs),
        }
    )
    struct_ref = writer._add_object(struct_root)
    writer._root_object[NameObject("/StructTreeRoot")] = struct_ref
    writer._root_object[NameObject("/Lang")] = TextStringObject("en-CA")
    writer.add_metadata({"/Title": "Tagged Document"})

    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _make_table_missing_headers_pdf() -> bytes:
    td = _struct_elem("TD")
    tr = _struct_elem("TR", kids=[td])
    table = _struct_elem("Table", kids=[tr])
    return _make_struct_pdf([table])


def _make_clean_tagged_pdf() -> bytes:
    th = _struct_elem("TH")
    tr = _struct_elem("TR", kids=[th])
    table = _struct_elem("Table", kids=[tr])
    fig = _struct_elem("Figure", alt="Company logo")
    return _make_struct_pdf([table, fig])


def build_smb_benchmark_corpus() -> list[BenchmarkSiteFixture]:
    """Build 16 deterministic SMB web & PDF audit fixtures for precision/latency evals.

    v2 expands vertical coverage (health, SaaS, nonprofit, municipal, legal,
    e-commerce, food, education, real estate, dental, charity) and adds
    normalization edge cases: multi-node violations, missing impact/tags,
    empty violation ids, and clean tagged PDFs.
    """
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
        BenchmarkSiteFixture(
            name="smb-6-ecommerce-checkout",
            kind="html",
            target_url="https://shop.example.com/checkout",
            html="<html><body><input type='text'><select></select></body></html>",
            axe_results={
                "violations": [
                    {
                        "id": "label",
                        "impact": "critical",
                        "tags": ["wcag2a", "wcag412", "wcag332"],
                        "description": "Form elements must have labels",
                        "nodes": [
                            {"target": ["input"], "html": "<input type='text'>"},
                            {"target": ["select"], "html": "<select></select>"},
                        ],
                    },
                    {
                        "id": "select-name",
                        "impact": "critical",
                        "tags": ["wcag2a", "wcag412"],
                        "description": "Select elements must have an accessible name",
                        "nodes": [{"target": ["select"], "html": "<select></select>"}],
                    },
                ]
            },
            expected_rule_ids=frozenset({"label", "select-name"}),
        ),
        BenchmarkSiteFixture(
            name="smb-7-restaurant-menu",
            kind="html",
            target_url="https://bistro.example.ca/menu",
            html="<html><body><h3>Lunch</h3><h1>Dinner</h1><a href='/order'></a></body></html>",
            axe_results={
                "violations": [
                    {
                        "id": "heading-order",
                        "impact": "moderate",
                        "tags": ["wcag2a", "wcag131"],
                        "description": "Heading levels should only increase by one",
                        "nodes": [{"target": ["h3"], "html": "<h3>Lunch</h3>"}],
                    },
                    {
                        "id": "link-name",
                        "impact": "serious",
                        "tags": ["wcag2a", "wcag412", "wcag244"],
                        "description": "Links must have discernible text",
                        "nodes": [{"target": ["a"], "html": "<a href='/order'></a>"}],
                    },
                ]
            },
            expected_rule_ids=frozenset({"heading-order", "link-name"}),
        ),
        BenchmarkSiteFixture(
            name="smb-8-school-registration",
            kind="html",
            target_url="https://school.example.ca/register",
            html="<html><body><div role='textbox'></div><input type='checkbox'></body></html>",
            axe_results={
                "violations": [
                    {
                        "id": "aria-required-attr",
                        "impact": "critical",
                        "tags": ["wcag2a", "wcag412"],
                        "description": "Required ARIA attributes must be provided",
                        "nodes": [{"target": ["div"], "html": "<div role='textbox'></div>"}],
                    },
                    {
                        "id": "label",
                        "impact": "critical",
                        "tags": ["wcag2a", "wcag412"],
                        "description": "Form elements must have labels",
                        "nodes": [{"target": ["input"], "html": "<input type='checkbox'>"}],
                    },
                ]
            },
            expected_rule_ids=frozenset({"aria-required-attr", "label"}),
        ),
        BenchmarkSiteFixture(
            name="smb-9-realtor-gallery",
            kind="html",
            target_url="https://homes.example.ca/listings",
            html="<html><body><img src='a.jpg'><img src='b.jpg'><img src='c.jpg'><iframe src='tour'></iframe></body></html>",
            axe_results={
                "violations": [
                    {
                        "id": "image-alt",
                        "impact": "critical",
                        "tags": ["wcag2a", "wcag111"],
                        "description": "Images must have alternate text",
                        "nodes": [
                            {"target": ["img.a"], "html": "<img src='a.jpg'>"},
                            {"target": ["img.b"], "html": "<img src='b.jpg'>"},
                            {"target": ["img.c"], "html": "<img src='c.jpg'>"},
                        ],
                    },
                    {
                        "id": "frame-title",
                        "impact": "serious",
                        "tags": ["wcag2a", "wcag412"],
                        "description": "Frames must have a title attribute",
                        "nodes": [{"target": ["iframe"], "html": "<iframe src='tour'></iframe>"}],
                    },
                ]
            },
            expected_rule_ids=frozenset({"image-alt", "frame-title"}),
        ),
        BenchmarkSiteFixture(
            name="smb-10-dental-missing-title",
            kind="html",
            target_url="https://smiles.example.ca",
            html="<html lang='en'><head></head><body><h1>Smiles Dental</h1></body></html>",
            axe_results={
                "violations": [
                    {
                        "id": "document-title",
                        "impact": "serious",
                        "tags": ["wcag2a", "wcag242"],
                        "description": "Documents must have a title element",
                        "nodes": [{"target": ["html"], "html": "<html lang='en'>"}],
                    }
                ]
            },
            expected_rule_ids=frozenset({"document-title"}),
        ),
        BenchmarkSiteFixture(
            name="smb-11-charity-multi",
            kind="html",
            target_url="https://give.example.org",
            html="<html><body><p style='color:#ddd'>Faint</p><meta name='viewport' content='maximum-scale=1'></body></html>",
            axe_results={
                "violations": [
                    {
                        "id": "color-contrast",
                        "impact": "serious",
                        "tags": ["wcag2aa", "wcag143"],
                        "description": "Insufficient color contrast",
                        "nodes": [{"target": ["p"], "html": "<p style='color:#ddd'>Faint</p>"}],
                    },
                    {
                        "id": "html-has-lang",
                        "impact": "serious",
                        "tags": ["wcag2a", "wcag311"],
                        "description": "The html element must have a lang attribute",
                        "nodes": [{"target": ["html"], "html": "<html>"}],
                    },
                    {
                        "id": "meta-viewport",
                        "impact": "critical",
                        "tags": ["wcag2aa", "wcag144"],
                        "description": "Viewport must not disable text scaling",
                        "nodes": [{"target": ["meta"], "html": "<meta name='viewport'>"}],
                    },
                ]
            },
            expected_rule_ids=frozenset({"color-contrast", "html-has-lang", "meta-viewport"}),
        ),
        BenchmarkSiteFixture(
            name="smb-12-edge-no-nodes-fallback",
            kind="html",
            target_url="https://spa.example.com",
            html="<html><body><div id='app'></div></body></html>",
            axe_results={
                "violations": [
                    {
                        "id": "region",
                        "impact": "moderate",
                        "tags": ["wcag2a", "wcag131"],
                        "description": "All page content should be contained by landmarks",
                        "nodes": [],
                    }
                ]
            },
            expected_rule_ids=frozenset({"region"}),
        ),
        BenchmarkSiteFixture(
            name="smb-13-edge-missing-impact",
            kind="html",
            target_url="https://legacy.example.com",
            html="<html><body><marquee>Old site</marquee></body></html>",
            axe_results={
                "violations": [
                    {
                        "id": "marquee",
                        "tags": ["wcag2a", "wcag222"],
                        "description": "marquee elements must not be present",
                    }
                ]
            },
            expected_rule_ids=frozenset({"marquee"}),
        ),
        BenchmarkSiteFixture(
            name="smb-14-edge-empty-violation-id",
            kind="html",
            target_url="https://vendor.example.com/widget",
            html="<html><body><div class='widget'></div></body></html>",
            axe_results={
                "violations": [
                    {
                        "id": "",
                        "impact": "minor",
                        "nodes": [{"target": ["div"], "html": "<div class='widget'></div>"}],
                    }
                ]
            },
            expected_rule_ids=frozenset({"axe-unknown"}),
        ),
        BenchmarkSiteFixture(
            name="smb-15-municipal-table-pdf",
            kind="pdf",
            target_url="https://town.example.ca/council-minutes.pdf",
            pdf_bytes=_make_table_missing_headers_pdf(),
            expected_rule_ids=frozenset({"PDF_TABLE_MISSING_HEADERS"}),
        ),
        BenchmarkSiteFixture(
            name="smb-16-accountant-clean-pdf",
            kind="pdf",
            target_url="https://cpa.example.ca/engagement.pdf",
            pdf_bytes=_make_clean_tagged_pdf(),
            expected_rule_ids=frozenset(),
        ),
    ]


@dataclass(frozen=True)
class SiteBenchmarkResult:
    """Per-fixture rule detection outcome for the recall-gap analysis (R1)."""

    name: str
    precision: float
    recall: float
    predicted_rule_ids: tuple[str, ...]
    expected_rule_ids: tuple[str, ...]
    missed_rule_ids: tuple[str, ...]
    extra_rule_ids: tuple[str, ...]


@dataclass(frozen=True)
class BenchmarkResult:
    """Aggregated precision, unverified-claim, and turnaround metrics."""

    sites_evaluated: int
    precision: float
    recall: float
    unverified_claims: int
    total_duration_ms: int
    site_results: tuple[SiteBenchmarkResult, ...] = ()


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
    site_results: list[SiteBenchmarkResult] = []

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
        site_tp = len(predicted_rules & item.expected_rule_ids)
        true_positives += site_tp
        predicted_total += len(predicted_rules)
        expected_total += len(item.expected_rule_ids)
        site_results.append(
            SiteBenchmarkResult(
                name=item.name,
                precision=site_tp / len(predicted_rules) if predicted_rules else 1.0,
                recall=site_tp / len(item.expected_rule_ids) if item.expected_rule_ids else 1.0,
                predicted_rule_ids=tuple(sorted(predicted_rules)),
                expected_rule_ids=tuple(sorted(item.expected_rule_ids)),
                missed_rule_ids=tuple(sorted(item.expected_rule_ids - predicted_rules)),
                extra_rule_ids=tuple(sorted(predicted_rules - item.expected_rule_ids)),
            )
        )

    total_ms = max(0, int((time.monotonic() - t0) * 1000))
    precision = true_positives / predicted_total if predicted_total else 1.0
    recall = true_positives / expected_total if expected_total else 1.0
    return BenchmarkResult(
        sites_evaluated=len(corpus),
        precision=precision,
        recall=recall,
        unverified_claims=unverified_claims,
        total_duration_ms=total_ms,
        site_results=tuple(site_results),
    )
