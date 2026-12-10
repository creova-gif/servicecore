"""Axe-core differential harness for the SMB benchmark corpus (R1).

Runs real axe-core (via Playwright + CDN script) against each HTML fixture's
``html`` payload and compares three rule-id sets per site:

- ``axe_rule_ids`` — what real axe-core actually detects on the fixture HTML
- ``expected_rule_ids`` — what the corpus fixture claims should be found
- ``emitted_rule_ids`` — what ServiceCore normalization produces from the
  fixture's planted ``axe_results``

The report classifies corpus quality (planted expectations vs real axe
detection) and normalization loss (planted axe ids dropped or renamed by
``scan_html``). PDF fixtures are skipped — ``PdfUaInspector`` rules have no
axe-core equivalent.

This is an opt-in eval, NOT part of the CI gate: it requires Playwright
browser binaries (``playwright install chromium``) and network access for
the axe-core CDN script. Run manually or in a dedicated eval job:

    python -m evals.differential            # prints JSON report to stdout
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import Any

from playwright.sync_api import sync_playwright

from servicecore.benchmark import (
    BenchmarkSiteFixture,
    build_smb_benchmark_corpus,
)
from servicecore.scanners import WebAxeScanner

__all__ = ["SiteDifferential", "run_axe_differential"]

_AXE_CDN_URL = WebAxeScanner._AXE_CDN_URL


@dataclass(frozen=True)
class SiteDifferential:
    """Per-fixture three-way rule-id comparison (axe vs expected vs emitted)."""

    name: str
    axe_rule_ids: tuple[str, ...]
    expected_rule_ids: tuple[str, ...]
    emitted_rule_ids: tuple[str, ...]
    expected_missed_by_axe: tuple[str, ...]
    axe_detected_not_expected: tuple[str, ...]
    emitted_missing_from_axe: tuple[str, ...]
    normalization_dropped: tuple[str, ...]


def _run_axe_on_html(html: str) -> dict[str, Any]:
    """Load fixture HTML in a real browser, inject axe-core, run it."""
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            page = browser.new_page()
            page.set_content(html)
            page.add_script_tag(url=_AXE_CDN_URL)
            result: dict[str, Any] = page.evaluate("() => window.axe.run()")
            return result
        finally:
            browser.close()


def run_axe_differential(
    fixtures: list[BenchmarkSiteFixture] | None = None,
) -> dict[str, Any]:
    """Run the axe-core differential over all HTML fixtures; returns a report.

    ``corpus_label_errors`` counts fixtures where the planted expectation and
    real axe detection disagree (either direction). ``normalization_errors``
    counts fixtures where ServiceCore normalization dropped a rule id that
    the planted ``axe_results`` carried. A clean run reports zeros for both.
    """
    corpus = fixtures if fixtures is not None else build_smb_benchmark_corpus()
    scanner = WebAxeScanner()

    sites: list[SiteDifferential] = []
    for item in corpus:
        if item.kind != "html":
            continue
        axe_results = _run_axe_on_html(item.html)
        axe_rule_ids = {
            str(v.get("id"))
            for v in axe_results.get("violations", [])
            if isinstance(v, dict) and v.get("id")
        }
        emitted = scanner.scan_html(item.html, item.target_url, axe_results=item.axe_results)
        emitted_rule_ids = {f.rule_id for f in emitted}
        planted_ids = {
            str(v.get("id") or "axe-unknown")
            for v in (item.axe_results or {}).get("violations", [])
            if isinstance(v, dict)
        }
        sites.append(
            SiteDifferential(
                name=item.name,
                axe_rule_ids=tuple(sorted(axe_rule_ids)),
                expected_rule_ids=tuple(sorted(item.expected_rule_ids)),
                emitted_rule_ids=tuple(sorted(emitted_rule_ids)),
                expected_missed_by_axe=tuple(sorted(item.expected_rule_ids - axe_rule_ids)),
                axe_detected_not_expected=tuple(sorted(axe_rule_ids - item.expected_rule_ids)),
                emitted_missing_from_axe=tuple(sorted(emitted_rule_ids - planted_ids)),
                normalization_dropped=tuple(sorted(planted_ids - emitted_rule_ids)),
            )
        )

    label_errors = [
        s.name
        for s in sites
        if s.expected_missed_by_axe or s.axe_detected_not_expected
    ]
    normalization_errors = [s.name for s in sites if s.normalization_dropped]
    return {
        "sites_evaluated": len(sites),
        "corpus_label_errors": label_errors,
        "normalization_errors": normalization_errors,
        "sites": [asdict(s) for s in sites],
    }


def main() -> None:
    print(json.dumps(run_axe_differential(), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
