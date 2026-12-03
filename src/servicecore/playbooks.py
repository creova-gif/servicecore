"""Rule-keyed remediation playbooks and monitor-derived outcome tracking (ADR-002).

Playbooks are advisory knowledge objects: ordered remediation steps bound to a
detection ``rule_id``. Builtin playbooks ship as code (``BUILTIN_PLAYBOOKS``);
org-authored playbooks stored via ``AuditStore`` shadow the builtin for the same
rule when enabled. ``PlaybookOutcome`` records link an applied playbook to a
finding's ``component_fingerprint``; their ``verified_fixed``/``recurred`` status
is derived from monitor run diffs — never self-reported.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from servicecore.schemas import (
    DiffReport,
    MonitorRunRecord,
    PatchKind,
    Playbook,
    PlaybookOutcome,
)
from servicecore.synthesizer import _PDF_TEMPLATE_STEPS, WCAG_AODA_MAP

if TYPE_CHECKING:
    from servicecore.store import AuditStore

__all__ = [
    "BUILTIN_ORG_ID",
    "BUILTIN_PLAYBOOKS",
    "derive_playbook_outcomes",
    "effective_playbooks",
    "new_outcome_id",
    "new_playbook_id",
    "resolve_playbook",
]

BUILTIN_ORG_ID = "*"

_OPEN_OUTCOME_STATUSES = ("applied", "verified_fixed")

_BUILTIN_HTML_STEPS: dict[str, tuple[str, str, list[str], PatchKind | None]] = {
    "image-alt": (
        "Add alternative text to images",
        "Give every informative image meaningful alt text; mark decorative images alt=\"\".",
        [
            "Add a concise alt attribute describing the image's function, not its appearance.",
            "For decorative images use alt=\"\" so screen readers skip them.",
            "For functional images inside links/buttons, make the alt text describe the action.",
            "Re-run the audit and confirm the image-alt finding is gone.",
        ],
        "html_diff",
    ),
    "color-contrast": (
        "Meet text contrast requirements",
        "Raise text/background contrast to at least WCAG 1.4.3 ratios (4.5:1 normal, 3:1 large).",
        [
            "Darken text or lighten the background until the contrast ratio meets 4.5:1.",
            "Check the finding's raw_snippet for the exact foreground/background colors.",
            "Do not rely on color alone to convey meaning; pair with text or iconography.",
            "Re-run the audit and confirm the color-contrast finding is gone.",
        ],
        "html_diff",
    ),
    "label": (
        "Label form controls accessibly",
        "Associate a visible label or accessible name with every form control.",
        [
            "Add a <label for=\"...\"> tied to the control's id, or an aria-label/aria-labelledby.",
            "Ensure the label text describes the expected input, not just 'Enter value'.",
            "For icon-only controls add aria-label describing the action.",
            "Re-run the audit and confirm the label finding is gone.",
        ],
        "html_diff",
    ),
    "link-name": (
        "Name every link accessibly",
        "Give every link an accessible name that describes its destination or action.",
        [
            "Add visible link text or an aria-label describing where the link goes.",
            "For image links, ensure the img alt text conveys the link purpose.",
            "Avoid generic names like 'click here' or 'read more' without context.",
            "Re-run the audit and confirm the link-name finding is gone.",
        ],
        "html_diff",
    ),
    "button-name": (
        "Name every button accessibly",
        "Give every button an accessible name via text content or aria-label.",
        [
            "Add visible button text or aria-label describing the action.",
            "For icon-only buttons, the aria-label must match the visual meaning.",
            "Re-run the audit and confirm the button-name finding is gone.",
        ],
        "html_diff",
    ),
    "html-has-lang": (
        "Declare the page language",
        "Declare the document language on the <html> element.",
        [
            "Add a lang attribute to <html> using a valid BCP 47 tag (e.g. en, en-CA, fr).",
            "For multilingual pages, mark language changes with lang on the element.",
            "Re-run the audit and confirm the html-has-lang finding is gone.",
        ],
        "html_diff",
    ),
    "document-title": (
        "Title every page",
        "Provide a unique, descriptive <title> for every page.",
        [
            "Add a <title> that identifies the page's topic or purpose.",
            "Keep titles unique across the site and under ~60 characters.",
            "Re-run the audit and confirm the document-title finding is gone.",
        ],
        "html_diff",
    ),
    "heading-order": (
        "Order headings sequentially",
        "Use heading levels sequentially without skipping ranks.",
        [
            "Restructure headings so h1 → h2 → h3 descend in order without skips.",
            "Do not choose heading levels for visual size — style with CSS instead.",
            "Re-run the audit and confirm the heading-order finding is gone.",
        ],
        "html_diff",
    ),
}


def _make_builtin(
    rule_id: str,
    title: str,
    summary: str,
    steps: list[str],
    patch_kind_hint: PatchKind | None,
) -> Playbook:
    wcag, aoda = WCAG_AODA_MAP.get(rule_id, ("", ""))
    return Playbook(
        playbook_id=f"pb_builtin_{rule_id}",
        org_id=BUILTIN_ORG_ID,
        rule_id=rule_id,
        title=title,
        summary=summary,
        steps=steps,
        patch_kind_hint=patch_kind_hint,
        wcag_criterion=wcag,
        aoda_section=aoda,
        source="builtin",
        version=1,
    )


_BUILTIN_PDF_TITLES: dict[str, tuple[str, str]] = {
    "PDF_UNTAGGED_DOCUMENT": (
        "Tag the PDF document structure",
        "Screen readers need a logical tag tree to navigate the document.",
    ),
    "PDF_MISSING_LANG": (
        "Set the PDF document language",
        "Assistive technology uses the language to select the correct voice.",
    ),
    "PDF_MISSING_TITLE": (
        "Set a descriptive PDF document title",
        "The title identifies the document in viewers, tabs, and screen readers.",
    ),
    "PDF_FIGURE_MISSING_ALT": (
        "Add alternative text to PDF figures",
        "Images in PDFs need alt text to be perceivable non-visually.",
    ),
    "PDF_TABLE_MISSING_HEADERS": (
        "Mark up PDF table header cells",
        "Header cells let screen readers associate data with their column or row.",
    ),
    "PDF_MISSING_TAB_ORDER": (
        "Set PDF page tab order",
        "Keyboard and screen-reader users navigate pages in tab order.",
    ),
}


def _build_builtin_playbooks() -> list[Playbook]:
    playbooks: list[Playbook] = []
    for rule_id, (title, summary, steps, hint) in _BUILTIN_HTML_STEPS.items():
        playbooks.append(_make_builtin(rule_id, title, summary, steps, hint))
    for rule_id, steps in _PDF_TEMPLATE_STEPS.items():
        title, summary = _BUILTIN_PDF_TITLES[rule_id]
        playbooks.append(_make_builtin(rule_id, title, summary, steps, "pdf_tag_action"))
    return playbooks


BUILTIN_PLAYBOOKS: list[Playbook] = _build_builtin_playbooks()
_BUILTIN_BY_ID: dict[str, Playbook] = {p.playbook_id: p for p in BUILTIN_PLAYBOOKS}


def new_playbook_id() -> str:
    return f"pb_{uuid.uuid4().hex[:12]}"


def new_outcome_id() -> str:
    return f"pbo_{uuid.uuid4().hex[:12]}"


def resolve_playbook(store: AuditStore, org_id: str, playbook_id: str) -> Playbook | None:
    """Resolve a playbook by id: org-authored rows win, then builtin library."""
    org_playbook = store.get_playbook(org_id, playbook_id)
    if org_playbook is not None:
        return org_playbook
    return _BUILTIN_BY_ID.get(playbook_id)


def effective_playbooks(
    store: AuditStore,
    org_id: str,
    *,
    rule_id: str | None = None,
    limit: int = 200,
    offset: int = 0,
) -> list[Playbook]:
    """Return the org's effective playbook set: org rows plus unshadowed builtins.

    An enabled org playbook shadows the builtin for the same ``rule_id``;
    disabled org rows do not shadow but are still returned.
    """
    org_rows = store.list_playbooks_for_org(org_id, rule_id=rule_id, limit=500)
    shadowed_rules = {p.rule_id for p in org_rows if p.enabled}
    merged = list(org_rows)
    for builtin in BUILTIN_PLAYBOOKS:
        if rule_id is not None and builtin.rule_id != rule_id:
            continue
        if builtin.rule_id in shadowed_rules:
            continue
        merged.append(builtin)
    return merged[offset : offset + limit]


def derive_playbook_outcomes(
    store: AuditStore,
    org_id: str,
    monitor_id: str,
    diff: DiffReport,
    run_record: MonitorRunRecord,
    *,
    now: datetime | None = None,
) -> list[PlaybookOutcome]:
    """Transition open playbook outcomes from a monitor run's diff evidence.

    ``applied`` → ``verified_fixed`` when the run's ``fixed`` list contains the
    outcome's ``(rule_id, component_fingerprint)``; ``verified_fixed`` →
    ``recurred`` when a later run shows ``NEW_REGRESSION`` for the same pair.
    Terminal states (``recurred``, ``dismissed``) are never reopened here.
    """
    resolved_at = now if now is not None else datetime.now(UTC)
    fixed_pairs = {(item.rule_id, item.component_fingerprint) for item in diff.fixed}
    regressed_pairs = {
        (item.rule_id, item.component_fingerprint) for item in diff.new_regressions
    }
    outcomes = store.list_playbook_outcomes(
        org_id,
        monitor_id=monitor_id,
        statuses=_OPEN_OUTCOME_STATUSES,
    )
    changed: list[PlaybookOutcome] = []
    for outcome in outcomes:
        pair = (outcome.rule_id, outcome.component_fingerprint)
        if outcome.status == "applied" and pair in fixed_pairs:
            outcome.status = "verified_fixed"
        elif outcome.status == "verified_fixed" and pair in regressed_pairs:
            outcome.status = "recurred"
        else:
            continue
        outcome.evidence_run_id = run_record.run_id
        outcome.resolved_at_utc = resolved_at
        store.save_playbook_outcome(outcome)
        changed.append(outcome)
    return changed
