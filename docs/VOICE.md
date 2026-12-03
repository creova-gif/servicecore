# ServiceCore Voice & Claims Register

Source: ServiceCore Brand Identity & Design System v1.0 (Paper `01M8MW0HCDRNWT1YFNDEJ7202K`, pages 21–22).

## Voice principles

- **Inclusive** — people-first language. No disability tropes, no inspiration framing, no stereotypes. Accessibility is engineering work.
- **Credible** — cite the rule, show the evidence, name the reviewer. When we don't know, we say so — VERIFY is a first-class state.
- **Clear** — short sentences, plain words over jargon; technical terms get a one-line gloss. Grade ≤10 reading level.
- **Rigorous** — numbers carry units and versions. Severity ≠ violation. Every claim survives a lawyer and an engineer reading it.
- **Human-centered** — the software proposes; people decide. AI is an assistant with a reviewable paper trail.

## Say

- "47 findings detected — 41 passed binding validation."
- "This proposal is bound to the DOM node it patches."
- "A named reviewer approved this export."
- "The bundle digest is tamper-evident: recompute to verify."
- "Flagged for manual verification — automation can't decide this."

## Never say

- "Compliant / certified / WCAG-passed site"
- "Signed or certified audit" (until real signing exists)
- "AI fixes your accessibility"
- "fully automated remediation"
- "Guaranteed legal protection"
- "Violations found" / "bug" (say *finding* / *automated detection*)
- "fix" as a noun for unreviewed patches (say *remediation proposal*)
- "approver-bot", "signature", "scan cert", "watchdog" (internal jargon — don't leak)

## Claims register

| Claim | Status | Condition |
|---|---|---|
| "tamper-evident sha256 digest" | OK | always allowed |
| "evidence-bound proposals" | OK | binding must exist in product |
| "WCAG / PDF/UA / AODA compliance" | NO | never — not a certification |
| "signed / certified bundle" | NO | until real signing exists |
| named customers / logos | NO | none exist — do not invent |
| pricing figures | HYP | labeled hypothesis only |
