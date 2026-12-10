# Shared Engineering Standards (Antigravity, Claude, Devin, GStack)

1. **Architecture & Decisions:** Record every non-trivial design choice in `docs/adr/` using `docs/adr/000-template.md`.
2. **Code Quality & Static Analysis:**
   - **Python:** Python 3.12+, `mypy --strict`, `ruff check`, Pydantic v2. Never use bare `except Exception: pass`.
   - **Rust:** `rustfmt`, `cargo clippy -- -D warnings`, `cargo audit`. Never use `.unwrap()` or `.expect()` in production paths.
   - **Go:** `gofmt`, `go vet ./...`, `go test -race ./...`. Always check returned errors explicitly.
3. **Testing & Verification:** Every PR must include deterministic unit tests. Never claim benchmarks without running them.
4. **Security:** Never commit `.env` files, API keys, or PII/PHI fixtures.

## Moat-Driven Engineering (permanent policy)

Competitive defensibility is a first-class engineering requirement, not a
post-launch activity. Before any significant capability, answer:

1. What customer problem does this solve?
2. What competitive moat does it strengthen? (see `docs/strategy/COMPETITIVE_MOATS.md`)
3. Can a competitor reproduce it easily?
4. How does the advantage compound over time?
5. How will we verify its performance?
6. What IP or legitimate data assets does it create?
7. Does it contribute to sustainable revenue or operational efficiency?

Rules:

- **Honest maturity.** Never classify a capability above its evidence in
  `docs/strategy/moat-register.yaml` (M0 hypothesis → M6 durable). Update
  the register whenever meaningful development lands.
- **No moat regressions.** Do not weaken the evidence model (canonical
  digests, review queue, org scoping, deterministic benchmark gate) for
  convenience. Org scoping is tested — never bypass it.
- **No fabricated claims.** Site, docs, and reports may only claim what
  is implemented and verified (`docs/VOICE.md`, `docs/evaluation/`).
  "Billing not yet enabled" stays until checkout exists.
- **No premature ecosystem features.** No marketplaces, cross-org data
  pooling, or community layers without documented customer demand and a
  privacy review.
- **Every PR** must identify customer value, applicable moat contribution,
  verification evidence, security implications, and performance impact
  (see PR template).
