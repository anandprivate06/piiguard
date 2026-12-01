# Contributing to pii-scrub

Thanks for helping. Small, focused pull requests are easiest to review.

## Ground rules

- **Never use real personal data** in tests, issues, fixtures or examples. Generate synthetic
  values (see `tests/test_country_packs.py` for helpers that compute check digits) or use
  published test numbers (card test numbers, `GB82 WEST ...` IBAN, and so on).
- Every new detector needs **positive and negative fixtures**: valid values, checksum failures,
  and look-alikes that must not match (false-positive traps).
- Keep the core free of runtime dependencies.
- Be honest in docs: no unmeasured performance claims, no compliance claims.

## Setup

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy
```

## Adding a detector

1. Put validators (checksums) in `src/pii_scrub/validators.py` with unit tests in
   `tests/test_validators.py`. Cite the specification in a comment.
2. Add a `RegexDetector` to the right pack in `src/pii_scrub/packs/`. Use a named group
   `value` if the reported span is smaller than the match. Prefer `context_required=True` for
   formats that collide with common numbers.
3. Pick a `score` relative to neighbouring detectors: overlaps are resolved by score first,
   then length.
4. Add fixtures in `tests/` and, if it can backtrack, an adversarial input in
   `tests/test_pathological.py`.
5. Update the table in `README.md` and `CHANGELOG.md`.

## Adding a country pack

Create `src/pii_scrub/packs/<code>.py` exposing a `Pack`, register it in
`src/pii_scrub/packs/__init__.py`, and add `tests/test_<code>_pack.py`. Packs can also live in a
separate package and register through the `pii_scrub.packs` entry-point group.

## Commits and PRs

- Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).
- CI must pass: lint, format, mypy (strict), tests on Python 3.10–3.13.
- By contributing you agree your work is licensed under Apache-2.0.

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).
