# Good first issues

Each item is scoped to be doable in a few hours. Comment on the matching GitHub issue before
starting so work is not duplicated. Use synthetic data only.

### 1. EU VAT checksum for Germany and the Netherlands
**Context:** `EU_VAT` in `src/pii_scrub/packs/eu.py` matches by format only.
**Acceptance:** add `de_vat_valid` and `nl_vat_valid` in `validators.py` (cite the official
algorithm), wire them in via a per-country validator, add 3 valid and 3 invalid fixtures each.
**Pointers:** `validators.py`, `packs/eu.py`, `tests/test_country_packs.py`.

### 2. Brazil pack: CPF and CNPJ
**Context:** new country pack with two mod-11 identifiers.
**Acceptance:** `packs/br.py` with formatted and bare variants (bare needs context), registered
as `br`; positive, checksum-failure and look-alike fixtures; README table updated.
**Pointers:** `packs/india.py` as a template, `packs/__init__.py`.

### 3. Canada SIN (Luhn)
**Context:** Social Insurance Numbers are 9 digits validated with Luhn.
**Acceptance:** detector in a new `ca` pack, context required for bare digits, fixtures.
**Pointers:** `validators.luhn_valid`, `packs/us.py` (`SSN_BARE` pattern).

### 4. Tolerant `restore()`
**Context:** LLMs sometimes rewrite `[EMAIL_1]` as `[Email_1]` or `[ EMAIL_1 ]`.
**Acceptance:** `restore(text, vault, fuzzy=True)` accepts case and whitespace variations;
default behaviour unchanged; tests for both.
**Pointers:** `src/pii_scrub/vault.py` (`TOKEN_RE`, `restore`).

### 5. `--format` option for the text report
**Context:** the text report prints counts only.
**Acceptance:** `--report-format table` prints type, offset, detector per finding (never values).
**Pointers:** `src/pii_scrub/cli.py` (`_write_report`), `tests/test_cli.py`.

### 6. Slack and Stripe webhook secrets
**Context:** `whsec_...` (Stripe) and Slack webhook URLs (`hooks.slack.com/services/...`) are
not covered.
**Acceptance:** two new entries in `_KEY_PATTERNS` with positive and negative fixtures.
**Pointers:** `src/pii_scrub/packs/core.py`, `tests/test_core_detectors.py`.

### 7. Hindi and Hinglish context words
**Context:** DOB and phone context rules are mostly English.
**Acceptance:** add Devanagari and romanised keywords (for example "janm tithi", "मोबाइल")
to the relevant `context` patterns, with tests.
**Pointers:** `packs/core.py` (`DATE_OF_BIRTH`), `packs/india.py` (`IN_MOBILE`).

### 8. UK postcode detector (address context)
**Context:** UK postcodes are a common quasi-identifier.
**Acceptance:** detector in the `eu` pack that requires address context, fixtures including
look-alikes such as product codes.
**Pointers:** `packs/us.py` (`ZIP_PLUS4`) for the context approach.

### 9. Benchmark: per-detector timing
**Context:** `benchmarks/bench.py` reports total throughput only.
**Acceptance:** `--per-detector` flag printing time spent in each detector, sorted.
**Pointers:** `benchmarks/bench.py`, `Scrubber.detectors`.

### 10. Encrypted file vault (design + prototype)
**Context:** `FileVault` stores originals in plain text.
**Acceptance:** an `EncryptedFileVault` behind an optional extra (for example `cryptography`),
key from an env var, tests skipped when the extra is missing; short design note in `docs/`.
**Pointers:** `src/pii_scrub/vault.py`.

### 11. JSONL: keep findings per line
**Context:** in JSONL mode, findings only appear in the aggregate report.
**Acceptance:** `--annotate` adds a `_pii` key with types and offsets (no values) to each row.
**Pointers:** `src/pii_scrub/cli.py`.

### 12. Pre-commit hook definition
**Context:** `--fail-on-find` makes pii-scrub usable as a pre-commit guard.
**Acceptance:** `.pre-commit-hooks.yaml` with a `pii-scrub` hook and a README section.
**Pointers:** `src/pii_scrub/cli.py`, README "CLI reference".

### 13. Property-based tests for validators
**Context:** checksum code is easy to get subtly wrong.
**Acceptance:** Hypothesis tests (dev dependency only) asserting that generated valid numbers
pass and single-digit mutations fail, for Luhn, Verhoeff and NHS.
**Pointers:** `src/pii_scrub/validators.py`, `tests/test_validators.py`.
