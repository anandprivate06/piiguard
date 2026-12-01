# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-01

### Added

- `scrub()` / `Scrubber` API returning `Result(text, findings)`.
- Core detectors: email, E.164 phone, credit cards (Luhn + issuer prefix), IBAN (mod-97 +
  country length), IPv4/IPv6, URL credentials, API keys (`sk-`, `ghp_`, `github_pat_`, `AKIA`,
  `xox?-`, `AIza`, Stripe, JWT, PEM private keys), assigned secrets, high-entropy tokens,
  contextual dates of birth.
- India pack: Aadhaar (Verhoeff), PAN, GSTIN (checksum), mobile, IFSC, UPI VPA.
- US pack: SSN with invalid-range rules, phone (NANP), ZIP+4 in address context.
- EU/UK pack: UK NINO, NHS number (mod-11), EU VAT formats.
- Pack plugin interface (`register_pack`, `pii_scrub.packs` entry points).
- Optional names: dictionary list and pluggable NER callback (spaCy adapter).
- Modes: mask, hash (keyed HMAC-SHA256 + salt), fake (format-preserving, invalid checksums),
  tokenize with in-memory or file vault and `restore()`.
- CLI with JSONL mode, reports without values, `--fail-on-find`.
- Benchmark script and adversarial-input regression tests.
