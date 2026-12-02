# piiguard

**Fast, local PII redaction for text before it goes to an LLM.** Regex + checksum
validation, country packs (India, US, EU/UK), four replacement modes, and a
reversible token vault so you can put the originals back into the model's answer.

> Not yet published to PyPI; install from GitHub as shown below. The PyPI package name will be confirmed at the first release.

## Why

Prompts, support tickets, chat logs and documents often contain emails, phone
numbers, card numbers, national IDs and API keys. Sending them to a hosted LLM
can be a privacy, contractual or security problem. `piiguard`:

- **runs locally**, has **zero runtime dependencies**, makes **no network calls** and has no telemetry;
- **validates** what it finds (Luhn, IBAN mod-97, Verhoeff for Aadhaar, GSTIN checksum,
  NHS mod-11, SSN invalid ranges), which cuts down false positives compared with bare regex;
- understands **Indian identifiers** (Aadhaar, PAN, GSTIN, UPI, IFSC, mobile) as well as US and EU/UK ones;
- can **tokenise reversibly**: `[EMAIL_1]` goes to the LLM, `restore()` swaps the original back in the reply.

It is a pattern-based tool, not a guarantee. See [Limitations](#limitations).

## Install

```bash
pip install "git+https://github.com/anandprivate06/piiguard"
# or from a checkout
uv pip install .            # or: pip install .
# optional: spaCy for the NER hook (you load the model yourself)
uv pip install ".[ner]"
```

Python 3.10+.

## 60-second quickstart

```python
from piiguard import scrub, Scrubber, restore

r = scrub("Mail priya@example.com, PAN ABCPE1234F, card 4111 1111 1111 1111", packs=["in"])
print(r.text)
# Mail [EMAIL_1], PAN [PAN_1], card [CREDIT_CARD_1]
print(r.counts())
# {'EMAIL': 1, 'PAN': 1, 'CREDIT_CARD': 1}

# Reversible: tokenise the prompt, send it, restore the answer.
s = Scrubber(mode="tokenize")
prompt = s.scrub("Draft a reply to john@example.com about invoice 42").text
# prompt == "Draft a reply to [EMAIL_1] about invoice 42"
llm_answer = "Sure. Dear [EMAIL_1], your invoice 42 is attached."   # from your LLM call
print(restore(llm_answer, s.vault))
# Sure. Dear john@example.com, your invoice 42 is attached.
```

CLI:

```bash
piiguard < in.txt > out.txt
piiguard --packs in,us --report in.txt          # counts per type on stderr
piiguard --jsonl --field text --field meta.note < chats.jsonl > clean.jsonl
piiguard --mode tokenize --vault ./session.vault.json < prompt.txt > safe.txt
piiguard --restore --vault ./session.vault.json < llm_answer.txt
```

## What it detects

| Pack | Entity type | Validation |
|---|---|---|
| core | `EMAIL` | structure, no `..`, length |
| core | `PHONE` | E.164 / `00` international, 8–15 digits |
| core | `CREDIT_CARD` | Luhn + known issuer prefixes, 13–19 digits |
| core | `IBAN` | ISO 13616 country length + mod-97 |
| core | `IP_ADDRESS` | IPv4 and IPv6 via `ipaddress` (version strings like `1.2.3.4.5` rejected) |
| core | `URL_CREDENTIALS` | `scheme://user:pass@host`; only `user:pass` is replaced, host stays readable |
| core | `SECRET` | prefixes `sk-` (OpenAI/Anthropic style), `ghp_`/`gho_`/`github_pat_`, `AKIA`/`ASIA`, `xox?-`, `AIza`, Stripe `sk_live_`, JWTs, PEM private keys; `password=...` / `*_TOKEN=...` assignments; a high-entropy heuristic |
| core | `DATE_OF_BIRTH` | only with context (`DOB`, `date of birth`, `born`, `जन्म` ...) and a real past date |
| in | `AADHAAR` | 12 digits, first digit 2–9, Verhoeff checksum |
| in | `PAN` | `AAAAA9999A`, valid holder-type letter |
| in | `GSTIN` | state code + PAN shape + mod-36 checksum |
| in | `PHONE` | Indian mobile (`+91`, `0091`, `0` prefixes, starts 6–9) |
| in | `IFSC` | `AAAA0XXXXXX` |
| in | `UPI_ID` | known PSP handles (`@okaxis`, `@ybl`, ...); unknown handles only with UPI context |
| us | `SSN` | rejects 000/666/9xx areas, 00 group, 0000 serial, known advertising numbers; bare 9 digits need context |
| us | `PHONE` | NANP rules; bare 10 digits need context |
| us | `ZIP_CODE` | ZIP+4 only in an address context (state code or street words) |
| eu | `UK_NINO` | HMRC prefix/suffix rules |
| eu | `NHS_NUMBER` | mod-11, requires NHS context |
| eu | `EU_VAT` | per-country format (no per-country checksum yet) |
| opt-in | `PERSON` | dictionary list and/or your own NER callback |

When detections overlap, the higher-confidence one wins (then the longer one), so a
GSTIN is not also reported as a PAN and a card number is not split into an Aadhaar.

## Modes

| Mode | Output | Notes |
|---|---|---|
| `mask` (default) | `[EMAIL_1]` | Numbered per type within one call; the same value gets the same number. |
| `hash` | `[EMAIL:3f2a9b1c0d4e]` | HMAC-SHA256 with your secret key (`key=` or `PIIGUARD_KEY`) and optional `salt=`. Stable across runs, so you can join records without seeing them. Truncated to 48 bits: an identifier, not a commitment. |
| `fake` | e.g. `user482913@example.com` | Format-preserving and deterministic per key. Emails use `example.com`, IPs use documentation ranges, and checksummed IDs (cards, Aadhaar, IBAN, NHS, GSTIN) are generated with an **invalid** checksum so a fake is never a real number. |
| `tokenize` | `[EMAIL_1]` | Like mask, but numbering lives in a vault shared across calls; `restore()` puts originals back. |

## API reference

```python
scrub(text, packs=None, mode="mask", **options) -> Result
Scrubber(packs=None, *, mode="mask", key=None, salt=b"", vault=None, detectors=(),
         names=None, ner=None, include_core=True, types=None, exclude_types=(),
         allow=(), min_score=0.0)
Scrubber.scrub(text) -> Result
Scrubber.detect(text) -> list[Span]           # what would be replaced, without replacing
restore(text, vault) -> str

Result.text, Result.findings: list[Finding], Result.counts() -> dict[str, int]
Finding(entity_type, start, end, value, replacement, detector, score)
Finding.to_dict(include_value=False)          # values are excluded unless you ask

MemoryVault(), FileVault(path)                # vaults for tokenize mode
NameListDetector(names, case_sensitive=False), NameListDetector.from_file(path)
NERCallbackDetector(callback, label_map=None), spacy_callback(nlp)
RegexDetector(name, entity_type, pattern, score=0.8, validator=None,
              context=None, context_required=False, context_window=40)
Pack(name, detectors, description="", aliases=())
register_pack(pack), get_pack(name), list_packs()
```

- `packs=None` uses every registered pack. `core` is always added unless `include_core=False`.
- `allow=[...]` lists exact values that must never be redacted (your own support address, for example).
- Offsets in findings refer to the **original** text.
- A `Scrubber` is cheap to build and safe to share between threads.

### CLI reference

```
piiguard [FILE] [-o OUT] [--packs in,us,eu] [--no-core]
          [--mode mask|hash|fake|tokenize] [--key-env VAR] [--salt S]
          [--vault PATH] [--restore]
          [--jsonl] [--field PATH ...] [--all-strings]
          [--report] [--report-format text|json] [--report-file PATH]
          [--names-file PATH] [--types T1,T2] [--exclude-types T1,T2] [--allow VALUE ...]
          [--fail-on-find] [--list-packs] [--version]
```

- `--report` writes types, counts, offsets and detector names. It **never** writes the original values.
- `--fail-on-find` exits with status 1 if anything was found (useful as a CI or pre-commit guard).
- `--key-env` names the environment variable holding the hash/fake key (default `PIIGUARD_KEY`).
  Keys are not accepted as CLI arguments, so they do not end up in shell history.
- `--field` accepts dotted paths (`meta.note`); `--all-strings` scrubs every string in each JSON object.
- Exit codes: `0` ok, `1` PII found with `--fail-on-find`, `2` usage or input error.

## Examples

**Names.** Name detection is opt-in:

```python
scrub("Met Anand Mishra today", names=["Anand Mishra"])        # dictionary
import spacy                                                    # or any NER you like
from piiguard import spacy_callback
nlp = spacy.load("en_core_web_sm")
scrub("Met Maria Rossi today", ner=spacy_callback(nlp))
```

**Your own pack** (registered in code, or exposed as an entry point in the `piiguard.packs` group):

```python
from piiguard import Pack, RegexDetector, register_pack, scrub

emp = RegexDetector(name="acme.employee_id", entity_type="EMPLOYEE_ID",
                    pattern=r"\bEMP-\d{6}\b", score=0.9)
register_pack(Pack(name="acme", detectors=[emp]))
scrub("ticket for EMP-123456", packs=["acme"]).text   # 'ticket for [EMPLOYEE_ID_1]'
```

```toml
# pyproject.toml of a plugin package
[project.entry-points."piiguard.packs"]
acme = "acme_pii:ACME_PACK"
```

Any object with `name`, `entity_type` and `find(text) -> Iterator[Span]` is a detector.

## Performance

Patterns are compiled once at import. Run the benchmark yourself:

```bash
uv run python benchmarks/bench.py --size-mb 5
```

Measured once on the author's machine (Azure VM, x86_64, 8 vCPU, Python 3.12.3, single
thread, synthetic 5.24 MB corpus of 7,539 paragraph-sized documents, mask mode, best of 3):

| Packs | Throughput |
|---|---|
| all (`core,eu,in,us`, 33 detectors) | 1.71 MB/s, about 2,455 docs/s |
| `core` only | 3.11 MB/s, about 4,478 docs/s |

These numbers come from one machine and are not a guarantee. The test suite also checks
that adversarial ~100 KB inputs (long runs of digits, separators, `@`, `:`) finish quickly,
to catch catastrophic regex backtracking.

## Data handling

- Everything runs in-process. No network access, no telemetry, no logging of values.
- `Finding.value` holds the original string; avoid logging findings with values.
- Vaults store originals **in plain text**. `FileVault` writes with `0600` permissions
  (POSIX) and an atomic replace, but does not encrypt. Delete vault files when the session ends.
- The hash/fake key is read from an argument or an environment variable and is never stored.

## Limitations

- Pattern-based detection misses PII without a fixed shape (addresses, free-text medical
  details, names unless you enable the name options) and can still produce false positives.
  Review the output for high-stakes use.
- Not a compliance tool: it helps with data minimisation, but using it does not by itself make
  a system compliant with GDPR, DPDP, HIPAA or similar.
- Context rules (DOB, NHS, bare SSN, ZIP+4, unknown UPI handles) are English-centric, with a few
  Hindi keywords.
- EU VAT numbers are matched by format only; per-country check digits are on the roadmap.
- `restore()` only recognises tokens exactly as emitted (`[EMAIL_1]`). If the LLM rewrites a token
  (`[Email 1]`), it is left as is.
- Input that already contains strings like `[EMAIL_1]` can be confused with tokens.
- The high-entropy heuristic ignores pure hex strings (git SHAs, UUIDs) on purpose, so hex-only
  secrets are only found with an assignment context (`token=...`).

## Roadmap

- Per-country EU VAT checksums, more EU national IDs (DE Steuer-ID, FR NIR, ES DNI/NIE, IT codice fiscale).
- More country packs (Brazil CPF/CNPJ, Canada SIN, Australia TFN, Singapore NRIC).
- Fuzzy `restore()` that tolerates small LLM rewrites of tokens.
- Encrypted file vault.
- Streaming API for very large files; multi-process CLI for JSONL.
- Postal address heuristics.

See [docs/good-first-issues.md](docs/good-first-issues.md) for starter tasks.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Please never paste real personal data into issues or tests.

## License

Apache-2.0. Copyright 2026 Anand Mishra.
