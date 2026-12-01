"""Command-line interface: ``pii-scrub < in.txt > out.txt``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from collections.abc import Sequence
from typing import Any, TextIO

from . import __version__
from .engine import KEY_ENV, MODES, Scrubber
from .names import NameListDetector
from .packs import list_packs
from .types import Finding
from .vault import FileVault, MemoryVault, restore


def _csv(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pii-scrub",
        description="Redact PII locally before text goes to an LLM. Reads stdin or FILE.",
    )
    p.add_argument("file", nargs="?", help="input file (default: stdin)")
    p.add_argument("-o", "--output", help="output file (default: stdout)")
    p.add_argument(
        "--packs",
        type=_csv,
        default=None,
        help="comma-separated packs, e.g. in,us,eu (default: all registered)",
    )
    p.add_argument(
        "--no-core", action="store_true", help="do not include the country-independent core pack"
    )
    p.add_argument("--mode", choices=MODES, default="mask")
    p.add_argument(
        "--key-env", default=KEY_ENV, help=f"env var holding the hash/fake key (default: {KEY_ENV})"
    )
    p.add_argument("--salt", default="", help="extra salt for hash mode")
    p.add_argument("--vault", help="vault file for tokenize/--restore (JSON, plaintext!)")
    p.add_argument(
        "--restore", action="store_true", help="put originals back: replace tokens using --vault"
    )
    p.add_argument("--jsonl", action="store_true", help="input is JSON Lines")
    p.add_argument(
        "--field",
        action="append",
        default=None,
        help="JSONL field to scrub (repeatable, dotted paths ok; default: text)",
    )
    p.add_argument(
        "--all-strings", action="store_true", help="JSONL: scrub every string value, recursively"
    )
    p.add_argument(
        "--report",
        action="store_true",
        help="write a report (types, counts, offsets; never values) to stderr",
    )
    p.add_argument("--report-format", choices=("text", "json"), default="text")
    p.add_argument("--report-file", help="write the report here instead of stderr")
    p.add_argument("--names-file", help="file with one person name per line")
    p.add_argument("--types", type=_csv, default=None, help="only these entity types")
    p.add_argument("--exclude-types", type=_csv, default=[], help="skip these entity types")
    p.add_argument(
        "--allow", action="append", default=[], help="exact value never to redact (repeatable)"
    )
    p.add_argument(
        "--fail-on-find",
        action="store_true",
        help="exit with status 1 if any PII was found (for CI / pre-commit)",
    )
    p.add_argument("--list-packs", action="store_true", help="list available packs and exit")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _get_path(obj: Any, path: str) -> tuple[Any, str | int] | None:
    parts = path.split(".")
    cur = obj
    for part in parts[:-1]:
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    last = parts[-1]
    if isinstance(cur, dict) and isinstance(cur.get(last), str):
        return cur, last
    return None


def _scrub_all(obj: Any, fn: Any) -> Any:
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, list):
        return [_scrub_all(x, fn) for x in obj]
    if isinstance(obj, dict):
        return {k: _scrub_all(v, fn) for k, v in obj.items()}
    return obj


def _write_report(
    findings: list[tuple[int | None, str | None, Finding]], fmt: str, out: TextIO
) -> None:
    counts = Counter(f.entity_type for _, _, f in findings)
    if fmt == "json":
        payload = {
            "total": len(findings),
            "counts": dict(sorted(counts.items())),
            "findings": [
                {
                    **({"line": ln} if ln is not None else {}),
                    **({"field": fld} if fld is not None else {}),
                    **f.to_dict(),
                }
                for ln, fld, f in findings
            ],
        }
        out.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        return
    out.write(f"pii-scrub report: {len(findings)} finding(s)\n")
    for t, n in sorted(counts.items()):
        out.write(f"  {t:<16} {n}\n")


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.list_packs:
        for pack in list_packs():
            print(f"{pack.name:<6} {len(pack.detectors):>3} detectors  {pack.description}")
        return 0

    vault: MemoryVault | None = None
    if args.vault:
        vault = FileVault(args.vault)
    elif args.restore:
        print("pii-scrub: --restore needs --vault", file=sys.stderr)
        return 2

    src: TextIO = open(args.file, encoding="utf-8") if args.file else sys.stdin  # noqa: SIM115
    dst: TextIO = open(args.output, "w", encoding="utf-8") if args.output else sys.stdout  # noqa: SIM115
    try:
        if args.restore:
            assert vault is not None
            dst.write(restore(src.read(), vault))
            return 0

        key = os.environ.get(args.key_env) or None
        try:
            names = None
            if args.names_file:
                names = NameListDetector.from_file(args.names_file)
            scrubber = Scrubber(
                args.packs,
                mode=args.mode,
                key=key,
                salt=args.salt,
                vault=vault,
                detectors=[names] if names else (),
                include_core=not args.no_core,
                types=args.types,
                exclude_types=args.exclude_types,
                allow=args.allow,
            )
        except (ValueError, KeyError, OSError) as exc:
            print(f"pii-scrub: {exc}", file=sys.stderr)
            return 2

        all_findings: list[tuple[int | None, str | None, Finding]] = []
        if args.jsonl:
            fields = args.field or ["text"]
            for lineno, line in enumerate(src, start=1):
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError as exc:
                    print(f"pii-scrub: line {lineno}: invalid JSON ({exc.msg})", file=sys.stderr)
                    return 2
                if args.all_strings:

                    def _fn(s: str, _ln: int = lineno) -> str:
                        r = scrubber.scrub(s)
                        all_findings.extend((_ln, None, f) for f in r.findings)
                        return r.text

                    obj = _scrub_all(obj, _fn)
                else:
                    for fld in fields:
                        hit = _get_path(obj, fld)
                        if hit is None:
                            continue
                        container, k = hit
                        r = scrubber.scrub(container[k])
                        container[k] = r.text
                        all_findings.extend((lineno, fld, f) for f in r.findings)
                dst.write(json.dumps(obj, ensure_ascii=False) + "\n")
        else:
            r = scrubber.scrub(src.read())
            dst.write(r.text)
            all_findings.extend((None, None, f) for f in r.findings)

        if args.report:
            if args.report_file:
                with open(args.report_file, "w", encoding="utf-8") as rf:
                    _write_report(all_findings, args.report_format, rf)
            else:
                _write_report(all_findings, args.report_format, sys.stderr)
        if args.fail_on_find and all_findings:
            return 1
        return 0
    finally:
        if args.file:
            src.close()
        if args.output:
            dst.close()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
