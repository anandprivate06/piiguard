"""Simple throughput benchmark for pii-scrub.

Usage:
    uv run python benchmarks/bench.py [--size-mb 5] [--packs in,us,eu] [--mode mask]

Builds a synthetic corpus (prose with PII sprinkled in), scrubs it in
paragraph-sized documents and prints the measured throughput. Numbers depend on
your machine and Python version; report what you measure.
"""

from __future__ import annotations

import argparse
import platform
import random
import statistics
import time

from pii_scrub import Scrubber, __version__

PROSE = (
    "The quarterly report covers onboarding, retention and support volume across regions. "
    "Customers asked about delivery windows, refunds and how to update their profile. "
    "Engineering shipped version 2.4.1 with fixes for the export job and the search index. "
)
PII = [
    "john.doe@example.com",
    "+91 98765 43210",
    "(415) 555-0132",
    "4111 1111 1111 1111",
    "GB82 WEST 1234 5698 7654 32",
    "192.168.10.42",
    "postgres://admin:s3cr3t@db.internal/app",
    "sk-proj-abcdEFGH1234ijklMNOP5678qrst",
    "DOB: 12/03/1990",
    "PAN ABCPE1234F",
    "SSN 536-22-1234",
    "NHS number 943 476 5919",
]


def build_docs(size_bytes: int, seed: int = 7) -> list[str]:
    rng = random.Random(seed)
    docs: list[str] = []
    total = 0
    while total < size_bytes:
        parts = [PROSE * rng.randint(1, 4)]
        for _ in range(rng.randint(0, 4)):
            parts.append(f"Contact: {rng.choice(PII)}.")
        rng.shuffle(parts)
        doc = " ".join(parts)
        docs.append(doc)
        total += len(doc.encode())
    return docs


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--size-mb", type=float, default=5.0)
    ap.add_argument("--packs", default=None, help="comma-separated; default all")
    ap.add_argument("--mode", default="mask")
    ap.add_argument("--repeat", type=int, default=3)
    args = ap.parse_args()

    packs = args.packs.split(",") if args.packs else None
    scrubber = Scrubber(packs, mode=args.mode, key="bench-key")
    docs = build_docs(int(args.size_mb * 1024 * 1024))
    nbytes = sum(len(d.encode()) for d in docs)

    runs = []
    findings = 0
    for _ in range(args.repeat):
        t0 = time.perf_counter()
        findings = sum(len(scrubber.scrub(d).findings) for d in docs)
        runs.append(time.perf_counter() - t0)

    best = min(runs)
    print(f"pii-scrub {__version__} | Python {platform.python_version()} | {platform.machine()}")
    print(f"packs={','.join(scrubber.packs)} mode={args.mode} detectors={len(scrubber.detectors)}")
    print(f"corpus: {len(docs)} docs, {nbytes / 1e6:.2f} MB, {findings} findings per pass")
    print(f"runs (s): {', '.join(f'{r:.3f}' for r in runs)}  median={statistics.median(runs):.3f}")
    print(f"best throughput: {nbytes / 1e6 / best:.2f} MB/s, {len(docs) / best:.0f} docs/s")


if __name__ == "__main__":
    main()
