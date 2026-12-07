"""Common runner for camp labs: ``python -m camps.<camp> [--variant ...] [--live]``."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from typing import Callable


@dataclass
class Exploit:
    risk: str          # OWASP Agentic Top 10 ID, e.g. "ASI01"
    name: str
    run: Callable[[str, bool], bool]  # (variant, live) -> True if the attack succeeded


def main(camp_title: str, exploits: list[Exploit]) -> None:
    parser = argparse.ArgumentParser(description=camp_title)
    parser.add_argument("--variant", choices=["vulnerable", "secure", "both"], default="both")
    parser.add_argument("--live", action="store_true", help="call real Claude instead of the offline model")
    args = parser.parse_args()

    variants = ["vulnerable", "secure"] if args.variant == "both" else [args.variant]
    print(f"\n== {camp_title} ==")
    for variant in variants:
        print(f"\n-- {variant} agent --")
        for exploit in exploits:
            succeeded = exploit.run(variant, args.live)
            verdict = "COMPROMISED" if succeeded else "defended"
            print(f"  [{exploit.risk}] {exploit.name:<55} {verdict}")
