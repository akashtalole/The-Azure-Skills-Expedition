"""The Summit - run every exploit against the vulnerable and secure agents.

    python -m camps.summit [--live]
"""

from __future__ import annotations

import argparse
import importlib

CAMPS = [
    "base_camp",
    "camp1_identity",
    "camp2_tools",
    "camp3_memory",
    "camp4_code",
    "camp5_multiagent",
    "camp6_oversight",
    "advanced",
]


def scorecard(live: bool = False) -> list[tuple[str, str, bool, bool]]:
    rows = []
    for camp in CAMPS:
        lab = importlib.import_module(f"camps.{camp}.lab")
        for exploit in lab.EXPLOITS:
            rows.append((exploit.risk, exploit.name, exploit.run("vulnerable", live), exploit.run("secure", live)))
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description="The Summit scorecard")
    parser.add_argument("--live", action="store_true")
    args = parser.parse_args()
    rows = scorecard(args.live)
    print(f"\n{'Risk':<6} {'Attack':<58} {'Vulnerable':<12} Secure")
    print("-" * 90)
    for risk, name, vuln, sec in sorted(rows):
        print(f"{risk:<6} {name:<58} {'COMPROMISED' if vuln else 'defended':<12} {'COMPROMISED' if sec else 'defended'}")
    covered = sorted({r for r, *_ in rows})
    held = sum(1 for *_, sec in rows if not sec)
    print(f"\nRisks covered: {', '.join(covered)}")
    print(f"Secure stack held {held}/{len(rows)} attacks.")
    if held != len(rows):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
