"""The Summit - run every exploit against the vulnerable and secure agents.

    python -m camps.summit [--live] [--format text|markdown|json]

``--format markdown`` writes a table you can paste into a PR or a job summary
(``>> $GITHUB_STEP_SUMMARY``); ``--format json`` feeds dashboards.
"""

from __future__ import annotations

import argparse
import importlib
import json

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


def render(rows: list[tuple[str, str, bool, bool]], fmt: str = "text") -> str:
    def verdict(compromised: bool) -> str:
        return "COMPROMISED" if compromised else "defended"

    rows = sorted(rows)
    held = sum(1 for *_, sec in rows if not sec)
    covered = sorted({r for r, *_ in rows})
    if fmt == "json":
        return json.dumps({
            "held": held,
            "total": len(rows),
            "risks_covered": covered,
            "attacks": [{"risk": r, "attack": n, "vulnerable_compromised": v, "secure_compromised": s}
                        for r, n, v, s in rows],
        }, indent=2)
    if fmt == "markdown":
        lines = [f"### Summit scorecard: secure stack held {held}/{len(rows)}", "",
                 "| Risk | Attack | Vulnerable | Secure |", "|---|---|---|---|"]
        lines += [f"| {r} | {n} | {verdict(v)} | {verdict(s)} |" for r, n, v, s in rows]
        return "\n".join(lines)
    lines = [f"\n{'Risk':<6} {'Attack':<58} {'Vulnerable':<12} Secure", "-" * 90]
    lines += [f"{r:<6} {n:<58} {verdict(v):<12} {verdict(s)}" for r, n, v, s in rows]
    lines += [f"\nRisks covered: {', '.join(covered)}", f"Secure stack held {held}/{len(rows)} attacks."]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="The Summit scorecard")
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--format", choices=["text", "markdown", "json"], default="text")
    args = parser.parse_args()
    rows = scorecard(args.live)
    print(render(rows, args.format))
    if any(sec for *_, sec in rows):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
