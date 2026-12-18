"""The Summit - run every exploit against the vulnerable and secure agents.

    python -m camps.summit [--live] [--format text|markdown|json] [--telemetry spans.jsonl]

``--format markdown`` writes a table you can paste into a PR or a job summary
(``>> $GITHUB_STEP_SUMMARY``); ``--format json`` feeds dashboards.
``--telemetry`` writes every tool-call span from every run, labeled with the
lab, attack and variant: sample data for the KQL detections in ``detections/``.
"""

from __future__ import annotations

import argparse
import importlib
import json

from expedition import telemetry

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


def scorecard(live: bool = False, spans: list[dict] | None = None) -> list[tuple[str, str, bool, bool]]:
    rows = []
    with telemetry.collect() as collected:
        for camp in CAMPS:
            lab = importlib.import_module(f"camps.{camp}.lab")
            for exploit in lab.EXPLOITS:
                results = {}
                for variant in ("vulnerable", "secure"):
                    with telemetry.labels(lab=camp, attack=exploit.name, risk=exploit.risk, variant=variant):
                        results[variant] = exploit.run(variant, live)
                rows.append((exploit.risk, exploit.name, results["vulnerable"], results["secure"]))
    if spans is not None:
        spans.extend(collected)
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
    parser.add_argument("--telemetry", metavar="FILE", help="write tool-call spans as JSON lines")
    args = parser.parse_args()
    spans: list[dict] = []
    rows = scorecard(args.live, spans)
    if args.telemetry:
        with open(args.telemetry, "w", encoding="utf-8") as fh:
            fh.writelines(json.dumps(span) + "\n" for span in spans)
    print(render(rows, args.format))
    if any(sec for *_, sec in rows):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
