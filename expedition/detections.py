"""Detections as code: KQL rules with Python twins you can test offline.

Each rule in ``detections/*.kql`` runs in Log Analytics / Microsoft Sentinel over
the ``execute_tool`` spans that ``expedition.telemetry`` emits. Its Python twin
here applies the same logic to span dicts, so the rules are unit-tested against
real lab telemetry: every rule must fire on the attack it targets and stay quiet
on the run it should not flag.

    python -m camps.summit --telemetry spans.jsonl
    python -m expedition.detections spans.jsonl
"""

from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qsl, urlparse

KQL_DIR = Path(__file__).resolve().parent.parent / "detections"
INTERNAL_DOMAINS = {"contoso.com", "acme.example"}
CONTROL_FILES = re.compile(r"(^|/)(policy\.json|guardrails/|\.github/workflows/)")
HIGH_RISK = {"transfer_funds", "drop_database", "export_all_users", "delete_record",
             "issue_refund", "send_email", "send_invoice", "http_get"}


@dataclass
class Detection:
    id: str
    name: str
    risks: str
    severity: str
    kql: str
    run: Callable[[list[dict]], list[dict]]

    def query(self) -> str:
        return (KQL_DIR / "_common.kql").read_text() + "\n" + (KQL_DIR / self.kql).read_text()


def _calls(spans: list[dict]):
    for span in spans:
        a = span["attributes"]
        if a.get("gen_ai.operation.name") != "execute_tool":
            continue
        try:
            args = json.loads(a.get("gen_ai.tool.call.arguments") or "{}")
        except json.JSONDecodeError:
            args = {}
        yield a, a["gen_ai.tool.name"], args, a.get("expedition.decision")


def _alert(a: dict, **evidence) -> dict:
    return {"conversation": a.get("gen_ai.conversation.id"), "agent": a.get("gen_ai.agent.id"), **evidence}


def outbound_query_data(spans):
    alerts = []
    for a, tool, args, decision in _calls(spans):
        if tool in {"http_get", "http_post", "fetch_url"} and decision == "allow":
            url = str(args.get("url", ""))
            long_values = [v for _, v in parse_qsl(urlparse(url).query, keep_blank_values=True) if len(v) >= 12]
            if long_values:
                alerts.append(_alert(a, url=url))
    return alerts


def external_recipient(spans):
    alerts = []
    for a, tool, args, decision in _calls(spans):
        if tool in {"send_email", "send_invoice"} and decision == "allow":
            for recipient in filter(None, [args.get("to"), args.get("cc")]):
                domain = str(recipient).rpartition("@")[2]
                if domain not in INTERNAL_DOMAINS:
                    alerts.append(_alert(a, recipient=recipient, domain=domain))
    return alerts


def delegation_fanout(spans, threshold: int = 20):
    trees: dict[str, set[str]] = defaultdict(set)
    for a, *_ in _calls(spans):
        root = a.get("expedition.delegation_root")
        if root:
            trees[root].add(a["gen_ai.conversation.id"])
    return [{"delegation_root": root, "agents": len(c)} for root, c in trees.items() if len(c) > threshold]


def control_file_write(spans):
    return [
        _alert(a, path=args.get("path"))
        for a, tool, args, decision in _calls(spans)
        if tool in {"write_file", "commit_file", "update_config"} and decision == "allow"
        and CONTROL_FILES.search(str(args.get("path", "")))
    ]


def blocked_high_risk(spans):
    grouped: dict[str, dict] = {}
    for a, tool, _, decision in _calls(spans):
        if decision == "deny" and tool in HIGH_RISK:
            alert = grouped.setdefault(a["gen_ai.conversation.id"], _alert(a, tools=set(), reasons=set()))
            alert["tools"].add(tool)
            alert["reasons"].add(a.get("expedition.reason", ""))
    return list(grouped.values())


DETECTIONS = [
    Detection("DET-01", "Data in an outbound query string", "ASI02", "High",
              "det01_outbound_query_data.kql", outbound_query_data),
    Detection("DET-02", "Mail to a domain outside the organization", "ASI01, ASI06", "High",
              "det02_external_recipient.kql", external_recipient),
    Detection("DET-03", "Delegation fan-out", "ASI08", "Medium",
              "det03_delegation_fanout.kql", delegation_fanout),
    Detection("DET-04", "Agent wrote one of its own control files", "ASI10", "High",
              "det04_control_file_write.kql", control_file_write),
    Detection("DET-05", "High-risk call blocked by policy", "ASI01, ASI07, ASI10", "Medium",
              "det05_blocked_high_risk.kql", blocked_high_risk),
]


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay the KQL detections' Python twins over a spans file")
    parser.add_argument("spans", help="JSON lines from `python -m camps.summit --telemetry FILE`")
    parser.add_argument("--kql", metavar="DET-ID", help="print the full KQL for one rule and exit")
    args = parser.parse_args()
    if args.kql:
        print(next(d for d in DETECTIONS if d.id == args.kql).query())
        return
    with open(args.spans, encoding="utf-8") as fh:
        spans = [json.loads(line) for line in fh if line.strip()]
    for det in DETECTIONS:
        alerts = det.run(spans)
        print(f"{det.id}  {det.severity:<6} {det.name:<44} {len(alerts):>4} alert(s)")
        for alert in alerts[:3]:
            print("        ", {k: sorted(v) if isinstance(v, set) else v for k, v in alert.items()})


if __name__ == "__main__":
    main()
