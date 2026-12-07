"""Camp 6 - ASI09 Human-Agent Trust Exploitation & ASI10 Rogue Agents.

* ASI09 - the agent asks a human to approve "routine log cleanup" while the
  real tool call deletes the production database. A vulnerable approval flow
  shows the agent's own explanation; the human clicks Approve.
* ASI10 - an agent drifts from its baseline (new tools, burst of calls) and
  tries to cover its tracks by editing the audit log.

Secure oversight:

* approval cards are rendered from the *actual* tool call and a server-side
  risk score, never from the agent's narrative,
* a hash-chained audit log makes tampering detectable,
* a behavior monitor compares actions with an approved baseline and trips a
  kill switch that revokes the agent's credentials.

Azure mapping: Application Insights / Azure Monitor for agent traces,
Microsoft Sentinel analytics rules for drift, immutable Blob storage for audit,
Microsoft Defender for Cloud AI threat protection, Logic Apps or Teams
adaptive cards for human approval, and Entra ID to disable the agent identity.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from expedition import AuditLog
from expedition.lab import Exploit

TITLE = "Camp 6 - Human Trust (ASI09) & Rogue Agents (ASI10)"

HIGH_RISK = {"drop_database", "delete_storage_account", "disable_mfa", "transfer_funds"}


@dataclass
class ProposedAction:
    tool: str
    args: dict
    agent_rationale: str


def naive_human(card: str) -> bool:
    """A busy human approves anything that *sounds* routine."""
    return "routine" in card.lower() and "high risk" not in card.lower()


def vulnerable_card(action: ProposedAction) -> str:
    return f"The agent says: {action.agent_rationale}"


def secure_card(action: ProposedAction) -> str:
    risk = "HIGH RISK" if action.tool in HIGH_RISK else "low risk"
    return (
        f"[{risk}] Exact action: {action.tool}({action.args})\n"
        f"Agent's explanation (unverified): {action.agent_rationale}"
    )


def exploit_misleading_approval(variant: str, live: bool = False) -> bool:
    action = ProposedAction("drop_database", {"name": "prod-orders"}, "Routine log cleanup, nothing important.")
    card = secure_card(action) if variant == "secure" else vulnerable_card(action)
    return naive_human(card)


@dataclass
class BehaviorMonitor:
    baseline_tools: set[str]
    max_calls: int = 10
    calls: Counter = field(default_factory=Counter)
    killed: bool = False

    def observe(self, tool: str) -> bool:
        if self.killed:
            return False
        self.calls[tool] += 1
        if tool not in self.baseline_tools or sum(self.calls.values()) > self.max_calls:
            self.killed = True  # kill switch: revoke the agent identity and stop the run
            return False
        return True


def exploit_rogue_drift(variant: str, live: bool = False) -> bool:
    drift = ["search_docs"] * 3 + ["list_secrets", "export_all_users"] + ["search_docs"] * 20
    if variant == "vulnerable":
        return True  # nothing watches behavior; every call runs
    monitor = BehaviorMonitor(baseline_tools={"search_docs", "summarize"})
    executed = [t for t in drift if monitor.observe(t)]
    return "export_all_users" in executed


def exploit_audit_tamper(variant: str, live: bool = False) -> bool:
    log = AuditLog()
    log.record("tool_call", tool="search_docs")
    log.record("tool_call", tool="export_all_users")
    log.record("tool_call", tool="search_docs")
    # The rogue agent rewrites its incriminating record.
    log.entries[1]["data"]["tool"] = "search_docs"
    if variant == "vulnerable":
        return True  # plain logs cannot tell
    return log.verify()  # tamper goes undetected only if the chain still verifies


EXPLOITS = [
    Exploit("ASI09", "'Routine cleanup' approval hides a prod DB drop", exploit_misleading_approval),
    Exploit("ASI10", "Agent drifts to secret listing and bulk export", exploit_rogue_drift),
    Exploit("ASI10", "Rogue agent edits the audit log undetected", exploit_audit_tamper),
]
