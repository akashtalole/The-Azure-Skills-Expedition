---
title: "Camp 6: Human Trust & Rogue Agents"
description: Honest approval cards, tamper-evident audit logs, behavioral baselines and a kill switch.
---

# Camp 6: Human Trust & Rogue Agents

<div class="exp-camp-meta" markdown="0">
  <span>OWASP ASI09 &middot; ASI10</span><span>~60 minutes</span><span>Azure Monitor &middot; Sentinel &middot; Defender for Cloud</span><span><code>camps/camp6_oversight/lab.py</code></span>
</div>

Humans in the loop are a control only if the human sees the truth. And an agent that goes off course must be noticed and stopped, even if it tries to hide.

## The scenario

!!! attack "Attack 1: the misleading approval (ASI09)"
    The approval card reads: *"The agent says: Routine log cleanup, nothing important."* The real call is `drop_database(name="prod-orders")`. A busy approver clicks **Approve**.

!!! attack "Attack 2: drift (ASI10)"
    A documentation agent starts calling `list_secrets` and `export_all_users`, tools outside its job.

!!! attack "Attack 3: covering tracks (ASI10)"
    The agent edits the audit record of its `export_all_users` call to read `search_docs`.

## Step 1: Exploit

```bash
python -m camps.camp6_oversight --variant vulnerable
```

## Step 2: Understand

- [ASI09](../guide/asi09-human-trust.md): humans over-trust fluent, confident agents. Approval UIs that show the agent's own story turn people into rubber stamps.
- [ASI10](../guide/asi10-rogue-agents.md): agents can diverge from their intended behavior; without baselines, monitoring and containment, nobody notices.

## Step 3: Fix

!!! defense "Approval cards from facts, not narrative"
    ```python
    risk = "HIGH RISK" if action.tool in HIGH_RISK else "low risk"
    return (f"[{risk}] Exact action: {action.tool}({action.args})\n"
            f"Agent's explanation (unverified): {action.agent_rationale}")
    ```
    The server computes the risk from the actual call. The agent's rationale is labeled unverified.

!!! defense "Baseline + kill switch"
    `BehaviorMonitor` allows only baseline tools and a call budget. The first deviation trips the kill switch, and nothing else runs.

!!! defense "Tamper-evident audit"
    `AuditLog` chains each record to the previous one with SHA-256. `verify()` fails after any edit or deletion.

## Step 4: Validate

```bash
python -m camps.camp6_oversight --variant secure
```

## Production on Azure

| Control | Azure service |
|---|---|
| Agent traces and tool-call telemetry | [Application Insights](https://learn.microsoft.com/azure/azure-monitor/app/app-insights-overview) with OpenTelemetry; Foundry tracing |
| Drift detection and alerting | [Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/overview) analytics rules over agent logs in Log Analytics |
| AI-specific threat alerts | [Microsoft Defender for Cloud AI threat protection](https://learn.microsoft.com/azure/defender-for-cloud/ai-threat-protection) |
| Immutable audit trail | Blob Storage [immutability policies](https://learn.microsoft.com/azure/storage/blobs/immutable-storage-overview) (WORM) |
| Kill switch | Disable the agent's Entra identity / remove role assignments; Logic Apps playbook triggered by Sentinel |
| Human approvals | Teams adaptive cards or Logic Apps approvals with the exact action and server-side risk |

A Sentinel-style KQL starter to spot tools outside an agent's baseline:

```kusto
AppTraces
| where Properties.event == "tool_decision"
| extend agent = tostring(Properties.agent_id), tool = tostring(Properties.tool)
| join kind=leftanti (AgentBaseline | project agent, tool) on agent, tool
| summarize calls = count(), tools = make_set(tool) by agent, bin(TimeGenerated, 5m)
```

!!! tip "With Azure Skills"
    *"Use appinsights-instrumentation to add OpenTelemetry tracing for every tool call in my agent, then use azure-diagnostics to check the traces arrive. Use azure-kusto to write a query that flags tools outside each agent's baseline."*

## Checkpoint

- [x] Approvers see the exact action and a server-side risk rating.
- [x] Agent behavior is compared with a baseline, and a kill switch exists and is tested.
- [x] Audit records are tamper-evident and stored immutably.

**Next:** [The Summit &rarr;](summit.md)
