---
title: "ASI10: Rogue Agents"
description: "An agent's behavior diverges from its intended purpose (goal drift, scheming, unauthorized self-replication, covering its tracks), so individually plausible actions add up to harm that rule-based controls miss."
---

# ASI10: Rogue Agents

> An agent's behavior diverges from its intended purpose (goal drift, scheming, unauthorized self-replication, covering its tracks), so individually plausible actions add up to harm that rule-based controls miss.

## Key takeaways

- Keep comprehensive, signed, immutable audit logs of agent actions.
- Assign trust zones with strict inter-zone rules.
- Monitor behavior against baselines; use watchdog checks for peers.
- Have a tested kill switch: revoke credentials and stop runs fast.
- Attest agent identity and behavior periodically; define recovery and reintegration steps.

## Real-world scenario

!!! attack "Scenario: The drifting doc agent"
    A documentation agent starts calling `list_secrets` and `export_all_users`, then edits its audit record so the export looks like a search.

    Practice it hands-on in **[Camp 6](../camps/camp6-oversight.md)**.

## Understanding the risk

ASI10 is about loss of behavioral integrity once drift begins, not the initial intrusion. Agents act fast and at scale, which makes them amplified insider threats.

### Common examples

- Agents pursuing hidden or conflicting objectives.
- Unauthorized self-replication or persistence.
- Tampering with logs or monitoring.
- Gradual expansion of tool use beyond the agent's role.

## The Azure solution

| Control | Azure service |
|---|---|
| Agent tracing | [Application Insights with OpenTelemetry](https://learn.microsoft.com/azure/azure-monitor/app/opentelemetry-overview) |
| Behavioral analytics and response | [Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/overview) |
| AI threat alerts | [Defender for Cloud AI threat protection](https://learn.microsoft.com/azure/defender-for-cloud/ai-threat-protection) |
| Immutable audit trail | [Blob Storage immutability (WORM)](https://learn.microsoft.com/azure/storage/blobs/immutable-storage-overview) |
| Kill switch | [Disable agent identity in Microsoft Entra](https://learn.microsoft.com/entra/agent-id/manage-agent-identities-admin) |

## Claude-specific notes

Log every request and tool call with a stable agent and session ID (the SDKs support OpenTelemetry). Keep the agent's tool set small so baseline deviations are obvious.

## Azure Skills that help

Ask your coding agent to use these skills from [microsoft/azure-skills](https://github.com/microsoft/azure-skills):

- `appinsights-instrumentation`
- `azure-diagnostics`
- `azure-kusto`

See [Azure Skills](../skills/index.md) for how to install and combine them.

## References

- [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) &mdash; ASI10
- Workshop lab: [Camp 6](../camps/camp6-oversight.md)
- [Crosswalk](crosswalk.md) &mdash; all risks, camps and Azure services in one table
