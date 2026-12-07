---
title: "ASI07: Insecure Inter-Agent Communication"
description: "Messages between agents lack authentication, integrity, confidentiality or freshness, letting attackers spoof, tamper with, replay or inspect agent-to-agent traffic and discovery."
---

# ASI07: Insecure Inter-Agent Communication

> Messages between agents lack authentication, integrity, confidentiality or freshness, letting attackers spoof, tamper with, replay or inspect agent-to-agent traffic and discovery.

## Key takeaways

- Authenticate every agent with its own credentials; use mutual authentication.
- Sign messages and protect integrity; encrypt in transit.
- Use nonces, session IDs and timestamps against replay.
- Validate messages against versioned, typed schemas with per-sender permissions.
- Pin protocol versions and authenticate discovery and registries.

## Real-world scenario

!!! attack "Scenario: The forged work order"
    A payments executor accepts any message on the bus that claims to come from the planner. An attacker posts a payment order for 9,000 to their own account; a captured legitimate order is replayed again and again.

    Practice it hands-on in **[Camp 5](../camps/camp5-multiagent.md)**.

## Understanding the risk

Multi-agent systems are distributed systems. Without the usual distributed-systems security (identity, signatures, freshness, schemas), any participant or eavesdropper can impersonate any agent.

### Common examples

- Spoofed agent identities on a shared bus.
- Replayed or reordered messages.
- Schema confusion that smuggles extra fields or actions.
- Downgrade to weak or legacy protocol modes.

## The Azure solution

| Control | Azure service |
|---|---|
| Authenticated messaging | [Azure Service Bus with Microsoft Entra ID](https://learn.microsoft.com/azure/service-bus-messaging/service-bus-authentication-and-authorization) |
| Replay protection | [Service Bus duplicate detection](https://learn.microsoft.com/azure/service-bus-messaging/duplicate-detection) |
| Signing keys that never leave the vault | [Key Vault keys (sign/verify)](https://learn.microsoft.com/azure/key-vault/keys/about-keys) |
| Agent identity for A2A | [Microsoft Entra Agent ID](https://learn.microsoft.com/entra/agent-id/what-is-microsoft-entra-agent-id) |
| Event schemas | [Event Grid CloudEvents](https://learn.microsoft.com/azure/event-grid/cloud-event-schema) |

## Claude-specific notes

When one Claude agent's output becomes another's input, treat it as untrusted content: validate structure with structured outputs (`output_config.format`) and re-check authorization in the receiving agent.

## Azure Skills that help

Ask your coding agent to use these skills from [microsoft/azure-skills](https://github.com/microsoft/azure-skills):

- `azure-messaging`
- `entra-app-registration`
- `azure-rbac`

See [Azure Skills](../skills/index.md) for how to install and combine them.

## References

- [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) &mdash; ASI07
- Workshop lab: [Camp 5](../camps/camp5-multiagent.md)
- [Crosswalk](crosswalk.md) &mdash; all risks, camps and Azure services in one table
