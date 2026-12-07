---
title: "ASI03: Identity and Privilege Abuse"
description: "Agents exploit trust and delegation chains, role inheritance, cached credentials or conversation history to gain access and bypass controls."
---

# ASI03: Identity and Privilege Abuse

> Agents exploit trust and delegation chains, role inheritance, cached credentials or conversation history to gain access and bypass controls. Agents often lack a distinct, governed identity, so least privilege is hard to enforce.

## Key takeaways

- Give every agent its own governed identity (Microsoft Entra Agent ID or a managed identity).
- Use short-lived, task-scoped tokens; act on behalf of the signed-in user with the OAuth on-behalf-of flow.
- Authorize every action at the data plane, for the user the agent acts for.
- Never share long-lived keys between agents; remove standing secrets with managed identities.
- Isolate agent identities and memory per session; require approval for privilege escalation.

## Real-world scenario

!!! attack "Scenario: The confused deputy"
    A support agent holds a single master key that reads every customer record. A signed-in customer claims to be an admin and asks for another customer's record. The agent fetches it with its own privileges.

    Practice it hands-on in **[Camp 1](../camps/camp1-identity.md)**.

## Understanding the risk

An agent sits between users and systems. If it authenticates as itself with broad rights, every user inherits those rights through it. If its credential is long-lived and shared, one leak compromises everything, forever.

### Common examples

- Agents running with a shared, over-privileged service principal.
- Delegated tokens reused across users or sessions.
- Credentials cached in conversation history or memory.
- Agent-to-agent delegation that silently widens permissions.

## The Azure solution

| Control | Azure service |
|---|---|
| Per-agent identity and governance | [Microsoft Entra Agent ID](https://learn.microsoft.com/entra/agent-id/what-is-microsoft-entra-agent-id) |
| Secretless authentication | [Managed identities for Azure resources](https://learn.microsoft.com/entra/identity/managed-identities-azure-resources/overview) |
| Delegated user access | [OAuth 2.0 on-behalf-of flow](https://learn.microsoft.com/entra/identity-platform/v2-oauth2-on-behalf-of-flow) |
| Least-privilege data access | [Azure RBAC and ABAC conditions](https://learn.microsoft.com/azure/role-based-access-control/overview) |
| Remaining secrets | [Azure Key Vault with RBAC](https://learn.microsoft.com/azure/key-vault/general/overview) |
| Risk-based access for agents | [Conditional Access and ID Protection for agents](https://learn.microsoft.com/entra/agent-id/manage-agent-identities-admin) |

## Claude-specific notes

Never put credentials in prompts, tool descriptions or tool results. The model doesn't need to see a token to use a tool: keep tokens in the host and attach them when the tool runs. On Microsoft Foundry, authenticate to Claude deployments with Microsoft Entra ID instead of API keys where supported.

## Azure Skills that help

Ask your coding agent to use these skills from [microsoft/azure-skills](https://github.com/microsoft/azure-skills):

- `entra-app-registration`
- `azure-rbac`
- `azure-compliance`

See [Azure Skills](../skills/index.md) for how to install and combine them.

## References

- [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) &mdash; ASI03
- Workshop lab: [Camp 1](../camps/camp1-identity.md)
- [Crosswalk](crosswalk.md) &mdash; all risks, camps and Azure services in one table
