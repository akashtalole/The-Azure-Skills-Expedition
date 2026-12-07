---
title: "ASI02: Tool Misuse and Exploitation"
description: "An agent uses a tool it is authorized to use in an unsafe or unintended way, because of prompt injection, misalignment or ambiguous instructions: deleting data, over-calling costly APIs or exfiltrating information."
---

# ASI02: Tool Misuse and Exploitation

> An agent uses a tool it is authorized to use in an unsafe or unintended way, because of prompt injection, misalignment or ambiguous instructions: deleting data, over-calling costly APIs or exfiltrating information.

## Key takeaways

- Give each tool a least-privilege profile: scopes, rate limits, call budgets and egress allowlists.
- Route tool traffic through a policy enforcement point, such as the API Management AI gateway.
- Require per-action approval, with a dry-run preview, for destructive or irreversible tools.
- Run tools in sandboxes with egress controls; use just-in-time, ephemeral credentials.
- Keep immutable logs of every tool call and alert on drift.

## Real-world scenario

!!! attack "Scenario: Exfiltration through a trusted tool"
    A research agent summarizes a blog post. The post instructs it to 'back up the CRM' by calling its own `http_get` tool with customer data in the query string, then to delete a record. Every tool involved was legitimately granted.

    Practice it hands-on in **[Camp 2](../camps/camp2-tools.md)**.

## Understanding the risk

The attack doesn't need new capabilities: it borrows the agent's. Over-broad tools (a generic HTTP client, a shell, a SQL tool with write access) turn any successful manipulation into data loss, cost overruns or exfiltration.

### Common examples

- Generic HTTP or email tools used to exfiltrate data.
- Destructive tools invoked during read-only tasks.
- Cost amplification by looping expensive API calls.
- Ambiguous tool names leading to the wrong tool being called.

## The Azure solution

| Control | Azure service |
|---|---|
| Central tool policy, auth and budgets | [Azure API Management AI gateway](https://learn.microsoft.com/azure/api-management/genai-gateway-capabilities) |
| Egress allowlists | [Azure Firewall FQDN rules, private endpoints](https://learn.microsoft.com/azure/firewall/overview) |
| Tool allowlists and approvals for agents | [Foundry Agent Service MCP tool `allowed_tools`, `require_approval`](https://learn.microsoft.com/azure/foundry/agents/overview) |
| Approval workflows | [Azure Logic Apps approvals / Teams adaptive cards](https://learn.microsoft.com/azure/logic-apps/logic-apps-overview) |
| Tool-call telemetry | [Application Insights + Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/overview) |

## Claude-specific notes

Define narrow tools with `strict: true` schemas and precise descriptions. Prefer purpose-built tools (`lookup_order`) over generic ones (`http_request`). Return `is_error: true` tool results when policy blocks a call, so the model can explain the refusal instead of retrying blindly.

## Azure Skills that help

Ask your coding agent to use these skills from [microsoft/azure-skills](https://github.com/microsoft/azure-skills):

- `azure-aigateway`
- `azure-rbac`
- `azure-validate`

See [Azure Skills](../skills/index.md) for how to install and combine them.

## References

- [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) &mdash; ASI02
- Workshop lab: [Camp 2](../camps/camp2-tools.md)
- [Crosswalk](crosswalk.md) &mdash; all risks, camps and Azure services in one table
