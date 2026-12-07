---
title: Azure Skills
description: Use the Azure Skills plugin with Claude Code or GitHub Copilot to prepare, deploy and verify each camp's Azure controls.
---

# Azure Skills

[Azure Skills](https://github.com/microsoft/azure-skills) is Microsoft's open-source collection of agent skills (with the Azure MCP server) for Claude Code, GitHub Copilot and other coding agents. Each skill teaches your coding agent a repeatable Azure workflow: preparing infrastructure, assigning roles, deploying, validating, diagnosing.

The expedition uses them as your sherpa for the *Production on Azure* section of every camp.

## Install

=== "Claude Code"

    ```text
    /plugin marketplace add microsoft/azure-skills
    /plugin install azure@azure-skills
    ```

=== "GitHub Copilot CLI"

    The same plugin works in GitHub Copilot CLI. Follow the install steps in the [azure-skills README](https://github.com/microsoft/azure-skills#readme).

Check the repository README for the current install commands; plugin commands change between releases.

## Skills by camp

| Camp | Skills | Use them to |
|---|---|---|
| [Base Camp](../camps/base-camp.md) | `microsoft-foundry`, `azure-rbac` | Deploy Claude in Foundry, enable document attack guardrails, grant Content Safety access |
| [Camp 1](../camps/camp1-identity.md) | `entra-app-registration`, `azure-rbac` | Register APIs and scopes, configure on-behalf-of, least-privilege roles |
| [Camp 2](../camps/camp2-tools.md) | `azure-aigateway`, `azure-validate` | Put API Management in front of tools with auth, budgets and egress rules |
| [Camp 3](../camps/camp3-memory.md) | `azure-prepare`, `azure-storage`, `azure-rbac` | Partitioned Cosmos DB memory with TTL and data-plane RBAC |
| [Camp 4](../camps/camp4-code.md) | `azure-prepare`, `azure-compute`, `azure-validate` | Container Apps dynamic sessions with egress disabled |
| [Camp 5](../camps/camp5-multiagent.md) | `azure-messaging`, `entra-app-registration` | Service Bus with Entra-only auth and duplicate detection |
| [Camp 6](../camps/camp6-oversight.md) | `appinsights-instrumentation`, `azure-diagnostics`, `azure-kusto` | Trace tool calls, verify telemetry, write drift queries |
| [Summit](../camps/summit.md) | `azure-compliance`, `azure-resource-visualizer`, `azure-cost` | Audit posture, draw the architecture, check spend |

## A sample session

```text
You: Use azure-prepare to plan infrastructure for an agent that runs Claude on
     Microsoft Foundry, calls tools through API Management, stores memory in
     Cosmos DB partitioned by tenant and user, and runs generated code in a
     Container Apps session pool with egress disabled. Managed identity only,
     no keys.

You: Now run azure-validate, then azure-deploy to a new resource group.

You: Use azure-compliance to check the deployment against best practices, and
     azure-resource-visualizer to draw what we built.
```

!!! warning "Review before you deploy"
    Skills generate infrastructure and run commands in your subscription. Read every plan, use a sandbox subscription for the workshop, and delete the resource group when you are done.

## Write your own skill

The expedition ships its own skill, [agentic-security-review](agentic-security-review.md), which reviews agent code against the OWASP Agentic Top 10. Use it as a template for skills that encode your organization's agent security baseline.
