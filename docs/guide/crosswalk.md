---
title: Crosswalk
description: OWASP Agentic Top 10 risks mapped to workshop camps, Azure services and Azure Skills.
---

# Crosswalk

Every OWASP agentic risk, the camp where you practice it, the Azure controls that address it, and the Azure Skills that help you deploy them.

| Risk | Name | Workshop camp | Primary Azure controls | Azure Skills |
|---|---|---|---|---|
| [ASI01](asi01-goal-hijack.md) | Agent Goal Hijack | [Base Camp](../camps/base-camp.md) | Azure AI Content Safety Prompt Shields, Microsoft Foundry guardrails, Agent host policy or API Management AI gateway | `microsoft-foundry`, `azure-aigateway`, `azure-rbac` |
| [ASI02](asi02-tool-misuse.md) | Tool Misuse and Exploitation | [Camp 2](../camps/camp2-tools.md) | Azure API Management AI gateway, Azure Firewall FQDN rules, private endpoints, Foundry Agent Service MCP tool `allowed_tools`, `require_approval` | `azure-aigateway`, `azure-rbac`, `azure-validate` |
| [ASI03](asi03-identity-privilege.md) | Identity and Privilege Abuse | [Camp 1](../camps/camp1-identity.md) | Microsoft Entra Agent ID, Managed identities for Azure resources, OAuth 2.0 on-behalf-of flow | `entra-app-registration`, `azure-rbac`, `azure-compliance` |
| [ASI04](asi04-supply-chain.md) | Agentic Supply Chain Vulnerabilities | [Camp 2](../camps/camp2-tools.md) | Azure API Center, Azure API Management, Azure Container Registry + Defender for Containers | `azure-aigateway`, `azure-compliance`, `azure-validate` |
| [ASI05](asi05-code-execution.md) | Unexpected Code Execution (RCE) | [Camp 4](../camps/camp4-code.md) | Azure Container Apps dynamic sessions, Session pools with `EgressDisabled`, AKS with sandboxed containers / Confidential containers | `azure-prepare`, `azure-compute`, `azure-validate` |
| [ASI06](asi06-memory-poisoning.md) | Memory & Context Poisoning | [Camp 3](../camps/camp3-memory.md) | Azure Cosmos DB (hierarchical partition keys), Azure AI Search security trimming, Prompt Shields document attacks | `azure-prepare`, `azure-rbac`, `azure-storage` |
| [ASI07](asi07-inter-agent.md) | Insecure Inter-Agent Communication | [Camp 5](../camps/camp5-multiagent.md) | Azure Service Bus with Microsoft Entra ID, Service Bus duplicate detection, Key Vault keys (sign/verify) | `azure-messaging`, `entra-app-registration`, `azure-rbac` |
| [ASI08](asi08-cascading-failures.md) | Cascading Failures | [Camp 5](../camps/camp5-multiagent.md) | API Management `rate-limit-by-key` / `quota-by-key`, Service Bus dead-letter queues, Azure Monitor alerts | `azure-aigateway`, `azure-messaging`, `azure-diagnostics` |
| [ASI09](asi09-human-trust.md) | Human-Agent Trust Exploitation | [Camp 6](../camps/camp6-oversight.md) | Logic Apps approvals / Teams adaptive cards, Microsoft Entra Privileged Identity Management, Azure Monitor / Log Analytics | `azure-compliance`, `azure-rbac` |
| [ASI10](asi10-rogue-agents.md) | Rogue Agents | [Camp 6](../camps/camp6-oversight.md) | Application Insights with OpenTelemetry, Microsoft Sentinel, Defender for Cloud AI threat protection | `appinsights-instrumentation`, `azure-diagnostics`, `azure-kusto` |

## Related OWASP lists

| This guide | Related list | Relationship |
|---|---|---|
| ASI01 Goal Hijack | LLM01:2025 Prompt Injection; MCP06 Intent Flow Subversion | ASI01 covers injection that changes an agent's goals and actions |
| ASI02 Tool Misuse | LLM06:2025 Excessive Agency; MCP02 Privilege Escalation via Scope Creep | Misuse of granted tools |
| ASI03 Identity & Privilege | MCP01 Token Mismanagement; MCP07 Insufficient AuthN/AuthZ | Agent identity and delegation |
| ASI04 Supply Chain | LLM03:2025 Supply Chain; MCP03 Tool Poisoning; MCP04 Supply Chain | Run-time loaded components |
| ASI05 Code Execution | MCP05 Command Injection | Text-to-code execution |
| ASI06 Memory Poisoning | LLM04:2025 Data and Model Poisoning; LLM08:2025 Vector and Embedding Weaknesses; MCP10 Context Over-Sharing | Persistent context corruption |
| ASI07 Inter-Agent Comms | MCP07 Insufficient AuthN/AuthZ | Agent-to-agent trust |
| ASI08 Cascading Failures | LLM10:2025 Unbounded Consumption | Propagation and amplification |
| ASI09 Human Trust | LLM09:2025 Misinformation | Over-reliance on agents |
| ASI10 Rogue Agents | MCP08 Lack of Audit and Telemetry; MCP09 Shadow MCP Servers | Behavioral integrity and oversight |

MCP risk names follow the [OWASP MCP Top 10 guidance for Azure](https://microsoft.github.io/mcp-azure-security-guide/). Mappings are indicative, not official OWASP crosswalks.
