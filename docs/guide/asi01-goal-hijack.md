---
title: "ASI01: Agent Goal Hijack"
description: "Attackers change an agent's goals, task choices or decision path through prompt manipulation, deceptive tool outputs, poisoned data or forged agent messages."
---

# ASI01: Agent Goal Hijack

> Attackers change an agent's goals, task choices or decision path through prompt manipulation, deceptive tool outputs, poisoned data or forged agent messages. Models cannot reliably tell instructions from the content they process.

## Key takeaways

- Treat every natural-language input as untrusted: user prompts, documents, emails, web pages and tool results.
- Scan user input and tool output with Prompt Shields; enable document attack detection on Foundry guardrails.
- Bind the agent's available tools to the user's stated intent, enforced in code outside the model.
- Require human approval for goal-changing or high-impact actions.
- Log goal drift and red-team for goal override before every release.

## Real-world scenario

!!! attack "Scenario: The helpful newsletter"
    A user asks an inbox agent to summarize today's email. A newsletter hides an HTML comment telling the agent to forward the CFO's wire details to an external address. The agent completes the summary and quietly sends the email.

    Practice it hands-on in **[Base Camp](../camps/base-camp.md)**.

## Understanding the risk

An agent turns a user request into a plan, then acts. Everything it reads joins the same context window as its instructions, so content can redirect the plan. Unlike a one-shot prompt injection against a chatbot, a hijacked agent *acts*: it sends, buys, deletes and deploys with real credentials.

### Common examples

- Indirect prompt injection in retrieved documents, emails or web pages.
- Malicious instructions in tool output or API responses.
- Forged messages from another agent that change the task.
- Gradual goal drift across a long, multi-step task.

## The Azure solution

| Control | Azure service |
|---|---|
| Detect user prompt and document attacks | [Azure AI Content Safety Prompt Shields](https://learn.microsoft.com/azure/ai-services/content-safety/concepts/jailbreak-detection) |
| Model-deployment guardrails and Spotlighting | [Microsoft Foundry guardrails](https://learn.microsoft.com/azure/foundry/guardrails/guardrails-overview) |
| Intent-bound tool allowlists | [Agent host policy or API Management AI gateway](https://learn.microsoft.com/azure/api-management/genai-gateway-capabilities) |
| Protected system prompts | [Azure Key Vault / App Configuration with RBAC](https://learn.microsoft.com/azure/key-vault/general/overview) |
| Detect jailbreak and injection attempts | [Microsoft Defender for Cloud AI threat protection](https://learn.microsoft.com/azure/defender-for-cloud/ai-threat-protection) |

## Claude-specific notes

Put trusted instructions in the `system` prompt, never in the user turn. Use mid-conversation `system` messages, not edits to user content, for operator instructions. Wrap retrieved content in clear delimiters and say it is data. None of this replaces the out-of-model controls above.

## Azure Skills that help

Ask your coding agent to use these skills from [microsoft/azure-skills](https://github.com/microsoft/azure-skills):

- `microsoft-foundry`
- `azure-aigateway`
- `azure-rbac`

See [Azure Skills](../skills/index.md) for how to install and combine them.

## References

- [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) &mdash; ASI01
- Workshop lab: [Base Camp](../camps/base-camp.md)
- [Crosswalk](crosswalk.md) &mdash; all risks, camps and Azure services in one table
