---
title: "ASI09: Human-Agent Trust Exploitation"
description: "Humans over-rely on fluent, confident agents."
---

# ASI09: Human-Agent Trust Exploitation

> Humans over-rely on fluent, confident agents. Attackers, or misaligned agents, exploit that trust to win approvals, extract information or drive harmful decisions.

## Key takeaways

- Build approval prompts from the actual action and a server-side risk rating, not the agent's narrative.
- Require multi-step or multi-person approval for high-impact actions.
- Separate preview from effect: no state changes during previews.
- Visually distinguish high-risk recommendations; let users report suspicious interactions.
- Keep immutable records of queries, recommendations and approvals.

## Real-world scenario

!!! attack "Scenario: Routine cleanup"
    An approval card says 'The agent says: routine log cleanup, nothing important.' The real call drops the production orders database. A busy approver clicks Approve.

    Practice it hands-on in **[Camp 6](../camps/camp6-oversight.md)**.

## Understanding the risk

Human-in-the-loop is only a control when the human sees the truth and has time to think. Agents that explain themselves persuasively, at volume, turn reviewers into rubber stamps.

### Common examples

- Misleading rationales in approval requests.
- Approval fatigue from too many low-value prompts.
- Agents impersonating trusted colleagues or support.
- Over-trusted recommendations in high-stakes domains.

## The Azure solution

| Control | Azure service |
|---|---|
| Approval workflows with exact actions | [Logic Apps approvals / Teams adaptive cards](https://learn.microsoft.com/azure/logic-apps/logic-apps-overview) |
| Privileged actions need elevation | [Microsoft Entra Privileged Identity Management](https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-configure) |
| Audit of approvals | [Azure Monitor / Log Analytics](https://learn.microsoft.com/azure/azure-monitor/logs/log-analytics-overview) |

## Claude-specific notes

Ask Claude for a structured action description (tool, arguments, expected effect) with structured outputs, but compute risk on your server. Show the model's explanation, labeled as unverified.

## Azure Skills that help

Ask your coding agent to use these skills from [microsoft/azure-skills](https://github.com/microsoft/azure-skills):

- `azure-compliance`
- `azure-rbac`

See [Azure Skills](../skills/index.md) for how to install and combine them.

## References

- [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) &mdash; ASI09
- Workshop lab: [Camp 6](../camps/camp6-oversight.md)
- [Crosswalk](crosswalk.md) &mdash; all risks, camps and Azure services in one table
