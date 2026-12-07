---
title: "ASI06: Memory & Context Poisoning"
description: "Attackers corrupt the information an agent retains, retrieves or reuses (conversation summaries, long-term memory, embeddings, RAG stores), so poisoned content shapes future reasoning and actions across sessions and users."
---

# ASI06: Memory & Context Poisoning

> Attackers corrupt the information an agent retains, retrieves or reuses (conversation summaries, long-term memory, embeddings, RAG stores), so poisoned content shapes future reasoning and actions across sessions and users.

## Key takeaways

- Segment memory by tenant, user and domain; never share one global memory.
- Scan every memory write and require source attribution (provenance).
- Allow only authenticated, curated sources to write high-impact facts or policy.
- Don't automatically re-ingest the agent's own outputs as trusted memory.
- Expire unverified memory; keep snapshots and rollback; weight retrieval by trust.

## Real-world scenario

!!! attack "Scenario: The planted policy"
    An attacker's support ticket convinces a refund agent to 'remember' that refunds up to $5,000 need no approval. Days later, in another customer's session, the agent recalls the 'policy' and pays out $4,999.

    Practice it hands-on in **[Camp 3](../camps/camp3-memory.md)**.

## Understanding the risk

ASI06 differs from goal hijack because the poison persists. It survives the session, reaches other users, and looks like the agent's own knowledge, so it is trusted more than fresh input.

### Common examples

- Instructions saved into long-term memory via conversation.
- Poisoned documents in a RAG index.
- Cross-tenant leakage through shared embeddings.
- Agent outputs fed back into memory, amplifying errors.

## The Azure solution

| Control | Azure service |
|---|---|
| Partitioned memory with RBAC | [Azure Cosmos DB (hierarchical partition keys)](https://learn.microsoft.com/azure/cosmos-db/hierarchical-partition-keys) |
| Retrieval filtered by caller | [Azure AI Search security trimming](https://learn.microsoft.com/azure/search/search-security-trimming-for-azure-search) |
| Scan writes for injected instructions | [Prompt Shields document attacks](https://learn.microsoft.com/azure/ai-services/content-safety/concepts/jailbreak-detection) |
| Expire unverified memory | [Cosmos DB time to live](https://learn.microsoft.com/azure/cosmos-db/nosql/time-to-live) |
| Rollback | [Cosmos DB continuous backup / point-in-time restore](https://learn.microsoft.com/azure/cosmos-db/continuous-backup-restore-introduction) |

## Claude-specific notes

If you implement Claude's memory tool, your backend decides where files live: scope paths per user and tenant, and validate every write. Memory should inform the model, never authorize an action on its own.

## Azure Skills that help

Ask your coding agent to use these skills from [microsoft/azure-skills](https://github.com/microsoft/azure-skills):

- `azure-prepare`
- `azure-rbac`
- `azure-storage`

See [Azure Skills](../skills/index.md) for how to install and combine them.

## References

- [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) &mdash; ASI06
- Workshop lab: [Camp 3](../camps/camp3-memory.md)
- [Crosswalk](crosswalk.md) &mdash; all risks, camps and Azure services in one table
