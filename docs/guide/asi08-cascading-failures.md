---
title: "ASI08: Cascading Failures"
description: "A single fault (a hallucination, a poisoned input, a compromised tool) propagates and amplifies across agents and workflows, turning one error into system-wide impact."
---

# ASI08: Cascading Failures

> A single fault (a hallucination, a poisoned input, a compromised tool) propagates and amplifies across agents and workflows, turning one error into system-wide impact.

## Key takeaways

- Design for failure: zero-trust between agents and fault-tolerant workflows.
- Bound blast radius with quotas, progress caps and circuit breakers.
- Separate planning from execution with an independent policy engine.
- Add checkpoints and human gates for high-risk steps; throttle on anomalies.
- Record inter-agent messages and decisions for replay and non-repudiation.

## Real-world scenario

!!! attack "Scenario: The looping planner"
    A planner agent gets stuck in a loop and emits 200 valid payment orders. Each one passes validation; together they drain an account in seconds.

    Practice it hands-on in **[Camp 5](../camps/camp5-multiagent.md)**.

## Understanding the risk

ASI08 is about propagation, not origin. Use ASI04, ASI06 or ASI07 for the initial defect; apply ASI08 when it spreads across agents, tools or systems faster than people can react.

### Common examples

- Retry storms and loops between agents.
- One agent's hallucination accepted as fact by downstream agents.
- A compromised tool returning bad data to many agents.
- Automated remediation that amplifies an incident.

## The Azure solution

| Control | Azure service |
|---|---|
| Rate limits and quotas | [API Management `rate-limit-by-key` / `quota-by-key`](https://learn.microsoft.com/azure/api-management/api-management-sample-flexible-throttling) |
| Back-pressure and poison handling | [Service Bus dead-letter queues](https://learn.microsoft.com/azure/service-bus-messaging/service-bus-dead-letter-queues) |
| Anomaly alerts | [Azure Monitor alerts](https://learn.microsoft.com/azure/azure-monitor/alerts/alerts-overview) |
| Resilience patterns | [Circuit Breaker pattern (Azure Architecture Center)](https://learn.microsoft.com/azure/architecture/patterns/circuit-breaker) |

## Claude-specific notes

Give long-running Claude agents an explicit budget (task budgets, max turns) and stop conditions. Pausing for a human is a valid outcome.

## Azure Skills that help

Ask your coding agent to use these skills from [microsoft/azure-skills](https://github.com/microsoft/azure-skills):

- `azure-aigateway`
- `azure-messaging`
- `azure-diagnostics`

See [Azure Skills](../skills/index.md) for how to install and combine them.

## References

- [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) &mdash; ASI08
- Workshop lab: [Camp 5](../camps/camp5-multiagent.md)
- [Crosswalk](crosswalk.md) &mdash; all risks, camps and Azure services in one table
