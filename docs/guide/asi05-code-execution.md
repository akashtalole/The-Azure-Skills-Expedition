---
title: "ASI05: Unexpected Code Execution (RCE)"
description: "Agents generate and run code, so prompt injection, unsafe tool use or unsafe deserialization can turn text into code execution, leading to host or container compromise, persistence or sandbox escape."
---

# ASI05: Unexpected Code Execution (RCE)

> Agents generate and run code, so prompt injection, unsafe tool use or unsafe deserialization can turn text into code execution, leading to host or container compromise, persistence or sandbox escape.

## Key takeaways

- Never run generated code in the agent's own process; ban `eval`/`exec` in production agents.
- Separate code generation from execution with a validation gate (static analysis, policy).
- Run code in isolated, per-session sandboxes: no root, restricted filesystem, no network egress, time limits.
- Keep credentials out of the sandbox entirely.
- Require human approval for elevated runs; monitor and log execution.

## Real-world scenario

!!! attack "Scenario: The poisoned CSV"
    A data-analysis agent reads an uploaded CSV containing an 'analyst note' that asks it to run a helper. The helper prints the host's `AZURE_CLIENT_SECRET`, which the agent returns in its answer.

    Practice it hands-on in **[Camp 4](../camps/camp4-code.md)**.

## Understanding the risk

Code interpreters, shell tools and 'vibe coding' agents give the model a direct path to execution. Whatever can steer the model can now run code with the agent's environment, files, network and identity.

### Common examples

- Injected instructions that make an agent run shell commands.
- Unsafe deserialization of tool or memory payloads.
- Generated code that reads environment variables or metadata endpoints.
- Resource exhaustion from unbounded loops.

## The Azure solution

| Control | Azure service |
|---|---|
| Isolated code interpreter sandboxes | [Azure Container Apps dynamic sessions](https://learn.microsoft.com/azure/container-apps/sessions) |
| No outbound network | [Session pools with `EgressDisabled`](https://learn.microsoft.com/azure/container-apps/session-pool) |
| Workload isolation for custom runners | [AKS with sandboxed containers / Confidential containers](https://learn.microsoft.com/azure/aks/use-pod-sandboxing) |
| Runtime threat detection | [Microsoft Defender for Containers](https://learn.microsoft.com/azure/defender-for-cloud/defender-for-containers-introduction) |

## Claude-specific notes

Prefer a managed code execution environment over local `exec`. If you host your own `run_python` tool, run it in a sandbox the model cannot reach beyond, and return stdout/stderr only.

## Azure Skills that help

Ask your coding agent to use these skills from [microsoft/azure-skills](https://github.com/microsoft/azure-skills):

- `azure-prepare`
- `azure-compute`
- `azure-validate`

See [Azure Skills](../skills/index.md) for how to install and combine them.

## References

- [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) &mdash; ASI05
- Workshop lab: [Camp 4](../camps/camp4-code.md)
- [Crosswalk](crosswalk.md) &mdash; all risks, camps and Azure services in one table
