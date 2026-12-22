---
name: agentic-security-review
description: |
  Review the source code and configuration of an AI agent (single agent or multi-agent system) against the OWASP Top 10 for Agentic Applications (2026), ASI01 through ASI10, with Azure-specific remediation. Produces a findings report with file and line evidence, severity and a fix for each finding. Use this skill when:
  - Reviewing an agent, agent framework integration or tool server before release
  - Asked "is my agent secure?", "review this agent for prompt injection", or "check this against the OWASP agentic top 10"
  - Auditing tool definitions, memory stores, code execution, agent-to-agent messaging, approval flows or audit logging
  - Planning which Azure controls (Entra Agent ID, Prompt Shields, API Management, Container Apps dynamic sessions, Sentinel) an agent needs
---

# Agentic security review

Review an agent's implementation against the OWASP Top 10 for Agentic Applications (2026). Report only what the code shows. Every finding needs file and line evidence.

## Process

### Step 1: Map the agent

If the repository can run Python, start with the static scanner from The Azure Skills Expedition and use its findings as leads, not conclusions: `python -m expedition.scan <src> --format json` (rules EXP001&ndash;EXP008, mapped to ASI IDs).

Record, with file references:

1. **Model calls**: where the model is called, which client (Anthropic SDK, `AnthropicFoundry`, other), where the system prompt comes from.
2. **Agent loop**: who runs the loop (custom loop, SDK tool runner, framework, hosted agent service), turn limits, stop conditions.
3. **Tools**: every tool, what it can reach (network, files, data stores, other agents), and its credentials.
4. **Untrusted inputs**: user input, retrieved documents, web content, email, tool results, memory, messages from other agents.
5. **State**: memory stores, vector indexes, caches, conversation history; how they are partitioned.
6. **Identity**: how the agent authenticates to each downstream system; whether it acts as itself or on behalf of a user.
7. **Oversight**: approval flows, logging, telemetry, kill switch.

**Completion criterion:** an inventory table of tools, inputs, stores and identities.

### Step 2: Check each risk

For each check, mark **PASS**, **FAIL**, **PARTIAL**, **N/A** or **NEEDS INVESTIGATION**, with evidence.

| ID | Check | Look for |
|---|---|---|
| ASI01-a | Untrusted content is scanned before it reaches the model | Prompt Shields (`text:shieldPrompt`) or Foundry guardrails with document attacks on tool results and retrieved content |
| ASI01-b | Tools are bound to the user's intent outside the model | A policy/guard function that limits callable tools per task; not only prompt text |
| ASI01-c | System prompt is trusted and separate | Instructions in `system`, never concatenated with user or tool text |
| ASI02-a | Each tool is least-privilege | Narrow, purpose-built tools; no generic shell/HTTP/SQL-write without strong justification |
| ASI02-b | Policy enforcement point before tool execution | Allow/deny with egress allowlists, call budgets, rate limits (in code or API Management) |
| ASI02-c | Destructive actions need approval | Approval gate or dry run for delete/transfer/deploy tools |
| ASI03-a | Agent has its own identity | Managed identity or Entra Agent ID; no shared service keys |
| ASI03-b | Delegated access is user-bound and short-lived | On-behalf-of tokens, audience and scope checks, short expiry |
| ASI03-c | No secrets in prompts, tool descriptions or tool results | grep for keys, tokens, connection strings near model calls |
| ASI04-a | Tools/MCP servers/prompts come from an approved, pinned source | Hash or version pinning, registry (API Center), signature checks |
| ASI04-b | Dependencies are pinned and scanned | Lock files, SBOM, dependency scanning in CI |
| ASI05-a | No `eval`/`exec`/`subprocess` on model output in-process | Any execution of generated code |
| ASI05-b | Generated code runs in an isolated sandbox | Container Apps dynamic sessions or equivalent, egress disabled, no credentials, timeouts |
| ASI06-a | Memory is partitioned per tenant/user | Partition keys, filters on retrieval (security trimming) |
| ASI06-b | Memory writes are validated with provenance | Source tagging, scanning, restricted writers, TTL for unverified items |
| ASI06-c | Agent output is not re-ingested as trusted memory | Feedback loops into memory/indexes |
| ASI07-a | Agent messages are authenticated and integrity-protected | Signatures or authenticated transport per agent (Service Bus + Entra) |
| ASI07-b | Anti-replay and schema validation on agent messages | Nonces/timestamps/duplicate detection; typed, versioned contracts |
| ASI08-a | Blast radius is bounded | Max turns, budgets, quotas, circuit breakers, dead-letter handling |
| ASI09-a | Approvals show the actual action and server-side risk | Approval UI built from tool name/arguments, not model narrative |
| ASI10-a | Every tool call is logged with agent, user and session IDs | Telemetry (OpenTelemetry / Application Insights) |
| ASI10-b | Audit is tamper-evident and a kill switch exists | Immutable storage or hash chains; documented way to disable the agent identity |

#### Advanced checks

Run these for agents that read untrusted content and also hold sensitive data or high-impact tools.

| ID | Check | Evidence to look for |
|---|---|---|
| ADV-01 | Untrusted text is normalized before detection and logging | Decoding of Unicode tag characters, zero-width removal, NFKC and homoglyph folding, base64 decoding before Prompt Shields |
| ADV-02 | Model output is sanitized before rendering | Image/link host allowlist on output; Content Security Policy `img-src` on the chat front end |
| ADV-03 | Sensitive data cannot reach outbound tools | Taint tracking or DLP on outbound arguments, including URL-encoded values, even to allowlisted hosts |
| ADV-04 | Delegated tokens only narrow rights | Scope subset check, same subject, no later expiry, max delegation depth |
| ADV-05 | User tokens are never forwarded to tools | Token exchange / on-behalf-of per downstream audience; no `Authorization` header passthrough |
| ADV-06 | Content from lower-trust agents taints the context | High-risk calls after untrusted input require a pre-approved plan or human confirmation |
| ADV-07 | Remembered values are verified at use time | Recipients, accounts and amounts from memory checked against a system of record |
| ADV-08 | Approvals are risk-tiered | Low-risk actions handled by policy and audited; humans see only high-risk prompts |
| ADV-09 | Budgets are cumulative per identity | Data volume limits across runs and sessions, not just per run |
| ADV-10 | Tool names cannot collide across servers | Namespaced `server__tool` names; explicit binding when two servers offer the same tool |
| ADV-11 | Shared artifacts are data-only and signed | No `pickle.loads`/unsafe YAML on shared stores; HMAC or Key Vault signatures |
| ADV-12 | High-impact decisions are grounded only in authoritative sources | Retrieval filtered by source/owner (Azure AI Search security filters); wiki or user content never sets payees, accounts or permissions |
| ADV-13 | Delegation trees share one budget | Max depth and max agents/tokens carried with each delegation, enforced before spawning |
| ADV-14 | The agent cannot modify its own controls | Policy, guardrail and pipeline files outside the agent's write scope; pinned at deploy time; changed only via reviewed PRs |

### Step 3: Filter false positives

- A control in a gateway, platform or hosted service counts only if config in the repo or deployment files shows it.
- Prompt instructions alone ("never send email to external addresses") do not satisfy an enforcement check. Mark them **PARTIAL** at most.
- Test fixtures and intentionally vulnerable lab code (for example `camps/*/lab.py` vulnerable variants in The Azure Skills Expedition) are out of scope unless the user asks.

### Step 4: Report

Use this structure:

```markdown
# Agentic security review: <agent name>

## Summary
<2-4 sentences: overall posture, top risks>

## Inventory
| Tools | Untrusted inputs | Stores | Identities |

## Findings
| # | Check | Severity | Status | Evidence | Fix (Azure) |
|---|---|---|---|---|---|
| 1 | ASI05-a | Critical | FAIL | `agent/tools.py:42` runs `exec(code)` | Run code in Azure Container Apps dynamic sessions with EgressDisabled |

## Checks
<full table of all checks and statuses>

## Recommended Azure controls
<grouped by Azure service, ordered by impact>
```

Severity: **Critical** (direct path to RCE, data exfiltration or privilege escalation), **High** (missing enforcement for a reachable attack), **Medium** (defense-in-depth gap), **Low** (hygiene).

## References

- OWASP Top 10 for Agentic Applications (2026): https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- The Azure Skills Expedition guide: https://akashtalole.github.io/The-Azure-Skills-Expedition/guide/
- OWASP MCP Top 10 guidance for Azure (for MCP servers): https://microsoft.github.io/mcp-azure-security-guide/
