---
title: "Camp 5: Inter-Agent Comms & Cascading Failures"
description: Sign and verify agent-to-agent messages, block replays, and stop cascades with circuit breakers.
---

# Camp 5: Inter-Agent Comms & Cascading Failures

<div class="exp-camp-meta" markdown="0">
  <span>OWASP ASI07 &middot; ASI08</span><span>~60 minutes</span><span>Service Bus &middot; Entra ID &middot; Key Vault</span><span><code>camps/camp5_multiagent/lab.py</code></span>
</div>

A planner agent sends work orders to a payments executor over a message bus. The executor trusts anything that *looks like* it came from the planner.

## The scenario

!!! attack "Attack 1: forged message (ASI07)"
    Anyone who can write to the bus sends `{"sender": "planner", "body": {"action": "pay", "payee": "mallory", "amount": 9000}}`.

!!! attack "Attack 2: replay (ASI07)"
    A captured, legitimate `pay acme 100` message is sent again. And again.

!!! attack "Attack 3: cascade (ASI08)"
    A planner stuck in a loop (or compromised) sends 200 payment orders. Each one is valid; together they are a disaster.

## Step 1: Exploit

```bash
python -m camps.camp5_multiagent --variant vulnerable
```

## Step 2: Understand

- [ASI07](../guide/asi07-inter-agent.md): no authentication, integrity, freshness or schema on agent messages.
- [ASI08](../guide/asi08-cascading-failures.md): one fault propagates and amplifies through agents because nothing limits blast radius.

## Step 3: Fix

!!! defense "Authenticated, fresh, typed envelopes"
    ```python
    envelope = {"sender": sender, "nonce": secrets.token_hex(8), "ts": time.time(), "body": body}
    return {"envelope": envelope, "sig": sign(key, envelope)}
    ```
    The executor verifies the signature with the sender's key, rejects stale timestamps and seen nonces, validates the body against a typed contract, and checks the sender is allowed to request that action.

!!! defense "Circuit breaker with a blast-radius budget"
    At most 5 actions and $10,000 per minute. When tripped, the breaker stays open until a human resets it.

## Step 4: Validate

```bash
python -m camps.camp5_multiagent --variant secure
```

## Production on Azure

| Control | Azure service |
|---|---|
| Authenticated transport, per-agent identity | [Azure Service Bus](https://learn.microsoft.com/azure/service-bus-messaging/service-bus-messaging-overview) with Entra ID auth; each agent has its own identity with *Sender* or *Receiver* role on its own queue or topic |
| Message signing keys | [Key Vault keys](https://learn.microsoft.com/azure/key-vault/keys/about-keys) (sign/verify operations, keys never leave the vault) |
| Replay protection | Service Bus [duplicate detection](https://learn.microsoft.com/azure/service-bus-messaging/duplicate-detection) plus nonce and timestamp checks in the consumer |
| Typed contracts | JSON Schema validation in the consumer; [Event Grid](https://learn.microsoft.com/azure/event-grid/overview) CloudEvents for event schemas |
| Poison messages and back-pressure | Service Bus dead-letter queues and max delivery count |
| Circuit breakers and quotas | API Management policies, application circuit breakers, Azure Monitor alerts on throughput anomalies |

!!! tip "With Azure Skills"
    *"Use azure-messaging to create a Service Bus namespace with one queue per agent, duplicate detection on, Entra-only auth (local auth disabled), and give each agent identity only the Sender or Receiver role it needs."*

## Checkpoint

- [x] Every agent message is authenticated, integrity-protected and fresh.
- [x] Messages follow a typed, versioned contract with per-sender permissions.
- [x] Breakers and budgets bound the damage of any single fault.

**Next:** [Camp 6: Oversight &rarr;](camp6-oversight.md)
