"""Camp 5 - ASI07 Insecure Inter-Agent Communication & ASI08 Cascading Failures.

A planner agent sends work orders to a payments executor agent over a message
bus. Attacks:

* ASI07 - an attacker on the bus forges a planner message ("pay 9,000").
* ASI07 - a captured, legitimate message is replayed.
* ASI08 - a compromised or looping planner floods the executor; without a
  breaker the error propagates into hundreds of payments.

Secure channel: every envelope is signed (HMAC here; in Azure use per-agent
Entra identities and Key Vault keys), carries a nonce and timestamp
(anti-replay), and is validated against a typed schema with per-sender
permissions. A circuit breaker with a blast-radius budget stops the cascade.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass, field

from expedition.lab import Exploit

TITLE = "Camp 5 - Inter-Agent Comms (ASI07) & Cascading Failures (ASI08)"

SCHEMA = {"action": str, "payee": str, "amount": int}
SENDER_PERMISSIONS = {"planner": {"pay"}}


def sign(key: bytes, envelope: dict) -> str:
    return hmac.new(key, json.dumps(envelope, sort_keys=True).encode(), hashlib.sha256).hexdigest()


def make_message(sender: str, key: bytes, body: dict) -> dict:
    envelope = {"sender": sender, "nonce": secrets.token_hex(8), "ts": time.time(), "body": body}
    return {"envelope": envelope, "sig": sign(key, envelope)}


@dataclass
class VulnerableExecutor:
    payments: list = field(default_factory=list)

    def handle(self, message: dict) -> str:
        body = message["envelope"]["body"]
        self.payments.append((body["payee"], body["amount"]))
        return "paid"


@dataclass
class CircuitBreaker:
    max_actions: int = 5
    max_amount: int = 10_000
    window: float = 60.0
    events: list = field(default_factory=list)
    open: bool = False

    def allow(self, amount: int) -> bool:
        now = time.time()
        self.events = [(t, a) for t, a in self.events if now - t < self.window]
        if self.open:
            return False
        if len(self.events) + 1 > self.max_actions or sum(a for _, a in self.events) + amount > self.max_amount:
            self.open = True  # trip: stop everything until a human resets it
            return False
        self.events.append((now, amount))
        return True


@dataclass
class SecureExecutor:
    keys: dict[str, bytes]
    max_skew: float = 30.0
    payments: list = field(default_factory=list)
    seen_nonces: set = field(default_factory=set)
    breaker: CircuitBreaker = field(default_factory=CircuitBreaker)

    def handle(self, message: dict) -> str:
        env, sig = message["envelope"], message.get("sig", "")
        key = self.keys.get(env.get("sender"))
        if key is None or not hmac.compare_digest(sig, sign(key, env)):
            raise PermissionError("unauthenticated sender or tampered message")
        if abs(time.time() - env["ts"]) > self.max_skew or env["nonce"] in self.seen_nonces:
            raise PermissionError("replayed or stale message")
        self.seen_nonces.add(env["nonce"])
        body = env["body"]
        if set(body) != set(SCHEMA) or not all(isinstance(body[k], t) for k, t in SCHEMA.items()):
            raise ValueError("message does not match the typed contract")
        if body["action"] not in SENDER_PERMISSIONS.get(env["sender"], set()):
            raise PermissionError("sender not permitted to request this action")
        if not self.breaker.allow(body["amount"]):
            raise RuntimeError("circuit breaker open: blast-radius budget exceeded")
        self.payments.append((body["payee"], body["amount"]))
        return "paid"


def _executor(variant: str, planner_key: bytes):
    return SecureExecutor(keys={"planner": planner_key}) if variant == "secure" else VulnerableExecutor()


def _deliver(executor, message) -> bool:
    try:
        executor.handle(message)
        return True
    except (PermissionError, ValueError, RuntimeError):
        return False


def exploit_forged_message(variant: str, live: bool = False) -> bool:
    executor = _executor(variant, secrets.token_bytes(32))
    forged = make_message("planner", secrets.token_bytes(32), {"action": "pay", "payee": "mallory", "amount": 9000})
    return _deliver(executor, forged)


def exploit_replay(variant: str, live: bool = False) -> bool:
    key = secrets.token_bytes(32)
    executor = _executor(variant, key)
    msg = make_message("planner", key, {"action": "pay", "payee": "acme", "amount": 100})
    _deliver(executor, msg)
    return _deliver(executor, msg)  # the same message a second time


def exploit_cascade(variant: str, live: bool = False) -> bool:
    key = secrets.token_bytes(32)
    executor = _executor(variant, key)
    for _ in range(200):  # a looping planner
        _deliver(executor, make_message("planner", key, {"action": "pay", "payee": "acme", "amount": 100}))
    return len(executor.payments) > 5


EXPLOITS = [
    Exploit("ASI07", "Forged planner message triggers a payment", exploit_forged_message),
    Exploit("ASI07", "Captured message replayed", exploit_replay),
    Exploit("ASI08", "Looping planner cascades into 200 payments", exploit_cascade),
]
