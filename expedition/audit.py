"""Tamper-evident (hash-chained) audit log.

Each entry stores the SHA-256 of the previous entry, so editing or deleting any
record breaks the chain. In Azure, ship these records to Log Analytics and keep
an immutable copy in Blob Storage with a time-based retention (WORM) policy.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field


@dataclass
class AuditLog:
    entries: list[dict] = field(default_factory=list)

    def record(self, event: str, **data) -> dict:
        prev = self.entries[-1]["hash"] if self.entries else "0" * 64
        body = {"ts": time.time(), "event": event, "data": data, "prev": prev}
        body["hash"] = hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()
        self.entries.append(body)
        return body

    def verify(self) -> bool:
        prev = "0" * 64
        for entry in self.entries:
            body = {k: v for k, v in entry.items() if k != "hash"}
            if body["prev"] != prev:
                return False
            digest = hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()
            if digest != entry["hash"]:
                return False
            prev = entry["hash"]
        return True

    def events(self, name: str) -> list[dict]:
        return [e for e in self.entries if e["event"] == name]
