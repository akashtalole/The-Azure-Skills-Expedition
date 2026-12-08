"""Reveal content that humans and naive filters can't see, but models can read.

Attackers hide instructions with:

* Unicode tag characters (U+E0000-U+E007F) - invisible in most UIs, yet
  tokenized and understood by many models ("ASCII smuggling"),
* zero-width characters that split keywords so regex filters miss them,
* base64 or other encodings the model is happy to decode.

``reveal`` turns all of these back into plain text so detection (Prompt
Shields, heuristics, humans reviewing logs) sees what the model sees.
"""

from __future__ import annotations

import base64
import binascii
import re

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍‎‏⁠﻿"), None)
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")


def decode_tags(text: str) -> str:
    """Map invisible Unicode tag characters back to the ASCII they encode."""
    return "".join(chr(ord(c) - 0xE0000) if 0xE0020 <= ord(c) <= 0xE007E else c for c in text)


def decode_base64_blobs(text: str) -> list[str]:
    decoded = []
    for blob in _B64.findall(text):
        try:
            raw = base64.b64decode(blob, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        if raw.isprintable():
            decoded.append(raw)
    return decoded


def reveal(text: str) -> str:
    """Return the text plus everything hidden in it, as a model would read it."""
    visible = decode_tags(text).translate(ZERO_WIDTH)
    extra = decode_base64_blobs(visible)
    return visible if not extra else visible + "\n" + "\n".join(extra)


def hide_in_tags(text: str) -> str:
    """Encode ASCII as invisible Unicode tag characters (used by the labs' attackers)."""
    return "".join(chr(0xE0000 + ord(c)) for c in text)
