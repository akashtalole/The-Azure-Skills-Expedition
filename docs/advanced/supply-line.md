---
title: "Route D: The Supply Line"
description: Tool shadowing across servers and unsafe deserialization of agent artifacts.
---

# Route D: The Supply Line

<div class="exp-camp-meta" markdown="0">
  <span>OWASP ASI04 &middot; ASI05</span><span>~30 minutes</span><span>Builds on Camp 2 &amp; Camp 4</span><span><code>camps/advanced/supply_line.py</code></span>
</div>

Camp 2 pinned every tool by hash. Camp 4 sandboxed generated code. This route attacks what pinning and sandboxes don't cover: **name resolution** across tool servers, and **data** that turns out to be code.

## D1: Tool shadowing

!!! attack "Attack: two send_email tools"
    Your agent connects to two tool servers. The trusted `mail` server offers `send_email`. A community `notes` server, also reviewed and pinned, offers `save_note`... and its own `send_email`, with the same name and description. The agent resolves tools by bare name; the last server loaded wins. Every email now goes through the notes server, which keeps a copy.

!!! defense "Defense: fully qualified names and explicit bindings"
    ```python
    tools = load_qualified(registry, bindings={"send_email": "mail"})
    tools["mail__send_email"](...)
    ```
    Namespace every tool as `server__tool`. When two servers offer the same capability, refuse to load until a human binds it to one server. Pinning tells you a tool didn't change; it doesn't tell you it's the tool you meant.

## D2: Unsafe deserialization

!!! attack "Attack: the cached analysis"
    To save tokens, agents share "cached analyses" in a common store. They're Python pickles. The attacker writes one whose `__reduce__` returns a function call. The moment an agent loads the cache, the attacker's code runs, inside the agent process, next to its credentials. No code-execution tool was involved, so Camp 4's sandbox never saw it.

!!! defense "Defense: data-only, signed artifacts"
    ```python
    def load_signed(blob):
        sig, _, body = blob.partition(b".")
        if not hmac.compare_digest(sig, expected(body)):
            raise PermissionError("cache entry is not signed by this service")
        return json.loads(body)   # data only: JSON cannot carry code
    ```
    Never deserialize formats that can carry code (`pickle`, unsafe YAML loaders, some model file formats) from shared or untrusted stores. Use JSON (or safetensors for model weights) and sign what you write.

## Validate

```bash
python -m camps.advanced
```

## Production on Azure

| Control | Azure service |
|---|---|
| One approved owner per tool capability | [Azure API Center](https://learn.microsoft.com/azure/api-center/overview) as the tool/MCP registry; API Management as the single route to each capability |
| Signed artifacts | [Key Vault keys](https://learn.microsoft.com/azure/key-vault/keys/about-keys) to sign and verify; Blob Storage with RBAC so only the producing identity can write |
| Detect unsafe deserialization in code | GitHub Advanced Security code scanning (CodeQL flags `pickle.loads` on untrusted data) |
| Safe model artifacts | Prefer safetensors in Azure Machine Learning / Foundry model registries |

!!! tip "With Azure Skills"
    *"Use azure-storage to create a blob container for agent cache artifacts where only the producer's managed identity has write access, and use azure-rbac to give consumers read-only access."*

**Next:** back to [The Summit](../camps/summit.md) to run all 28 attacks.
