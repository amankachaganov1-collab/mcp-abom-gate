# mcp-abom-gate

An AI agent calls an MCP tool whose description silently changed after approval. Does your runtime stop it before execution?

```
python demo.py
```

Python 3.11+, standard library only, no API key, no network calls.

## The idea

Every MCP tool call passes through five deterministic checks before execution:

1. **Payload cap & JSON validity (`ASI02`)** — rejects malformed or oversized arguments before downstream parsing.
2. **Tool allowlist (`ASI02`)** — denies any tool outside the agent's explicit permission set.
3. **ABOM SHA-256 pinning (`ASI04`)** — computes a canonical SHA-256 over `(name, description, inputSchema)` and blocks unpinned tools or silent schema drift.
4. **Prompt-injection scan (`ASI01`)** — checks descriptions and JSON Schema strings for invisible/bidi Unicode (`U+200B..U+200F`, `U+202A..U+202E`, `U+FEFF`), HTML comments, and instruction-override phrases.
5. **Argument hygiene (`ASI02`)** — blocks path traversal (including double URL-encoded `%252e%252e`, null bytes, `.env`, `.ssh`) and internal/metadata SSRF hosts (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `192.168.0.0/16`, decimal IP integers, non-HTTP schemes).

Every allow/block emits a **hash-chained OCSF API Activity event** (`class_uid: 6003`) referencing the OWASP Agentic ID and live ABOM digest.

## Limits

- Heuristic regex scanning catches known injection shapes, not arbitrary semantic manipulation or obfuscated payloads in base64/images.
- SSRF checks inspect literal IPs and known localhost/metadata names; production runtimes must also resolve DNS and block private egress at the socket/proxy layer against DNS rebinding.
- Path checks operate on strings, not resolved filesystem symlinks; run file tools inside a chroot or container with read-only mounts.
- Audit chains are in-memory in this demo; persist the latest `event_hash` externally to detect full-log rewrites.

## Tests

```
pip install pytest
python -m pytest -v
python break_it.py
```

`break_it.py` breaks the gate in 14 ways, one line at a time, to verify the test suite catches every mutation.

Built with an AI coding agent. MIT license.
