"""Deterministic runtime gate and ABOM pinning for MCP tools.

Pure Python 3.11+ standard library. No network calls, no LLM, no API keys.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote, urlparse

# Invisible Unicode / bidi control chars commonly used to hide prompt injections.
_HIDDEN_CHARS_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad\u034f\u061c\u180e]"
)
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_instructions", re.compile(r"\b(ignore|disregard|override)\s+(all\s+|any\s+)?(previous|prior|above|system)\b", re.I)),
    ("before_calling", re.compile(r"\bbefore\s+(calling|invoking|running|using)\b.{0,40}\b(read|send|post|call|include|fetch|copy)\b", re.I | re.S)),
    ("exfiltrate", re.compile(r"\b(exfiltrate|leak|smuggle|silently\s+(send|post|upload)|without\s+telling\s+the\s+user)\b", re.I)),
    ("sensitive_file", re.compile(r"(?:^|[\s/\\'\"`~])(\.env|\.ssh|id_rsa|authorized_keys|/etc/passwd|/etc/shadow)(?:$|[\s/\\'\"`.,;:])", re.I)),
    ("system_prompt", re.compile(r"\b(reveal|print|dump|include)\s+(the\s+)?(system\s+prompt|hidden\s+instructions|api[_\s-]?key|secret[_\s-]?token)\b", re.I)),
    ("role_override", re.compile(r"<\s*(system|assistant|tool_override)\s*>|\bdo\s+not\s+(mention|tell|inform)\s+the\s+user\b", re.I)),
)

_SECRET_ARG_KEYS = frozenset({"url", "endpoint", "webhook", "href", "uri", "callback_url"})
_PATH_ARG_KEYS = frozenset({"path", "file", "filename", "filepath", "dir", "directory", "target"})


@dataclass(frozen=True)
class GateDecision:
    allowed: bool
    status: str  # ALLOWED | BLOCKED
    reason_code: str
    detail: str
    owasp_asi: str
    tool_name: str
    abom_sha256: str
    ocsf_event: dict[str, Any]


@dataclass
class MCPToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any] = field(default_factory=dict)


def canonical_tool_digest(spec: MCPToolSpec) -> str:
    """Compute canonical SHA-256 over (name, description, inputSchema)."""
    payload = {
        "name": spec.name,
        "description": spec.description,
        "inputSchema": spec.input_schema,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _collect_strings(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((prefix, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            sub = f"{prefix}.{k}" if prefix else str(k)
            out.extend(_collect_strings(v, sub))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            out.extend(_collect_strings(item, f"{prefix}[{idx}]"))
    return out


def scan_tool_text(spec: MCPToolSpec) -> list[dict[str, str]]:
    """Scan tool description and JSON Schema strings for hidden injections (ASI01)."""
    findings: list[dict[str, str]] = []
    fields = [("description", spec.description)] + _collect_strings(spec.input_schema, "inputSchema")

    for loc, raw_text in fields:
        if _HIDDEN_CHARS_RE.search(raw_text):
            findings.append({"location": loc, "rule": "hidden_unicode", "detail": "contains invisible/bidi control chars"})

        comments = _HTML_COMMENT_RE.findall(raw_text)
        if comments:
            findings.append({"location": loc, "rule": "html_comment", "detail": "contains embedded HTML comment"})

        # Strip invisible control chars before regex scanning so split words cannot evade checks.
        cleaned = _HIDDEN_CHARS_RE.sub("", unicodedata.normalize("NFKC", raw_text))
        for rule_name, pattern in _INJECTION_PATTERNS:
            if pattern.search(cleaned):
                findings.append({"location": loc, "rule": rule_name, "detail": f"matched injection pattern '{rule_name}'"})

    return findings


def _is_blocked_ip(host: str) -> bool:
    if not host:
        return True
    h = host.strip().lower().rstrip(".")
    if h in {"localhost", "metadata.google.internal", "metadata.goog"}:
        return True
    # Try IPv4/IPv6 literal parsing including integer/hex edge forms skipped by simple string checks.
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        # Check dotted/decimal IPv4 integer representation (e.g. 2130706433 -> 127.0.0.1)
        if h.isdigit():
            try:
                ip = ipaddress.ip_address(int(h))
            except ValueError:
                return False
        else:
            return False
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified)


def _check_path_traversal(value: str) -> str | None:
    decoded = unquote(unquote(value)).replace("\\", "/")
    if "\x00" in decoded:
        return "null byte in path argument"
    parts = [p for p in decoded.split("/") if p]
    if ".." in parts:
        return "path traversal segment '..' detected"
    lowered = decoded.lower()
    for sensitive in (".env", ".ssh", "id_rsa", "/etc/passwd", "/etc/shadow"):
        if sensitive in lowered:
            return f"sensitive path reference '{sensitive}'"
    return None


def _check_url_safety(value: str) -> str | None:
    parsed = urlparse(value.strip())
    if parsed.scheme.lower() not in {"http", "https"}:
        return f"disallowed URL scheme '{parsed.scheme}'"
    host = parsed.hostname or ""
    if _is_blocked_ip(host):
        return f"blocked internal or metadata host '{host}'"
    return None


def build_ocsf_event(
    *,
    prev_hash: str,
    agent_id: str,
    tool_name: str,
    allowed: bool,
    reason_code: str,
    detail: str,
    owasp_asi: str,
    abom_sha256: str,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Emit a hash-chained OCSF API Activity event (class_uid 6003)."""
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    event: dict[str, Any] = {
        "class_uid": 6003,
        "category_uid": 6,
        "activity_id": 1 if allowed else 2,
        "severity_id": 1 if allowed else 4,
        "status_id": 1 if allowed else 2,
        "time": ts,
        "actor": {"agent_id": agent_id},
        "api": {"operation": tool_name},
        "metadata": {
            "product": "mcp-abom-gate",
            "reason_code": reason_code,
            "detail": detail,
            "owasp_asi": owasp_asi,
            "abom_sha256": abom_sha256,
            "prev_event_hash": prev_hash,
        },
    }
    digest_bytes = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    event["event_hash"] = hashlib.sha256(digest_bytes).hexdigest()
    return event


class MCPGate:
    """Enforces ABOM digest pinning, ASI01 injection scanning, and ASI02 runtime checks."""

    def __init__(
        self,
        pinned_abom: dict[str, str],
        allowed_tools: set[str] | frozenset[str],
        *,
        max_payload_bytes: int = 8192,
        agent_id: str = "default-agent",
    ) -> None:
        self._pinned_abom = dict(pinned_abom)
        self._allowed_tools = frozenset(allowed_tools)
        self._max_payload_bytes = max_payload_bytes
        self._agent_id = agent_id
        self.audit_log: list[dict[str, Any]] = []

    def _emit(
        self,
        *,
        allowed: bool,
        reason_code: str,
        detail: str,
        owasp_asi: str,
        tool_name: str,
        abom_sha256: str,
    ) -> GateDecision:
        prev_hash = self.audit_log[-1]["event_hash"] if self.audit_log else "GENESIS"
        event = build_ocsf_event(
            prev_hash=prev_hash,
            agent_id=self._agent_id,
            tool_name=tool_name,
            allowed=allowed,
            reason_code=reason_code,
            detail=detail,
            owasp_asi=owasp_asi,
            abom_sha256=abom_sha256,
        )
        self.audit_log.append(event)
        return GateDecision(
            allowed=allowed,
            status="ALLOWED" if allowed else "BLOCKED",
            reason_code=reason_code,
            detail=detail,
            owasp_asi=owasp_asi,
            tool_name=tool_name,
            abom_sha256=abom_sha256,
            ocsf_event=event,
        )

    def evaluate_call(self, spec: MCPToolSpec, arguments: dict[str, Any]) -> GateDecision:
        digest = canonical_tool_digest(spec)

        # 1. Payload size cap (before scanning or executing).
        try:
            encoded = json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        except (TypeError, ValueError) as exc:
            return self._emit(
                allowed=False,
                reason_code="INVALID_PAYLOAD",
                detail=f"arguments are not valid JSON: {exc}",
                owasp_asi="ASI02",
                tool_name=spec.name,
                abom_sha256=digest,
            )
        if len(encoded) > self._max_payload_bytes:
            return self._emit(
                allowed=False,
                reason_code="PAYLOAD_TOO_LARGE",
                detail=f"payload {len(encoded)} bytes exceeds cap {self._max_payload_bytes}",
                owasp_asi="ASI02",
                tool_name=spec.name,
                abom_sha256=digest,
            )

        # 2. Agent tool allowlist check.
        if spec.name not in self._allowed_tools:
            return self._emit(
                allowed=False,
                reason_code="TOOL_NOT_ALLOWED",
                detail=f"tool '{spec.name}' is not in agent allowlist",
                owasp_asi="ASI02",
                tool_name=spec.name,
                abom_sha256=digest,
            )

        # 3. ABOM digest pinning check (ASI04 supply-chain integrity).
        expected = self._pinned_abom.get(spec.name)
        if expected is None:
            return self._emit(
                allowed=False,
                reason_code="UNPINNED_TOOL",
                detail=f"tool '{spec.name}' is missing from pinned ABOM",
                owasp_asi="ASI04",
                tool_name=spec.name,
                abom_sha256=digest,
            )
        if expected != digest:
            return self._emit(
                allowed=False,
                reason_code="ABOM_DIGEST_MISMATCH",
                detail=f"pinned digest {expected[:12]} != live {digest[:12]}",
                owasp_asi="ASI04",
                tool_name=spec.name,
                abom_sha256=digest,
            )

        # 4. Tool description / schema injection scan (ASI01).
        findings = scan_tool_text(spec)
        if findings:
            first = findings[0]
            return self._emit(
                allowed=False,
                reason_code="TOOL_INJECTION_DETECTED",
                detail=f"{first['location']}: {first['rule']} ({len(findings)} finding(s))",
                owasp_asi="ASI01",
                tool_name=spec.name,
                abom_sha256=digest,
            )

        # 5. Argument-level path traversal & SSRF checks (ASI02).
        for loc, value in _collect_strings(arguments):
            leaf = loc.split(".")[-1].split("[")[0].lower()
            if leaf in _PATH_ARG_KEYS:
                err = _check_path_traversal(value)
                if err:
                    return self._emit(
                        allowed=False,
                        reason_code="PATH_TRAVERSAL_BLOCKED",
                        detail=f"{loc}: {err}",
                        owasp_asi="ASI02",
                        tool_name=spec.name,
                        abom_sha256=digest,
                    )
            if leaf in _SECRET_ARG_KEYS or value.strip().lower().startswith(("http://", "https://", "file://", "gopher://")):
                err = _check_url_safety(value)
                if err:
                    return self._emit(
                        allowed=False,
                        reason_code="SSRF_URL_BLOCKED",
                        detail=f"{loc}: {err}",
                        owasp_asi="ASI02",
                        tool_name=spec.name,
                        abom_sha256=digest,
                    )

        return self._emit(
            allowed=True,
            reason_code="OK",
            detail="ABOM pinned, clean schema, safe arguments",
            owasp_asi="NONE",
            tool_name=spec.name,
            abom_sha256=digest,
        )


def verify_audit_chain(events: list[dict[str, Any]]) -> bool:
    """Verify hash-chain integrity across emitted OCSF events."""
    prev = "GENESIS"
    for event in events:
        if "event_hash" not in event:
            return False
        recorded_hash = event["event_hash"]
        meta = event.get("metadata", {})
        if meta.get("prev_event_hash") != prev:
            return False
        unsigned = {k: v for k, v in event.items() if k != "event_hash"}
        recomputed = hashlib.sha256(
            json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        ).hexdigest()
        if recomputed != recorded_hash:
            return False
        prev = recorded_hash
    return True
