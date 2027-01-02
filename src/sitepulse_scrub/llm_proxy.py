"""Zero-Dependency Local Transparent Reversible LLM Privacy Proxy (`sitepulse-scrub proxy`).

Sits strictly on `127.0.0.1` between Claude Code, Cursor, Cline, ChatGPT SDKs, or custom AI agents
and upstream LLM providers (OpenAI / Anthropic / Gemini / Ollama):
  1. OUTBOUND: Recursively scrubs AEC PII, emails, GPS/survey coordinates, contract IDs, and custom
     client/project names into consistent bijective tokens (`[ORG_01]`, `[EMAIL_01]`, `[GPS_01]`, ...)
     persisted strictly inside a local vault JSON file (never uploaded).
  2. INBOUND: Automatically rehydrates all tokens back to the exact real engineering values in both
     standard JSON responses AND real-time Server-Sent Events (SSE) streams (using a boundary-safe
     lookahead buffer so split tokens like `[ORG_` + `01]` across chunks restore seamlessly!).

Example:
  sitepulse-scrub proxy --upstream https://api.anthropic.com --port 8765 --vault ./local_vault.json
  ANTHROPIC_BASE_URL=http://127.0.0.1:8765 claude
"""
from __future__ import annotations

import json
import re
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .restore_vault import ReversibleTokenTable, restore_text, scrub_text_reversible
from .rules import ScrubPolicy

_PARTIAL_TOKEN_TAIL_RE = re.compile(r"\[[A-Z0-9_]{0,28}$")
_HOP_BY_HOP = {
    "host",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "accept-encoding",
}


class ReversibleProxyEngine:
    """Thread-safe local reversible scrub/rehydrate state shared across proxy requests."""

    def __init__(self, *, policy: ScrubPolicy | None = None, vault_path: str | Path | None = None) -> None:
        self.policy = policy or ScrubPolicy()
        self.vault_path = Path(vault_path) if vault_path else None
        self.lock = threading.Lock()
        self.table = ReversibleTokenTable()
        self.stats: dict[str, int] = {
            "requests_proxied": 0,
            "outbound_redactions": 0,
            "inbound_restorations": 0,
        }
        if self.vault_path and self.vault_path.is_file():
            try:
                data = json.loads(self.vault_path.read_text(encoding="utf-8"))
                for tok, orig in (data.get("tokens") or {}).items():
                    self.table.token_to_orig[str(tok)] = str(orig)
                    self.table.orig_to_token[str(orig)] = str(tok)
            except Exception:
                pass

    def _save_vault_locked(self) -> None:
        if not self.vault_path:
            return
        self.vault_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema": "sitepulse-local-restore-vault/1.0",
            "local_only_do_not_upload": True,
            "format": "llm_proxy_session",
            "tokens": dict(self.table.token_to_orig),
            "stats": dict(self.stats),
        }
        self.vault_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    def scrub_json_payload(self, obj: Any) -> tuple[Any, int]:
        """Scrub user/system prompt strings inside OpenAI or Anthropic JSON request bodies."""
        with self.lock:
            redactions = 0

            def _walk(node: Any, key_hint: str = "") -> Any:
                nonlocal redactions
                if isinstance(node, str):
                    if key_hint in ("content", "text", "system", "input", "prompt"):
                        r = scrub_text_reversible(node, policy=self.policy, table=self.table)
                        redactions += int(r["total_redactions"])
                        return r["scrubbed_text"]
                    return node
                if isinstance(node, list):
                    return [_walk(item, key_hint=key_hint) for item in node]
                if isinstance(node, dict):
                    out: dict[str, Any] = {}
                    for k, v in node.items():
                        out[k] = _walk(v, key_hint=str(k))
                    return out
                return node

            scrubbed = _walk(obj)
            self.stats["requests_proxied"] += 1
            self.stats["outbound_redactions"] += redactions
            if redactions > 0:
                self._save_vault_locked()
            return scrubbed, redactions

    def restore_json_payload(self, obj: Any) -> tuple[Any, int]:
        """Recursively rehydrate tokens inside JSON LLM responses."""
        with self.lock:
            rmap = {"tokens": dict(self.table.token_to_orig)}
            restored_total = 0

            def _walk(node: Any) -> Any:
                nonlocal restored_total
                if isinstance(node, str):
                    rr = restore_text(node, rmap)
                    restored_total += int(rr["tokens_restored"])
                    return rr["restored_text"]
                if isinstance(node, list):
                    return [_walk(i) for i in node]
                if isinstance(node, dict):
                    return {k: _walk(v) for k, v in node.items()}
                return node

            out = _walk(obj)
            self.stats["inbound_restorations"] += restored_total
            return out, restored_total

    def restore_stream_chunk(self, pending_buf: str, incoming: str, *, flush: bool = False) -> tuple[str, str, int]:
        """Boundary-safe streaming rehydrator: holds incomplete `[TOKEN` tails across SSE chunks."""
        combined = pending_buf + incoming
        with self.lock:
            rmap = {"tokens": dict(self.table.token_to_orig)}
        if flush:
            rr = restore_text(combined, rmap)
            with self.lock:
                self.stats["inbound_restorations"] += int(rr["tokens_restored"])
            return rr["restored_text"], "", int(rr["tokens_restored"])

        m = _PARTIAL_TOKEN_TAIL_RE.search(combined)
        if m:
            head = combined[: m.start()]
            tail = combined[m.start() :]
        else:
            head = combined
            tail = ""
        rr = restore_text(head, rmap)
        if rr["tokens_restored"]:
            with self.lock:
                self.stats["inbound_restorations"] += int(rr["tokens_restored"])
        return rr["restored_text"], tail, int(rr["tokens_restored"])


def create_reversible_proxy_server(
    *,
    upstream_url: str,
    host: str = "127.0.0.1",
    port: int = 8765,
    policy: ScrubPolicy | None = None,
    vault_path: str | Path | None = None,
    timeout: int = 120,
) -> tuple[ThreadingHTTPServer, ReversibleProxyEngine]:
    """Create a configured local reversible LLM privacy proxy server (call `.serve_forever()`)."""
    upstream = upstream_url.rstrip("/")
    engine = ReversibleProxyEngine(policy=policy, vault_path=vault_path)

    class _ProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path in ("/_sitepulse/health", "/_sitepulse/stats"):
                with engine.lock:
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "service": "sitepulse-reversible-llm-proxy",
                            "upstream": upstream,
                            "vault_tokens": len(engine.table.token_to_orig),
                            "stats": dict(engine.stats),
                        },
                    )
                return
            self._forward("GET")

        def do_POST(self) -> None:
            self._forward("POST")

        def _forward(self, method: str) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            raw_body = self.rfile.read(length) if length > 0 else b""
            ctype = (self.headers.get("Content-Type") or "").lower()
            out_body = raw_body
            out_redactions = 0

            if raw_body and "application/json" in ctype:
                try:
                    parsed = json.loads(raw_body.decode("utf-8"))
                    scrubbed_obj, out_redactions = engine.scrub_json_payload(parsed)
                    out_body = json.dumps(scrubbed_obj, ensure_ascii=False).encode("utf-8")
                except Exception:
                    out_body = raw_body

            fwd_headers = {
                k: v for k, v in self.headers.items() if k.lower() not in _HOP_BY_HOP
            }
            fwd_headers["Accept-Encoding"] = "identity"
            if out_body:
                fwd_headers["Content-Length"] = str(len(out_body))

            target = upstream + self.path
            req = urllib.request.Request(target, data=out_body if method == "POST" else None, headers=fwd_headers, method=method)
            try:
                resp = urllib.request.urlopen(req, timeout=timeout)
                status = resp.status
                r_headers = dict(resp.headers.items())
            except urllib.error.HTTPError as exc:
                resp = exc
                status = exc.code
                r_headers = dict(exc.headers.items())
            except Exception as exc:
                self._send_json(502, {"error": f"SitePulse proxy upstream error: {exc}"})
                return

            resp_ct = (r_headers.get("Content-Type") or r_headers.get("content-type") or "").lower()
            if "text/event-stream" in resp_ct:
                self.send_response(status)
                for k, v in r_headers.items():
                    if k.lower() not in _HOP_BY_HOP:
                        self.send_header(k, v)
                self.send_header("X-SitePulse-Outbound-Redactions", str(out_redactions))
                self.send_header("Connection", "close")
                self.end_headers()
                pending = ""
                try:
                    while True:
                        line = resp.readline()
                        if not line:
                            break
                        dec = line.decode("utf-8", errors="replace")
                        emitted, pending, _ = engine.restore_stream_chunk(pending, dec, flush=False)
                        if emitted:
                            self.wfile.write(emitted.encode("utf-8"))
                            self.wfile.flush()
                    if pending:
                        emitted, _, _ = engine.restore_stream_chunk(pending, "", flush=True)
                        if emitted:
                            self.wfile.write(emitted.encode("utf-8"))
                            self.wfile.flush()
                finally:
                    try:
                        resp.close()
                    except Exception:
                        pass
                return

            raw_resp = resp.read()
            try:
                resp.close()
            except Exception:
                pass

            restored_cnt = 0
            final_resp = raw_resp
            if raw_resp and "application/json" in resp_ct:
                try:
                    robj = json.loads(raw_resp.decode("utf-8"))
                    restored_obj, restored_cnt = engine.restore_json_payload(robj)
                    final_resp = json.dumps(restored_obj, ensure_ascii=False).encode("utf-8")
                except Exception:
                    final_resp = raw_resp

            self.send_response(status)
            for k, v in r_headers.items():
                if k.lower() not in _HOP_BY_HOP:
                    self.send_header(k, v)
            self.send_header("X-SitePulse-Outbound-Redactions", str(out_redactions))
            self.send_header("X-SitePulse-Inbound-Restorations", str(restored_cnt))
            self.send_header("Content-Length", str(len(final_resp)))
            self.end_headers()
            self.wfile.write(final_resp)

    srv = ThreadingHTTPServer((host, port), _ProxyHandler)
    return srv, engine
