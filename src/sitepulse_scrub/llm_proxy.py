"""Zero-Dependency Local Transparent Reversible LLM Privacy Proxy (`sitepulse-scrub proxy`).

Sits strictly on `127.0.0.1` between Claude Code, Cursor, Cline, ChatGPT SDKs, or custom AI agents
and upstream LLM providers (OpenAI / Anthropic / Gemini / Ollama):
  1. OUTBOUND: Recursively scrubs AEC PII, emails, GPS/survey coordinates, contract IDs, and custom
     client/project names into consistent bijective tokens (`[ORG_01]`, `[EMAIL_01]`, `[GPS_01]`, ...)
     persisted strictly inside a local vault JSON file (never uploaded).
  2. INBOUND: Automatically rehydrates all tokens back to the exact real engineering values in both
     standard JSON responses AND real-time JSON Server-Sent Events (SSE) streams:
       - Parses each SSE `data: <json>` payload into Python dicts (OpenAI Chat Completions,
         OpenAI Responses API, Anthropic Messages API, Gemini SSE, and generic `{"delta": "..."}`).
       - Buffers split token prefixes (`[ORG_` + `01]`) strictly on the decoded plain-text stream
         per choice/content-block slot (never regex-mutating raw JSON strings).
       - Re-serializes every SSE frame via `json.dumps(..., ensure_ascii=False)` so quotes (`"`),
         backslashes (`\\`), newlines (`\\n`), and CJK values NEVER corrupt client JSON parsers!
       - Escapes restored values cleanly inside `partial_json` / tool-call `arguments` deltas.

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


def _find_pending_token_tail(text: str, token_keys: list[str]) -> tuple[str, str]:
    """Split `text` into `(safe_head, pending_tail)` where `pending_tail` could complete a known vault token."""
    if not text or not token_keys:
        return text, ""
    m = _PARTIAL_TOKEN_TAIL_RE.search(text)
    if not m:
        return text, ""
    tail = text[m.start() :]
    if any(k.startswith(tail) and len(k) > len(tail) for k in token_keys):
        return text[: m.start()], tail
    return text, ""


def _restore_plain_segment(text: str, token_to_orig: dict[str, str], *, json_string_inner: bool = False) -> tuple[str, int]:
    """Restore vault tokens in plain text; optionally JSON-string-escape replacements for `partial_json`/`arguments`."""
    if not text or not token_to_orig:
        return text, 0
    if not json_string_inner:
        rr = restore_text(text, {"tokens": token_to_orig})
        return str(rr["restored_text"]), int(rr["tokens_restored"])
    escaped_map = {tok: json.dumps(orig, ensure_ascii=False)[1:-1] for tok, orig in token_to_orig.items()}
    rr = restore_text(text, {"tokens": escaped_map})
    return str(rr["restored_text"]), int(rr["tokens_restored"])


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

    def snapshot_tokens(self) -> dict[str, str]:
        with self.lock:
            return dict(self.table.token_to_orig)

    def record_restorations(self, count: int) -> None:
        if count > 0:
            with self.lock:
                self.stats["inbound_restorations"] += int(count)

    def scrub_json_payload(self, obj: Any) -> tuple[Any, int]:
        """Scrub user/system prompt strings inside OpenAI, Anthropic, or Gemini JSON request bodies."""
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
        """Recursively rehydrate tokens inside non-streaming JSON LLM responses."""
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
        """Plain-text boundary-safe streaming rehydrator: holds incomplete `[TOKEN` tails across chunks."""
        combined = pending_buf + incoming
        tok_map = self.snapshot_tokens()
        if flush:
            restored, cnt = _restore_plain_segment(combined, tok_map, json_string_inner=False)
            self.record_restorations(cnt)
            return restored, "", cnt

        head, tail = _find_pending_token_tail(combined, list(tok_map.keys()))
        restored, cnt = _restore_plain_segment(head, tok_map, json_string_inner=False)
        self.record_restorations(cnt)
        return restored, tail, cnt


class SSEStreamRehydrator:
    """JSON-aware Server-Sent Events (SSE) rehydrator for OpenAI, Anthropic, and Gemini streams.

    Operates strictly on decoded delta text strings inside parsed JSON events and re-serializes
    via `json.dumps(..., ensure_ascii=False)` so split tokens across chunks restore 100% cleanly
    and special characters (`"`, `\\`, `\\n`) never corrupt SSE JSON framing.
    """

    def __init__(self, engine: ReversibleProxyEngine) -> None:
        self.engine = engine
        self._pending: dict[tuple[Any, ...], str] = {}
        self._slot_meta: dict[tuple[Any, ...], dict[str, Any]] = {}
        self._event_buf: list[str] = []

    def _process_slot(self, slot: tuple[Any, ...], incoming: str, *, json_string_inner: bool = False, meta: dict[str, Any] | None = None) -> str:
        tok_map = self.engine.snapshot_tokens()
        combined = self._pending.get(slot, "") + incoming
        if meta:
            self._slot_meta[slot] = meta
        head, tail = _find_pending_token_tail(combined, list(tok_map.keys()))
        if tail:
            self._pending[slot] = tail
        else:
            self._pending.pop(slot, None)
        restored, cnt = _restore_plain_segment(head, tok_map, json_string_inner=json_string_inner)
        self.engine.record_restorations(cnt)
        return restored

    def _flush_slots(self, slots: list[tuple[Any, ...]] | None = None) -> list[str]:
        """Flush buffered partial tails as valid JSON SSE data lines before stop/[DONE]/EOF."""
        target_slots = list(self._pending.keys()) if slots is None else [s for s in slots if s in self._pending]
        if not target_slots:
            return []
        tok_map = self.engine.snapshot_tokens()
        emitted: list[str] = []
        for slot in target_slots:
            rem = self._pending.pop(slot, "")
            if not rem:
                continue
            meta = self._slot_meta.get(slot) or {}
            kind = meta.get("kind", "generic_delta")
            json_inner = kind in ("anthropic_partial_json", "openai_tool_args")
            restored, cnt = _restore_plain_segment(rem, tok_map, json_string_inner=json_inner)
            self.engine.record_restorations(cnt)
            if not restored:
                continue
            if kind == "openai_chat_content":
                ev = {"id": meta.get("id", "sitepulse-flush"), "object": "chat.completion.chunk", "choices": [{"index": meta.get("choice_idx", 0), "delta": {"content": restored}, "finish_reason": None}]}
            elif kind == "openai_chat_reasoning":
                ev = {"id": meta.get("id", "sitepulse-flush"), "object": "chat.completion.chunk", "choices": [{"index": meta.get("choice_idx", 0), "delta": {"reasoning_content": restored}, "finish_reason": None}]}
            elif kind == "openai_tool_args":
                ev = {"id": meta.get("id", "sitepulse-flush"), "object": "chat.completion.chunk", "choices": [{"index": meta.get("choice_idx", 0), "delta": {"tool_calls": [{"index": meta.get("tc_idx", 0), "function": {"arguments": restored}}]}, "finish_reason": None}]}
            elif kind == "openai_legacy_text":
                ev = {"id": meta.get("id", "sitepulse-flush"), "choices": [{"index": meta.get("choice_idx", 0), "text": restored}]}
            elif kind == "anthropic_text":
                emitted.append("event: content_block_delta\n")
                ev = {"type": "content_block_delta", "index": meta.get("block_idx", 0), "delta": {"type": "text_delta", "text": restored}}
            elif kind == "anthropic_partial_json":
                emitted.append("event: content_block_delta\n")
                ev = {"type": "content_block_delta", "index": meta.get("block_idx", 0), "delta": {"type": "input_json_delta", "partial_json": restored}}
            elif kind == "anthropic_thinking":
                emitted.append("event: content_block_delta\n")
                ev = {"type": "content_block_delta", "index": meta.get("block_idx", 0), "delta": {"type": "thinking_delta", "thinking": restored}}
            elif kind == "gemini_text":
                ev = {"candidates": [{"index": meta.get("cand_idx", 0), "content": {"parts": [{"text": restored}]}}]}
            elif kind == "responses_delta":
                ev = {"type": meta.get("ev_type", "response.output_text.delta"), "delta": restored}
            else:
                ev = {"delta": restored}
            emitted.append(f"data: {json.dumps(ev, ensure_ascii=False)}\n\n")
        return emitted

    def _transform_json_event(self, obj: Any) -> tuple[list[str], Any]:
        """Transform a parsed SSE JSON object; returns `(pre_flush_lines, updated_obj)`."""
        pre_lines: list[str] = []
        if not isinstance(obj, dict):
            return pre_lines, obj

        ev_type = str(obj.get("type") or "")

        # Anthropic Messages API SSE
        if ev_type == "content_block_delta" and isinstance(obj.get("delta"), dict):
            bidx = int(obj.get("index") or 0)
            delta = dict(obj["delta"])
            dtype = str(delta.get("type") or "")
            if dtype == "text_delta" and isinstance(delta.get("text"), str):
                delta["text"] = self._process_slot(("anth", bidx, "text"), delta["text"], meta={"kind": "anthropic_text", "block_idx": bidx})
            elif dtype == "input_json_delta" and isinstance(delta.get("partial_json"), str):
                delta["partial_json"] = self._process_slot(
                    ("anth", bidx, "partial_json"),
                    delta["partial_json"],
                    json_string_inner=True,
                    meta={"kind": "anthropic_partial_json", "block_idx": bidx},
                )
            elif dtype == "thinking_delta" and isinstance(delta.get("thinking"), str):
                delta["thinking"] = self._process_slot(("anth", bidx, "thinking"), delta["thinking"], meta={"kind": "anthropic_thinking", "block_idx": bidx})
            out = dict(obj)
            out["delta"] = delta
            return pre_lines, out

        if ev_type == "content_block_stop":
            bidx = int(obj.get("index") or 0)
            matching = [s for s in list(self._pending.keys()) if len(s) >= 2 and s[0] == "anth" and s[1] == bidx]
            pre_lines.extend(self._flush_slots(matching))
            return pre_lines, obj

        if ev_type in ("message_stop", "response.completed", "response.output_text.done", "response.function_call_arguments.done"):
            pre_lines.extend(self._flush_slots())
            return pre_lines, obj

        # OpenAI Responses API or generic `{"delta": "..."}`
        if isinstance(obj.get("delta"), str):
            slot_key = ("resp_delta", ev_type or "generic", obj.get("item_id"), obj.get("output_index"), obj.get("content_index"))
            is_args = "arguments" in ev_type
            out = dict(obj)
            out["delta"] = self._process_slot(
                slot_key,
                obj["delta"],
                json_string_inner=is_args,
                meta={"kind": "responses_delta" if ev_type else "generic_delta", "ev_type": ev_type},
            )
            return pre_lines, out

        # OpenAI Chat Completions SSE (`choices[].delta` or `choices[].text`)
        if isinstance(obj.get("choices"), list):
            out = dict(obj)
            new_choices: list[Any] = []
            chunk_id = str(obj.get("id") or "sitepulse-chunk")
            for pos, ch in enumerate(obj["choices"]):
                if not isinstance(ch, dict):
                    new_choices.append(ch)
                    continue
                ch_copy = dict(ch)
                cidx = int(ch.get("index", pos))
                delta = ch.get("delta")
                if isinstance(delta, dict):
                    d_copy = dict(delta)
                    if isinstance(d_copy.get("content"), str):
                        d_copy["content"] = self._process_slot(
                            ("oai", cidx, "content"),
                            d_copy["content"],
                            meta={"kind": "openai_chat_content", "choice_idx": cidx, "id": chunk_id},
                        )
                    if isinstance(d_copy.get("reasoning_content"), str):
                        d_copy["reasoning_content"] = self._process_slot(
                            ("oai", cidx, "reasoning"),
                            d_copy["reasoning_content"],
                            meta={"kind": "openai_chat_reasoning", "choice_idx": cidx, "id": chunk_id},
                        )
                    if isinstance(d_copy.get("tool_calls"), list):
                        new_tcs = []
                        for tpos, tc in enumerate(d_copy["tool_calls"]):
                            if isinstance(tc, dict) and isinstance(tc.get("function"), dict) and isinstance(tc["function"].get("arguments"), str):
                                tc_copy = dict(tc)
                                fn_copy = dict(tc["function"])
                                tc_idx = int(tc.get("index", tpos))
                                fn_copy["arguments"] = self._process_slot(
                                    ("oai_tc", cidx, tc_idx),
                                    fn_copy["arguments"],
                                    json_string_inner=True,
                                    meta={"kind": "openai_tool_args", "choice_idx": cidx, "tc_idx": tc_idx, "id": chunk_id},
                                )
                                tc_copy["function"] = fn_copy
                                new_tcs.append(tc_copy)
                            else:
                                new_tcs.append(tc)
                        d_copy["tool_calls"] = new_tcs
                    ch_copy["delta"] = d_copy
                if isinstance(ch_copy.get("text"), str):
                    ch_copy["text"] = self._process_slot(
                        ("oai", cidx, "text"),
                        ch_copy["text"],
                        meta={"kind": "openai_legacy_text", "choice_idx": cidx, "id": chunk_id},
                    )
                if ch_copy.get("finish_reason") is not None:
                    matching = [s for s in list(self._pending.keys()) if len(s) >= 2 and s[0] in ("oai", "oai_tc") and s[1] == cidx]
                    pre_lines.extend(self._flush_slots(matching))
                new_choices.append(ch_copy)
            out["choices"] = new_choices
            return pre_lines, out

        # Gemini SSE (`candidates[].content.parts[].text`)
        if isinstance(obj.get("candidates"), list):
            out = dict(obj)
            new_cands = []
            for cpos, cand in enumerate(obj["candidates"]):
                if not isinstance(cand, dict):
                    new_cands.append(cand)
                    continue
                c_copy = dict(cand)
                content = c_copy.get("content")
                if isinstance(content, dict) and isinstance(content.get("parts"), list):
                    ct_copy = dict(content)
                    new_parts = []
                    for ppos, part in enumerate(content["parts"]):
                        if isinstance(part, dict) and isinstance(part.get("text"), str):
                            p_copy = dict(part)
                            p_copy["text"] = self._process_slot(
                                ("gem", cpos, ppos),
                                p_copy["text"],
                                meta={"kind": "gemini_text", "cand_idx": cpos},
                            )
                            new_parts.append(p_copy)
                        else:
                            new_parts.append(part)
                    ct_copy["parts"] = new_parts
                    c_copy["content"] = ct_copy
                if c_copy.get("finishReason"):
                    matching = [s for s in list(self._pending.keys()) if len(s) >= 2 and s[0] == "gem" and s[1] == cpos]
                    pre_lines.extend(self._flush_slots(matching))
                new_cands.append(c_copy)
            out["candidates"] = new_cands
            return pre_lines, out

        # Fallback: non-delta JSON object in SSE -> safe recursive restore
        restored_obj, _ = self.engine.restore_json_payload(obj)
        return pre_lines, restored_obj

    def _emit_buffered_event(self) -> str:
        """Process one complete SSE event block (delimited by blank line or EOF)."""
        if not self._event_buf:
            return ""
        lines = self._event_buf
        self._event_buf = []

        data_lines: list[str] = []
        non_data_lines: list[str] = []
        for raw_ln in lines:
            stripped = raw_ln.rstrip("\r\n")
            if stripped.startswith("data:"):
                val = stripped[5:]
                if val.startswith(" "):
                    val = val[1:]
                data_lines.append(val)
            else:
                non_data_lines.append(raw_ln)

        if not data_lines:
            return "".join(lines)

        payload = "\n".join(data_lines)
        if payload.strip() == "[DONE]":
            flushed = self._flush_slots()
            return "".join(flushed) + "".join(non_data_lines) + "data: [DONE]\n\n"

        try:
            parsed = json.loads(payload)
        except Exception:
            # Non-JSON plain-text SSE payload: restore safely on plain text
            restored, cnt = _restore_plain_segment(payload, self.engine.snapshot_tokens(), json_string_inner=False)
            self.engine.record_restorations(cnt)
            out_data = "".join(f"data: {ln}\n" for ln in restored.splitlines()) or "data: \n"
            return "".join(non_data_lines) + out_data + "\n"

        pre_lines, updated_obj = self._transform_json_event(parsed)
        serialized = json.dumps(updated_obj, ensure_ascii=False)
        return "".join(pre_lines) + "".join(non_data_lines) + f"data: {serialized}\n\n"

    def feed_line(self, line: str) -> str:
        """Feed one decoded line from upstream `text/event-stream`; returns ready SSE text."""
        if line in ("\n", "\r\n"):
            return self._emit_buffered_event()
        self._event_buf.append(line)
        return ""

    def finalize(self) -> str:
        """Flush any trailing unterminated event and any pending lookahead buffers at EOF."""
        parts: list[str] = []
        if self._event_buf:
            parts.append(self._emit_buffered_event())
        parts.extend(self._flush_slots())
        return "".join(parts)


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
                            "sse_engine": "json-aware-v2",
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
                self.send_header("X-SitePulse-SSE-Mode", "json-aware-v2")
                self.send_header("Connection", "close")
                self.end_headers()
                rehydrator = SSEStreamRehydrator(engine)
                try:
                    while True:
                        line = resp.readline()
                        if not line:
                            break
                        dec = line.decode("utf-8", errors="replace")
                        emitted = rehydrator.feed_line(dec)
                        if emitted:
                            self.wfile.write(emitted.encode("utf-8"))
                            self.wfile.flush()
                    tail_out = rehydrator.finalize()
                    if tail_out:
                        self.wfile.write(tail_out.encode("utf-8"))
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
