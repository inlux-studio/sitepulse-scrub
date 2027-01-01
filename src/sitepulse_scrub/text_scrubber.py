"""Deterministic international AEC text, JSONL, CSV & Markdown PII scrubber (zero dependencies)."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .rules import ScrubPolicy

_COLLAPSE_REPEAT_TOKEN_RE = re.compile(
    r"(\[(?:SITE|ORG|PROJECT|GPS_COORD|SURVEY_COORD|CONTRACT_ID|EMAIL|PHONE|DATE)_[A-Z0-9]+\]|"
    r"\[(?:EMAIL|PHONE|DATE|GPS_COORD|SURVEY_COORD|CONTRACT_ID|TAX_ID|GOV_ID|SITE_ADDRESS|REDACTED)\])"
    r"(?:[\s,/;\-]+\1)+"
)


def _preview_mask(val: str) -> str:
    s = val.strip()
    if len(s) <= 4:
        return "***"
    return f"{s[:2]}***{s[-2:]}"


def audit_text_leaks(text: str, *, policy: ScrubPolicy | None = None) -> list[dict[str, Any]]:
    """Scan text against active ScrubPolicy rules without modifying input."""
    pol = policy or ScrubPolicy()
    rules = pol.compile_text_rules()
    hits: list[dict[str, Any]] = []
    for lineno, line in enumerate((text or "").splitlines(), start=1):
        if not line.strip():
            continue
        for rule_name, regex, replacement in rules:
            for m in regex.finditer(line):
                matched = m.group(0)
                if matched == replacement:
                    continue
                hits.append({
                    "rule": rule_name,
                    "line": lineno,
                    "start": m.start(),
                    "end": m.end(),
                    "replacement": replacement,
                    "match_preview": _preview_mask(matched),
                })
    return hits


def scrub_text(text: str, *, policy: ScrubPolicy | None = None) -> dict[str, Any]:
    """Deterministically scrub AEC PII, coordinates, contracts & custom entities from text."""
    pol = policy or ScrubPolicy()
    rules = pol.compile_text_rules()
    original = str(text or "")
    scrubbed = original
    counts: dict[str, int] = {}

    for rule_name, regex, replacement in rules:
        scrubbed, n = regex.subn(replacement, scrubbed)
        if n > 0:
            counts[rule_name] = counts.get(rule_name, 0) + n

    scrubbed = _COLLAPSE_REPEAT_TOKEN_RE.sub(r"\1", scrubbed)
    remaining = audit_text_leaks(scrubbed, policy=pol)
    return {
        "scrubbed_text": scrubbed,
        "total_redactions": sum(counts.values()),
        "redactions_by_rule": counts,
        "remaining_leaks": len(remaining),
        "verified_clean": len(remaining) == 0,
        "policy_name": pol.name,
        "input_sha256": hashlib.sha256(original.encode("utf-8")).hexdigest(),
        "output_sha256": hashlib.sha256(scrubbed.encode("utf-8")).hexdigest(),
    }


def scrub_text_file(
    src_path: str | Path,
    dst_path: str | Path | None = None,
    *,
    policy: ScrubPolicy | None = None,
) -> dict[str, Any]:
    """Scrub a text/JSONL/CSV/Markdown file and write the sanitized output."""
    src = Path(src_path)
    dst = Path(dst_path) if dst_path else src
    res = scrub_text(src.read_text(encoding="utf-8", errors="replace"), policy=policy)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(res["scrubbed_text"], encoding="utf-8")
    return {
        "source": str(src),
        "output": str(dst),
        "total_redactions": res["total_redactions"],
        "redactions_by_rule": res["redactions_by_rule"],
        "remaining_leaks": res["remaining_leaks"],
        "verified_clean": res["verified_clean"],
        "input_sha256": res["input_sha256"],
        "output_sha256": res["output_sha256"],
    }
