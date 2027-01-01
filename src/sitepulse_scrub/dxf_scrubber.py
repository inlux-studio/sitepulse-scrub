"""Zero-dependency AutoCAD ASCII DXF metadata, XREF path & text PII scrubber.

Parses standard AutoCAD DXF group-code pairs `(code, value)` deterministically so
all CAD vector geometry (`LINE`, `LWPOLYLINE`, `POLYLINE`, `CIRCLE`, `ARC`, `ELLIPSE`,
`SPLINE`, `HATCH`, `DIMENSION`, `SOLID`, `3DFACE`, `INSERT`) and layers remain 100%
intact while eliminating:
  - Sensitive HEADER variables (`$PROJECTNAME`, `$LASTSAVEDBY`, `$HYPERLINKBASE`, `$FINGERPRINTGUID`)
  - Local workstation / UNC XREF & raster image paths (`C:\\...`, `/Users/...`, `\\\\server\\...`)
  - PII, emails, phones, GPS/survey coordinates, contract IDs, and custom blocklists inside
    `TEXT`, `MTEXT`, `ATTRIB`, `ATTDEF`, and `MULTILEADER` entities
  - Sensitive title-block attribute tag values (`CLIENT`, `OWNER`, `DRAWN_BY`, `CHECKED_BY`,
    `APPROVED_BY`, `ENGINEER`, `AUTHOR`, `SITE_ADDRESS`, `CONTRACT_NO`, `PROJECT_NAME`)
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .rules import ScrubPolicy

_SENSITIVE_HEADER_VARS: dict[str, str] = {
    "$PROJECTNAME": "[PROJECT_01]",
    "$LASTSAVEDBY": "[REDACTED_AUTHOR]",
    "$HYPERLINKBASE": "[REDACTED_PATH]",
    "$FINGERPRINTGUID": "{00000000-0000-0000-0000-000000000000}",
    "$VERSIONGUID": "{00000000-0000-0000-0000-000000000000}",
}

_SENSITIVE_ATTRIB_TAGS = {
    "CLIENT",
    "OWNER",
    "DRAWN_BY",
    "DRAWNBY",
    "CHECKED_BY",
    "CHECKEDBY",
    "APPROVED_BY",
    "APPROVEDBY",
    "ENGINEER",
    "PE_NAME",
    "PE_LICENSE",
    "AUTHOR",
    "DESIGNER",
    "CONTRACTOR",
    "CONSULTANT",
    "SITE_ADDRESS",
    "ADDRESS",
    "PROJECT_NAME",
    "PROJECT",
    "CONTRACT_NO",
    "CONTRACT",
}

_TEXT_ENTITIES = {"TEXT", "MTEXT", "ATTRIB", "ATTDEF", "MULTILEADER", "MLEADER"}
_GEOM_ENTITIES = {
    "LINE",
    "LWPOLYLINE",
    "POLYLINE",
    "VERTEX",
    "CIRCLE",
    "ARC",
    "ELLIPSE",
    "SPLINE",
    "HATCH",
    "DIMENSION",
    "SOLID",
    "3DFACE",
    "INSERT",
}

_WIN_OR_UNC_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\[^\r\n\"'<>|]{2,}|\\\\[A-Za-z0-9._-]+\\[^\r\n\"'<>|]{2,}|/(?:Users|home|Volumes|mnt)/[^\r\n\"'<>|]{2,})",
    re.IGNORECASE,
)

_SAFE_DXF_TOKENS = {
    "[PROJECT_01]",
    "[REDACTED_AUTHOR]",
    "[REDACTED_PATH]",
    "[REDACTED]",
    "[SITE_01]",
    "[ORG_01]",
    "{00000000-0000-0000-0000-000000000000}",
}


def _iter_dxf_pairs(lines: list[str]) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    n = len(lines)
    i = 0
    while i < n:
        code = lines[i]
        val = lines[i + 1] if (i + 1) < n else ""
        pairs.append((code, val))
        i += 2
    return pairs


def audit_dxf_text(raw_text: str, *, policy: ScrubPolicy | None = None) -> list[dict[str, Any]]:
    """Scan ASCII AutoCAD DXF content for header PII, XREF paths, and sensitive text/attribute leaks."""
    pol = policy or ScrubPolicy()
    rules = pol.compile_text_rules()
    lines = raw_text.splitlines()
    pairs = _iter_dxf_pairs(lines)
    findings: list[dict[str, Any]] = []

    in_section = ""
    current_header_var = ""
    current_entity = ""
    pending_attrib_val: tuple[int, str] | None = None

    for idx, (raw_code, raw_val) in enumerate(pairs):
        code = raw_code.strip()
        val = raw_val.strip()
        lineno = idx * 2 + 2

        if code == "0":
            if pending_attrib_val is not None:
                pending_attrib_val = None
            uval = val.upper()
            if uval == "ENDSEC":
                in_section = ""
                current_header_var = ""
                current_entity = ""
            elif uval != "SECTION":
                current_entity = uval
            continue

        if code == "2" and idx > 0 and pairs[idx - 1][0].strip() == "0" and pairs[idx - 1][1].strip().upper() == "SECTION":
            in_section = val.upper()
            continue

        if in_section == "HEADER":
            if code == "9":
                current_header_var = val.upper()
            elif current_header_var in _SENSITIVE_HEADER_VARS and code in {"1", "2", "3"}:
                if val and val not in _SAFE_DXF_TOKENS:
                    findings.append({
                        "rule": "dxf_header_metadata",
                        "line": lineno,
                        "severity": "error",
                        "message": f"Sensitive DXF header variable {current_header_var} exposed.",
                    })
            continue

        # XREF / IMAGEDEF / BLOCK path check (group code 1 or 3 containing filesystem paths)
        if code in {"1", "3", "301", "304"} and _WIN_OR_UNC_PATH_RE.search(val):
            findings.append({
                "rule": "dxf_xref_or_local_path",
                "line": lineno,
                "severity": "error",
                "message": "Local workstation or network XREF/image path exposed in DXF.",
            })
            continue

        # Text / MText / Attrib PII check
        if current_entity in _TEXT_ENTITIES:
            if code in {"1", "3", "304"} and val and val not in _SAFE_DXF_TOKENS:
                pending_attrib_val = (lineno, val)
                for rname, pat, repl in rules:
                    m = pat.search(val)
                    if m and m.group(0) != repl:
                        findings.append({
                            "rule": f"dxf_text_{rname}",
                            "line": lineno,
                            "severity": "error" if rname in ("email", "gps_wgs84", "phone_intl") else "warning",
                            "message": f"Sensitive {rname} detected in DXF {current_entity} entity.",
                        })
                        break
            elif current_entity in {"ATTRIB", "ATTDEF"} and code == "2":
                tag_upper = val.upper()
                if tag_upper in _SENSITIVE_ATTRIB_TAGS and pending_attrib_val is not None:
                    p_line, p_val = pending_attrib_val
                    if p_val and p_val not in _SAFE_DXF_TOKENS and not p_val.startswith("[REDACTED"):
                        findings.append({
                            "rule": "dxf_titleblock_attrib",
                            "line": p_line,
                            "severity": "error",
                            "message": f"Unredacted title-block attribute tag '{tag_upper}' in DXF {current_entity}.",
                        })

        if len(findings) >= 200:
            break

    return findings


def scrub_dxf_text(
    raw_text: str,
    *,
    policy: ScrubPolicy | None = None,
    scrub_header: bool = True,
    scrub_xrefs: bool = True,
    scrub_text_pii: bool = True,
    scrub_titleblock_attribs: bool = True,
) -> dict[str, Any]:
    """Deterministically anonymize an ASCII AutoCAD DXF document while keeping 100% of CAD geometry."""
    pol = policy or ScrubPolicy()
    rules = pol.compile_text_rules()
    lines = raw_text.splitlines()
    pairs = _iter_dxf_pairs(lines)

    counts: dict[str, int] = {
        "header_vars": 0,
        "xref_paths": 0,
        "titleblock_attribs": 0,
        "text_pii_entities": 0,
    }
    geometry_preserved = 0

    in_section = ""
    current_header_var = ""
    current_entity = ""
    last_attrib_val_idx: int | None = None

    out_pairs: list[list[str]] = [[c, v] for c, v in pairs]

    for idx, (raw_code, raw_val) in enumerate(pairs):
        code = raw_code.strip()
        val = raw_val.strip()

        if code == "0":
            last_attrib_val_idx = None
            uval = val.upper()
            if uval == "ENDSEC":
                in_section = ""
                current_header_var = ""
                current_entity = ""
            elif uval != "SECTION":
                current_entity = uval
                if uval in _GEOM_ENTITIES:
                    geometry_preserved += 1
            continue

        if code == "2" and idx > 0 and pairs[idx - 1][0].strip() == "0" and pairs[idx - 1][1].strip().upper() == "SECTION":
            in_section = val.upper()
            continue

        # 1. HEADER sensitive variables
        if in_section == "HEADER":
            if code == "9":
                current_header_var = val.upper()
            elif scrub_header and current_header_var in _SENSITIVE_HEADER_VARS and code in {"1", "2", "3"}:
                repl = _SENSITIVE_HEADER_VARS[current_header_var]
                if val and val != repl:
                    out_pairs[idx][1] = repl
                    counts["header_vars"] += 1
            continue

        # 2. XREF / IMAGEDEF / file paths anywhere in code 1/3/301/304
        if scrub_xrefs and code in {"1", "3", "301", "304"} and _WIN_OR_UNC_PATH_RE.search(val):
            out_pairs[idx][1] = _WIN_OR_UNC_PATH_RE.sub("[REDACTED_PATH]", val)
            counts["xref_paths"] += 1
            continue

        # 3. TEXT / MTEXT / ATTRIB / ATTDEF entities
        if current_entity in _TEXT_ENTITIES:
            if code in {"1", "3", "304"}:
                last_attrib_val_idx = idx
                if scrub_text_pii and val and val not in _SAFE_DXF_TOKENS:
                    new_val = val
                    changed = False
                    for _rname, pat, repl in rules:
                        updated, n = pat.subn(repl, new_val)
                        if n > 0:
                            new_val = updated
                            changed = True
                    if changed:
                        out_pairs[idx][1] = new_val
                        counts["text_pii_entities"] += 1
            elif scrub_titleblock_attribs and current_entity in {"ATTRIB", "ATTDEF"} and code == "2":
                if val.upper() in _SENSITIVE_ATTRIB_TAGS and last_attrib_val_idx is not None:
                    cur_v = out_pairs[last_attrib_val_idx][1].strip()
                    if cur_v and cur_v not in _SAFE_DXF_TOKENS:
                        out_pairs[last_attrib_val_idx][1] = "[REDACTED]"
                        counts["titleblock_attribs"] += 1

    out_lines: list[str] = []
    for i, (c, v) in enumerate(out_pairs):
        out_lines.append(c)
        if i * 2 + 1 < len(lines):
            out_lines.append(v)

    scrubbed = "\n".join(out_lines) + ("\n" if raw_text.endswith("\n") else "")
    post_findings = audit_dxf_text(scrubbed, policy=pol)
    total_redactions = sum(counts.values())
    return {
        "brand": "SitePulse by INLUX",
        "scrubbed_dxf": scrubbed,
        "total_redactions": total_redactions,
        "redactions_by_category": counts,
        "geometry_entities_preserved": geometry_preserved,
        "remaining_leaks": len(post_findings),
        "verified_clean": len(post_findings) == 0,
        "input_sha256": hashlib.sha256(raw_text.encode("utf-8", errors="ignore")).hexdigest(),
        "output_sha256": hashlib.sha256(scrubbed.encode("utf-8", errors="ignore")).hexdigest(),
    }


def scrub_dxf_file(
    src_path: str | Path,
    dst_path: str | Path | None = None,
    *,
    policy: ScrubPolicy | None = None,
    scrub_header: bool = True,
    scrub_xrefs: bool = True,
    scrub_text_pii: bool = True,
    scrub_titleblock_attribs: bool = True,
) -> dict[str, Any]:
    """Read an ASCII `.dxf` file, scrub metadata/XREF paths/PII/titleblock attribs, and write clean output."""
    src = Path(src_path)
    if not src.is_file():
        raise FileNotFoundError(f"DXF file not found: {src}")
    raw = src.read_text(encoding="utf-8", errors="replace")
    res = scrub_dxf_text(
        raw,
        policy=policy,
        scrub_header=scrub_header,
        scrub_xrefs=scrub_xrefs,
        scrub_text_pii=scrub_text_pii,
        scrub_titleblock_attribs=scrub_titleblock_attribs,
    )
    dst = Path(dst_path) if dst_path else src
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(res["scrubbed_dxf"], encoding="utf-8")
    out = dict(res)
    out.pop("scrubbed_dxf", None)
    out["src"] = str(src)
    out["dst"] = str(dst)
    return out
