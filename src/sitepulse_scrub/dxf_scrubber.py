"""Zero-dependency AutoCAD ASCII DXF metadata, XREF path & text PII scrubber (v3.9 hardened).

Entity-buffered AutoCAD DXF group-code parser keeping 100% of vector geometry intact while fixing
real-world CAD edge cases:
  - Sensitive HEADER variables (`$PROJECTNAME`, `$LASTSAVEDBY`, `$HYPERLINKBASE`, `$FINGERPRINTGUID`, `$VERSIONGUID`)
  - Local workstation / UNC / macOS XREF, underlay, raster image & plotter paths across BLOCKS, ENTITIES, OBJECTS
  - Order-independent `ATTRIB` / `ATTDEF` scrubbing (works whether group code `2` tag appears BEFORE or AFTER code `1` value!)
  - Multi-chunk `MTEXT` (group code `3` + final `1`) concatenation, AutoCAD inline format-code-aware PII matching
    (`{\\fArial|b1;...}`, `\\P`, `\\H...;`, `\\C...;`, `\\A...;`), and valid `<=250`-char DXF re-chunking!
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

_SENSITIVE_ATTRIB_SUBSTRINGS = (
    "CLIENT",
    "OWNER",
    "DRAWN",
    "CHECK",
    "CHKD",
    "APPR",
    "APPD",
    "ENGINEER",
    "ARCHITECT",
    "AUTHOR",
    "DESIGNER",
    "CONTRACT",
    "CONSULTANT",
    "ADDRESS",
    "EMAIL",
    "PHONE",
    "PE_NAME",
    "PE_LIC",
    "STAMP",
    "SEAL",
    "FIRM",
    "COMPANY",
    "PROJECT_NAME",
    "PROJ_NAME",
    "SITE_ADDR",
)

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
    "POINT",
    "LEADER",
    "RAY",
    "XLINE",
    "3DSOLID",
    "MESH",
}
_PATH_CODES = {"1", "3", "4", "7", "300", "301", "304"}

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

# AutoCAD MTEXT inline control sequences: \P (newline), \~, \L/\l/\O/\o, \A1; \C1; \H1.4x; \fFont|b0|i0; \p...; \W...; \Q...; \T...; \S...;
_MTEXT_CTRL_RE = re.compile(
    r"\\(?:[fFAcCHTWQpS][^;]*;|[LlOoKk~]|P)|[{}]"
)
_INDEXED_SAFE_TOKEN_RE = re.compile(r"^\[[A-Z][A-Z0-9_]{1,24}_\d{2,4}\]$")


def _is_safe_dxf_token(v: str) -> bool:
    s = v.strip()
    return s in _SAFE_DXF_TOKENS or s.startswith("[REDACTED") or bool(_INDEXED_SAFE_TOKEN_RE.match(s))


def _is_sensitive_attrib_tag(tag: str) -> bool:
    u = tag.strip().upper()
    if not u:
        return False
    if u in _SENSITIVE_ATTRIB_TAGS:
        return True
    return any(sub in u for sub in _SENSITIVE_ATTRIB_SUBSTRINGS)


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


def _mtext_plain_with_map(raw: str) -> tuple[str, list[int]]:
    """Strip AutoCAD MTEXT inline formatting codes into plain text while mapping each plain char to raw index."""
    plain_chars: list[str] = []
    idx_map: list[int] = []
    pos = 0
    n = len(raw)
    for m in _MTEXT_CTRL_RE.finditer(raw):
        s, e = m.span()
        if s > pos:
            for k in range(pos, s):
                plain_chars.append(raw[k])
                idx_map.append(k)
        tok = m.group(0)
        if tok == r"\P":
            plain_chars.append("\n")
            idx_map.append(s)
        elif tok == r"\~":
            plain_chars.append(" ")
            idx_map.append(s)
        pos = e
    if pos < n:
        for k in range(pos, n):
            plain_chars.append(raw[k])
            idx_map.append(k)
    return "".join(plain_chars), idx_map


def _scrub_mtext_string(raw: str, rules: list[tuple[str, re.Pattern[str], str]], scrub_paths: bool) -> tuple[str, bool, bool]:
    """Scrub a full (potentially multi-chunk) MTEXT/TEXT string across AutoCAD inline formatting codes."""
    cur = raw
    path_hit = False
    pii_hit = False

    if scrub_paths and _WIN_OR_UNC_PATH_RE.search(cur):
        cur = _WIN_OR_UNC_PATH_RE.sub("[REDACTED_PATH]", cur)
        path_hit = True

    # Pass 1: direct regex match on raw string (preserves all formatting codes cleanly)
    for _rname, pat, repl in rules:
        updated, n = pat.subn(repl, cur)
        if n > 0:
            cur = updated
            pii_hit = True

    # Pass 2: format-code-stripped shadow pass catches PII split across `{\fArial|b1;jane}{\fArial|b0;@corp.com}` or `\P`
    if "\\" in cur or "{" in cur:
        plain, idx_map = _mtext_plain_with_map(cur)
        spans: list[tuple[int, int, str]] = []
        if scrub_paths:
            for m in _WIN_OR_UNC_PATH_RE.finditer(plain):
                if m.start() < len(idx_map) and m.end() - 1 < len(idx_map):
                    spans.append((idx_map[m.start()], idx_map[m.end() - 1] + 1, "[REDACTED_PATH]"))
                    path_hit = True
        for _rname, pat, repl in rules:
            for m in pat.finditer(plain):
                if m.group(0) == repl:
                    continue
                if m.start() < len(idx_map) and m.end() - 1 < len(idx_map):
                    spans.append((idx_map[m.start()], idx_map[m.end() - 1] + 1, repl))
                    pii_hit = True
        if spans:
            # Sort non-overlapping spans and splice right-to-left while preserving brace balance
            spans.sort(key=lambda x: (x[0], -(x[1] - x[0])))
            merged: list[tuple[int, int, str]] = []
            for s, e, repl in spans:
                if merged and s < merged[-1][1]:
                    continue
                merged.append((s, e, repl))
            for s, e, repl in reversed(merged):
                seg = cur[s:e]
                opens = seg.count("{")
                closes = seg.count("}")
                balance = ("{" * max(0, opens - closes)) + ("}" * max(0, closes - opens))
                cur = cur[:s] + repl + balance + cur[e:]

    return cur, path_hit, pii_hit


def _chunk_mtext_pairs(full_text: str, code_prefix_3: str = "3", code_prefix_1: str = "1", chunk_size: int = 250) -> list[tuple[str, str]]:
    """Split an MTEXT string into valid AutoCAD DXF <=250-char group 3 chunks + final group 1 pair."""
    if len(full_text) <= chunk_size:
        return [(code_prefix_1, full_text)]
    out: list[tuple[str, str]] = []
    pos = 0
    while pos + chunk_size < len(full_text):
        out.append((code_prefix_3, full_text[pos : pos + chunk_size]))
        pos += chunk_size
    out.append((code_prefix_1, full_text[pos:]))
    return out


def _group_entities(pairs: list[tuple[str, str]]) -> list[list[tuple[int, str, str]]]:
    """Group DXF pairs into entity/record slices starting at each group code `0`."""
    groups: list[list[tuple[int, str, str]]] = []
    cur: list[tuple[int, str, str]] = []
    for idx, (c, v) in enumerate(pairs):
        if c.strip() == "0" and cur:
            groups.append(cur)
            cur = [(idx, c, v)]
        else:
            cur.append((idx, c, v))
    if cur:
        groups.append(cur)
    return groups


def audit_dxf_text(raw_text: str, *, policy: ScrubPolicy | None = None) -> list[dict[str, Any]]:
    """Scan ASCII AutoCAD DXF content (entity-buffered, multi-chunk MTEXT & order-independent ATTRIB)."""
    pol = policy or ScrubPolicy()
    rules = pol.compile_text_rules()
    lines = raw_text.splitlines()
    pairs = _iter_dxf_pairs(lines)
    findings: list[dict[str, Any]] = []

    in_section = ""
    for grp in _group_entities(pairs):
        ent_code = grp[0][1].strip()
        ent_type = grp[0][2].strip().upper() if ent_code == "0" else ""

        if ent_type == "SECTION":
            for _idx, rc, rv in grp[1:]:
                if rc.strip() == "2":
                    in_section = rv.strip().upper()
                    break
            if in_section == "HEADER":
                cur_var = ""
                for idx, rc, rv in grp[1:]:
                    c, v = rc.strip(), rv.strip()
                    if c == "9":
                        cur_var = v.upper()
                    elif cur_var in _SENSITIVE_HEADER_VARS and c in {"1", "2", "3"}:
                        if v and not _is_safe_dxf_token(v):
                            findings.append({
                                "rule": "dxf_header_metadata",
                                "line": idx * 2 + 2,
                                "severity": "error",
                                "message": f"Sensitive DXF header variable {cur_var} exposed.",
                            })
            continue

        if ent_type == "ENDSEC":
            in_section = ""
            continue

        # Check XREF / image / underlay / plotter paths across all non-HEADER records
        for idx, rc, rv in grp[1:]:
            c, v = rc.strip(), rv.strip()
            if c in _PATH_CODES and _WIN_OR_UNC_PATH_RE.search(v):
                findings.append({
                    "rule": "dxf_xref_or_local_path",
                    "line": idx * 2 + 2,
                    "severity": "error",
                    "message": "Local workstation or network XREF/image/plotter path exposed in DXF.",
                })

        if ent_type in _TEXT_ENTITIES:
            # Order-independent ATTRIB / ATTDEF check
            if ent_type in {"ATTRIB", "ATTDEF"}:
                tag_name = ""
                val_entries: list[tuple[int, str]] = []
                for idx, rc, rv in grp[1:]:
                    c, v = rc.strip(), rv.strip()
                    if c == "2" and not tag_name:
                        tag_name = v
                    elif c == "1":
                        val_entries.append((idx, v))
                if _is_sensitive_attrib_tag(tag_name):
                    for idx, v in val_entries:
                        if v and not _is_safe_dxf_token(v):
                            findings.append({
                                "rule": "dxf_titleblock_attrib",
                                "line": idx * 2 + 2,
                                "severity": "error",
                                "message": f"Unredacted title-block attribute tag '{tag_name.upper()}' in DXF {ent_type}.",
                            })

            # Combine multi-chunk MTEXT (`3` + `1`) or check single-chunk TEXT / ATTRIB / MLEADER
            if ent_type == "MTEXT":
                chunks = [rv for _idx, rc, rv in grp[1:] if rc.strip() in {"3", "1"}]
                first_line = grp[0][0] * 2 + 2
                combined = "".join(chunks)
                if combined and combined.strip() not in _SAFE_DXF_TOKENS:
                    plain, _ = _mtext_plain_with_map(combined)
                    for rname, pat, repl in rules:
                        m = pat.search(combined) or pat.search(plain)
                        if m and m.group(0) != repl:
                            findings.append({
                                "rule": f"dxf_text_{rname}",
                                "line": first_line,
                                "severity": "error" if rname in ("email", "gps_wgs84", "phone_intl") else "warning",
                                "message": f"Sensitive {rname} detected in DXF MTEXT entity.",
                            })
                            break
            else:
                for idx, rc, rv in grp[1:]:
                    c, v = rc.strip(), rv.strip()
                    if c in {"1", "3", "304"} and v and v not in _SAFE_DXF_TOKENS:
                        plain, _ = _mtext_plain_with_map(v)
                        for rname, pat, repl in rules:
                            m = pat.search(v) or pat.search(plain)
                            if m and m.group(0) != repl:
                                findings.append({
                                    "rule": f"dxf_text_{rname}",
                                    "line": idx * 2 + 2,
                                    "severity": "error" if rname in ("email", "gps_wgs84", "phone_intl") else "warning",
                                    "message": f"Sensitive {rname} detected in DXF {ent_type} entity.",
                                })
                                break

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
    out_pairs: list[tuple[str, str]] = []
    in_section = ""

    for grp in _group_entities(pairs):
        ent_code = grp[0][1].strip()
        ent_type = grp[0][2].strip().upper() if ent_code == "0" else ""

        if ent_type == "SECTION":
            for _idx, rc, rv in grp[1:]:
                if rc.strip() == "2":
                    in_section = rv.strip().upper()
                    break
            if in_section == "HEADER":
                cur_var = ""
                out_pairs.append((grp[0][1], grp[0][2]))
                for _idx, rc, rv in grp[1:]:
                    c, v = rc.strip(), rv.strip()
                    new_v = rv
                    if c == "9":
                        cur_var = v.upper()
                    elif scrub_header and cur_var in _SENSITIVE_HEADER_VARS and c in {"1", "2", "3"}:
                        repl = _SENSITIVE_HEADER_VARS[cur_var]
                        if v and v != repl:
                            new_v = repl
                            counts["header_vars"] += 1
                    out_pairs.append((rc, new_v))
                continue
            for _idx, rc, rv in grp:
                out_pairs.append((rc, rv))
            continue

        if ent_type == "ENDSEC":
            in_section = ""
            for _idx, rc, rv in grp:
                out_pairs.append((rc, rv))
            continue

        if ent_type in _GEOM_ENTITIES:
            geometry_preserved += 1

        # Special multi-chunk handling for MTEXT entities (`3` + `1`)
        if ent_type == "MTEXT":
            text_indices = [k for k, (_idx, rc, _rv) in enumerate(grp) if k > 0 and rc.strip() in {"3", "1"}]
            if text_indices:
                combined = "".join(grp[k][2] for k in text_indices)
                new_combined, p_hit, r_hit = _scrub_mtext_string(
                    combined,
                    rules if scrub_text_pii else [],
                    scrub_paths=scrub_xrefs,
                )
                if p_hit:
                    counts["xref_paths"] += 1
                if r_hit:
                    counts["text_pii_entities"] += 1
                if new_combined != combined:
                    first_k = text_indices[0]
                    code3_fmt = grp[first_k][1] if grp[first_k][1].strip() == "3" else "3"
                    code1_fmt = next((grp[k][1] for k in text_indices if grp[k][1].strip() == "1"), "1")
                    rechunked = _chunk_mtext_pairs(new_combined, code3_fmt, code1_fmt)
                    text_set = set(text_indices)
                    inserted = False
                    for k, (_idx, rc, rv) in enumerate(grp):
                        if k in text_set:
                            if not inserted:
                                out_pairs.extend(rechunked)
                                inserted = True
                        else:
                            out_pairs.append((rc, rv))
                    continue

        # Order-independent ATTRIB / ATTDEF title-block tag detection
        is_sensitive_attr = False
        if scrub_titleblock_attribs and ent_type in {"ATTRIB", "ATTDEF"}:
            for _idx, rc, rv in grp[1:]:
                if rc.strip() == "2" and _is_sensitive_attrib_tag(rv):
                    is_sensitive_attr = True
                    break

        out_pairs.append((grp[0][1], grp[0][2]))
        for _idx, rc, rv in grp[1:]:
            c, v = rc.strip(), rv.strip()
            new_v = rv

            if is_sensitive_attr and c == "1":
                if v and v not in _SAFE_DXF_TOKENS:
                    new_v = "[REDACTED]"
                    counts["titleblock_attribs"] += 1
                out_pairs.append((rc, new_v))
                continue

            if scrub_xrefs and c in _PATH_CODES and _WIN_OR_UNC_PATH_RE.search(v):
                new_v = _WIN_OR_UNC_PATH_RE.sub("[REDACTED_PATH]", rv)
                counts["xref_paths"] += 1
                out_pairs.append((rc, new_v))
                continue

            if ent_type in _TEXT_ENTITIES and scrub_text_pii and c in {"1", "3", "304"} and v and v not in _SAFE_DXF_TOKENS:
                scrubbed_s, p_hit, r_hit = _scrub_mtext_string(rv, rules, scrub_paths=scrub_xrefs)
                if scrubbed_s != rv:
                    new_v = scrubbed_s
                    if p_hit:
                        counts["xref_paths"] += 1
                    if r_hit:
                        counts["text_pii_entities"] += 1

            out_pairs.append((rc, new_v))

    out_lines: list[str] = []
    for c, v in out_pairs:
        out_lines.append(c)
        out_lines.append(v)
    if len(lines) % 2 == 1 and out_lines and out_lines[-1] == "":
        out_lines.pop()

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
