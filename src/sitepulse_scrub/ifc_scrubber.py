"""Zero-dependency ISO-10303-21 IFC / Revit BIM STEP metadata & GPS scrubber (v3.9 hardened).

Statement-aware STEP parser supporting multiline `FILE_NAME(...)`, `FILE_DESCRIPTION(...)`,
`IFCPERSON`, `IFCORGANIZATION`, `IFCPOSTALADDRESS`, `IFCTELECOMADDRESS`, `IFCSITE` (DMS GPS +
RefElevation), `IFCPROJECT`, `IFCBUILDING`, IFC4/4.3 `IFCMAPCONVERSION` (Eastings/Northings/
OrthogonalHeight), `IFCPROJECTEDCRS` (EPSG/Datum), and STEP `/* ... */` comments while keeping
all STEP entity IDs (`#123=`), GlobalId GUIDs, 3D geometry, and structural properties 100% intact.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .rules import ScrubPolicy

_STEP_STRING_RE = re.compile(r"'(?:''|[^'])*'")
_STEP_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_DMS_TUPLE_RE = re.compile(r"\(\s*(-?\d+)\s*,\s*(-?\d+)\s*,\s*(-?\d+)(?:\s*,\s*(-?\d+))?\s*\)")
_IFCSITE_ELEV_RE = re.compile(
    r"((?:\(0,0,0,0\)|\$)\s*,\s*(?:\(0,0,0,0\)|\$)\s*,\s*)(-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)"
)
_MAPCONV_RE = re.compile(
    r"(IFCMAPCONVERSION\s*\(\s*#\d+\s*,\s*#\d+\s*,\s*)"
    r"(-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)\s*,\s*"
    r"(-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)\s*,\s*"
    r"(-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)",
    re.IGNORECASE,
)
_GEOM_ENTITY_RE = re.compile(
    r"^#\d+\s*=\s*IFC(?:CARTESIANPOINT|CARTESIANPOINTLIST3D|DIRECTION|EXTRUDEDAREASOLID|"
    r"POLYLOOP|TRIANGULATEDFACESET|VERTEXPOINT|EDGECURVE|ORIENTEDEDGE|FACEOUTERBOUND|FACE|"
    r"CLOSEDSHELL|AXIS2PLACEMENT3D|LOCALPLACEMENT|COLUMN|BEAM|SLAB|FOOTING|WALL|PILE|MEMBER|"
    r"PLATE|REINFORCINGBAR)\b",
    re.IGNORECASE,
)
_FAST_PURE_GEOM_RE = re.compile(
    r"^#\d+\s*=\s*IFC(?:CARTESIANPOINT|CARTESIANPOINTLIST3D|DIRECTION|POLYLOOP|"
    r"TRIANGULATEDFACESET|VERTEXPOINT|EDGECURVE|ORIENTEDEDGE|FACEOUTERBOUND|FACE|CLOSEDSHELL)\b",
    re.IGNORECASE,
)
_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\[^\r\n\"'<>|]{2,}|\\\\[A-Za-z0-9._-]+\\[^\r\n\"'<>|]{2,}|/(?:Users|home|Volumes|mnt)/[^\r\n\"'<>|]{2,})",
    re.IGNORECASE,
)

_SAFE_REDACTED_TOKENS = {
    "''",
    "'sitepulse_redacted.ifc'",
    "'[REDACTED_AUTHOR]'",
    "'[ORG_01]'",
    "'[REDACTED]'",
    "'[PROJECT_DESC_REDACTED]'",
    "'[PERSON_01]'",
    "'[SITE_ADDRESS]'",
    "'[CONTACT_REDACTED]'",
    "'[SITE_01]'",
    "'[PROJECT_01]'",
    "'[BUILDING_01]'",
    "'LOCAL_RELATIVE_0_0'",
    "'[CRS_REDACTED]'",
    "'2;1'",
    "'2;2'",
}


_INDEXED_SAFE_LIT_RE = re.compile(r"^'\[[A-Z][A-Z0-9_]{1,24}_\d{2,4}\]'$")


def _is_already_redacted_literal(lit: str) -> bool:
    if lit in _SAFE_REDACTED_TOKENS or _INDEXED_SAFE_LIT_RE.match(lit):
        return True
    if "ViewDefinition" in lit:
        return True
    return False


def _split_step_statements(raw_text: str) -> list[tuple[int, str]]:
    """Split ISO-10303-21 STEP text into (start_lineno, statement_chunk) preserving exact whitespace/newlines.

    Respects single-quoted STEP string literals (`'...'` with `''` escapes) and `/* ... */` comments
    so semicolons inside `'2;1'` or comments never break a multiline statement!
    """
    stmts: list[tuple[int, str]] = []
    n = len(raw_text)
    i = 0
    start = 0
    lineno = 1
    stmt_start_line = 1
    in_str = False
    in_comment = False

    while i < n:
        ch = raw_text[i]
        if ch == "\n":
            lineno += 1
        if in_comment:
            if ch == "*" and i + 1 < n and raw_text[i + 1] == "/":
                in_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_str:
            if ch == "'":
                if i + 1 < n and raw_text[i + 1] == "'":
                    i += 2
                    continue
                in_str = False
            i += 1
            continue
        if ch == "/" and i + 1 < n and raw_text[i + 1] == "*":
            in_comment = True
            i += 2
            continue
        if ch == "'":
            in_str = True
            i += 1
            continue
        if ch == ";":
            stmts.append((stmt_start_line, raw_text[start : i + 1]))
            start = i + 1
            stmt_start_line = lineno
        i += 1

    if start < n:
        stmts.append((stmt_start_line, raw_text[start:]))
    return stmts


def _statement_head(stmt: str) -> str:
    """Return statement with leading whitespace and /* comments */ stripped for entity matching."""
    s = stmt.lstrip()
    while s.startswith("/*"):
        end = s.find("*/")
        if end < 0:
            break
        s = s[end + 2 :].lstrip()
    return s


def audit_ifc_text(raw_text: str, *, policy: ScrubPolicy | None = None) -> list[dict[str, Any]]:
    """Scan ISO-10303-21 IFC STEP text (including multiline statements) for paths, PII, GPS & CRS leaks."""
    pol = policy or ScrubPolicy()
    rules = pol.compile_text_rules()
    findings: list[dict[str, Any]] = []

    for lineno, stmt in _split_step_statements(raw_text):
        stripped = _statement_head(stmt)
        if not stripped:
            continue

        # Fast-skip pure numeric 3D geometry without quoted literals or comments
        if "'" not in stripped and "/*" not in stripped and _FAST_PURE_GEOM_RE.match(stripped):
            continue

        # Check STEP comments for exposed paths or PII
        if "/*" in stmt:
            for cm in _STEP_COMMENT_RE.finditer(stmt):
                ct = cm.group(0)[2:-2].strip()
                if not ct or ct == "[COMMENT_REDACTED]":
                    continue
                if _PATH_RE.search(ct) or any(pat.search(ct) for _, pat, _ in rules):
                    findings.append({
                        "rule": "ifc_step_comment_pii",
                        "line": lineno,
                        "severity": "warning",
                        "message": "Exposed path or PII inside STEP /* comment */.",
                    })
                    break

        if re.match(r"^FILE_NAME\s*\(", stripped, re.IGNORECASE):
            lits = _STEP_STRING_RE.findall(stripped)
            for idx, lit in enumerate(lits, start=1):
                if idx == 2:  # ISO timestamp
                    continue
                if not _is_already_redacted_literal(lit):
                    findings.append({
                        "rule": "ifc_file_name_metadata",
                        "line": lineno,
                        "severity": "error",
                        "message": "Unredacted FILE_NAME header path/author/organization in IFC STEP header.",
                    })
                    break
            continue

        if re.match(r"^FILE_DESCRIPTION\s*\(", stripped, re.IGNORECASE):
            lits = _STEP_STRING_RE.findall(stripped)
            if any(not _is_already_redacted_literal(lit) for lit in lits):
                findings.append({
                    "rule": "ifc_file_description_metadata",
                    "line": lineno,
                    "severity": "warning",
                    "message": "Unredacted project note in IFC FILE_DESCRIPTION header.",
                })
            continue

        if re.match(r"^#\d+\s*=\s*IFCPERSON\s*\(", stripped, re.IGNORECASE):
            if any(not _is_already_redacted_literal(lit) for lit in _STEP_STRING_RE.findall(stripped)):
                findings.append({
                    "rule": "ifc_person_pii",
                    "line": lineno,
                    "severity": "error",
                    "message": "Unredacted engineer/author identity in IFCPERSON entity.",
                })
            continue

        if re.match(r"^#\d+\s*=\s*IFCORGANIZATION\s*\(", stripped, re.IGNORECASE):
            if any(not _is_already_redacted_literal(lit) for lit in _STEP_STRING_RE.findall(stripped)):
                findings.append({
                    "rule": "ifc_organization_pii",
                    "line": lineno,
                    "severity": "error",
                    "message": "Unredacted firm/client identity in IFCORGANIZATION entity.",
                })
            continue

        if re.match(r"^#\d+\s*=\s*IFCPOSTALADDRESS\s*\(", stripped, re.IGNORECASE):
            if any(not _is_already_redacted_literal(lit) for lit in _STEP_STRING_RE.findall(stripped)):
                findings.append({
                    "rule": "ifc_postal_address_pii",
                    "line": lineno,
                    "severity": "error",
                    "message": "Unredacted street/city address in IFCPOSTALADDRESS entity.",
                })
            continue

        if re.match(r"^#\d+\s*=\s*IFCTELECOMADDRESS\s*\(", stripped, re.IGNORECASE):
            if any(not _is_already_redacted_literal(lit) for lit in _STEP_STRING_RE.findall(stripped)):
                findings.append({
                    "rule": "ifc_telecom_address_pii",
                    "line": lineno,
                    "severity": "error",
                    "message": "Unredacted phone/email/URI in IFCTELECOMADDRESS entity.",
                })
            continue

        if re.match(r"^#\d+\s*=\s*IFCMAPCONVERSION\s*\(", stripped, re.IGNORECASE):
            mm = _MAPCONV_RE.search(stripped)
            if mm:
                vals = [abs(float(mm.group(2))), abs(float(mm.group(3))), abs(float(mm.group(4)))]
                if any(v > 1e-6 for v in vals):
                    findings.append({
                        "rule": "ifc_map_conversion_geodetic",
                        "line": lineno,
                        "severity": "error",
                        "message": "Non-zero geodetic Eastings/Northings exposed in IFCMAPCONVERSION entity.",
                    })
            continue

        if re.match(r"^#\d+\s*=\s*IFCPROJECTEDCRS\s*\(", stripped, re.IGNORECASE):
            if any(not _is_already_redacted_literal(lit) for lit in _STEP_STRING_RE.findall(stripped)):
                findings.append({
                    "rule": "ifc_projected_crs_epsg",
                    "line": lineno,
                    "severity": "error",
                    "message": "Exposed EPSG / Geodetic Datum in IFCPROJECTEDCRS entity.",
                })
            continue

        if re.match(r"^#\d+\s*=\s*IFCSITE\s*\(", stripped, re.IGNORECASE):
            for dm in _DMS_TUPLE_RE.finditer(stripped):
                vals = [int(g) for g in dm.groups() if g is not None]
                if any(v != 0 for v in vals):
                    findings.append({
                        "rule": "ifc_site_gps_coords",
                        "line": lineno,
                        "severity": "error",
                        "message": "Non-zero WGS84 DMS GPS coordinates exposed in IFCSITE entity.",
                    })
                    break
            lits = _STEP_STRING_RE.findall(stripped)
            if len(lits) > 1 and any(not _is_already_redacted_literal(lit) for lit in lits[1:]):
                findings.append({
                    "rule": "ifc_site_identifier",
                    "line": lineno,
                    "severity": "warning",
                    "message": "Unredacted site name or land title in IFCSITE entity.",
                })
            continue

        if re.match(r"^#\d+\s*=\s*IFC(?:PROJECT|BUILDING)\s*\(", stripped, re.IGNORECASE):
            lits = _STEP_STRING_RE.findall(stripped)
            if len(lits) > 1 and any(not _is_already_redacted_literal(lit) for lit in lits[1:]):
                findings.append({
                    "rule": "ifc_project_or_building_name",
                    "line": lineno,
                    "severity": "warning",
                    "message": "Unredacted project or building identifier in IFC entity.",
                })
            continue

        # Check remaining STEP quoted strings for paths/emails/phones/GPS/contract IDs/custom blocklists
        if "'" in stripped:
            for lit in _STEP_STRING_RE.findall(stripped):
                inner = lit[1:-1]
                if not inner:
                    continue
                if _PATH_RE.search(inner):
                    findings.append({
                        "rule": "ifc_string_local_path",
                        "line": lineno,
                        "severity": "error",
                        "message": "Local workstation or UNC path detected inside IFC STEP literal.",
                    })
                    break
                for rname, pat, repl in rules:
                    m = pat.search(inner)
                    if m and m.group(0) != repl:
                        findings.append({
                            "rule": f"ifc_string_{rname}",
                            "line": lineno,
                            "severity": "error" if rname in ("email", "gps_wgs84", "phone_intl") else "warning",
                            "message": f"Sensitive {rname} string detected inside IFC STEP literal.",
                        })
                        break

        if len(findings) >= 200:
            break

    return findings


def scrub_ifc_text(
    raw_text: str,
    *,
    policy: ScrubPolicy | None = None,
    scrub_metadata: bool = True,
    scrub_gps: bool = True,
    scrub_project: bool = True,
) -> dict[str, Any]:
    """Deterministically anonymize an ISO-10303-21 IFC STEP document (multiline-safe) without breaking 3D geometry."""
    pol = policy or ScrubPolicy()
    rules = pol.compile_text_rules()
    counts: dict[str, int] = {
        "file_name_header": 0,
        "file_description_header": 0,
        "ifc_person": 0,
        "ifc_organization": 0,
        "ifc_postal_address": 0,
        "ifc_telecom_address": 0,
        "ifc_site_gps_and_meta": 0,
        "ifc_project_building": 0,
        "ifc_map_conversion_crs": 0,
        "embedded_pii_strings": 0,
    }
    geometry_preserved = 0
    out_chunks: list[str] = []

    def _replace_all_quoted(stmt_s: str, token: str, key: str) -> str:
        def _sub(m: re.Match[str]) -> str:
            if m.group(0) == "''":
                return "''"
            if m.group(0) == f"'{token}'":
                return m.group(0)
            counts[key] += 1
            return f"'{token}'"
        return _STEP_STRING_RE.sub(_sub, stmt_s)

    for _lineno, stmt in _split_step_statements(raw_text):
        stripped = _statement_head(stmt)
        if _GEOM_ENTITY_RE.match(stripped):
            geometry_preserved += 1
        if "'" not in stripped and "/*" not in stripped and _FAST_PURE_GEOM_RE.match(stripped):
            out_chunks.append(stmt)
            continue

        cur_stmt = stmt
        if scrub_metadata and "/*" in cur_stmt:
            def _sub_comment(cm: re.Match[str]) -> str:
                ct = cm.group(0)[2:-2].strip()
                if not ct or ct == "[COMMENT_REDACTED]":
                    return cm.group(0)
                if _PATH_RE.search(ct) or any(pat.search(ct) for _, pat, _ in rules):
                    counts["embedded_pii_strings"] += 1
                    return "/* [COMMENT_REDACTED] */"
                return cm.group(0)

            cur_stmt = _STEP_COMMENT_RE.sub(_sub_comment, cur_stmt)
            stripped = _statement_head(cur_stmt)

        if scrub_metadata and re.match(r"^FILE_NAME\s*\(", stripped, re.IGNORECASE):
            idx_box = [0]

            def _sub_fn(m: re.Match[str]) -> str:
                idx_box[0] += 1
                i = idx_box[0]
                lit = m.group(0)
                if i == 2 or lit == "''":
                    return lit
                if i == 1:
                    if lit != "'sitepulse_redacted.ifc'":
                        counts["file_name_header"] += 1
                    return "'sitepulse_redacted.ifc'"
                if i == 3:
                    if lit != "'[REDACTED_AUTHOR]'":
                        counts["file_name_header"] += 1
                    return "'[REDACTED_AUTHOR]'"
                if i == 4:
                    if lit != "'[ORG_01]'":
                        counts["file_name_header"] += 1
                    return "'[ORG_01]'"
                if lit != "'[REDACTED]'":
                    counts["file_name_header"] += 1
                return "'[REDACTED]'"

            out_chunks.append(_STEP_STRING_RE.sub(_sub_fn, cur_stmt))
            continue

        if scrub_metadata and re.match(r"^FILE_DESCRIPTION\s*\(", stripped, re.IGNORECASE):
            idx_box = [0]

            def _sub_fd(m: re.Match[str]) -> str:
                idx_box[0] += 1
                val = m.group(0)
                if val == "''" or (idx_box[0] == 1 and "ViewDefinition" in val) or val in ("'2;1'", "'2;2'"):
                    return val
                if val != "'[PROJECT_DESC_REDACTED]'":
                    counts["file_description_header"] += 1
                return "'[PROJECT_DESC_REDACTED]'"

            out_chunks.append(_STEP_STRING_RE.sub(_sub_fd, cur_stmt))
            continue

        if scrub_metadata and re.match(r"^#\d+\s*=\s*IFCPERSON\s*\(", stripped, re.IGNORECASE):
            out_chunks.append(_replace_all_quoted(cur_stmt, "[PERSON_01]", "ifc_person"))
            continue

        if scrub_metadata and re.match(r"^#\d+\s*=\s*IFCORGANIZATION\s*\(", stripped, re.IGNORECASE):
            out_chunks.append(_replace_all_quoted(cur_stmt, "[ORG_01]", "ifc_organization"))
            continue

        if scrub_metadata and re.match(r"^#\d+\s*=\s*IFCPOSTALADDRESS\s*\(", stripped, re.IGNORECASE):
            out_chunks.append(_replace_all_quoted(cur_stmt, "[SITE_ADDRESS]", "ifc_postal_address"))
            continue

        if scrub_metadata and re.match(r"^#\d+\s*=\s*IFCTELECOMADDRESS\s*\(", stripped, re.IGNORECASE):
            out_chunks.append(_replace_all_quoted(cur_stmt, "[CONTACT_REDACTED]", "ifc_telecom_address"))
            continue

        if scrub_gps and re.match(r"^#\d+\s*=\s*IFCMAPCONVERSION\s*\(", stripped, re.IGNORECASE):
            def _zero_mc(mm: re.Match[str]) -> str:
                vals = [abs(float(mm.group(2))), abs(float(mm.group(3))), abs(float(mm.group(4)))]
                if any(v > 1e-6 for v in vals):
                    counts["ifc_map_conversion_crs"] += 1
                return f"{mm.group(1)}0.,0.,0."

            out_chunks.append(_MAPCONV_RE.sub(_zero_mc, cur_stmt))
            continue

        if (scrub_gps or scrub_project) and re.match(r"^#\d+\s*=\s*IFCPROJECTEDCRS\s*\(", stripped, re.IGNORECASE):
            idx_crs = [0]

            def _sub_crs(m: re.Match[str]) -> str:
                idx_crs[0] += 1
                if m.group(0) == "''":
                    return "''"
                repl = "'LOCAL_RELATIVE_0_0'" if idx_crs[0] == 1 else "'[CRS_REDACTED]'"
                if m.group(0) != repl:
                    counts["ifc_map_conversion_crs"] += 1
                return repl

            out_chunks.append(_STEP_STRING_RE.sub(_sub_crs, cur_stmt))
            continue

        if re.match(r"^#\d+\s*=\s*IFCSITE\s*\(", stripped, re.IGNORECASE):
            cur = cur_stmt
            if scrub_gps:
                def _zero_dms(dm: re.Match[str]) -> str:
                    vals = [int(g) for g in dm.groups() if g is not None]
                    if any(v != 0 for v in vals):
                        counts["ifc_site_gps_and_meta"] += 1
                    return "(0,0,0,0)"

                cur = _DMS_TUPLE_RE.sub(_zero_dms, cur)

                def _zero_elev(m: re.Match[str]) -> str:
                    if abs(float(m.group(2))) > 1e-9:
                        counts["ifc_site_gps_and_meta"] += 1
                    return m.group(1) + "0."

                cur = _IFCSITE_ELEV_RE.sub(_zero_elev, cur)
            if scrub_project:
                s_idx = [0]

                def _sub_site(m: re.Match[str]) -> str:
                    s_idx[0] += 1
                    if s_idx[0] == 1 or m.group(0) == "''":
                        return m.group(0)  # preserve IFC GlobalId GUID & empty strings
                    if m.group(0) != "'[SITE_01]'":
                        counts["ifc_site_gps_and_meta"] += 1
                    return "'[SITE_01]'"

                cur = _STEP_STRING_RE.sub(_sub_site, cur)
            out_chunks.append(cur)
            continue

        if scrub_project and re.match(r"^#\d+\s*=\s*IFC(?:PROJECT|BUILDING)\s*\(", stripped, re.IGNORECASE):
            tok = "[PROJECT_01]" if re.match(r"^#\d+\s*=\s*IFCPROJECT\b", stripped, re.IGNORECASE) else "[BUILDING_01]"
            s_idx = [0]

            def _sub_pb(m: re.Match[str]) -> str:
                s_idx[0] += 1
                if s_idx[0] == 1 or m.group(0) == "''":
                    return m.group(0)  # preserve IFC GlobalId GUID & empty strings
                if m.group(0) != f"'{tok}'":
                    counts["ifc_project_building"] += 1
                return f"'{tok}'"

            out_chunks.append(_STEP_STRING_RE.sub(_sub_pb, cur_stmt))
            continue

        if "'" in cur_stmt:
            def _sub_inner(m: re.Match[str]) -> str:
                inner = m.group(0)[1:-1]
                if not inner:
                    return "''"
                new_s = inner
                changed = False
                if _PATH_RE.search(new_s):
                    new_s = _PATH_RE.sub("[REDACTED_PATH]", new_s)
                    changed = True
                for _rname, pat, repl in rules:
                    updated, n = pat.subn(repl, new_s)
                    if n > 0:
                        new_s = updated
                        changed = True
                if changed:
                    counts["embedded_pii_strings"] += 1
                return f"'{new_s}'"

            out_chunks.append(_STEP_STRING_RE.sub(_sub_inner, cur_stmt))
            continue

        out_chunks.append(cur_stmt)

    scrubbed = "".join(out_chunks)
    post_findings = audit_ifc_text(scrubbed, policy=pol)
    total_redactions = sum(counts.values())
    return {
        "brand": "SitePulse by INLUX",
        "scrubbed_ifc": scrubbed,
        "total_redactions": total_redactions,
        "redactions_by_entity": counts,
        "geometry_entities_preserved": geometry_preserved,
        "remaining_leaks": len(post_findings),
        "verified_clean": len(post_findings) == 0,
        "input_sha256": hashlib.sha256(raw_text.encode("utf-8", errors="ignore")).hexdigest(),
        "output_sha256": hashlib.sha256(scrubbed.encode("utf-8", errors="ignore")).hexdigest(),
    }


def scrub_ifc_file(
    src_path: str | Path,
    dst_path: str | Path | None = None,
    *,
    policy: ScrubPolicy | None = None,
    scrub_metadata: bool = True,
    scrub_gps: bool = True,
    scrub_project: bool = True,
) -> dict[str, Any]:
    """Read an `.ifc` file, anonymize STEP PII/paths/GPS/CRS, and write to `dst_path` (or in-place)."""
    src = Path(src_path)
    if not src.is_file():
        raise FileNotFoundError(f"IFC file not found: {src}")
    raw = src.read_text(encoding="utf-8", errors="replace")
    res = scrub_ifc_text(
        raw,
        policy=policy,
        scrub_metadata=scrub_metadata,
        scrub_gps=scrub_gps,
        scrub_project=scrub_project,
    )
    dst = Path(dst_path) if dst_path else src
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(res["scrubbed_ifc"], encoding="utf-8")
    out = dict(res)
    out.pop("scrubbed_ifc", None)
    out["src"] = str(src)
    out["dst"] = str(dst)
    return out
