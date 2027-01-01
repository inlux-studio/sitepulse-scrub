"""Zero-dependency ISO-10303-21 IFC / Revit BIM STEP metadata & GPS scrubber.

Anonymizes sensitive identity, workstation path, address, and geographic coordinate
entities inside `.ifc` (IFC2X3 / IFC4 / IFC4X3) STEP files while keeping all STEP
entity IDs (`#123=`), GlobalId GUIDs, 3D geometry (`IFCCARTESIANPOINT`, solids,
structural members), and engineering material/rebar properties 100% intact.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .rules import ScrubPolicy

_STEP_STRING_RE = re.compile(r"'(?:''|[^'])*'")
_DMS_TUPLE_RE = re.compile(r"\(\s*(-?\d+)\s*,\s*(-?\d+)\s*,\s*(-?\d+)(?:\s*,\s*(-?\d+))?\s*\)")
_IFCSITE_ELEV_AFTER_ZERO_RE = re.compile(r"(\(0,0,0,0\)\s*,\s*\(0,0,0,0\)\s*,\s*)(-?\d+(?:\.\d+)?)")
_GEOM_ENTITY_RE = re.compile(
    r"^#\d+\s*=\s*IFC(?:CARTESIANPOINT|DIRECTION|EXTRUDEDAREASOLID|POLYLOOP|"
    r"COLUMN|BEAM|SLAB|FOOTING|WALL|PILE|MEMBER|PLATE|REINFORCINGBAR)\b",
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
    "'2;1'",
    "'2;2'",
}


def _is_already_redacted_literal(lit: str) -> bool:
    if lit in _SAFE_REDACTED_TOKENS:
        return True
    if "ViewDefinition" in lit:
        return True
    return False


def audit_ifc_text(raw_text: str, *, policy: ScrubPolicy | None = None) -> list[dict[str, Any]]:
    """Scan ISO-10303-21 IFC STEP text for unredacted paths, PII entities, and non-zero IFCSITE GPS."""
    pol = policy or ScrubPolicy()
    rules = pol.compile_text_rules()
    findings: list[dict[str, Any]] = []

    for lineno, line in enumerate(raw_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue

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

        # Check remaining STEP quoted strings for emails/phones/GPS/contract IDs/custom blocklists
        if "'" in stripped:
            for lit in _STEP_STRING_RE.findall(stripped):
                inner = lit[1:-1]
                if not inner:
                    continue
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
    """Deterministically anonymize an ISO-10303-21 IFC STEP document without breaking 3D geometry."""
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
        "embedded_pii_strings": 0,
    }
    geometry_preserved = 0
    out_lines: list[str] = []

    def _replace_all_quoted(line_s: str, token: str, key: str) -> str:
        def _sub(m: re.Match[str]) -> str:
            if m.group(0) == "''":
                return "''"
            counts[key] += 1
            return f"'{token}'"
        return _STEP_STRING_RE.sub(_sub, line_s)

    for line in raw_text.splitlines():
        stripped = line.strip()
        if _GEOM_ENTITY_RE.match(stripped):
            geometry_preserved += 1

        if scrub_metadata and re.match(r"^\s*FILE_NAME\s*\(", line, re.IGNORECASE):
            idx_box = [0]

            def _sub_fn(m: re.Match[str]) -> str:
                idx_box[0] += 1
                i = idx_box[0]
                if i == 1:
                    counts["file_name_header"] += 1
                    return "'sitepulse_redacted.ifc'"
                if i == 2:
                    return m.group(0)
                counts["file_name_header"] += 1
                if i == 3:
                    return "'[REDACTED_AUTHOR]'"
                if i == 4:
                    return "'[ORG_01]'"
                return "'[REDACTED]'"

            out_lines.append(_STEP_STRING_RE.sub(_sub_fn, line))
            continue

        if scrub_metadata and re.match(r"^\s*FILE_DESCRIPTION\s*\(", line, re.IGNORECASE):
            idx_box = [0]

            def _sub_fd(m: re.Match[str]) -> str:
                idx_box[0] += 1
                val = m.group(0)
                if (idx_box[0] == 1 and "ViewDefinition" in val) or val in ("'2;1'", "'2;2'"):
                    return val
                counts["file_description_header"] += 1
                return "'[PROJECT_DESC_REDACTED]'"

            out_lines.append(_STEP_STRING_RE.sub(_sub_fd, line))
            continue

        if scrub_metadata and re.match(r"^#\d+\s*=\s*IFCPERSON\s*\(", stripped, re.IGNORECASE):
            out_lines.append(_replace_all_quoted(line, "[PERSON_01]", "ifc_person"))
            continue

        if scrub_metadata and re.match(r"^#\d+\s*=\s*IFCORGANIZATION\s*\(", stripped, re.IGNORECASE):
            out_lines.append(_replace_all_quoted(line, "[ORG_01]", "ifc_organization"))
            continue

        if scrub_metadata and re.match(r"^#\d+\s*=\s*IFCPOSTALADDRESS\s*\(", stripped, re.IGNORECASE):
            out_lines.append(_replace_all_quoted(line, "[SITE_ADDRESS]", "ifc_postal_address"))
            continue

        if scrub_metadata and re.match(r"^#\d+\s*=\s*IFCTELECOMADDRESS\s*\(", stripped, re.IGNORECASE):
            out_lines.append(_replace_all_quoted(line, "[CONTACT_REDACTED]", "ifc_telecom_address"))
            continue

        if re.match(r"^#\d+\s*=\s*IFCSITE\s*\(", stripped, re.IGNORECASE):
            cur = line
            if scrub_gps:
                def _zero_dms(_m: re.Match[str]) -> str:
                    counts["ifc_site_gps_and_meta"] += 1
                    return "(0,0,0,0)"

                cur = _DMS_TUPLE_RE.sub(_zero_dms, cur)

                def _zero_elev(m: re.Match[str]) -> str:
                    counts["ifc_site_gps_and_meta"] += 1
                    return m.group(1) + "0."

                cur = _IFCSITE_ELEV_AFTER_ZERO_RE.sub(_zero_elev, cur)
            if scrub_project:
                s_idx = [0]

                def _sub_site(m: re.Match[str]) -> str:
                    s_idx[0] += 1
                    if s_idx[0] == 1:
                        return m.group(0)  # preserve IFC GlobalId GUID
                    counts["ifc_site_gps_and_meta"] += 1
                    return "'[SITE_01]'"

                cur = _STEP_STRING_RE.sub(_sub_site, cur)
            out_lines.append(cur)
            continue

        if scrub_project and re.match(r"^#\d+\s*=\s*IFC(?:PROJECT|BUILDING)\s*\(", stripped, re.IGNORECASE):
            tok = "[PROJECT_01]" if re.match(r"^#\d+\s*=\s*IFCPROJECT\b", stripped, re.IGNORECASE) else "[BUILDING_01]"
            s_idx = [0]

            def _sub_pb(m: re.Match[str]) -> str:
                s_idx[0] += 1
                if s_idx[0] == 1:
                    return m.group(0)  # preserve IFC GlobalId GUID
                counts["ifc_project_building"] += 1
                return f"'{tok}'"

            out_lines.append(_STEP_STRING_RE.sub(_sub_pb, line))
            continue

        if "'" in line:
            def _sub_inner(m: re.Match[str]) -> str:
                inner = m.group(0)[1:-1]
                new_s = inner
                changed = False
                for _rname, pat, repl in rules:
                    updated, n = pat.subn(repl, new_s)
                    if n > 0:
                        new_s = updated
                        changed = True
                if changed:
                    counts["embedded_pii_strings"] += 1
                return f"'{new_s}'"

            out_lines.append(_STEP_STRING_RE.sub(_sub_inner, line))
            continue

        out_lines.append(line)

    scrubbed = "\n".join(out_lines) + ("\n" if raw_text.endswith("\n") else "")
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
    """Read an `.ifc` file, anonymize STEP PII/paths/GPS, and write to `dst_path` (or in-place)."""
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
