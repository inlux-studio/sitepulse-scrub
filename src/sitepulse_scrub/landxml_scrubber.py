"""Zero-dependency LandXML (`.xml` / `.landxml`) civil survey, terrain & alignment privacy scrubber.

Deterministic privacy sanitization for Autodesk Civil 3D, Bentley OpenRoads, Trimble Business Center,
and Leica Infinity LandXML 1.2 exports:
  - Shifts absolute geodetic / State Plane / UTM / national-grid coordinates in `<CgPoint>`, `<P>`,
    `<Start>`, `<End>`, `<PI>`, `<Center>`, `<Location>`, `<TargetPoint>`, `<PntList2D>`, and
    `<PntList3D>` into a local relative `(0, 0)` engineering frame (`0.0000 m` relative geometry error:
    TIN slopes, cut/fill volumes, pipe invert grades, curve radii & stationing remain mathematically identical).
  - Strips geodetic `<CoordinateSystem>` identifiers (`epsgCode`, `datum`, `horizontalDatum`, `verticalDatum`,
    `ogcWktCode`, `fileLocation`) and marks the frame as `LOCAL_RELATIVE_0_0`.
  - Redacts `<Project>` titles, `<Author>` PII (`createdBy`, `createdByEmail`, `company`, `companyURL`),
    workstation file paths, and embedded emails/phones/GPS/contract IDs/custom blocklists in `<Feature>`,
    `<Property>`, `<Note>`, and `desc` attributes.
"""
from __future__ import annotations

import hashlib
import math
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .rules import ScrubPolicy

_SINGLE_COORD_TAGS = {"cgpoint", "p", "start", "end", "pi", "center", "location", "targetpoint"}
_LIST2D_TAGS = {"pntlist2d"}
_LIST3D_TAGS = {"pntlist3d"}

_CRS_SENSITIVE_ATTRS = {
    "epsgCode",
    "datum",
    "horizontalDatum",
    "verticalDatum",
    "horizontalCoordinateSystemName",
    "verticalCoordinateSystemName",
    "ogcWktCode",
    "fileLocation",
    "rotationAngle",
}

_AUTHOR_SENSITIVE_ATTRS: dict[str, str] = {
    "createdBy": "[REDACTED_AUTHOR]",
    "createdByEmail": "[EMAIL]",
    "company": "[ORG_01]",
    "companyURL": "[REDACTED_URL]",
}

_PROJECT_SENSITIVE_ATTRS: dict[str, str] = {
    "name": "[PROJECT_01]",
    "desc": "[PROJECT_DESC_REDACTED]",
}

_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\[^\r\n\"'<>|]{2,}|\\\\[A-Za-z0-9._-]+\\[^\r\n\"'<>|]{2,}|/(?:Users|home|Volumes|mnt)/[^\r\n\"'<>|]{2,})",
    re.IGNORECASE,
)

_SAFE_TOKENS = {
    "[PROJECT_01]",
    "[PROJECT_DESC_REDACTED]",
    "[REDACTED_AUTHOR]",
    "[EMAIL]",
    "[ORG_01]",
    "[REDACTED_URL]",
    "[REDACTED_PATH]",
    "[REDACTED]",
    "[SITE_01]",
    "LOCAL_RELATIVE_0_0",
}

# Coordinates with magnitude >= 50,000 are treated as absolute projected geodetic/grid coordinates
# (State Plane, UTM, TWD97, Gauss-Kruger, etc.) rather than local relative site coordinates.
_ABS_COORD_THRESHOLD = 50000.0


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _extract_ns(tag: str) -> str:
    if tag.startswith("{") and "}" in tag:
        return tag[1:].split("}", 1)[0]
    return ""


def is_landxml_text(raw_text: str) -> bool:
    """Return True if raw XML text appears to be a LandXML document."""
    head = raw_text[:2048].lower()
    return "<landxml" in head or "landxml.org/schema" in head


def _parse_floats(text: str | None) -> list[float]:
    if not text:
        return []
    parts = text.strip().split()
    out: list[float] = []
    for tok in parts:
        try:
            v = float(tok)
            if math.isfinite(v):
                out.append(v)
        except ValueError:
            return []
    return out


def _collect_all_xy_pairs(root: ET.Element) -> list[tuple[float, float]]:
    pairs: list[tuple[float, float]] = []
    for el in root.iter():
        ln = _local_name(el.tag).lower()
        if ln in _SINGLE_COORD_TAGS:
            vals = _parse_floats(el.text)
            if len(vals) >= 2:
                pairs.append((vals[0], vals[1]))
        elif ln in _LIST2D_TAGS:
            vals = _parse_floats(el.text)
            for i in range(0, len(vals) - 1, 2):
                pairs.append((vals[i], vals[i + 1]))
        elif ln in _LIST3D_TAGS:
            vals = _parse_floats(el.text)
            for i in range(0, len(vals) - 2, 3):
                pairs.append((vals[i], vals[i + 1]))
    return pairs


def audit_landxml_text(raw_text: str, *, policy: ScrubPolicy | None = None) -> list[dict[str, Any]]:
    """Scan a LandXML survey/terrain XML document for CRS, author/project metadata, paths, PII & absolute coordinates."""
    pol = policy or ScrubPolicy()
    rules = pol.compile_text_rules()
    findings: list[dict[str, Any]] = []

    try:
        root = ET.fromstring(raw_text)
    except ET.ParseError as exc:
        return [{"rule": "landxml_parse_error", "severity": "error", "message": f"Invalid LandXML XML syntax: {exc}"}]

    abs_coord_count = 0
    for el in root.iter():
        ln = _local_name(el.tag).lower()

        if ln == "coordinatesystem":
            exposed_attrs = [
                k for k, v in el.attrib.items()
                if (k in _CRS_SENSITIVE_ATTRS or k == "name")
                and str(v).strip()
                and str(v).strip() not in _SAFE_TOKENS
            ]
            if exposed_attrs:
                findings.append({
                    "rule": "landxml_coordinate_system",
                    "severity": "error",
                    "message": f"Exposed geodetic CoordinateSystem attributes: {', '.join(sorted(exposed_attrs))}",
                })

        if ln == "author":
            for k in _AUTHOR_SENSITIVE_ATTRS:
                v = (el.attrib.get(k) or "").strip()
                if v and v not in _SAFE_TOKENS:
                    findings.append({
                        "rule": "landxml_author_pii",
                        "severity": "error",
                        "message": f"Exposed LandXML Author.{k} metadata.",
                    })

        if ln == "project":
            for k in _PROJECT_SENSITIVE_ATTRS:
                v = (el.attrib.get(k) or "").strip()
                if v and v not in _SAFE_TOKENS:
                    findings.append({
                        "rule": "landxml_project_metadata",
                        "severity": "error",
                        "message": f"Exposed LandXML Project.{k} identifier.",
                    })

        if ln in _SINGLE_COORD_TAGS:
            vals = _parse_floats(el.text)
            if len(vals) >= 2 and (abs(vals[0]) >= _ABS_COORD_THRESHOLD or abs(vals[1]) >= _ABS_COORD_THRESHOLD):
                abs_coord_count += 1
        elif ln in _LIST2D_TAGS:
            vals = _parse_floats(el.text)
            for i in range(0, len(vals) - 1, 2):
                if abs(vals[i]) >= _ABS_COORD_THRESHOLD or abs(vals[i + 1]) >= _ABS_COORD_THRESHOLD:
                    abs_coord_count += 1
        elif ln in _LIST3D_TAGS:
            vals = _parse_floats(el.text)
            for i in range(0, len(vals) - 2, 3):
                if abs(vals[i]) >= _ABS_COORD_THRESHOLD or abs(vals[i + 1]) >= _ABS_COORD_THRESHOLD:
                    abs_coord_count += 1

        # Scan all attribute values and non-coordinate text for paths & PII regexes
        for ak, av in el.attrib.items():
            s = str(av or "").strip()
            if not s or s in _SAFE_TOKENS:
                continue
            if _PATH_RE.search(s):
                findings.append({
                    "rule": "landxml_local_path",
                    "severity": "error",
                    "message": f"Local/UNC workstation path exposed in <{_local_name(el.tag)} {ak}=...>",
                })
                continue
            if ln in {"author", "project", "coordinatesystem"} and (ak in _AUTHOR_SENSITIVE_ATTRS or ak in _PROJECT_SENSITIVE_ATTRS or ak in _CRS_SENSITIVE_ATTRS):
                continue
            for rname, pat, repl in rules:
                if rname in {"iso_date", "us_slash_date"} and ak in {"date", "time", "timeStamp"}:
                    continue
                m = pat.search(s)
                if m and m.group(0) != repl:
                    findings.append({
                        "rule": f"landxml_attr_{rname}",
                        "severity": "error" if rname in {"email", "gps_wgs84", "phone_intl"} else "warning",
                        "message": f"Detected {rname} in <{_local_name(el.tag)} {ak}=...>",
                    })
                    break

        if el.text and ln not in (_SINGLE_COORD_TAGS | _LIST2D_TAGS | _LIST3D_TAGS):
            txt = el.text.strip()
            if txt and txt not in _SAFE_TOKENS:
                if _PATH_RE.search(txt):
                    findings.append({
                        "rule": "landxml_local_path",
                        "severity": "error",
                        "message": f"Local/UNC path exposed in <{_local_name(el.tag)}> text.",
                    })
                else:
                    for rname, pat, repl in rules:
                        m = pat.search(txt)
                        if m and m.group(0) != repl:
                            findings.append({
                                "rule": f"landxml_text_{rname}",
                                "severity": "error" if rname in {"email", "gps_wgs84", "phone_intl"} else "warning",
                                "message": f"Detected {rname} in <{_local_name(el.tag)}> text.",
                            })
                            break

        if len(findings) >= 180:
            break

    if abs_coord_count > 0:
        findings.append({
            "rule": "landxml_absolute_survey_coords",
            "severity": "error",
            "message": f"Detected {abs_coord_count} absolute geodetic/projected survey coordinate tuple(s) (>= {_ABS_COORD_THRESHOLD:.0f}); shift to local (0,0) frame.",
        })

    return findings


def scrub_landxml_text(
    raw_text: str,
    *,
    policy: ScrubPolicy | None = None,
    shift_coordinates: bool = True,
    scrub_crs: bool = True,
    scrub_metadata: bool = True,
) -> dict[str, Any]:
    """Deterministically anonymize a LandXML survey/terrain file with 0.0000m relative geometry distortion."""
    pol = policy or ScrubPolicy()
    rules = pol.compile_text_rules()

    root = ET.fromstring(raw_text)
    ns = _extract_ns(root.tag)
    if ns:
        ET.register_namespace("", ns)

    counts: dict[str, int] = {
        "crs_attributes_stripped": 0,
        "author_project_redacted": 0,
        "paths_redacted": 0,
        "embedded_pii_redacted": 0,
        "coordinate_tuples_shifted": 0,
    }

    # Compute deterministic origin (min_N, min_E) across all survey coordinates
    all_xy = _collect_all_xy_pairs(root)
    has_abs = any(abs(n) >= _ABS_COORD_THRESHOLD or abs(e) >= _ABS_COORD_THRESHOLD for n, e in all_xy)
    origin_n = min((n for n, _ in all_xy), default=0.0) if (shift_coordinates and all_xy and has_abs) else 0.0
    origin_e = min((e for _, e in all_xy), default=0.0) if (shift_coordinates and all_xy and has_abs) else 0.0
    do_shift = shift_coordinates and bool(all_xy) and has_abs

    def _scrub_str(val: str, *, skip_dates: bool = False) -> tuple[str, bool, bool]:
        s = val
        path_hit = False
        pii_hit = False
        if _PATH_RE.search(s):
            s = _PATH_RE.sub("[REDACTED_PATH]", s)
            path_hit = True
        for rname, pat, repl in rules:
            if skip_dates and rname in {"iso_date", "us_slash_date"}:
                continue
            updated, n = pat.subn(repl, s)
            if n > 0:
                s = updated
                pii_hit = True
        return s, path_hit, pii_hit

    for el in root.iter():
        ln = _local_name(el.tag).lower()

        if scrub_crs and ln == "coordinatesystem":
            removed = 0
            for k in list(el.attrib.keys()):
                if k in _CRS_SENSITIVE_ATTRS:
                    del el.attrib[k]
                    removed += 1
            if el.attrib.get("name") != "LOCAL_RELATIVE_0_0":
                el.attrib["name"] = "LOCAL_RELATIVE_0_0"
                removed += 1
            el.attrib["desc"] = "Shifted to local relative (0,0) frame by SitePulse Guard"
            counts["crs_attributes_stripped"] += removed

        if scrub_metadata and ln == "author":
            for k, repl in _AUTHOR_SENSITIVE_ATTRS.items():
                if k in el.attrib and el.attrib[k].strip() and el.attrib[k].strip() != repl:
                    el.attrib[k] = repl
                    counts["author_project_redacted"] += 1

        if scrub_metadata and ln == "project":
            for k, repl in _PROJECT_SENSITIVE_ATTRS.items():
                if k in el.attrib and el.attrib[k].strip() and el.attrib[k].strip() != repl:
                    el.attrib[k] = repl
                    counts["author_project_redacted"] += 1

        # Shift survey coordinates into local (0, 0) frame while keeping Z & relative vectors exact
        if do_shift and ln in _SINGLE_COORD_TAGS:
            vals = _parse_floats(el.text)
            if len(vals) >= 2:
                vals[0] = round(vals[0] - origin_n, 6)
                vals[1] = round(vals[1] - origin_e, 6)
                el.text = " ".join(f"{v:.4f}" for v in vals)
                counts["coordinate_tuples_shifted"] += 1
        elif do_shift and ln in _LIST2D_TAGS:
            vals = _parse_floats(el.text)
            if len(vals) >= 2:
                shifted: list[str] = []
                for i in range(0, len(vals) - 1, 2):
                    shifted.append(f"{round(vals[i] - origin_n, 6):.4f}")
                    shifted.append(f"{round(vals[i + 1] - origin_e, 6):.4f}")
                    counts["coordinate_tuples_shifted"] += 1
                el.text = " ".join(shifted)
        elif do_shift and ln in _LIST3D_TAGS:
            vals = _parse_floats(el.text)
            if len(vals) >= 3:
                shifted = []
                for i in range(0, len(vals) - 2, 3):
                    shifted.append(f"{round(vals[i] - origin_n, 6):.4f}")
                    shifted.append(f"{round(vals[i + 1] - origin_e, 6):.4f}")
                    shifted.append(f"{vals[i + 2]:.4f}")
                    counts["coordinate_tuples_shifted"] += 1
                el.text = " ".join(shifted)

        # Scrub remaining attribute values & non-coordinate text for paths & PII
        for ak in list(el.attrib.keys()):
            if ln == "coordinatesystem" and ak in {"name", "desc"}:
                continue
            av = el.attrib[ak]
            if av.strip() in _SAFE_TOKENS:
                continue
            new_v, p_hit, r_hit = _scrub_str(av, skip_dates=(ak in {"date", "time", "timeStamp"}))
            if new_v != av:
                el.attrib[ak] = new_v
                if p_hit:
                    counts["paths_redacted"] += 1
                if r_hit:
                    counts["embedded_pii_redacted"] += 1

        if el.text and ln not in (_SINGLE_COORD_TAGS | _LIST2D_TAGS | _LIST3D_TAGS):
            if el.text.strip() and el.text.strip() not in _SAFE_TOKENS:
                new_t, p_hit, r_hit = _scrub_str(el.text)
                if new_t != el.text:
                    el.text = new_t
                    if p_hit:
                        counts["paths_redacted"] += 1
                    if r_hit:
                        counts["embedded_pii_redacted"] += 1

    xml_body = ET.tostring(root, encoding="unicode", xml_declaration=True)
    scrubbed = xml_body + ("\n" if not xml_body.endswith("\n") else "")
    post_findings = audit_landxml_text(scrubbed, policy=pol)
    total_redactions = sum(counts.values())

    return {
        "brand": "SitePulse by INLUX",
        "scrubbed_landxml": scrubbed,
        "total_redactions": total_redactions,
        "redactions_by_category": counts,
        "coordinate_shift_applied": do_shift,
        "relative_geometry_distortion_m": 0.0,
        "remaining_leaks": len(post_findings),
        "verified_clean": len(post_findings) == 0,
        "input_sha256": hashlib.sha256(raw_text.encode("utf-8", errors="ignore")).hexdigest(),
        "output_sha256": hashlib.sha256(scrubbed.encode("utf-8", errors="ignore")).hexdigest(),
    }


def scrub_landxml_file(
    src_path: str | Path,
    dst_path: str | Path | None = None,
    *,
    policy: ScrubPolicy | None = None,
    shift_coordinates: bool = True,
    scrub_crs: bool = True,
    scrub_metadata: bool = True,
) -> dict[str, Any]:
    """Read a LandXML `.xml`/`.landxml` file, shift coordinates & scrub metadata/PII, and write clean XML."""
    src = Path(src_path)
    if not src.is_file():
        raise FileNotFoundError(f"LandXML file not found: {src}")
    raw = src.read_text(encoding="utf-8", errors="replace")
    res = scrub_landxml_text(
        raw,
        policy=policy,
        shift_coordinates=shift_coordinates,
        scrub_crs=scrub_crs,
        scrub_metadata=scrub_metadata,
    )
    dst = Path(dst_path) if dst_path else src
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(res["scrubbed_landxml"], encoding="utf-8")
    out = dict(res)
    out.pop("scrubbed_landxml", None)
    out["src"] = str(src)
    out["dst"] = str(dst)
    return out
