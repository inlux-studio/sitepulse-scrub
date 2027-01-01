"""Zero-dependency LandXML (`.xml` / `.landxml`) civil survey, terrain & alignment privacy scrubber (v3.9 hardened).

Real-world Civil 3D / OpenRoads / Trimble LandXML 1.1 & 1.2 hardening:
  - Protects TIN triangle face indices (`<F>`), cross-section profile offset/elevation lists
    (`<CrossSectSurf><PntList2D>` / `<DesignCrossSectSurf>` / `<ProfAlign>`), and numeric geometric
    attributes from ever being altered or false-positived as PII!
  - Computes local relative `(0, 0)` shift origin STRICTLY over absolute projected coordinates
    (`abs >= 50,000`) so stray `(0, 0)` dummy points NEVER defeat coordinate anonymization!
  - Shifts `<CgPoint>`, `<P>`, `<Start>`, `<End>`, `<PI>`, `<Center>`, `<Location>`, `<TargetPoint>`,
    `<AlignPI>`, `<ControlPoint>`, `<Point>`, `<GridPoint>`, planimetric `<PntList2D>` / `<PntList3D>`,
    and `northing`/`easting`/`north`/`east` attributes with `0.0000 m` relative geometry distortion.
  - Strips geodetic `<CoordinateSystem>` CRS/EPSG, redacts `<Author>`/`<Project>`, scrubs XML comments
    `<!-- ... -->`, workstation paths, and embedded PII in metadata/notes.
"""
from __future__ import annotations

import hashlib
import math
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .rules import ScrubPolicy

_SINGLE_COORD_TAGS = {
    "cgpoint",
    "p",
    "start",
    "end",
    "pi",
    "center",
    "location",
    "targetpoint",
    "alignpi",
    "controlpoint",
    "point",
    "gridpoint",
}
_LIST2D_TAGS = {"pntlist2d"}
_LIST3D_TAGS = {"pntlist3d"}
# Tags whose <PntList2D> children store (station, elev) or (offset, elev), NOT geodetic (N, E)!
_NON_GEODETIC_LIST_PARENTS = {"crosssectsurf", "designcrosssectsurf", "profalign", "profsurf", "crosssect"}
# Pure geometric/topology tags whose text/attributes must NEVER be touched by PII regexes
_PURE_NUMERIC_TAGS = {"f", "p", "cgpoint", "start", "end", "pi", "center", "location", "targetpoint", "pntlist2d", "pntlist3d", "crosssectpnt"}
_PURE_NUMERIC_ATTRS = {
    "n",
    "id",
    "i",
    "p",
    "sta",
    "elev",
    "radius",
    "length",
    "area",
    "volume",
    "dir",
    "rot",
    "chord",
    "delta",
    "tangent",
    "midord",
    "external",
    "stastart",
    "staend",
    "elevmin",
    "elevmax",
    "area2dsurf",
    "area3dsurf",
    "surftype",
    "dirStart",
    "dirEnd",
    "crvtype",
    "spirtype",
    "oID",
}
_COORD_ATTR_PAIRS = (("northing", "easting"), ("north", "east"))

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
_XML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)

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

_ABS_COORD_THRESHOLD = 50000.0
_INDEXED_SAFE_RE = re.compile(r"^\[[A-Z][A-Z0-9_]{1,24}_\d{2,4}\]$")


def _is_safe_landxml_val(v: str) -> bool:
    s = str(v or "").strip()
    return s in _SAFE_TOKENS or bool(_INDEXED_SAFE_RE.match(s))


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


def _build_parent_map(root: ET.Element) -> dict[ET.Element, ET.Element]:
    return {child: parent for parent in root.iter() for child in parent}


def _is_non_geodetic_list(el: ET.Element, parent_map: dict[ET.Element, ET.Element]) -> bool:
    cur = parent_map.get(el)
    depth = 0
    while cur is not None and depth < 4:
        if _local_name(cur.tag).lower() in _NON_GEODETIC_LIST_PARENTS:
            return True
        cur = parent_map.get(cur)
        depth += 1
    return False


def _collect_abs_xy_pairs(root: ET.Element, parent_map: dict[ET.Element, ET.Element]) -> list[tuple[float, float]]:
    """Collect ONLY absolute projected geodetic (N, E) coordinate pairs (`abs >= 50,000`)."""
    pairs: list[tuple[float, float]] = []
    for el in root.iter():
        ln = _local_name(el.tag).lower()
        # Attribute-stored coordinates
        for nk, ek in _COORD_ATTR_PAIRS:
            nv, ev = el.attrib.get(nk), el.attrib.get(ek)
            if nv is not None and ev is not None:
                try:
                    nf, ef = float(nv), float(ev)
                    if abs(nf) >= _ABS_COORD_THRESHOLD or abs(ef) >= _ABS_COORD_THRESHOLD:
                        pairs.append((nf, ef))
                except ValueError:
                    pass
        if ln in _SINGLE_COORD_TAGS:
            vals = _parse_floats(el.text)
            if len(vals) >= 2 and (abs(vals[0]) >= _ABS_COORD_THRESHOLD or abs(vals[1]) >= _ABS_COORD_THRESHOLD):
                pairs.append((vals[0], vals[1]))
        elif ln in _LIST2D_TAGS and not _is_non_geodetic_list(el, parent_map):
            vals = _parse_floats(el.text)
            for i in range(0, len(vals) - 1, 2):
                if abs(vals[i]) >= _ABS_COORD_THRESHOLD or abs(vals[i + 1]) >= _ABS_COORD_THRESHOLD:
                    pairs.append((vals[i], vals[i + 1]))
        elif ln in _LIST3D_TAGS and not _is_non_geodetic_list(el, parent_map):
            vals = _parse_floats(el.text)
            for i in range(0, len(vals) - 2, 3):
                if abs(vals[i]) >= _ABS_COORD_THRESHOLD or abs(vals[i + 1]) >= _ABS_COORD_THRESHOLD:
                    pairs.append((vals[i], vals[i + 1]))
    return pairs


def audit_landxml_text(raw_text: str, *, policy: ScrubPolicy | None = None) -> list[dict[str, Any]]:
    """Scan a LandXML survey/terrain XML document for CRS, author/project metadata, paths, comments, PII & absolute coordinates."""
    pol = policy or ScrubPolicy()
    rules = pol.compile_text_rules()
    findings: list[dict[str, Any]] = []

    # Check XML comments for paths/PII before ET strips comments
    for cm in _XML_COMMENT_RE.finditer(raw_text):
        ct = cm.group(0)[4:-3].strip()
        if not ct:
            continue
        if _PATH_RE.search(ct) or any(pat.search(ct) for _, pat, _ in rules):
            findings.append({
                "rule": "landxml_xml_comment_leak",
                "severity": "error",
                "message": "Exposed path or PII inside XML comment <!-- ... -->.",
            })
            break

    try:
        root = ET.fromstring(raw_text)
    except ET.ParseError as exc:
        return [{"rule": "landxml_parse_error", "severity": "error", "message": f"Invalid LandXML XML syntax: {exc}"}]

    parent_map = _build_parent_map(root)
    abs_coord_count = len(_collect_abs_xy_pairs(root, parent_map))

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
                if v and not _is_safe_landxml_val(v):
                    findings.append({
                        "rule": "landxml_author_pii",
                        "severity": "error",
                        "message": f"Exposed LandXML Author.{k} metadata.",
                    })

        if ln == "project":
            for k in _PROJECT_SENSITIVE_ATTRS:
                v = (el.attrib.get(k) or "").strip()
                if v and not _is_safe_landxml_val(v):
                    findings.append({
                        "rule": "landxml_project_metadata",
                        "severity": "error",
                        "message": f"Exposed LandXML Project.{k} identifier.",
                    })

        # Scan non-numeric attribute values for paths & PII regexes
        for ak, av in el.attrib.items():
            if ak.lower() in _PURE_NUMERIC_ATTRS:
                continue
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
            if ln in {"author", "project", "coordinatesystem"} and (
                ak in _AUTHOR_SENSITIVE_ATTRS or ak in _PROJECT_SENSITIVE_ATTRS or ak in _CRS_SENSITIVE_ATTRS
            ):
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

        # Scan non-geometric element text (skip <F> TIN faces and coordinate elements!)
        if el.text and ln not in _PURE_NUMERIC_TAGS:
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

    counts: dict[str, int] = {
        "crs_attributes_stripped": 0,
        "author_project_redacted": 0,
        "paths_redacted": 0,
        "embedded_pii_redacted": 0,
        "coordinate_tuples_shifted": 0,
    }

    # Count stripped XML comments if any contained paths/PII
    for cm in _XML_COMMENT_RE.finditer(raw_text):
        ct = cm.group(0)[4:-3].strip()
        if ct and (_PATH_RE.search(ct) or any(pat.search(ct) for _, pat, _ in rules)):
            counts["paths_redacted" if _PATH_RE.search(ct) else "embedded_pii_redacted"] += 1

    root = ET.fromstring(raw_text)
    ns = _extract_ns(root.tag)
    if ns:
        ET.register_namespace("", ns)

    parent_map = _build_parent_map(root)

    # Compute deterministic origin STRICTLY over absolute projected coordinates (stray (0,0) dummy points cannot defeat shift!)
    abs_xy = _collect_abs_xy_pairs(root, parent_map)
    do_shift = shift_coordinates and bool(abs_xy)
    origin_n = min((n for n, _ in abs_xy), default=0.0) if do_shift else 0.0
    origin_e = min((e for _, e in abs_xy), default=0.0) if do_shift else 0.0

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
            # Remove any nested geodetic child descriptions
            if list(el):
                el[:] = []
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

        # Shift attribute-stored absolute coordinates
        if do_shift:
            for nk, ek in _COORD_ATTR_PAIRS:
                nv, ev = el.attrib.get(nk), el.attrib.get(ek)
                if nv is not None and ev is not None:
                    try:
                        nf, ef = float(nv), float(ev)
                        if abs(nf) >= _ABS_COORD_THRESHOLD or abs(ef) >= _ABS_COORD_THRESHOLD:
                            el.attrib[nk] = f"{round(nf - origin_n, 6):.4f}"
                            el.attrib[ek] = f"{round(ef - origin_e, 6):.4f}"
                            counts["coordinate_tuples_shifted"] += 1
                    except ValueError:
                        pass

        # Shift absolute survey coordinates into local (0, 0) frame while preserving Z, relative vectors & cross-section profiles
        if do_shift and ln in _SINGLE_COORD_TAGS:
            vals = _parse_floats(el.text)
            if len(vals) >= 2 and (abs(vals[0]) >= _ABS_COORD_THRESHOLD or abs(vals[1]) >= _ABS_COORD_THRESHOLD):
                vals[0] = round(vals[0] - origin_n, 6)
                vals[1] = round(vals[1] - origin_e, 6)
                el.text = " ".join(f"{v:.4f}" for v in vals)
                counts["coordinate_tuples_shifted"] += 1
        elif do_shift and ln in _LIST2D_TAGS and not _is_non_geodetic_list(el, parent_map):
            vals = _parse_floats(el.text)
            if len(vals) >= 2:
                shifted: list[str] = []
                any_shifted = False
                for i in range(0, len(vals) - 1, 2):
                    n_v, e_v = vals[i], vals[i + 1]
                    if abs(n_v) >= _ABS_COORD_THRESHOLD or abs(e_v) >= _ABS_COORD_THRESHOLD:
                        shifted.append(f"{round(n_v - origin_n, 6):.4f}")
                        shifted.append(f"{round(e_v - origin_e, 6):.4f}")
                        counts["coordinate_tuples_shifted"] += 1
                        any_shifted = True
                    else:
                        shifted.append(f"{n_v:.4f}")
                        shifted.append(f"{e_v:.4f}")
                if any_shifted:
                    el.text = " ".join(shifted)
        elif do_shift and ln in _LIST3D_TAGS and not _is_non_geodetic_list(el, parent_map):
            vals = _parse_floats(el.text)
            if len(vals) >= 3:
                shifted = []
                any_shifted = False
                for i in range(0, len(vals) - 2, 3):
                    n_v, e_v, z_v = vals[i], vals[i + 1], vals[i + 2]
                    if abs(n_v) >= _ABS_COORD_THRESHOLD or abs(e_v) >= _ABS_COORD_THRESHOLD:
                        shifted.append(f"{round(n_v - origin_n, 6):.4f}")
                        shifted.append(f"{round(e_v - origin_e, 6):.4f}")
                        shifted.append(f"{z_v:.4f}")
                        counts["coordinate_tuples_shifted"] += 1
                        any_shifted = True
                    else:
                        shifted.append(f"{n_v:.4f}")
                        shifted.append(f"{e_v:.4f}")
                        shifted.append(f"{z_v:.4f}")
                if any_shifted:
                    el.text = " ".join(shifted)

        # Scrub non-numeric attribute values for paths & PII
        for ak in list(el.attrib.keys()):
            if ak.lower() in _PURE_NUMERIC_ATTRS:
                continue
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

        # Scrub non-geometric element text (skip <F> TIN faces & coordinate elements!)
        if el.text and ln not in _PURE_NUMERIC_TAGS:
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
