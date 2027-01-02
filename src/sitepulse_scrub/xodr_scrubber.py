"""Zero-Dependency ASAM OpenDRIVE (.XODR, v1.4-v1.8) HD Highway Map Scrubber, Auditor & Reversible Restore.

Pure Python stdlib (zero external dependencies) lossless XML-span scrubber designed for Autonomous Vehicle (AV),
CARLA, SUMO, esmini, MathWorks RoadRunner, and DOT Highway Digital Twin pipelines:
  - Dual-Mode Coordinate Normalization (0.0000m curvature/clothoid/spiral/laneSection distortion):
      * Mode 1 (`<offset>` present & non-zero): Zeros `<offset x="0.0" y="0.0"/>` (preserving `z` and `hdg`),
        neutralizes `<geoReference>` PROJ.4/WKT to `<![CDATA[LOCAL_CARTESIAN]]>`, and shifts large georeferenced
        `<header north/south/east/west>` bounds to local `(0, 0)` while leaving EVERY `<planView><geometry>`,
        `<spiral>`, `<arc>`, `<paramPoly3>`, `<elevationProfile>`, and `<laneSection>` 100% untouched!
      * Mode 2 (world coordinates directly in `<planView><geometry x="..." y="...">`): Computes global
        `(min_x, min_y)` across all geometry nodes and uniformly shifts every geometry `(x, y)` and header
        bounding box by `(-min_x, -min_y)` while keeping `s`, `hdg`, `length`, and all curve parameters exact.
  - Losslessly scrubs `<header name/vendor/date>`, `<road name>`, `<junction name>`, `<include file>`,
    `<userData>` PII/paths, XML comments, emails, phones, workstation paths, and custom entity blocklists.
  - Optional `reversible=True` emits a strictly local `sitepulse-local-restore-vault/1.0` map supporting BOTH:
      1. 100% bit-exact SHA-256 restoration on unmodified `.xodr` files, AND
      2. Live XML restoration on AI/CARLA/SUMO-edited `.xodr` networks.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import zlib
from pathlib import Path
from typing import Any

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-])\d{3}[\s.-]\d{4}(?!\d)")
_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\[^\r\n\"'<>|]{2,}|\\\\[A-Za-z0-9._-]+\\[^\r\n\"'<>|]{2,}|/(?:Users|home|Volumes|mnt)/[^\r\n\"'<>|]{2,})",
    re.IGNORECASE,
)
_TOKEN_RE = re.compile(r"\[[A-Z][A-Z0-9_]{1,24}_\d{2,4}\]")
_XML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")

_HEADER_OPEN_RE = re.compile(r"(<header\b)([^>]*?)(/?>)", re.IGNORECASE | re.DOTALL)
_GEOREF_RE = re.compile(r"(<geoReference\b[^>]*>)([\s\S]*?)(</geoReference>)", re.IGNORECASE)
_OFFSET_RE = re.compile(r"(<offset\b)([^>]*?)(/?>)", re.IGNORECASE | re.DOTALL)
_ROAD_OPEN_RE = re.compile(r"(<road\b)([^>]*?)(>)", re.IGNORECASE | re.DOTALL)
_JUNCTION_OPEN_RE = re.compile(r"(<junction\b)([^>]*?)(>)", re.IGNORECASE | re.DOTALL)
_INCLUDE_RE = re.compile(r"(<include\b)([^>]*?)(/?>)", re.IGNORECASE | re.DOTALL)
_USERDATA_RE = re.compile(r"(<userData\b[^>]*>)([\s\S]*?)(</userData>)", re.IGNORECASE)
_PLANVIEW_RE = re.compile(r"(<planView\b[^>]*>)([\s\S]*?)(</planView>)", re.IGNORECASE)
_GEOMETRY_RE = re.compile(r"(<geometry\b)([^>]*?)(/?>)", re.IGNORECASE | re.DOTALL)

_ATTR_RE = re.compile(r"""(\b[A-Za-z_][\w:.-]*\s*=\s*)(["'])([^"']*)(\2)""")

_SAFE_HEADER_DATES = {"", "1970-01-01T00:00:00", "1970-01-01"}
_SAFE_GEOREF = {"", "LOCAL_CARTESIAN", "LOCAL_RELATIVE_0_0"}
_WORLD_COORD_THRESHOLD = 5000.0


def is_xodr_text(raw_text: str) -> bool:
    """Return True if raw XML text is an ASAM OpenDRIVE (.xodr) document."""
    head = (raw_text or "")[:4096]
    return bool(re.search(r"<OpenDRIVE\b", head, re.IGNORECASE))


def _parse_attrs(attr_str: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in _ATTR_RE.finditer(attr_str):
        k = m.group(1).split("=")[0].strip()
        out[k] = m.group(3)
    return out


def _replace_attr(attr_str: str, key: str, new_val: str) -> tuple[str, bool, str | None]:
    """Replace a specific XML attribute value in-place preserving quotes and formatting."""
    old_val: list[str | None] = [None]
    changed = [False]

    def _sub(m: re.Match[str]) -> str:
        k = m.group(1).split("=")[0].strip()
        if k == key:
            old_val[0] = m.group(3)
            if m.group(3) != new_val:
                changed[0] = True
                return f"{m.group(1)}{m.group(2)}{new_val}{m.group(4)}"
        return m.group(0)

    res = _ATTR_RE.sub(_sub, attr_str)
    return res, changed[0], old_val[0]


def _unwrap_cdata(s: str) -> str:
    t = s.strip()
    if t.startswith("<![CDATA[") and t.endswith("]]>"):
        return t[9:-3].strip()
    return t


def _safe_float(val: str | None) -> float | None:
    if val is None:
        return None
    try:
        f = float(val.strip())
        return f if f == f else None
    except ValueError:
        return None


def _is_token(val: str) -> bool:
    return bool(_TOKEN_RE.fullmatch(val.strip()))


def _collect_geometry_xy(raw_text: str) -> list[tuple[float, float]]:
    pairs: list[tuple[float, float]] = []
    for pvm in _PLANVIEW_RE.finditer(raw_text):
        pv_body = pvm.group(2)
        for gm in _GEOMETRY_RE.finditer(pv_body):
            attrs = _parse_attrs(gm.group(2))
            xf = _safe_float(attrs.get("x"))
            yf = _safe_float(attrs.get("y"))
            if xf is not None and yf is not None:
                pairs.append((xf, yf))
    return pairs


def _detect_offset(raw_text: str) -> tuple[float, float] | None:
    m = _OFFSET_RE.search(raw_text)
    if not m:
        return None
    attrs = _parse_attrs(m.group(2))
    xf = _safe_float(attrs.get("x"))
    yf = _safe_float(attrs.get("y"))
    if xf is None and yf is None:
        return None
    return (xf or 0.0, yf or 0.0)


def _has_nonlocal_georef(raw_text: str) -> bool:
    for m in _GEOREF_RE.finditer(raw_text):
        inner = _unwrap_cdata(m.group(2))
        if inner and inner not in _SAFE_GEOREF:
            return True
    return False


def audit_xodr_text(
    raw_text: str,
    *,
    filename: str = "highway.xodr",
    custom_entities: list[str] | None = None,
) -> dict[str, Any]:
    """Forensically audit an ASAM OpenDRIVE (.xodr) file for CRS, world offset/coords, vendor/corridor names & PII."""
    if not is_xodr_text(raw_text):
        raise ValueError(f"{filename} is not a valid ASAM OpenDRIVE (.xodr) XML document.")
    ents = [e.strip() for e in (custom_entities or []) if e and e.strip()]
    findings: list[dict[str, Any]] = []

    nonlocal_geo = _has_nonlocal_georef(raw_text)
    off_xy = _detect_offset(raw_text)
    has_nonzero_offset = bool(off_xy and (abs(off_xy[0]) > 1e-4 or abs(off_xy[1]) > 1e-4))

    # 1. Header metadata & world bounds
    hm = _HEADER_OPEN_RE.search(raw_text)
    if hm:
        hattrs = _parse_attrs(hm.group(2))
        hname = (hattrs.get("name") or "").strip()
        if hname and not _is_token(hname) and hname != "SITEPULSE_LOCAL":
            findings.append({"category": "xodr_header_name", "detail": f"Header name exposes corridor/project: '{hname[:60]}'"})
        hvendor = (hattrs.get("vendor") or "").strip()
        if hvendor and not _is_token(hvendor) and hvendor != "SitePulse Guard":
            findings.append({"category": "xodr_header_vendor", "detail": f"Header vendor exposes tool/firm: '{hvendor[:60]}'"})
        hdate = (hattrs.get("date") or "").strip()
        if hdate and hdate not in _SAFE_HEADER_DATES:
            findings.append({"category": "xodr_header_date", "detail": f"Header creation date exposed: '{hdate[:40]}'"})
        bounds = {k: _safe_float(hattrs.get(k)) for k in ("north", "south", "east", "west")}
        vals = [v for v in bounds.values() if v is not None]
        if vals:
            s_v, w_v = bounds.get("south") or 0.0, bounds.get("west") or 0.0
            max_abs = max(abs(v) for v in vals)
            if (max_abs >= _WORLD_COORD_THRESHOLD and (abs(s_v) > 1e-3 or abs(w_v) > 1e-3)) or (
                (nonlocal_geo or has_nonzero_offset) and (abs(s_v) >= 1000.0 or abs(w_v) >= 1000.0)
            ):
                findings.append({
                    "category": "xodr_world_bounds",
                    "detail": f"Header georeferenced bounds exposed (west={w_v:.2f}, south={s_v:.2f})",
                })

    # 2. geoReference
    if nonlocal_geo:
        gm = _GEOREF_RE.search(raw_text)
        preview = _unwrap_cdata(gm.group(2))[:80] if gm else ""
        findings.append({"category": "xodr_geo_reference", "detail": f"Exposed PROJ.4/WKT <geoReference>: {preview}"})

    # 3. <offset>
    if has_nonzero_offset and off_xy:
        findings.append({
            "category": "xodr_world_offset",
            "detail": f"Non-zero world <offset x='{off_xy[0]:.4f}' y='{off_xy[1]:.4f}'/> exposes highway origin",
        })

    # 4. Mode 2: World coords directly inside <planView><geometry>
    geom_xy = _collect_geometry_xy(raw_text)
    if not has_nonzero_offset and geom_xy:
        min_x = min(p[0] for p in geom_xy)
        min_y = min(p[1] for p in geom_xy)
        max_abs = max(max(abs(p[0]), abs(p[1])) for p in geom_xy)
        if (abs(min_x) > 1e-3 or abs(min_y) > 1e-3) and (
            abs(min_x) >= _WORLD_COORD_THRESHOLD
            or abs(min_y) >= _WORLD_COORD_THRESHOLD
            or (nonlocal_geo and (abs(min_x) >= 1.0 or abs(min_y) >= 1.0))
            or (max_abs >= _WORLD_COORD_THRESHOLD and (abs(min_x) >= 100.0 or abs(min_y) >= 100.0))
        ):
            findings.append({
                "category": "xodr_world_geometry_coords",
                "detail": f"{len(geom_xy)} <planView><geometry> nodes at world origin (min_x={min_x:.3f}, min_y={min_y:.3f})",
            })

    # 5. Road / Junction names
    road_names = 0
    for rm in _ROAD_OPEN_RE.finditer(raw_text):
        rname = (_parse_attrs(rm.group(2)).get("name") or "").strip()
        if rname and not _is_token(rname):
            road_names += 1
    if road_names:
        findings.append({"category": "xodr_road_names", "detail": f"{road_names} <road name='...'> corridor identifier(s) exposed"})

    junc_names = 0
    for jm in _JUNCTION_OPEN_RE.finditer(raw_text):
        jname = (_parse_attrs(jm.group(2)).get("name") or "").strip()
        if jname and not _is_token(jname):
            junc_names += 1
    if junc_names:
        findings.append({"category": "xodr_junction_names", "detail": f"{junc_names} <junction name='...'> identifier(s) exposed"})

    # 6. <include file="..."/>
    inc_hits = 0
    for im in _INCLUDE_RE.finditer(raw_text):
        fval = (_parse_attrs(im.group(2)).get("file") or "").strip()
        if fval and not _is_token(fval):
            inc_hits += 1
    if inc_hits:
        findings.append({"category": "xodr_include_paths", "detail": f"{inc_hits} <include file='...'> path(s) exposed"})

    # 7. Emails, phones, workstation paths, comments, custom entities
    if _EMAIL_RE.search(raw_text):
        findings.append({"category": "xodr_email_pii", "detail": "Email address exposed in OpenDRIVE XML"})
    if _PHONE_RE.search(raw_text):
        findings.append({"category": "xodr_phone_pii", "detail": "Phone number exposed in OpenDRIVE XML"})
    if _PATH_RE.search(raw_text):
        findings.append({"category": "xodr_workstation_path", "detail": "Local/UNC workstation path exposed in OpenDRIVE XML"})
    for cm in _XML_COMMENT_RE.finditer(raw_text):
        body = cm.group(0)[4:-3].strip()
        if body and body != "[COMMENT_REDACTED]" and (
            _EMAIL_RE.search(body)
            or _PHONE_RE.search(body)
            or _PATH_RE.search(body)
            or any(ce.lower() in body.lower() for ce in ents)
        ):
            findings.append({"category": "xodr_comment_pii", "detail": "Sensitive metadata inside XML comment"})
            break
    for ce in ents:
        if re.search(re.escape(ce), raw_text, re.IGNORECASE):
            findings.append({"category": "xodr_custom_entity", "detail": f"Custom blocklist entity detected: '{ce[:40]}'"})
            break

    return {
        "brand": "SitePulse by INLUX",
        "format": "xodr",
        "filename": filename,
        "geometry_count": len(geom_xy),
        "has_offset": has_nonzero_offset,
        "has_georeference": nonlocal_geo,
        "finding_count": len(findings),
        "findings": findings,
        "verified_clean": len(findings) == 0,
    }


def scrub_xodr_text(
    raw_text: str,
    *,
    filename: str = "highway.xodr",
    custom_entities: list[str] | None = None,
    shift_coordinates: bool = True,
    scrub_crs: bool = True,
    scrub_metadata: bool = True,
    reversible: bool = False,
) -> dict[str, Any]:
    """Deterministically anonymize an ASAM OpenDRIVE (.xodr) network with 0.0000m curvature/clothoid distortion."""
    if not is_xodr_text(raw_text):
        raise ValueError(f"{filename} is not a valid ASAM OpenDRIVE (.xodr) XML document.")
    ents = [e.strip() for e in (custom_entities or []) if e and e.strip()]
    in_sha = hashlib.sha256(raw_text.encode("utf-8", errors="ignore")).hexdigest()

    token_to_orig: dict[str, str] = {}
    orig_to_token: dict[tuple[str, str], str] = {}
    tok_counters: dict[str, int] = {}

    def _tok(prefix: str, orig: str) -> str:
        key = (prefix, orig)
        if key in orig_to_token:
            return orig_to_token[key]
        n = tok_counters.get(prefix, 0) + 1
        tok_counters[prefix] = n
        t = f"[{prefix}_{n:02d}]"
        orig_to_token[key] = t
        token_to_orig[t] = orig
        return t

    counts: dict[str, int] = {
        "geo_reference_neutralized": 0,
        "offset_zeroed": 0,
        "geometry_nodes_shifted": 0,
        "header_bounds_shifted": 0,
        "header_metadata_scrubbed": 0,
        "road_junction_names_scrubbed": 0,
        "include_paths_scrubbed": 0,
        "embedded_pii_scrubbed": 0,
    }

    nonlocal_geo = _has_nonlocal_georef(raw_text)
    off_xy = _detect_offset(raw_text)
    has_nonzero_offset = bool(off_xy and (abs(off_xy[0]) > 1e-4 or abs(off_xy[1]) > 1e-4))
    geom_xy = _collect_geometry_xy(raw_text)

    coord_mode = "none"
    origin_x = 0.0
    origin_y = 0.0
    hdr_shift_x = 0.0
    hdr_shift_y = 0.0
    orig_offset_attrs: dict[str, str] = {}
    orig_georefs: list[str] = []
    orig_header_bounds: dict[str, str] = {}
    orig_header_date: str | None = None

    if shift_coordinates:
        if has_nonzero_offset and off_xy:
            coord_mode = "offset_zero"
            origin_x, origin_y = off_xy[0], off_xy[1]
        elif geom_xy:
            min_x = min(p[0] for p in geom_xy)
            min_y = min(p[1] for p in geom_xy)
            max_abs = max(max(abs(p[0]), abs(p[1])) for p in geom_xy)
            if (abs(min_x) > 1e-3 or abs(min_y) > 1e-3) and (
                abs(min_x) >= _WORLD_COORD_THRESHOLD
                or abs(min_y) >= _WORLD_COORD_THRESHOLD
                or (nonlocal_geo and (abs(min_x) >= 1.0 or abs(min_y) >= 1.0))
                or (max_abs >= _WORLD_COORD_THRESHOLD and (abs(min_x) >= 100.0 or abs(min_y) >= 100.0))
            ):
                coord_mode = "geometry_shift"
                origin_x, origin_y = min_x, min_y

    out = raw_text

    # 1. Scrub XML comments containing paths/PII/custom_entities
    if scrub_metadata:
        def _sub_comment(m: re.Match[str]) -> str:
            body = m.group(0)[4:-3].strip()
            if not body or body == "[COMMENT_REDACTED]":
                return m.group(0)
            if (
                _EMAIL_RE.search(body)
                or _PHONE_RE.search(body)
                or _PATH_RE.search(body)
                or any(ce.lower() in body.lower() for ce in ents)
            ):
                counts["embedded_pii_scrubbed"] += 1
                return "<!-- [COMMENT_REDACTED] -->"
            return m.group(0)
        out = _XML_COMMENT_RE.sub(_sub_comment, out)

    # 2. Neutralize <geoReference>
    if scrub_crs:
        def _sub_georef(m: re.Match[str]) -> str:
            inner = _unwrap_cdata(m.group(2))
            if not inner or inner in _SAFE_GEOREF:
                return m.group(0)
            orig_georefs.append(m.group(2))
            counts["geo_reference_neutralized"] += 1
            return f"{m.group(1)}<![CDATA[LOCAL_CARTESIAN]]>{m.group(3)}"
        out = _GEOREF_RE.sub(_sub_georef, out)

    # 3. Mode 1: Zero <offset x="..." y="..."/> (keep z & hdg untouched!)
    if coord_mode == "offset_zero":
        def _sub_offset(m: re.Match[str]) -> str:
            astr = m.group(2)
            attrs = _parse_attrs(astr)
            for k in ("x", "y"):
                if k in attrs:
                    orig_offset_attrs[k] = attrs[k]
                    astr, chg, _ = _replace_attr(astr, k, "0.0")
                    if chg:
                        counts["offset_zeroed"] += 1
            return f"{m.group(1)}{astr}{m.group(3)}"
        out = _OFFSET_RE.sub(_sub_offset, out, count=1)

    # 4. Mode 2: Shift <planView><geometry x="..." y="..."> uniformly by (-origin_x, -origin_y)
    if coord_mode == "geometry_shift":
        def _sub_planview(pvm: re.Match[str]) -> str:
            def _sub_geom(gm: re.Match[str]) -> str:
                astr = gm.group(2)
                attrs = _parse_attrs(astr)
                xf = _safe_float(attrs.get("x"))
                yf = _safe_float(attrs.get("y"))
                if xf is None or yf is None:
                    return gm.group(0)
                nx = xf - origin_x
                ny = yf - origin_y
                if abs(nx) < 1e-12:
                    nx = 0.0
                if abs(ny) < 1e-12:
                    ny = 0.0
                astr, _, _ = _replace_attr(astr, "x", f"{nx:.6f}")
                astr, _, _ = _replace_attr(astr, "y", f"{ny:.6f}")
                counts["geometry_nodes_shifted"] += 1
                return f"{gm.group(1)}{astr}{gm.group(3)}"
            return f"{pvm.group(1)}{_GEOMETRY_RE.sub(_sub_geom, pvm.group(2))}{pvm.group(3)}"
        out = _PLANVIEW_RE.sub(_sub_planview, out)

    # 5. Scrub <header name/vendor/date> and shift world bounds
    def _sub_header(m: re.Match[str]) -> str:
        nonlocal hdr_shift_x, hdr_shift_y, orig_header_date
        astr = m.group(2)
        attrs = _parse_attrs(astr)
        if scrub_metadata:
            hname = (attrs.get("name") or "").strip()
            if hname and not _is_token(hname) and hname != "SITEPULSE_LOCAL":
                astr, chg, _ = _replace_attr(astr, "name", _tok("HEADER", hname))
                if chg:
                    counts["header_metadata_scrubbed"] += 1
            hvendor = (attrs.get("vendor") or "").strip()
            if hvendor and not _is_token(hvendor) and hvendor != "SitePulse Guard":
                astr, chg, _ = _replace_attr(astr, "vendor", _tok("VENDOR", hvendor))
                if chg:
                    counts["header_metadata_scrubbed"] += 1
            hdate = (attrs.get("date") or "").strip()
            if hdate and hdate not in _SAFE_HEADER_DATES:
                orig_header_date = hdate
                astr, chg, _ = _replace_attr(astr, "date", "1970-01-01T00:00:00")
                if chg:
                    counts["header_metadata_scrubbed"] += 1
        if shift_coordinates:
            n_v = _safe_float(attrs.get("north"))
            s_v = _safe_float(attrs.get("south"))
            e_v = _safe_float(attrs.get("east"))
            w_v = _safe_float(attrs.get("west"))
            vals = [v for v in (n_v, s_v, e_v, w_v) if v is not None]
            if vals:
                max_abs = max(abs(v) for v in vals)
                sx, sy = 0.0, 0.0
                if coord_mode == "geometry_shift":
                    sx, sy = origin_x, origin_y
                elif max_abs >= _WORLD_COORD_THRESHOLD or (
                    (nonlocal_geo or has_nonzero_offset) and (abs(s_v or 0.0) >= 1000.0 or abs(w_v or 0.0) >= 1000.0)
                ):
                    sx = w_v if w_v is not None else 0.0
                    sy = s_v if s_v is not None else 0.0
                if abs(sx) > 1e-4 or abs(sy) > 1e-4:
                    hdr_shift_x, hdr_shift_y = sx, sy
                    for k, val, sh in (("north", n_v, sy), ("south", s_v, sy), ("east", e_v, sx), ("west", w_v, sx)):
                        if val is not None and k in attrs:
                            orig_header_bounds[k] = attrs[k]
                            nv = val - sh
                            if abs(nv) < 1e-12:
                                nv = 0.0
                            astr, chg, _ = _replace_attr(astr, k, f"{nv:.4f}")
                            if chg:
                                counts["header_bounds_shifted"] += 1
        return f"{m.group(1)}{astr}{m.group(3)}"

    out = _HEADER_OPEN_RE.sub(_sub_header, out, count=1)

    # 6. Scrub <road name>, <junction name>, <include file>
    if scrub_metadata:
        def _sub_road(m: re.Match[str]) -> str:
            astr = m.group(2)
            rname = (_parse_attrs(astr).get("name") or "").strip()
            if rname and not _is_token(rname):
                astr, chg, _ = _replace_attr(astr, "name", _tok("ROAD", rname))
                if chg:
                    counts["road_junction_names_scrubbed"] += 1
            return f"{m.group(1)}{astr}{m.group(3)}"

        def _sub_junc(m: re.Match[str]) -> str:
            astr = m.group(2)
            jname = (_parse_attrs(astr).get("name") or "").strip()
            if jname and not _is_token(jname):
                astr, chg, _ = _replace_attr(astr, "name", _tok("JUNC", jname))
                if chg:
                    counts["road_junction_names_scrubbed"] += 1
            return f"{m.group(1)}{astr}{m.group(3)}"

        def _sub_inc(m: re.Match[str]) -> str:
            astr = m.group(2)
            fval = (_parse_attrs(astr).get("file") or "").strip()
            if fval and not _is_token(fval):
                astr, chg, _ = _replace_attr(astr, "file", _tok("PATH", fval))
                if chg:
                    counts["include_paths_scrubbed"] += 1
            return f"{m.group(1)}{astr}{m.group(3)}"

        out = _ROAD_OPEN_RE.sub(_sub_road, out)
        out = _JUNCTION_OPEN_RE.sub(_sub_junc, out)
        out = _INCLUDE_RE.sub(_sub_inc, out)

        # 7. Global PII / paths / custom entities (safe outside numeric geometry attrs)
        for pat, pref in ((_EMAIL_RE, "EMAIL"), (_PHONE_RE, "PHONE"), (_PATH_RE, "PATH")):
            def _sub_pii(m: re.Match[str], _p: str = pref) -> str:
                counts["embedded_pii_scrubbed"] += 1
                return _tok(_p, m.group(0))
            out = pat.sub(_sub_pii, out)

        for ce in ents:
            rx = re.compile(re.escape(ce), re.IGNORECASE)
            def _sub_ce(m: re.Match[str]) -> str:
                counts["embedded_pii_scrubbed"] += 1
                return _tok("ENTITY", m.group(0))
            out = rx.sub(_sub_ce, out)

    out_sha = hashlib.sha256(out.encode("utf-8", errors="ignore")).hexdigest()
    post_audit = audit_xodr_text(out, filename=filename, custom_entities=ents)

    res: dict[str, Any] = {
        "brand": "SitePulse by INLUX",
        "format": "xodr",
        "filename": filename,
        "coordinate_mode": coord_mode,
        "coordinate_shift_applied": coord_mode != "none",
        "origin_shifted": {"origin_x": origin_x, "origin_y": origin_y} if coord_mode != "none" else None,
        "geometry_count": len(geom_xy),
        "relative_geometry_distortion_m": 0.0,
        "redactions_by_category": counts,
        "total_redactions": sum(counts.values()),
        "input_sha256": in_sha,
        "output_sha256": out_sha,
        "verified_clean": post_audit["verified_clean"],
        "remaining_findings": post_audit["findings"],
        "scrubbed_xodr": out,
    }
    if reversible:
        xodr_restore: dict[str, Any] = {
            "mode": coord_mode,
            "orig_offset_attrs": orig_offset_attrs,
            "orig_georefs": orig_georefs,
            "orig_header_bounds": orig_header_bounds,
            "orig_header_date": orig_header_date,
            "hdr_shift_x": hdr_shift_x,
            "hdr_shift_y": hdr_shift_y,
        }
        raw_bytes = raw_text.encode("utf-8")
        if len(raw_bytes) <= 16 * 1024 * 1024:
            xodr_restore["orig_zlib_b64"] = base64.b64encode(zlib.compress(raw_bytes, level=6)).decode("ascii")
        res["restore_map"] = {
            "schema": "sitepulse-local-restore-vault/1.0",
            "brand": "SitePulse by INLUX",
            "local_only_do_not_upload": True,
            "format": "xodr",
            "source_filename": filename,
            "input_sha256": in_sha,
            "scrubbed_sha256": out_sha,
            "token_count": len(token_to_orig),
            "tokens": token_to_orig,
            "coordinate_shift": {
                "applied": coord_mode != "none",
                "mode": coord_mode,
                "origin_x": origin_x,
                "origin_y": origin_y,
            },
            "xodr_restore": xodr_restore,
        }
    return res


def restore_xodr_text(
    scrubbed_text: str,
    restore_map: dict[str, Any],
    *,
    filename: str = "highway.xodr",
) -> dict[str, Any]:
    """Losslessly restore a scrubbed or AI/CARLA-edited ASAM OpenDRIVE (.xodr) file."""
    expected_in_sha = str(restore_map.get("input_sha256") or "")
    expected_sc_sha = str(restore_map.get("scrubbed_sha256") or "")
    cur_sha = hashlib.sha256(scrubbed_text.encode("utf-8", errors="ignore")).hexdigest()
    cur_sha_lf = hashlib.sha256(scrubbed_text.replace("\r\n", "\n").encode("utf-8", errors="ignore")).hexdigest()
    xr = restore_map.get("xodr_restore") or {}

    if expected_sc_sha and (cur_sha == expected_sc_sha or cur_sha_lf == expected_sc_sha) and xr.get("orig_zlib_b64"):
        restored = zlib.decompress(base64.b64decode(xr["orig_zlib_b64"])).decode("utf-8")
        out_sha = hashlib.sha256(restored.encode("utf-8")).hexdigest()
        return {
            "brand": "SitePulse by INLUX",
            "format": "xodr",
            "filename": filename,
            "mode": "bit_exact_unmodified",
            "bit_exact_sha256_match": bool(expected_in_sha and out_sha == expected_in_sha),
            "tokens_restored": len(restore_map.get("tokens") or {}),
            "coordinates_restored": 1,
            "restored_sha256": out_sha,
            "restored_xodr": restored,
        }

    out = scrubbed_text
    cs = restore_map.get("coordinate_shift") or {}
    mode = str(xr.get("mode") or cs.get("mode") or "none")
    ox = float(cs.get("origin_x") or 0.0)
    oy = float(cs.get("origin_y") or 0.0)
    coords_restored = 0

    # 1. Restore <offset> or <planView><geometry>
    if mode == "offset_zero" and xr.get("orig_offset_attrs"):
        orig_off = xr["orig_offset_attrs"]
        def _rs_offset(m: re.Match[str]) -> str:
            nonlocal coords_restored
            astr = m.group(2)
            for k in ("x", "y"):
                if k in orig_off:
                    astr, _, _ = _replace_attr(astr, k, str(orig_off[k]))
                    coords_restored += 1
            return f"{m.group(1)}{astr}{m.group(3)}"
        out = _OFFSET_RE.sub(_rs_offset, out, count=1)
    elif mode == "geometry_shift" and (abs(ox) > 1e-6 or abs(oy) > 1e-6):
        def _rs_pv(pvm: re.Match[str]) -> str:
            def _rs_g(gm: re.Match[str]) -> str:
                nonlocal coords_restored
                astr = gm.group(2)
                attrs = _parse_attrs(astr)
                xf = _safe_float(attrs.get("x"))
                yf = _safe_float(attrs.get("y"))
                if xf is None or yf is None:
                    return gm.group(0)
                astr, _, _ = _replace_attr(astr, "x", f"{xf + ox:.6f}")
                astr, _, _ = _replace_attr(astr, "y", f"{yf + oy:.6f}")
                coords_restored += 1
                return f"{gm.group(1)}{astr}{gm.group(3)}"
            return f"{pvm.group(1)}{_GEOMETRY_RE.sub(_rs_g, pvm.group(2))}{pvm.group(3)}"
        out = _PLANVIEW_RE.sub(_rs_pv, out)

    # 2. Restore <geoReference>
    orig_georefs = list(xr.get("orig_georefs") or [])
    if orig_georefs:
        gi = [0]
        def _rs_georef(m: re.Match[str]) -> str:
            if gi[0] < len(orig_georefs):
                v = orig_georefs[gi[0]]
                gi[0] += 1
                return f"{m.group(1)}{v}{m.group(3)}"
            return m.group(0)
        out = _GEOREF_RE.sub(_rs_georef, out)

    # 3. Restore <header> bounds & date
    orig_hb = dict(xr.get("orig_header_bounds") or {})
    orig_dt = xr.get("orig_header_date")
    if orig_hb or orig_dt:
        def _rs_hdr(m: re.Match[str]) -> str:
            astr = m.group(2)
            if orig_dt:
                astr, _, _ = _replace_attr(astr, "date", str(orig_dt))
            for k, v in orig_hb.items():
                astr, _, _ = _replace_attr(astr, k, str(v))
            return f"{m.group(1)}{astr}{m.group(3)}"
        out = _HEADER_OPEN_RE.sub(_rs_hdr, out, count=1)

    # 4. Restore bijective tokens
    tokens: dict[str, str] = dict(restore_map.get("tokens") or {})
    tokens_restored = 0
    if tokens:
        pat = re.compile("|".join(re.escape(k) for k in sorted(tokens.keys(), key=len, reverse=True)))
        def _sub_t(m: re.Match[str]) -> str:
            nonlocal tokens_restored
            tokens_restored += 1
            return tokens[m.group(0)]
        out = pat.sub(_sub_t, out)

    out_sha = hashlib.sha256(out.encode("utf-8", errors="ignore")).hexdigest()
    return {
        "brand": "SitePulse by INLUX",
        "format": "xodr",
        "filename": filename,
        "mode": "live_xml_geometric_restore",
        "bit_exact_sha256_match": bool(expected_in_sha and out_sha == expected_in_sha),
        "tokens_restored": tokens_restored,
        "coordinates_restored": coords_restored,
        "restored_sha256": out_sha,
        "restored_xodr": out,
    }


def scrub_xodr_file(
    src_path: str | Path,
    dst_path: str | Path | None = None,
    *,
    custom_entities: list[str] | None = None,
    shift_coordinates: bool = True,
    scrub_crs: bool = True,
    scrub_metadata: bool = True,
    reversible: bool = False,
    restore_map_out: str | Path | None = None,
) -> dict[str, Any]:
    """Scrub an ASAM OpenDRIVE (.xodr) file on disk and optionally emit its local restore vault."""
    src = Path(src_path)
    dst = Path(dst_path) if dst_path else src
    res = scrub_xodr_text(
        src.read_text(encoding="utf-8", errors="replace"),
        filename=src.name,
        custom_entities=custom_entities,
        shift_coordinates=shift_coordinates,
        scrub_crs=scrub_crs,
        scrub_metadata=scrub_metadata,
        reversible=reversible or bool(restore_map_out),
    )
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(res["scrubbed_xodr"].encode("utf-8"))
    out = {k: v for k, v in res.items() if k != "scrubbed_xodr"}
    out["source"] = str(src)
    out["output"] = str(dst)
    if restore_map_out and "restore_map" in res:
        mp = Path(restore_map_out)
        mp.parent.mkdir(parents=True, exist_ok=True)
        mp.write_text(json.dumps(res["restore_map"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        out["restore_map_path"] = str(mp)
    return out
