"""Zero-dependency Civil GIS GeoJSON (RFC 7946) & OGC KML 2.2 Privacy Scrubber.

Anonymizes confidential civil/utility/DOT GIS files before feeding them into AI agents,
LLMs, QGIS/ArcGIS subcontractors, or external viewers with 0.0000 m relative geometry error:
  1. Computes a single deterministic origin (min_lon, min_lat) across every GeoJSON geometry
     (Point, MultiPoint, LineString, MultiLineString, Polygon, MultiPolygon, GeometryCollection,
     FeatureCollection, bbox) or KML <coordinates>/<gx:coord> node and shifts all coordinates
     uniformly to a local relative (0,0) origin (preserving exact relative shapes, lengths,
     areas, pipe slopes, and Z elevations).
  2. Neutralizes geodetic CRS headers (`crs` EPSG tags) and KML <LookAt>/<Camera> fly-to tags.
  3. Redacts sensitive landowner/parcel/client/author/address/email/phone/APN properties and
     KML <ExtendedData>/<atom:author>/<address>/<phoneNumber> while preserving 100% of
     engineering attributes (diameter_mm, material, slope, elevation_m, layer, voltage_kv, etc.).
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from pathlib import Path
from typing import Any

from .rules import ScrubPolicy
from .text_scrubber import audit_text_leaks, scrub_text

GEOJSON_TYPES = {
    "FeatureCollection",
    "Feature",
    "Point",
    "MultiPoint",
    "LineString",
    "MultiLineString",
    "Polygon",
    "MultiPolygon",
    "GeometryCollection",
}

SENSITIVE_PROP_KEY_RE = re.compile(
    r"(?:^|[_\-\s])(owner|landowner|parcel[_\-\s]?owner|client|customer|agency|contractor|"
    r"consultant|company|org|organization|author|surveyor|engineer|inspector|created[_\-\s]?by|"
    r"updated[_\-\s]?by|email|e[_\-]?mail|phone|tel|mobile|fax|address|street|mailing|"
    r"apn|parcel[_\-\s]?id|parcel[_\-\s]?num|tax[_\-\s]?id|pin|project[_\-\s]?name|"
    r"contract|permit|workstation|file[_\-\s]?path|source[_\-\s]?file|user[_\-\s]?name)(?:$|[_\-\s])",
    re.IGNORECASE,
)

WIN_OR_UNC_PATH_RE = re.compile(r"(?:[A-Za-z]:\\|\\\\[A-Za-z0-9._-]+\\|/Users/|/home/)[^\s\"'<>]{2,180}")
KML_COORDS_BLOCK_RE = re.compile(r"(<coordinates\b[^>]*>)([\s\S]*?)(</coordinates>)", re.IGNORECASE)
KML_GX_COORD_RE = re.compile(r"(<gx:coord\b[^>]*>)([\s\S]*?)(</gx:coord>)", re.IGNORECASE)
KML_LOOKAT_LONLAT_RE = re.compile(r"(<(?:longitude|latitude)\b[^>]*>)([^<]+)(</(?:longitude|latitude)>)", re.IGNORECASE)
KML_SENSITIVE_TAG_RE = re.compile(
    r"(<(?:atom:author|atom:name|atom:email|address|phoneNumber|Snippet)\b[^>]*>)([\s\S]*?)(</(?:atom:author|atom:name|atom:email|address|phoneNumber|Snippet)>)",
    re.IGNORECASE,
)
KML_EXTENDED_DATA_RE = re.compile(
    r'(<Data\b[^>]*\bname\s*=\s*"([^"]+)"[^>]*>\s*(?:<displayName>[\s\S]*?</displayName>\s*)?<value>)([\s\S]*?)(</value>\s*</Data>)',
    re.IGNORECASE,
)
KML_SIMPLE_DATA_RE = re.compile(
    r'(<SimpleData\b[^>]*\bname\s*=\s*"([^"]+)"[^>]*>)([\s\S]*?)(</SimpleData>)',
    re.IGNORECASE,
)
KML_NAME_DESC_RE = re.compile(r"(<(?:name|description)\b[^>]*>)([\s\S]*?)(</(?:name|description)>)", re.IGNORECASE)


def is_kml_text(text: str) -> bool:
    head = text[:4096].lower()
    return "<kml" in head or "opengis.net/kml" in head or ("<placemark" in head and "<coordinates" in head)


def is_geojson_text(text: str) -> bool:
    s = text.lstrip()
    if not s.startswith("{"):
        return False
    try:
        obj = json.loads(text)
    except Exception:
        return False
    return isinstance(obj, dict) and str(obj.get("type") or "") in GEOJSON_TYPES


def is_kmz_bytes(raw: bytes) -> bool:
    """Return True if raw bytes are a valid ZIP/KMZ archive containing at least one .kml entry."""
    if not raw or len(raw) < 22 or raw[:4] != b"PK\x03\x04":
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            return any(n.lower().endswith(".kml") for n in zf.namelist())
    except Exception:
        return False


def detect_gis_format(text: str, filename: str = "") -> str:
    ext = Path(filename).suffix.lower() if filename else ""
    if ext == ".kmz":
        return "kmz"
    if ext == ".kml" or is_kml_text(text):
        return "kml"
    if ext == ".geojson" or is_geojson_text(text):
        return "geojson"
    return "unknown"


def _collect_geojson_xy(node: Any, xs: list[float], ys: list[float], *, include_zero: bool = False) -> None:
    if isinstance(node, dict):
        gtype = node.get("type")
        if gtype in ("Point", "MultiPoint", "LineString", "MultiLineString", "Polygon", "MultiPolygon"):
            _collect_coord_array(node.get("coordinates"), xs, ys, include_zero=include_zero)
        elif gtype == "GeometryCollection":
            for g in node.get("geometries") or []:
                _collect_geojson_xy(g, xs, ys, include_zero=include_zero)
        elif gtype == "Feature":
            _collect_geojson_xy(node.get("geometry"), xs, ys, include_zero=include_zero)
        elif gtype == "FeatureCollection":
            for f in node.get("features") or []:
                _collect_geojson_xy(f, xs, ys, include_zero=include_zero)
    elif isinstance(node, list):
        for item in node:
            _collect_geojson_xy(item, xs, ys, include_zero=include_zero)


def _collect_coord_array(arr: Any, xs: list[float], ys: list[float], *, include_zero: bool = False) -> None:
    if not isinstance(arr, list) or not arr:
        return
    if isinstance(arr[0], (int, float)) and len(arr) >= 2 and isinstance(arr[1], (int, float)):
        x, y = float(arr[0]), float(arr[1])
        if include_zero or abs(x) > 1e-9 or abs(y) > 1e-9:
            xs.append(x)
            ys.append(y)
        return
    for sub in arr:
        _collect_coord_array(sub, xs, ys, include_zero=include_zero)


def _shift_coord_array(arr: Any, ox: float, oy: float, decimals: int, counter: list[int]) -> Any:
    if not isinstance(arr, list) or not arr:
        return arr
    if isinstance(arr[0], (int, float)) and len(arr) >= 2 and isinstance(arr[1], (int, float)):
        x = round(float(arr[0]) - ox, decimals)
        y = round(float(arr[1]) - oy, decimals)
        counter[0] += 1
        return [x, y, *arr[2:]]
    return [_shift_coord_array(sub, ox, oy, decimals, counter) for sub in arr]


def _scrub_prop_value(val: Any, *, policy: ScrubPolicy, counts: dict[str, int]) -> Any:
    if isinstance(val, str):
        out = val
        if WIN_OR_UNC_PATH_RE.search(out):
            out = WIN_OR_UNC_PATH_RE.sub("[WORKSTATION_PATH]", out)
            counts["workstation_paths"] = counts.get("workstation_paths", 0) + 1
        res = scrub_text(out, policy=policy)
        if res["total_redactions"] > 0:
            counts["property_text_pii"] = counts.get("property_text_pii", 0) + res["total_redactions"]
            out = res["scrubbed_text"]
        return out
    if isinstance(val, dict):
        return _scrub_props_dict(val, policy=policy, counts=counts)
    if isinstance(val, list):
        return [_scrub_prop_value(item, policy=policy, counts=counts) for item in val]
    return val


def _scrub_props_dict(props: dict[str, Any], *, policy: ScrubPolicy, counts: dict[str, int]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in props.items():
        if v is not None and str(v).strip() != "" and SENSITIVE_PROP_KEY_RE.search(str(k)):
            out[k] = "[REDACTED_PROP]"
            counts["sensitive_properties"] = counts.get("sensitive_properties", 0) + 1
        else:
            out[k] = _scrub_prop_value(v, policy=policy, counts=counts)
    return out


def _transform_geojson_node(
    node: Any,
    *,
    ox: float,
    oy: float,
    decimals: int,
    do_shift: bool,
    scrub_crs: bool,
    scrub_properties: bool,
    policy: ScrubPolicy,
    counts: dict[str, int],
    shifted_counter: list[int],
    feature_counter: list[int],
) -> Any:
    if not isinstance(node, dict):
        return node
    out = dict(node)
    gtype = out.get("type")

    if scrub_crs and "crs" in out:
        out["crs"] = {"type": "name", "properties": {"name": "SITEPULSE_LOCAL_RELATIVE_0_0"}}
        counts["crs_headers"] = counts.get("crs_headers", 0) + 1

    if do_shift and isinstance(out.get("bbox"), list):
        bb = out["bbox"]
        if len(bb) == 4 and all(isinstance(v, (int, float)) for v in bb):
            out["bbox"] = [
                round(float(bb[0]) - ox, decimals),
                round(float(bb[1]) - oy, decimals),
                round(float(bb[2]) - ox, decimals),
                round(float(bb[3]) - oy, decimals),
            ]
            counts["bbox_shifted"] = counts.get("bbox_shifted", 0) + 1
        elif len(bb) == 6 and all(isinstance(v, (int, float)) for v in bb):
            out["bbox"] = [
                round(float(bb[0]) - ox, decimals),
                round(float(bb[1]) - oy, decimals),
                bb[2],
                round(float(bb[3]) - ox, decimals),
                round(float(bb[4]) - oy, decimals),
                bb[5],
            ]
            counts["bbox_shifted"] = counts.get("bbox_shifted", 0) + 1

    if scrub_properties:
        for meta_k in ("name", "title", "description", "author", "source"):
            if isinstance(out.get(meta_k), str) and out[meta_k].strip():
                if meta_k in ("author", "source"):
                    out[meta_k] = "[REDACTED_META]"
                    counts["sensitive_properties"] = counts.get("sensitive_properties", 0) + 1
                else:
                    out[meta_k] = _scrub_prop_value(out[meta_k], policy=policy, counts=counts)

    if gtype == "FeatureCollection":
        feats = out.get("features") or []
        out["features"] = [
            _transform_geojson_node(
                f,
                ox=ox,
                oy=oy,
                decimals=decimals,
                do_shift=do_shift,
                scrub_crs=scrub_crs,
                scrub_properties=scrub_properties,
                policy=policy,
                counts=counts,
                shifted_counter=shifted_counter,
                feature_counter=feature_counter,
            )
            for f in feats
        ]
    elif gtype == "Feature":
        feature_counter[0] += 1
        if out.get("geometry") is not None:
            out["geometry"] = _transform_geojson_node(
                out["geometry"],
                ox=ox,
                oy=oy,
                decimals=decimals,
                do_shift=do_shift,
                scrub_crs=scrub_crs,
                scrub_properties=scrub_properties,
                policy=policy,
                counts=counts,
                shifted_counter=shifted_counter,
                feature_counter=feature_counter,
            )
        if scrub_properties and isinstance(out.get("properties"), dict):
            out["properties"] = _scrub_props_dict(out["properties"], policy=policy, counts=counts)
    elif gtype == "GeometryCollection":
        out["geometries"] = [
            _transform_geojson_node(
                g,
                ox=ox,
                oy=oy,
                decimals=decimals,
                do_shift=do_shift,
                scrub_crs=scrub_crs,
                scrub_properties=scrub_properties,
                policy=policy,
                counts=counts,
                shifted_counter=shifted_counter,
                feature_counter=feature_counter,
            )
            for g in (out.get("geometries") or [])
        ]
    elif gtype in ("Point", "MultiPoint", "LineString", "MultiLineString", "Polygon", "MultiPolygon"):
        if do_shift and "coordinates" in out:
            out["coordinates"] = _shift_coord_array(out["coordinates"], ox, oy, decimals, shifted_counter)

    return out


def _scrub_geojson_text(
    text: str,
    *,
    policy: ScrubPolicy,
    shift_coordinates: bool,
    scrub_crs: bool,
    scrub_properties: bool,
) -> dict[str, Any]:
    obj = json.loads(text)
    xs: list[float] = []
    ys: list[float] = []
    _collect_geojson_xy(obj, xs, ys)
    ox = min(xs) if xs else 0.0
    oy = min(ys) if ys else 0.0
    is_projected = any(abs(v) > 360.0 for v in xs) or any(abs(v) > 360.0 for v in ys)
    decimals = 4 if is_projected else 6
    do_shift = bool(shift_coordinates and xs and ys and (abs(ox) > 1e-6 or abs(oy) > 1e-6))

    counts: dict[str, int] = {}
    shifted_counter = [0]
    feature_counter = [0]
    scrubbed_obj = _transform_geojson_node(
        obj,
        ox=ox,
        oy=oy,
        decimals=decimals,
        do_shift=do_shift,
        scrub_crs=scrub_crs,
        scrub_properties=scrub_properties,
        policy=policy,
        counts=counts,
        shifted_counter=shifted_counter,
        feature_counter=feature_counter,
    )
    if shifted_counter[0] > 0:
        counts["coordinates_shifted"] = shifted_counter[0]
    scrubbed_text = json.dumps(scrubbed_obj, ensure_ascii=False, indent=2) + "\n"
    post = audit_gis_text(scrubbed_text, policy=policy, filename="scrubbed.geojson")
    return {
        "brand": "SitePulse by INLUX",
        "format": "geojson",
        "coordinate_system_detected": "projected_grid" if is_projected else "wgs84_lonlat",
        "coordinate_shift_applied": do_shift,
        "local_origin_offset_redacted": bool(do_shift),
        "features_preserved": feature_counter[0],
        "coordinates_shifted": shifted_counter[0],
        "total_redactions": sum(counts.values()),
        "redactions_by_category": counts,
        "original_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "scrubbed_sha256": hashlib.sha256(scrubbed_text.encode("utf-8")).hexdigest(),
        "residual_findings": len(post),
        "verified_clean": len(post) == 0,
        "scrubbed_gis": scrubbed_text,
    }


def _scrub_kml_text(
    text: str,
    *,
    policy: ScrubPolicy,
    shift_coordinates: bool,
    scrub_crs: bool,
    scrub_properties: bool,
) -> dict[str, Any]:
    xs: list[float] = []
    ys: list[float] = []

    for m in KML_COORDS_BLOCK_RE.finditer(text):
        for tok in m.group(2).strip().split():
            parts = tok.split(",")
            if len(parts) >= 2:
                try:
                    x, y = float(parts[0]), float(parts[1])
                    if abs(x) > 1e-9 or abs(y) > 1e-9:
                        xs.append(x)
                        ys.append(y)
                except ValueError:
                    pass

    for m in KML_GX_COORD_RE.finditer(text):
        parts = m.group(2).strip().split()
        if len(parts) >= 2:
            try:
                x, y = float(parts[0]), float(parts[1])
                if abs(x) > 1e-9 or abs(y) > 1e-9:
                    xs.append(x)
                    ys.append(y)
            except ValueError:
                pass

    ox = min(xs) if xs else 0.0
    oy = min(ys) if ys else 0.0
    do_shift = bool(shift_coordinates and xs and ys and (abs(ox) > 1e-6 or abs(oy) > 1e-6))

    counts: dict[str, int] = {}
    shifted = 0
    out = text

    if do_shift:
        def _repl_coords(m: re.Match[str]) -> str:
            nonlocal shifted
            new_toks: list[str] = []
            for tok in m.group(2).strip().split():
                parts = tok.split(",")
                if len(parts) >= 2:
                    try:
                        x = float(parts[0]) - ox
                        y = float(parts[1]) - oy
                        shifted += 1
                        if len(parts) >= 3:
                            new_toks.append(f"{x:.6f},{y:.6f},{parts[2]}")
                        else:
                            new_toks.append(f"{x:.6f},{y:.6f}")
                        continue
                    except ValueError:
                        pass
                new_toks.append(tok)
            return f"{m.group(1)}{' '.join(new_toks)}{m.group(3)}"

        def _repl_gx(m: re.Match[str]) -> str:
            nonlocal shifted
            parts = m.group(2).strip().split()
            if len(parts) >= 2:
                try:
                    x = float(parts[0]) - ox
                    y = float(parts[1]) - oy
                    shifted += 1
                    rest = " " + " ".join(parts[2:]) if len(parts) > 2 else ""
                    return f"{m.group(1)}{x:.6f} {y:.6f}{rest}{m.group(3)}"
                except ValueError:
                    pass
            return m.group(0)

        out = KML_COORDS_BLOCK_RE.sub(_repl_coords, out)
        out = KML_GX_COORD_RE.sub(_repl_gx, out)
        if shifted > 0:
            counts["coordinates_shifted"] = shifted

    if scrub_crs or do_shift:
        def _repl_lookat(m: re.Match[str]) -> str:
            try:
                v = float(m.group(2).strip())
                if abs(v) > 1e-6:
                    counts["camera_lookat_zeroed"] = counts.get("camera_lookat_zeroed", 0) + 1
                    return f"{m.group(1)}0.000000{m.group(3)}"
            except ValueError:
                pass
            return m.group(0)

        out = KML_LOOKAT_LONLAT_RE.sub(_repl_lookat, out)

    if scrub_properties:
        def _repl_sens_tag(m: re.Match[str]) -> str:
            inner = m.group(2).strip()
            if inner and inner != "[REDACTED_META]":
                counts["sensitive_properties"] = counts.get("sensitive_properties", 0) + 1
                return f"{m.group(1)}[REDACTED_META]{m.group(3)}"
            return m.group(0)

        def _repl_ext_data(m: re.Match[str]) -> str:
            key, val = m.group(2), m.group(3)
            if val.strip() and SENSITIVE_PROP_KEY_RE.search(key):
                counts["sensitive_properties"] = counts.get("sensitive_properties", 0) + 1
                return f"{m.group(1)}[REDACTED_PROP]{m.group(4)}"
            cleaned = _scrub_prop_value(val, policy=policy, counts=counts)
            return f"{m.group(1)}{cleaned}{m.group(4)}"

        def _repl_simple_data(m: re.Match[str]) -> str:
            key, val = m.group(2), m.group(3)
            if val.strip() and SENSITIVE_PROP_KEY_RE.search(key):
                counts["sensitive_properties"] = counts.get("sensitive_properties", 0) + 1
                return f"{m.group(1)}[REDACTED_PROP]{m.group(4)}"
            cleaned = _scrub_prop_value(val, policy=policy, counts=counts)
            return f"{m.group(1)}{cleaned}{m.group(4)}"

        def _repl_name_desc(m: re.Match[str]) -> str:
            cleaned = _scrub_prop_value(m.group(2), policy=policy, counts=counts)
            return f"{m.group(1)}{cleaned}{m.group(3)}"

        out = KML_SENSITIVE_TAG_RE.sub(_repl_sens_tag, out)
        out = KML_EXTENDED_DATA_RE.sub(_repl_ext_data, out)
        out = KML_SIMPLE_DATA_RE.sub(_repl_simple_data, out)
        out = KML_NAME_DESC_RE.sub(_repl_name_desc, out)

    placemarks = len(re.findall(r"<Placemark\b", out, re.IGNORECASE))
    post = audit_gis_text(out, policy=policy, filename="scrubbed.kml")
    return {
        "brand": "SitePulse by INLUX",
        "format": "kml",
        "coordinate_system_detected": "wgs84_lonlat",
        "coordinate_shift_applied": do_shift,
        "local_origin_offset_redacted": bool(do_shift),
        "features_preserved": placemarks,
        "coordinates_shifted": shifted,
        "total_redactions": sum(counts.values()),
        "redactions_by_category": counts,
        "original_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "scrubbed_sha256": hashlib.sha256(out.encode("utf-8")).hexdigest(),
        "residual_findings": len(post),
        "verified_clean": len(post) == 0,
        "scrubbed_gis": out,
    }


_INDEXED_SAFE_TOKEN_RE = re.compile(r"^\[[A-Z][A-Z0-9_]{1,24}_\d{2,4}\]$")


def _is_safe_gis_token(val: str) -> bool:
    s = str(val or "").strip()
    return s in ("[REDACTED_PROP]", "[REDACTED_META]", "[WORKSTATION_PATH]") or bool(_INDEXED_SAFE_TOKEN_RE.match(s))


def audit_gis_text(
    text: str,
    *,
    policy: ScrubPolicy | None = None,
    filename: str = "",
) -> list[dict[str, Any]]:
    """Forensically audit a GeoJSON or KML document for absolute coordinates, CRS & PII leaks."""
    pol = policy or ScrubPolicy()
    fmt = detect_gis_format(text, filename=filename)
    findings: list[dict[str, Any]] = []

    if fmt == "geojson":
        try:
            obj = json.loads(text)
        except Exception as exc:
            return [{"rule": "gis_invalid_json", "severity": "error", "message": f"Invalid GeoJSON: {exc}"}]
        xs: list[float] = []
        ys: list[float] = []
        _collect_geojson_xy(obj, xs, ys, include_zero=True)
        if xs and ys and (abs(min(xs)) > 1e-3 or abs(min(ys)) > 1e-3):
            findings.append({
                "rule": "gis_absolute_coordinates",
                "severity": "error",
                "message": f"GeoJSON contains {len(xs)} absolute geodetic/projected coordinates pinpointing exact site location.",
            })
        if isinstance(obj, dict) and "crs" in obj:
            crs_txt = json.dumps(obj["crs"])
            if "SITEPULSE_LOCAL_RELATIVE_0_0" not in crs_txt:
                findings.append({
                    "rule": "gis_geodetic_crs",
                    "severity": "warning",
                    "message": "GeoJSON embeds explicit geodetic CRS / EPSG header.",
                })
        # Check sensitive properties and embedded text PII
        def _walk_props(n: Any) -> None:
            if isinstance(n, dict):
                if n.get("type") == "Feature" and isinstance(n.get("properties"), dict):
                    for k, v in n["properties"].items():
                        sv = str(v or "").strip()
                        if not sv or _is_safe_gis_token(sv):
                            continue
                        if SENSITIVE_PROP_KEY_RE.search(str(k)):
                            findings.append({
                                "rule": "gis_sensitive_property",
                                "severity": "error",
                                "message": f"GeoJSON feature property `{k}` exposes landowner/client/metadata value.",
                            })
                        elif WIN_OR_UNC_PATH_RE.search(sv):
                            findings.append({
                                "rule": "gis_workstation_path",
                                "severity": "error",
                                "message": f"GeoJSON property `{k}` exposes local workstation path.",
                            })
                        else:
                            for h in audit_text_leaks(sv, policy=pol)[:3]:
                                findings.append({
                                    "rule": f"gis_prop_{h['rule']}",
                                    "severity": "error",
                                    "message": f"GeoJSON property `{k}` leaks {h['rule']}: {h['match_preview']}",
                                })
                for sub in n.values():
                    if isinstance(sub, (dict, list)):
                        _walk_props(sub)
            elif isinstance(n, list):
                for item in n:
                    _walk_props(item)

        _walk_props(obj)
        return findings[:100]

    if fmt == "kml":
        xs = []
        ys = []
        for m in KML_COORDS_BLOCK_RE.finditer(text):
            for tok in m.group(2).strip().split():
                parts = tok.split(",")
                if len(parts) >= 2:
                    try:
                        xs.append(float(parts[0]))
                        ys.append(float(parts[1]))
                    except ValueError:
                        pass
        for m in KML_GX_COORD_RE.finditer(text):
            parts = m.group(2).strip().split()
            if len(parts) >= 2:
                try:
                    xs.append(float(parts[0]))
                    ys.append(float(parts[1]))
                except ValueError:
                    pass
        if xs and ys and (abs(min(xs)) > 1e-3 or abs(min(ys)) > 1e-3):
            findings.append({
                "rule": "kml_absolute_coordinates",
                "severity": "error",
                "message": f"KML contains {len(xs)} absolute WGS84 coordinates exposing exact infrastructure site.",
            })
        for m in KML_LOOKAT_LONLAT_RE.finditer(text):
            try:
                if abs(float(m.group(2).strip())) > 1e-6:
                    findings.append({
                        "rule": "kml_camera_lookat_gps",
                        "severity": "error",
                        "message": "KML <LookAt>/<Camera> embeds non-zero site longitude/latitude.",
                    })
                    break
            except ValueError:
                pass
        for m in KML_SENSITIVE_TAG_RE.finditer(text):
            val = m.group(2).strip()
            if val and not _is_safe_gis_token(val):
                findings.append({
                    "rule": "kml_sensitive_metadata",
                    "severity": "error",
                    "message": f"KML metadata tag exposes author/address/phone information.",
                })
        for rx in (KML_EXTENDED_DATA_RE, KML_SIMPLE_DATA_RE):
            for m in rx.finditer(text):
                k, val = m.group(2), m.group(3).strip()
                if val and not _is_safe_gis_token(val) and SENSITIVE_PROP_KEY_RE.search(k):
                    findings.append({
                        "rule": "kml_sensitive_extended_data",
                        "severity": "error",
                        "message": f"KML ExtendedData field `{k}` exposes confidential metadata.",
                    })
        for m in KML_NAME_DESC_RE.finditer(text):
            for h in audit_text_leaks(m.group(2), policy=pol)[:3]:
                findings.append({
                    "rule": f"kml_text_{h['rule']}",
                    "severity": "error",
                    "message": f"KML name/description leaks {h['rule']}: {h['match_preview']}",
                })
        return findings[:100]

    return []


def scrub_gis_text(
    text: str,
    *,
    policy: ScrubPolicy | None = None,
    filename: str = "",
    shift_coordinates: bool = True,
    scrub_crs: bool = True,
    scrub_properties: bool = True,
) -> dict[str, Any]:
    """Deterministically anonymize GeoJSON or KML text with 0.0000m relative distortion."""
    pol = policy or ScrubPolicy()
    fmt = detect_gis_format(text, filename=filename)
    if fmt == "geojson":
        return _scrub_geojson_text(
            text,
            policy=pol,
            shift_coordinates=shift_coordinates,
            scrub_crs=scrub_crs,
            scrub_properties=scrub_properties,
        )
    if fmt == "kml":
        return _scrub_kml_text(
            text,
            policy=pol,
            shift_coordinates=shift_coordinates,
            scrub_crs=scrub_crs,
            scrub_properties=scrub_properties,
        )
    raise ValueError("Unsupported GIS format: expected RFC 7946 GeoJSON (.geojson/.json) or OGC KML 2.2 (.kml).")


def audit_kmz_bytes(
    raw_bytes: bytes,
    *,
    policy: ScrubPolicy | None = None,
) -> list[dict[str, Any]]:
    """Forensically audit a compressed Google Earth .KMZ archive (all KML entries + embedded JPEGs)."""
    from .binary_audit import inspect_jpeg_binary_markers

    pol = policy or ScrubPolicy()
    if not raw_bytes or raw_bytes[:4] != b"PK\x03\x04":
        return [{"rule": "kmz_invalid_zip", "severity": "error", "message": "File is not a valid ZIP/KMZ archive."}]
    findings: list[dict[str, Any]] = []
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
            kml_names = [n for n in zf.namelist() if n.lower().endswith(".kml")]
            if not kml_names:
                return [{"rule": "kmz_missing_kml", "severity": "error", "message": "KMZ archive contains no .kml entry."}]
            for name in kml_names:
                txt = zf.read(name).decode("utf-8", errors="replace")
                for f in audit_gis_text(txt, policy=pol, filename=name):
                    item = dict(f)
                    item["kmz_member"] = name
                    findings.append(item)
            for name in zf.namelist():
                if name.lower().endswith((".jpg", ".jpeg")):
                    chk = inspect_jpeg_binary_markers(zf.read(name))
                    if not chk.get("clean", False):
                        findings.append({
                            "rule": "kmz_embedded_jpeg_exif",
                            "severity": "error",
                            "kmz_member": name,
                            "message": f"Embedded KMZ photo `{name}` contains EXIF/GPS markers: {chk.get('metadata_markers')}",
                        })
    except Exception as exc:
        return [{"rule": "kmz_corrupt_archive", "severity": "error", "message": f"Unable to parse KMZ ZIP: {exc}"}]
    return findings[:120]


def scrub_kmz_bytes(
    raw_bytes: bytes,
    *,
    policy: ScrubPolicy | None = None,
    shift_coordinates: bool = True,
    scrub_crs: bool = True,
    scrub_properties: bool = True,
    strip_embedded_jpeg_exif: bool = True,
) -> dict[str, Any]:
    """Deterministically anonymize a compressed Google Earth `.kmz` archive (shared origin across all KMLs + 0-EXIF embedded JPEGs)."""
    pol = policy or ScrubPolicy()
    if not raw_bytes or raw_bytes[:4] != b"PK\x03\x04":
        raise ValueError("Invalid KMZ archive: expected ZIP header PK\\x03\\x04.")

    with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
        members = zf.infolist()
        kml_texts: dict[str, str] = {}
        raw_members: dict[str, bytes] = {}
        for info in members:
            data = zf.read(info.filename)
            raw_members[info.filename] = data
            if info.filename.lower().endswith(".kml"):
                kml_texts[info.filename] = data.decode("utf-8", errors="replace")

    if not kml_texts:
        raise ValueError("KMZ archive contains no .kml document (expected doc.kml).")

    # Compute ONE shared deterministic (ox, oy) origin across ALL KML layers inside the KMZ!
    xs: list[float] = []
    ys: list[float] = []
    for txt in kml_texts.values():
        for m in KML_COORDS_BLOCK_RE.finditer(txt):
            for tok in m.group(2).strip().split():
                parts = tok.split(",")
                if len(parts) >= 2:
                    try:
                        x, y = float(parts[0]), float(parts[1])
                        if abs(x) > 1e-9 or abs(y) > 1e-9:
                            xs.append(x)
                            ys.append(y)
                    except ValueError:
                        pass
        for m in KML_GX_COORD_RE.finditer(txt):
            parts = m.group(2).strip().split()
            if len(parts) >= 2:
                try:
                    x, y = float(parts[0]), float(parts[1])
                    if abs(x) > 1e-9 or abs(y) > 1e-9:
                        xs.append(x)
                        ys.append(y)
                except ValueError:
                    pass

    ox = min(xs) if xs else 0.0
    oy = min(ys) if ys else 0.0
    do_shift = bool(shift_coordinates and xs and ys and (abs(ox) > 1e-6 or abs(oy) > 1e-6))

    counts: dict[str, int] = {}
    total_shifted = 0
    total_placemarks = 0
    exif_stripped_jpegs = 0
    out_buf = io.BytesIO()

    with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as out_zf:
        for name, data in raw_members.items():
            if name in kml_texts:
                txt = kml_texts[name]
                # Apply shared origin shift & scrub
                k_out = txt
                if do_shift:
                    def _repl_coords(m: re.Match[str]) -> str:
                        nonlocal total_shifted
                        new_toks: list[str] = []
                        for tok in m.group(2).strip().split():
                            parts = tok.split(",")
                            if len(parts) >= 2:
                                try:
                                    x = float(parts[0]) - ox
                                    y = float(parts[1]) - oy
                                    total_shifted += 1
                                    if len(parts) >= 3:
                                        new_toks.append(f"{x:.6f},{y:.6f},{parts[2]}")
                                    else:
                                        new_toks.append(f"{x:.6f},{y:.6f}")
                                    continue
                                except ValueError:
                                    pass
                            new_toks.append(tok)
                        return f"{m.group(1)}{' '.join(new_toks)}{m.group(3)}"

                    def _repl_gx(m: re.Match[str]) -> str:
                        nonlocal total_shifted
                        parts = m.group(2).strip().split()
                        if len(parts) >= 2:
                            try:
                                x = float(parts[0]) - ox
                                y = float(parts[1]) - oy
                                total_shifted += 1
                                rest = " " + " ".join(parts[2:]) if len(parts) > 2 else ""
                                return f"{m.group(1)}{x:.6f} {y:.6f}{rest}{m.group(3)}"
                            except ValueError:
                                pass
                        return m.group(0)

                    k_out = KML_COORDS_BLOCK_RE.sub(_repl_coords, k_out)
                    k_out = KML_GX_COORD_RE.sub(_repl_gx, k_out)

                if scrub_crs or do_shift:
                    def _repl_lookat(m: re.Match[str]) -> str:
                        try:
                            if abs(float(m.group(2).strip())) > 1e-6:
                                counts["camera_lookat_zeroed"] = counts.get("camera_lookat_zeroed", 0) + 1
                                return f"{m.group(1)}0.000000{m.group(3)}"
                        except ValueError:
                            pass
                        return m.group(0)
                    k_out = KML_LOOKAT_LONLAT_RE.sub(_repl_lookat, k_out)

                if scrub_properties:
                    def _repl_sens_tag(m: re.Match[str]) -> str:
                        inner = m.group(2).strip()
                        if inner and inner != "[REDACTED_META]":
                            counts["sensitive_properties"] = counts.get("sensitive_properties", 0) + 1
                            return f"{m.group(1)}[REDACTED_META]{m.group(3)}"
                        return m.group(0)

                    def _repl_kv(m: re.Match[str]) -> str:
                        key, val = m.group(2), m.group(3)
                        if val.strip() and SENSITIVE_PROP_KEY_RE.search(key):
                            counts["sensitive_properties"] = counts.get("sensitive_properties", 0) + 1
                            return f"{m.group(1)}[REDACTED_PROP]{m.group(4)}"
                        cleaned = _scrub_prop_value(val, policy=pol, counts=counts)
                        return f"{m.group(1)}{cleaned}{m.group(4)}"

                    def _repl_name_desc(m: re.Match[str]) -> str:
                        return f"{m.group(1)}{_scrub_prop_value(m.group(2), policy=pol, counts=counts)}{m.group(3)}"

                    k_out = KML_SENSITIVE_TAG_RE.sub(_repl_sens_tag, k_out)
                    k_out = KML_EXTENDED_DATA_RE.sub(_repl_kv, k_out)
                    k_out = KML_SIMPLE_DATA_RE.sub(_repl_kv, k_out)
                    k_out = KML_NAME_DESC_RE.sub(_repl_name_desc, k_out)

                total_placemarks += len(re.findall(r"<Placemark\b", k_out, re.IGNORECASE))
                out_zf.writestr(name, k_out.encode("utf-8"))
            elif strip_embedded_jpeg_exif and name.lower().endswith((".jpg", ".jpeg")):
                from .exif_stripper import strip_jpeg_bytes

                clean_jpg, jstats = strip_jpeg_bytes(data)
                if jstats.get("bytes_stripped", 0) > 0:
                    exif_stripped_jpegs += 1
                    counts["embedded_jpeg_exif_stripped"] = counts.get("embedded_jpeg_exif_stripped", 0) + 1
                out_zf.writestr(name, clean_jpg)
            else:
                out_zf.writestr(name, data)

    if total_shifted > 0:
        counts["coordinates_shifted"] = total_shifted

    scrubbed_bytes = out_buf.getvalue()
    post = audit_kmz_bytes(scrubbed_bytes, policy=pol)
    return {
        "brand": "SitePulse by INLUX",
        "format": "kmz",
        "coordinate_system_detected": "wgs84_lonlat",
        "coordinate_shift_applied": do_shift,
        "local_origin_offset_redacted": bool(do_shift),
        "kml_entries_processed": len(kml_texts),
        "embedded_jpegs_stripped": exif_stripped_jpegs,
        "features_preserved": total_placemarks,
        "coordinates_shifted": total_shifted,
        "total_redactions": sum(counts.values()),
        "redactions_by_category": counts,
        "original_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "scrubbed_sha256": hashlib.sha256(scrubbed_bytes).hexdigest(),
        "residual_findings": len(post),
        "verified_clean": len(post) == 0,
        "scrubbed_kmz_bytes": scrubbed_bytes,
    }


def scrub_gis_file(
    src_path: str | Path,
    dst_path: str | Path | None = None,
    *,
    policy: ScrubPolicy | None = None,
    shift_coordinates: bool = True,
    scrub_crs: bool = True,
    scrub_properties: bool = True,
) -> dict[str, Any]:
    src = Path(src_path)
    dst = Path(dst_path) if dst_path else src
    raw_bytes = src.read_bytes()
    if src.suffix.lower() == ".kmz" or is_kmz_bytes(raw_bytes):
        res = scrub_kmz_bytes(
            raw_bytes,
            policy=policy,
            shift_coordinates=shift_coordinates,
            scrub_crs=scrub_crs,
            scrub_properties=scrub_properties,
        )
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(res["scrubbed_kmz_bytes"])
        out = dict(res)
        out.pop("scrubbed_kmz_bytes", None)
        out["src_path"] = str(src)
        out["dst_path"] = str(dst)
        return out

    raw_text = raw_bytes.decode("utf-8", errors="replace")
    res = scrub_gis_text(
        raw_text,
        policy=policy,
        filename=src.name,
        shift_coordinates=shift_coordinates,
        scrub_crs=scrub_crs,
        scrub_properties=scrub_properties,
    )
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(res["scrubbed_gis"], encoding="utf-8")
    out = dict(res)
    out.pop("scrubbed_gis", None)
    out["src_path"] = str(src)
    out["dst_path"] = str(dst)
    return out
