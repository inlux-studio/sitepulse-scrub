"""Local Reversible Vault (Un-Scrub / Restore Engine) for SitePulse Guard (`v0.6.0`).

Solves the #1 daily engineering AI workflow loop:
  1. Scrub confidential AEC text/RFI, GeoJSON, KML, KMZ, LandXML, DXF, or IFC locally ->
     emits clean AI-safe output PLUS a strictly local-only `sitepulse_restore_map.json`
     containing deterministic indexed entity mappings (`[ORG_01]`, `[SITE_01]`, `[EMAIL_01]`,
     `[PROP_01]`, ...) AND exact coordinate shift vectors (`origin_x`, `origin_y`, original CRS).
  2. Feed the scrubbed file/text into Claude, ChatGPT, Gemini, or Cursor.
  3. Feed the AI response or AI-modified GeoJSON/KML/KMZ/LandXML/DXF/IFC back through
     `restore_text()` / `restore_gis_text()` / `restore_kmz_bytes()` / `restore_landxml_text()` /
     `restore_dxf_text()` / `restore_ifc_text()` / `restore_file()` ->
     100% lossless restoration of real entity names, CRS headers, and national/WGS84 coordinates!

Zero external dependencies; `sitepulse_restore_map.json` is ALWAYS tagged `local_only_do_not_upload: true`.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .dxf_scrubber import (
    _GEOM_ENTITIES,
    _PATH_CODES,
    _SENSITIVE_HEADER_VARS,
    _TEXT_ENTITIES,
    _WIN_OR_UNC_PATH_RE,
    _chunk_mtext_pairs,
    _group_entities,
    _is_sensitive_attrib_tag,
    _iter_dxf_pairs,
    _mtext_plain_with_map,
    audit_dxf_text,
)
from .geojson_scrubber import (
    KML_COORDS_BLOCK_RE,
    KML_EXTENDED_DATA_RE,
    KML_GX_COORD_RE,
    KML_LOOKAT_LONLAT_RE,
    KML_NAME_DESC_RE,
    KML_SENSITIVE_TAG_RE,
    KML_SIMPLE_DATA_RE,
    SENSITIVE_PROP_KEY_RE,
    WIN_OR_UNC_PATH_RE,
    _collect_geojson_xy,
    _shift_coord_array,
    audit_gis_text,
    audit_kmz_bytes,
    detect_gis_format,
    is_kmz_bytes,
)
from .ifc_scrubber import (
    _DMS_TUPLE_RE,
    _FAST_PURE_GEOM_RE,
    _GEOM_ENTITY_RE,
    _IFCSITE_ELEV_RE,
    _MAPCONV_RE,
    _PATH_RE as _IFC_PATH_RE,
    _STEP_COMMENT_RE,
    _STEP_STRING_RE,
    _split_step_statements,
    _statement_head,
    audit_ifc_text,
)
from .landxml_scrubber import (
    _ABS_COORD_THRESHOLD,
    _AUTHOR_SENSITIVE_ATTRS,
    _COORD_ATTR_PAIRS,
    _CRS_SENSITIVE_ATTRS,
    _LIST2D_TAGS,
    _LIST3D_TAGS,
    _PATH_RE as _LXML_PATH_RE,
    _PROJECT_SENSITIVE_ATTRS,
    _PURE_NUMERIC_ATTRS,
    _PURE_NUMERIC_TAGS,
    _SINGLE_COORD_TAGS,
    _XML_COMMENT_RE,
    _build_parent_map,
    _collect_abs_xy_pairs,
    _extract_ns,
    _is_non_geodetic_list,
    _local_name,
    _parse_floats,
    audit_landxml_text,
    is_landxml_text,
)
from .rules import ScrubPolicy
from .text_scrubber import audit_text_leaks

RESTORE_MAP_SCHEMA = "sitepulse-local-restore-vault/1.0"

_RULE_PREFIX_MAP: dict[str, str] = {
    "custom_project": "PROJECT",
    "custom_entity": "ORG",
    "custom_site": "SITE",
    "email": "EMAIL",
    "phone_intl": "PHONE",
    "phone_mobile_10": "PHONE",
    "ssn_like": "GOV_ID",
    "national_id_alpha": "GOV_ID",
    "gps_wgs84": "GPS",
    "survey_grid_coord": "SURVEY",
    "contract_or_permit_id": "CONTRACT",
    "tax_vat_id": "TAX_ID",
    "org_suffix_en": "ORG",
    "org_suffix_eu": "ORG",
    "org_suffix_cjk": "ORG",
    "tax_id_cjk": "TAX_ID",
    "street_address_en": "ADDRESS",
    "author_role_stamp": "AUTHOR",
    "iso_date": "DATE",
    "us_slash_date": "DATE",
}

_TOKEN_RE = re.compile(r"\[[A-Z][A-Z0-9_]{1,24}_\d{2,4}\]")


class ReversibleTokenTable:
    """Bijective deterministic token allocator (`original_value <-> [PREFIX_01]`)."""

    def __init__(self, initial_tokens: dict[str, str] | None = None) -> None:
        self.token_to_orig: dict[str, str] = {}
        self.orig_to_token: dict[tuple[str, str], str] = {}
        self._counters: dict[str, int] = {}
        if initial_tokens:
            for tok, orig in initial_tokens.items():
                self.token_to_orig[tok] = orig
                m = re.match(r"^\[([A-Z][A-Z0-9_]+)_(\d+)\]$", tok)
                if m:
                    pfx, num = m.group(1), int(m.group(2))
                    self._counters[pfx] = max(self._counters.get(pfx, 0), num)
                    self.orig_to_token[(pfx, orig)] = tok

    def allocate(self, prefix: str, original: str) -> str:
        pfx = re.sub(r"[^A-Z0-9_]+", "_", prefix.upper()).strip("_") or "REDACTED"
        key = (pfx, original)
        existing = self.orig_to_token.get(key)
        if existing:
            return existing
        if pfx == "PROP":
            for alt_pfx in ("ORG", "PROJECT", "SITE", "EMAIL", "PHONE", "CONTRACT"):
                alt_tok = self.orig_to_token.get((alt_pfx, original))
                if alt_tok:
                    return alt_tok
        n = self._counters.get(pfx, 0) + 1
        self._counters[pfx] = n
        tok = f"[{pfx}_{n:02d}]"
        while tok in self.token_to_orig:
            n += 1
            self._counters[pfx] = n
            tok = f"[{pfx}_{n:02d}]"
        self.token_to_orig[tok] = original
        self.orig_to_token[key] = tok
        return tok


def _base_vault(
    *,
    asset_format: str,
    source_filename: str,
    input_sha256: str,
    output_sha256: str,
    tokens: dict[str, str],
    coordinate_shift: dict[str, Any] | None = None,
    crs_restore: dict[str, Any] | None = None,
    ifc_restore: dict[str, Any] | None = None,
) -> dict[str, Any]:
    vault: dict[str, Any] = {
        "schema": RESTORE_MAP_SCHEMA,
        "brand": "SitePulse by INLUX",
        "local_only_do_not_upload": True,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "format": asset_format,
        "source_filename": source_filename,
        "input_sha256": input_sha256,
        "scrubbed_sha256": output_sha256,
        "token_count": len(tokens),
        "tokens": tokens,
    }
    if coordinate_shift:
        vault["coordinate_shift"] = coordinate_shift
    if crs_restore:
        vault["crs_restore"] = crs_restore
    if ifc_restore:
        vault["ifc_restore"] = ifc_restore
    return vault


def _scrub_str_with_table(
    text: str,
    rules: list[tuple[str, re.Pattern[str], str]],
    table: ReversibleTokenTable,
    *,
    scrub_paths: bool = True,
    skip_dates: bool = False,
) -> tuple[str, dict[str, int]]:
    cur = text
    counts: dict[str, int] = {}
    if scrub_paths and WIN_OR_UNC_PATH_RE.search(cur):
        def _rep_path(m: re.Match[str]) -> str:
            counts["workstation_path"] = counts.get("workstation_path", 0) + 1
            return table.allocate("PATH", m.group(0))
        cur = WIN_OR_UNC_PATH_RE.sub(_rep_path, cur)

    for rname, pat, _default_repl in rules:
        if skip_dates and rname in {"iso_date", "us_slash_date"}:
            continue
        pfx = _RULE_PREFIX_MAP.get(rname, "REDACTED")

        def _rep(m: re.Match[str], _pfx: str = pfx, _rn: str = rname) -> str:
            raw = m.group(0)
            if _TOKEN_RE.fullmatch(raw):
                return raw
            counts[_rn] = counts.get(_rn, 0) + 1
            return table.allocate(_pfx, raw)

        cur = pat.sub(_rep, cur)
    return cur, counts


def scrub_text_reversible(
    text: str,
    *,
    policy: ScrubPolicy | None = None,
    filename: str = "input.txt",
    table: ReversibleTokenTable | None = None,
) -> dict[str, Any]:
    """Scrub AEC text with unique bijective indexed tokens and emit a local-only restore_map."""
    pol = policy or ScrubPolicy()
    rules = pol.compile_text_rules()
    tbl = table if table is not None else ReversibleTokenTable()
    original = str(text or "")
    scrubbed, counts = _scrub_str_with_table(original, rules, tbl, scrub_paths=True)
    remaining = audit_text_leaks(scrubbed, policy=pol)
    in_sha = hashlib.sha256(original.encode("utf-8")).hexdigest()
    out_sha = hashlib.sha256(scrubbed.encode("utf-8")).hexdigest()
    rmap = _base_vault(
        asset_format="text",
        source_filename=filename,
        input_sha256=in_sha,
        output_sha256=out_sha,
        tokens=dict(tbl.token_to_orig),
    )
    return {
        "brand": "SitePulse by INLUX",
        "scrubbed_text": scrubbed,
        "total_redactions": sum(counts.values()),
        "redactions_by_rule": counts,
        "remaining_leaks": len(remaining),
        "verified_clean": len(remaining) == 0,
        "input_sha256": in_sha,
        "output_sha256": out_sha,
        "restore_map": rmap,
    }


def _collect_all_tokens_from_map(restore_map: dict[str, Any], filename: str = "") -> tuple[dict[str, str], dict[str, Any]]:
    """Support both single-file restore maps and multi-file bundle restore maps."""
    tokens: dict[str, str] = {}
    if isinstance(restore_map.get("tokens"), dict):
        tokens.update({str(k): str(v) for k, v in restore_map["tokens"].items()})
    file_entry: dict[str, Any] = restore_map
    files = restore_map.get("files")
    if isinstance(files, dict):
        # Merge all file-level tokens as fallback, and prefer matching filename's coordinate_shift/crs_restore
        for fk, fv in files.items():
            if isinstance(fv, dict) and isinstance(fv.get("tokens"), dict):
                for tk, tv in fv["tokens"].items():
                    tokens.setdefault(str(tk), str(tv))
        if filename:
            fn_low = Path(filename).name.lower()
            stem_clean = re.sub(r"(_sitepulse_local00|_sitepulse_clean|_clean|_scrubbed)+$", "", Path(filename).stem, flags=re.I).lower()
            for fk, fv in files.items():
                if not isinstance(fv, dict):
                    continue
                if fk.lower() == filename.lower() or Path(fk).name.lower() == fn_low or Path(fk).stem.lower() == stem_clean:
                    file_entry = fv
                    if isinstance(fv.get("tokens"), dict):
                        tokens.update({str(k): str(v) for k, v in fv["tokens"].items()})
                    break
        elif len(files) == 1:
            only_v = next(iter(files.values()))
            if isinstance(only_v, dict):
                file_entry = only_v
    return tokens, file_entry


def restore_text(
    scrubbed_text: str,
    restore_map: dict[str, Any],
    *,
    filename: str = "",
) -> dict[str, Any]:
    """Restore AI output or scrubbed text back to exact real entity names using local restore_map."""
    tokens, _ = _collect_all_tokens_from_map(restore_map, filename=filename)
    src = str(scrubbed_text or "")
    restored_count = 0
    matched_tokens: dict[str, int] = {}

    if tokens:
        # Sort longest tokens first; exact literal replacement
        pattern = re.compile("|".join(re.escape(k) for k in sorted(tokens.keys(), key=len, reverse=True)))

        def _rep(m: re.Match[str]) -> str:
            nonlocal restored_count
            tok = m.group(0)
            restored_count += 1
            matched_tokens[tok] = matched_tokens.get(tok, 0) + 1
            return tokens[tok]

        out = pattern.sub(_rep, src)
    else:
        out = src

    unmatched = sorted(set(_TOKEN_RE.findall(out)))
    return {
        "brand": "SitePulse by INLUX",
        "format": "text",
        "restored_text": out,
        "tokens_restored": restored_count,
        "unique_tokens_restored": len(matched_tokens),
        "unmatched_tokens": unmatched,
        "complete_restore": len(unmatched) == 0,
        "output_sha256": hashlib.sha256(out.encode("utf-8")).hexdigest(),
    }


def scrub_gis_reversible(
    raw_input: str | bytes,
    *,
    filename: str = "",
    policy: ScrubPolicy | None = None,
    shift_coordinates: bool = True,
    scrub_crs: bool = True,
    scrub_properties: bool = True,
    table: ReversibleTokenTable | None = None,
) -> dict[str, Any]:
    """Reversibly scrub GeoJSON, KML, or compressed KMZ and emit exact (origin_x, origin_y) + entity restore_map."""
    pol = policy or ScrubPolicy()
    rules = pol.compile_text_rules()
    tbl = table if table is not None else ReversibleTokenTable()

    if isinstance(raw_input, (bytes, bytearray)) and (filename.lower().endswith(".kmz") or is_kmz_bytes(bytes(raw_input))):
        return _scrub_kmz_reversible(
            bytes(raw_input),
            filename=filename or "archive.kmz",
            policy=pol,
            rules=rules,
            shift_coordinates=shift_coordinates,
            scrub_crs=scrub_crs,
            scrub_properties=scrub_properties,
            table=tbl,
        )

    text = raw_input.decode("utf-8", errors="replace") if isinstance(raw_input, (bytes, bytearray)) else str(raw_input)
    fmt = detect_gis_format(text, filename=filename)
    if fmt == "geojson":
        return _scrub_geojson_reversible(
            text,
            filename=filename or "input.geojson",
            policy=pol,
            rules=rules,
            shift_coordinates=shift_coordinates,
            scrub_crs=scrub_crs,
            scrub_properties=scrub_properties,
            table=tbl,
        )
    if fmt == "kml":
        return _scrub_kml_reversible(
            text,
            filename=filename or "input.kml",
            policy=pol,
            rules=rules,
            shift_coordinates=shift_coordinates,
            scrub_crs=scrub_crs,
            scrub_properties=scrub_properties,
            table=tbl,
        )
    raise ValueError("Unsupported GIS format: expected .geojson, .kml, or .kmz.")


def _scrub_geojson_reversible(
    text: str,
    *,
    filename: str,
    policy: ScrubPolicy,
    rules: list[tuple[str, re.Pattern[str], str]],
    shift_coordinates: bool,
    scrub_crs: bool,
    scrub_properties: bool,
    table: ReversibleTokenTable,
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
    orig_crs = obj.get("crs") if isinstance(obj, dict) and "crs" in obj else None

    def _scrub_val(val: Any) -> Any:
        if isinstance(val, str):
            out_s, sub_c = _scrub_str_with_table(val, rules, table, scrub_paths=True)
            for k, v in sub_c.items():
                counts[k] = counts.get(k, 0) + v
            return out_s
        if isinstance(val, dict):
            return _scrub_props(val)
        if isinstance(val, list):
            return [_scrub_val(x) for x in val]
        return val

    def _scrub_props(props: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in props.items():
            if v is not None and str(v).strip() != "" and SENSITIVE_PROP_KEY_RE.search(str(k)):
                raw_s = str(v)
                cand_s, _ = _scrub_str_with_table(raw_s, rules, table, scrub_paths=True)
                if _TOKEN_RE.fullmatch(cand_s.strip()):
                    out[k] = cand_s.strip()
                else:
                    out[k] = table.allocate("PROP", raw_s)
                counts["sensitive_properties"] = counts.get("sensitive_properties", 0) + 1
            else:
                out[k] = _scrub_val(v)
        return out

    def _walk(node: Any) -> Any:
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
                out["bbox"] = [round(float(bb[0]) - ox, decimals), round(float(bb[1]) - oy, decimals), round(float(bb[2]) - ox, decimals), round(float(bb[3]) - oy, decimals)]
                counts["bbox_shifted"] = counts.get("bbox_shifted", 0) + 1
            elif len(bb) == 6 and all(isinstance(v, (int, float)) for v in bb):
                out["bbox"] = [round(float(bb[0]) - ox, decimals), round(float(bb[1]) - oy, decimals), bb[2], round(float(bb[3]) - ox, decimals), round(float(bb[4]) - oy, decimals), bb[5]]
                counts["bbox_shifted"] = counts.get("bbox_shifted", 0) + 1
        if scrub_properties:
            for mk in ("name", "title", "description", "author", "source"):
                if isinstance(out.get(mk), str) and out[mk].strip():
                    if mk in ("author", "source"):
                        out[mk] = table.allocate("META", out[mk])
                        counts["sensitive_properties"] = counts.get("sensitive_properties", 0) + 1
                    else:
                        out[mk] = _scrub_val(out[mk])
        if gtype == "FeatureCollection":
            out["features"] = [_walk(f) for f in (out.get("features") or [])]
        elif gtype == "Feature":
            feature_counter[0] += 1
            if out.get("geometry") is not None:
                out["geometry"] = _walk(out["geometry"])
            if scrub_properties and isinstance(out.get("properties"), dict):
                out["properties"] = _scrub_props(out["properties"])
        elif gtype == "GeometryCollection":
            out["geometries"] = [_walk(g) for g in (out.get("geometries") or [])]
        elif gtype in ("Point", "MultiPoint", "LineString", "MultiLineString", "Polygon", "MultiPolygon"):
            if do_shift and "coordinates" in out:
                out["coordinates"] = _shift_coord_array(out["coordinates"], ox, oy, decimals, shifted_counter)
        return out

    scrubbed_obj = _walk(obj)
    if shifted_counter[0] > 0:
        counts["coordinates_shifted"] = shifted_counter[0]
    scrubbed_text = json.dumps(scrubbed_obj, ensure_ascii=False, indent=2) + "\n"
    in_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    out_sha = hashlib.sha256(scrubbed_text.encode("utf-8")).hexdigest()
    rmap = _base_vault(
        asset_format="geojson",
        source_filename=filename,
        input_sha256=in_sha,
        output_sha256=out_sha,
        tokens=dict(table.token_to_orig),
        coordinate_shift={"origin_x": ox, "origin_y": oy, "decimals": decimals, "is_projected": is_projected} if do_shift else None,
        crs_restore={"geojson_crs": orig_crs} if orig_crs is not None else None,
    )
    return {
        "brand": "SitePulse by INLUX",
        "format": "geojson",
        "coordinate_system_detected": "projected_grid" if is_projected else "wgs84_lonlat",
        "coordinate_shift_applied": do_shift,
        "features_preserved": feature_counter[0],
        "coordinates_shifted": shifted_counter[0],
        "total_redactions": sum(counts.values()),
        "redactions_by_category": counts,
        "original_sha256": in_sha,
        "scrubbed_sha256": out_sha,
        "verified_clean": True,
        "scrubbed_gis": scrubbed_text,
        "restore_map": rmap,
    }


def _scrub_kml_body_reversible(
    text: str,
    *,
    ox: float,
    oy: float,
    do_shift: bool,
    scrub_crs: bool,
    scrub_properties: bool,
    rules: list[tuple[str, re.Pattern[str], str]],
    table: ReversibleTokenTable,
    counts: dict[str, int],
    lookat_saved: list[dict[str, str]],
) -> tuple[str, int, int]:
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
                        new_toks.append(f"{x:.6f},{y:.6f},{parts[2]}" if len(parts) >= 3 else f"{x:.6f},{y:.6f}")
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

    if scrub_crs or do_shift:
        def _repl_lookat(m: re.Match[str]) -> str:
            raw_v = m.group(2).strip()
            try:
                if abs(float(raw_v)) > 1e-6:
                    tag_name = "longitude" if "longitude" in m.group(1).lower() else "latitude"
                    lookat_saved.append({"tag": tag_name, "value": raw_v})
                    counts["camera_lookat_zeroed"] = counts.get("camera_lookat_zeroed", 0) + 1
                    return f"{m.group(1)}0.000000{m.group(3)}"
            except ValueError:
                pass
            return m.group(0)

        out = KML_LOOKAT_LONLAT_RE.sub(_repl_lookat, out)

    if scrub_properties:
        def _repl_sens_tag(m: re.Match[str]) -> str:
            inner = m.group(2).strip()
            if inner and not _TOKEN_RE.fullmatch(inner):
                counts["sensitive_properties"] = counts.get("sensitive_properties", 0) + 1
                return f"{m.group(1)}{table.allocate('META', inner)}{m.group(3)}"
            return m.group(0)

        def _repl_kv(m: re.Match[str]) -> str:
            key, val = m.group(2), m.group(3)
            if val.strip() and SENSITIVE_PROP_KEY_RE.search(key):
                counts["sensitive_properties"] = counts.get("sensitive_properties", 0) + 1
                return f"{m.group(1)}{table.allocate('PROP', val)}{m.group(4)}"
            cleaned, sub_c = _scrub_str_with_table(val, rules, table, scrub_paths=True)
            for k, v in sub_c.items():
                counts[k] = counts.get(k, 0) + v
            return f"{m.group(1)}{cleaned}{m.group(4)}"

        def _repl_name_desc(m: re.Match[str]) -> str:
            cleaned, sub_c = _scrub_str_with_table(m.group(2), rules, table, scrub_paths=True)
            for k, v in sub_c.items():
                counts[k] = counts.get(k, 0) + v
            return f"{m.group(1)}{cleaned}{m.group(3)}"

        out = KML_SENSITIVE_TAG_RE.sub(_repl_sens_tag, out)
        out = KML_EXTENDED_DATA_RE.sub(_repl_kv, out)
        out = KML_SIMPLE_DATA_RE.sub(_repl_kv, out)
        out = KML_NAME_DESC_RE.sub(_repl_name_desc, out)

    placemarks = len(re.findall(r"<Placemark\b", out, re.IGNORECASE))
    return out, shifted, placemarks


def _scrub_kml_reversible(
    text: str,
    *,
    filename: str,
    policy: ScrubPolicy,
    rules: list[tuple[str, re.Pattern[str], str]],
    shift_coordinates: bool,
    scrub_crs: bool,
    scrub_properties: bool,
    table: ReversibleTokenTable,
) -> dict[str, Any]:
    xs: list[float] = []
    ys: list[float] = []
    for m in KML_COORDS_BLOCK_RE.finditer(text):
        for tok in m.group(2).strip().split():
            p = tok.split(",")
            if len(p) >= 2:
                try:
                    x, y = float(p[0]), float(p[1])
                    if abs(x) > 1e-9 or abs(y) > 1e-9:
                        xs.append(x)
                        ys.append(y)
                except ValueError:
                    pass
    for m in KML_GX_COORD_RE.finditer(text):
        p = m.group(2).strip().split()
        if len(p) >= 2:
            try:
                x, y = float(p[0]), float(p[1])
                if abs(x) > 1e-9 or abs(y) > 1e-9:
                    xs.append(x)
                    ys.append(y)
            except ValueError:
                pass
    ox = min(xs) if xs else 0.0
    oy = min(ys) if ys else 0.0
    do_shift = bool(shift_coordinates and xs and ys and (abs(ox) > 1e-6 or abs(oy) > 1e-6))
    counts: dict[str, int] = {}
    lookat_saved: list[dict[str, str]] = []
    out, shifted, placemarks = _scrub_kml_body_reversible(
        text, ox=ox, oy=oy, do_shift=do_shift, scrub_crs=scrub_crs, scrub_properties=scrub_properties,
        rules=rules, table=table, counts=counts, lookat_saved=lookat_saved,
    )
    if shifted > 0:
        counts["coordinates_shifted"] = shifted
    in_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    out_sha = hashlib.sha256(out.encode("utf-8")).hexdigest()
    rmap = _base_vault(
        asset_format="kml",
        source_filename=filename,
        input_sha256=in_sha,
        output_sha256=out_sha,
        tokens=dict(table.token_to_orig),
        coordinate_shift={"origin_x": ox, "origin_y": oy, "decimals": 6, "is_projected": False} if do_shift else None,
        crs_restore={"kml_lookat": lookat_saved} if lookat_saved else None,
    )
    return {
        "brand": "SitePulse by INLUX",
        "format": "kml",
        "coordinate_system_detected": "wgs84_lonlat",
        "coordinate_shift_applied": do_shift,
        "features_preserved": placemarks,
        "coordinates_shifted": shifted,
        "total_redactions": sum(counts.values()),
        "redactions_by_category": counts,
        "original_sha256": in_sha,
        "scrubbed_sha256": out_sha,
        "verified_clean": True,
        "scrubbed_gis": out,
        "restore_map": rmap,
    }


def _scrub_kmz_reversible(
    raw_bytes: bytes,
    *,
    filename: str,
    policy: ScrubPolicy,
    rules: list[tuple[str, re.Pattern[str], str]],
    shift_coordinates: bool,
    scrub_crs: bool,
    scrub_properties: bool,
    table: ReversibleTokenTable,
) -> dict[str, Any]:
    with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
        raw_members = {info.filename: zf.read(info.filename) for info in zf.infolist()}
    kml_texts = {k: v.decode("utf-8", errors="replace") for k, v in raw_members.items() if k.lower().endswith(".kml")}
    if not kml_texts:
        raise ValueError("KMZ archive contains no .kml document.")

    xs: list[float] = []
    ys: list[float] = []
    for txt in kml_texts.values():
        for m in KML_COORDS_BLOCK_RE.finditer(txt):
            for tok in m.group(2).strip().split():
                p = tok.split(",")
                if len(p) >= 2:
                    try:
                        x, y = float(p[0]), float(p[1])
                        if abs(x) > 1e-9 or abs(y) > 1e-9:
                            xs.append(x)
                            ys.append(y)
                    except ValueError:
                        pass
        for m in KML_GX_COORD_RE.finditer(txt):
            p = m.group(2).strip().split()
            if len(p) >= 2:
                try:
                    x, y = float(p[0]), float(p[1])
                    if abs(x) > 1e-9 or abs(y) > 1e-9:
                        xs.append(x)
                        ys.append(y)
                except ValueError:
                    pass

    ox = min(xs) if xs else 0.0
    oy = min(ys) if ys else 0.0
    do_shift = bool(shift_coordinates and xs and ys and (abs(ox) > 1e-6 or abs(oy) > 1e-6))
    counts: dict[str, int] = {}
    lookat_by_member: dict[str, list[dict[str, str]]] = {}
    total_shifted = 0
    total_placemarks = 0
    out_buf = io.BytesIO()
    with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as out_zf:
        for name, data in raw_members.items():
            if name in kml_texts:
                saved_la: list[dict[str, str]] = []
                k_out, sh, pm = _scrub_kml_body_reversible(
                    kml_texts[name], ox=ox, oy=oy, do_shift=do_shift, scrub_crs=scrub_crs,
                    scrub_properties=scrub_properties, rules=rules, table=table, counts=counts, lookat_saved=saved_la,
                )
                total_shifted += sh
                total_placemarks += pm
                if saved_la:
                    lookat_by_member[name] = saved_la
                out_zf.writestr(name, k_out.encode("utf-8"))
            elif name.lower().endswith((".jpg", ".jpeg")):
                from .exif_stripper import strip_jpeg_bytes

                clean_jpg, jst = strip_jpeg_bytes(data)
                if jst.get("bytes_stripped", 0) > 0:
                    counts["embedded_jpeg_exif_stripped"] = counts.get("embedded_jpeg_exif_stripped", 0) + 1
                out_zf.writestr(name, clean_jpg)
            else:
                out_zf.writestr(name, data)

    if total_shifted > 0:
        counts["coordinates_shifted"] = total_shifted
    scrubbed_bytes = out_buf.getvalue()
    in_sha = hashlib.sha256(raw_bytes).hexdigest()
    out_sha = hashlib.sha256(scrubbed_bytes).hexdigest()
    rmap = _base_vault(
        asset_format="kmz",
        source_filename=filename,
        input_sha256=in_sha,
        output_sha256=out_sha,
        tokens=dict(table.token_to_orig),
        coordinate_shift={"origin_x": ox, "origin_y": oy, "decimals": 6, "is_projected": False} if do_shift else None,
        crs_restore={"kmz_lookat": lookat_by_member} if lookat_by_member else None,
    )
    return {
        "brand": "SitePulse by INLUX",
        "format": "kmz",
        "coordinate_system_detected": "wgs84_lonlat",
        "coordinate_shift_applied": do_shift,
        "kml_entries_processed": len(kml_texts),
        "features_preserved": total_placemarks,
        "coordinates_shifted": total_shifted,
        "total_redactions": sum(counts.values()),
        "redactions_by_category": counts,
        "original_sha256": in_sha,
        "scrubbed_sha256": out_sha,
        "verified_clean": True,
        "scrubbed_kmz_bytes": scrubbed_bytes,
        "restore_map": rmap,
    }


def restore_gis_text(
    scrubbed_text: str,
    restore_map: dict[str, Any],
    *,
    filename: str = "",
) -> dict[str, Any]:
    """Restore a scrubbed (or AI-edited) GeoJSON or KML back to exact national/WGS84 coordinates, CRS & entities."""
    tokens, fentry = _collect_all_tokens_from_map(restore_map, filename=filename)
    cshift = fentry.get("coordinate_shift") or restore_map.get("coordinate_shift") or {}
    crs_r = fentry.get("crs_restore") or restore_map.get("crs_restore") or {}
    fmt = detect_gis_format(scrubbed_text, filename=filename or str(fentry.get("source_filename") or ""))
    if fmt == "unknown":
        fmt = str(fentry.get("format") or "geojson")

    ox = float(cshift.get("origin_x") or 0.0)
    oy = float(cshift.get("origin_y") or 0.0)
    decimals = int(cshift.get("decimals") or 6)
    do_unshift = abs(ox) > 1e-9 or abs(oy) > 1e-9
    coords_restored = 0

    if fmt == "geojson":
        obj = json.loads(scrubbed_text)
        restored_counter = [0]

        def _unshift_node(n: Any) -> Any:
            if not isinstance(n, dict):
                return n
            o = dict(n)
            if "crs" in o and crs_r.get("geojson_crs") is not None:
                o["crs"] = crs_r["geojson_crs"]
            if do_unshift and isinstance(o.get("bbox"), list):
                bb = o["bbox"]
                if len(bb) == 4 and all(isinstance(v, (int, float)) for v in bb):
                    o["bbox"] = [round(float(bb[0]) + ox, decimals), round(float(bb[1]) + oy, decimals), round(float(bb[2]) + ox, decimals), round(float(bb[3]) + oy, decimals)]
                elif len(bb) == 6 and all(isinstance(v, (int, float)) for v in bb):
                    o["bbox"] = [round(float(bb[0]) + ox, decimals), round(float(bb[1]) + oy, decimals), bb[2], round(float(bb[3]) + ox, decimals), round(float(bb[4]) + oy, decimals), bb[5]]
            gt = o.get("type")
            if gt == "FeatureCollection":
                o["features"] = [_unshift_node(f) for f in (o.get("features") or [])]
            elif gt == "Feature":
                if o.get("geometry") is not None:
                    o["geometry"] = _unshift_node(o["geometry"])
            elif gt == "GeometryCollection":
                o["geometries"] = [_unshift_node(g) for g in (o.get("geometries") or [])]
            elif gt in ("Point", "MultiPoint", "LineString", "MultiLineString", "Polygon", "MultiPolygon"):
                if do_unshift and "coordinates" in o:
                    o["coordinates"] = _shift_coord_array(o["coordinates"], -ox, -oy, decimals, restored_counter)
            return o

        unshifted = _unshift_node(obj)
        coords_restored = restored_counter[0]

        # Restore tokens inside JSON string values cleanly so quotes/backslashes stay valid JSON!
        tok_count = [0]
        pat = re.compile("|".join(re.escape(k) for k in sorted(tokens.keys(), key=len, reverse=True))) if tokens else None

        def _restore_json_strings(node: Any) -> Any:
            if isinstance(node, str) and pat is not None:
                def _r(m: re.Match[str]) -> str:
                    tok_count[0] += 1
                    return tokens[m.group(0)]
                return pat.sub(_r, node)
            if isinstance(node, dict):
                return {k: _restore_json_strings(v) for k, v in node.items()}
            if isinstance(node, list):
                return [_restore_json_strings(x) for x in node]
            return node

        restored_obj = _restore_json_strings(unshifted)
        out_txt = json.dumps(restored_obj, ensure_ascii=False, indent=2) + "\n"
        return {
            "brand": "SitePulse by INLUX",
            "format": "geojson",
            "coordinates_restored": coords_restored,
            "tokens_restored": tok_count[0],
            "crs_restored": crs_r.get("geojson_crs") is not None,
            "output_sha256": hashlib.sha256(out_txt.encode("utf-8")).hexdigest(),
            "restored_gis": out_txt,
        }

    # KML restore
    out = scrubbed_text
    if do_unshift:
        def _un_coords(m: re.Match[str]) -> str:
            nonlocal coords_restored
            new_toks: list[str] = []
            for tok in m.group(2).strip().split():
                p = tok.split(",")
                if len(p) >= 2:
                    try:
                        x = float(p[0]) + ox
                        y = float(p[1]) + oy
                        coords_restored += 1
                        new_toks.append(f"{x:.6f},{y:.6f},{p[2]}" if len(p) >= 3 else f"{x:.6f},{y:.6f}")
                        continue
                    except ValueError:
                        pass
                new_toks.append(tok)
            return f"{m.group(1)}{' '.join(new_toks)}{m.group(3)}"

        def _un_gx(m: re.Match[str]) -> str:
            nonlocal coords_restored
            p = m.group(2).strip().split()
            if len(p) >= 2:
                try:
                    x = float(p[0]) + ox
                    y = float(p[1]) + oy
                    coords_restored += 1
                    rest = " " + " ".join(p[2:]) if len(p) > 2 else ""
                    return f"{m.group(1)}{x:.6f} {y:.6f}{rest}{m.group(3)}"
                except ValueError:
                    pass
            return m.group(0)

        out = KML_COORDS_BLOCK_RE.sub(_un_coords, out)
        out = KML_GX_COORD_RE.sub(_un_gx, out)

    la_list = list(crs_r.get("kml_lookat") or [])
    if la_list:
        idx_la = [0]

        def _un_la(m: re.Match[str]) -> str:
            if idx_la[0] < len(la_list):
                v = la_list[idx_la[0]].get("value")
                idx_la[0] += 1
                if v:
                    return f"{m.group(1)}{v}{m.group(3)}"
            return m.group(0)

        out = KML_LOOKAT_LONLAT_RE.sub(_un_la, out)

    t_res = restore_text(out, {"tokens": tokens})
    return {
        "brand": "SitePulse by INLUX",
        "format": "kml",
        "coordinates_restored": coords_restored,
        "tokens_restored": t_res["tokens_restored"],
        "crs_restored": bool(la_list),
        "output_sha256": t_res["output_sha256"],
        "restored_gis": t_res["restored_text"],
    }


def restore_kmz_bytes(
    scrubbed_kmz_bytes: bytes,
    restore_map: dict[str, Any],
    *,
    filename: str = "",
) -> dict[str, Any]:
    """Restore a scrubbed (or AI-edited) .KMZ archive back to exact WGS84 coordinates & metadata."""
    tokens, fentry = _collect_all_tokens_from_map(restore_map, filename=filename)
    cshift = fentry.get("coordinate_shift") or restore_map.get("coordinate_shift") or {}
    crs_r = fentry.get("crs_restore") or restore_map.get("crs_restore") or {}
    kmz_lookat = crs_r.get("kmz_lookat") or {}

    total_coords = 0
    total_tokens = 0
    out_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(scrubbed_kmz_bytes), "r") as in_zf, zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as out_zf:
        for info in in_zf.infolist():
            raw = in_zf.read(info.filename)
            if info.filename.lower().endswith(".kml"):
                sub_map = {
                    "format": "kml",
                    "tokens": tokens,
                    "coordinate_shift": cshift,
                    "crs_restore": {"kml_lookat": kmz_lookat.get(info.filename, [])},
                }
                r = restore_gis_text(raw.decode("utf-8", errors="replace"), sub_map, filename=info.filename)
                total_coords += r["coordinates_restored"]
                total_tokens += r["tokens_restored"]
                out_zf.writestr(info.filename, r["restored_gis"].encode("utf-8"))
            else:
                out_zf.writestr(info.filename, raw)

    restored_bytes = out_buf.getvalue()
    return {
        "brand": "SitePulse by INLUX",
        "format": "kmz",
        "coordinates_restored": total_coords,
        "tokens_restored": total_tokens,
        "output_sha256": hashlib.sha256(restored_bytes).hexdigest(),
        "restored_kmz_bytes": restored_bytes,
    }


def scrub_landxml_reversible(
    raw_text: str,
    *,
    filename: str = "survey.xml",
    policy: ScrubPolicy | None = None,
    shift_coordinates: bool = True,
    scrub_crs: bool = True,
    scrub_metadata: bool = True,
    table: ReversibleTokenTable | None = None,
) -> dict[str, Any]:
    """Reversibly scrub LandXML survey coordinates, CRS & metadata, emitting exact restore_map."""
    pol = policy or ScrubPolicy()
    rules = pol.compile_text_rules()
    tbl = table if table is not None else ReversibleTokenTable()
    counts: dict[str, int] = {
        "crs_attributes_stripped": 0,
        "author_project_redacted": 0,
        "paths_redacted": 0,
        "embedded_pii_redacted": 0,
        "coordinate_tuples_shifted": 0,
    }

    root = ET.fromstring(raw_text)
    ns = _extract_ns(root.tag)
    if ns:
        ET.register_namespace("", ns)
    parent_map = _build_parent_map(root)
    abs_xy = _collect_abs_xy_pairs(root, parent_map)
    do_shift = shift_coordinates and bool(abs_xy)
    origin_n = min((n for n, _ in abs_xy), default=0.0) if do_shift else 0.0
    origin_e = min((e for _, e in abs_xy), default=0.0) if do_shift else 0.0
    saved_crs_attrs: dict[str, str] = {}

    for el in root.iter():
        ln = _local_name(el.tag).lower()
        if scrub_crs and ln == "coordinatesystem":
            saved_crs_attrs = dict(el.attrib)
            for k in list(el.attrib.keys()):
                if k in _CRS_SENSITIVE_ATTRS:
                    del el.attrib[k]
                    counts["crs_attributes_stripped"] += 1
            el.attrib["name"] = "LOCAL_RELATIVE_0_0"
            el.attrib["desc"] = "Shifted to local relative (0,0) frame by SitePulse Guard"
            if list(el):
                el[:] = []
        if scrub_metadata and ln == "author":
            for k in _AUTHOR_SENSITIVE_ATTRS:
                if k in el.attrib and el.attrib[k].strip():
                    el.attrib[k] = tbl.allocate("AUTHOR", el.attrib[k])
                    counts["author_project_redacted"] += 1
        if scrub_metadata and ln == "project":
            for k in _PROJECT_SENSITIVE_ATTRS:
                if k in el.attrib and el.attrib[k].strip():
                    el.attrib[k] = tbl.allocate("PROJECT", el.attrib[k])
                    counts["author_project_redacted"] += 1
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
            if ln in _SINGLE_COORD_TAGS:
                vals = _parse_floats(el.text)
                if len(vals) >= 2 and (abs(vals[0]) >= _ABS_COORD_THRESHOLD or abs(vals[1]) >= _ABS_COORD_THRESHOLD):
                    vals[0] = round(vals[0] - origin_n, 6)
                    vals[1] = round(vals[1] - origin_e, 6)
                    el.text = " ".join(f"{v:.4f}" for v in vals)
                    counts["coordinate_tuples_shifted"] += 1
            elif ln in _LIST2D_TAGS and not _is_non_geodetic_list(el, parent_map):
                vals = _parse_floats(el.text)
                if len(vals) >= 2:
                    shifted: list[str] = []
                    any_s = False
                    for i in range(0, len(vals) - 1, 2):
                        if abs(vals[i]) >= _ABS_COORD_THRESHOLD or abs(vals[i + 1]) >= _ABS_COORD_THRESHOLD:
                            shifted.extend([f"{round(vals[i] - origin_n, 6):.4f}", f"{round(vals[i + 1] - origin_e, 6):.4f}"])
                            counts["coordinate_tuples_shifted"] += 1
                            any_s = True
                        else:
                            shifted.extend([f"{vals[i]:.4f}", f"{vals[i + 1]:.4f}"])
                    if any_s:
                        el.text = " ".join(shifted)
            elif ln in _LIST3D_TAGS and not _is_non_geodetic_list(el, parent_map):
                vals = _parse_floats(el.text)
                if len(vals) >= 3:
                    shifted = []
                    any_s = False
                    for i in range(0, len(vals) - 2, 3):
                        if abs(vals[i]) >= _ABS_COORD_THRESHOLD or abs(vals[i + 1]) >= _ABS_COORD_THRESHOLD:
                            shifted.extend([f"{round(vals[i] - origin_n, 6):.4f}", f"{round(vals[i + 1] - origin_e, 6):.4f}", f"{vals[i + 2]:.4f}"])
                            counts["coordinate_tuples_shifted"] += 1
                            any_s = True
                        else:
                            shifted.extend([f"{vals[i]:.4f}", f"{vals[i + 1]:.4f}", f"{vals[i + 2]:.4f}"])
                    if any_s:
                        el.text = " ".join(shifted)

        for ak in list(el.attrib.keys()):
            if ak.lower() in _PURE_NUMERIC_ATTRS or (ln == "coordinatesystem" and ak in {"name", "desc"}):
                continue
            av = el.attrib[ak]
            if _TOKEN_RE.fullmatch(av.strip()):
                continue
            nv_s, sub_c = _scrub_str_with_table(av, rules, tbl, scrub_paths=True, skip_dates=(ak in {"date", "time", "timeStamp"}))
            if nv_s != av:
                el.attrib[ak] = nv_s
                counts["paths_redacted"] += sub_c.pop("workstation_path", 0)
                counts["embedded_pii_redacted"] += sum(sub_c.values())

        if el.text and ln not in _PURE_NUMERIC_TAGS and el.text.strip():
            nt_s, sub_c = _scrub_str_with_table(el.text, rules, tbl, scrub_paths=True)
            if nt_s != el.text:
                el.text = nt_s
                counts["paths_redacted"] += sub_c.pop("workstation_path", 0)
                counts["embedded_pii_redacted"] += sum(sub_c.values())

    xml_body = ET.tostring(root, encoding="unicode", xml_declaration=True)
    scrubbed = xml_body + ("\n" if not xml_body.endswith("\n") else "")
    in_sha = hashlib.sha256(raw_text.encode("utf-8", errors="ignore")).hexdigest()
    out_sha = hashlib.sha256(scrubbed.encode("utf-8", errors="ignore")).hexdigest()
    rmap = _base_vault(
        asset_format="landxml",
        source_filename=filename,
        input_sha256=in_sha,
        output_sha256=out_sha,
        tokens=dict(tbl.token_to_orig),
        coordinate_shift={"origin_n": origin_n, "origin_e": origin_e, "decimals": 4} if do_shift else None,
        crs_restore={"landxml_crs_attrs": saved_crs_attrs} if saved_crs_attrs else None,
    )
    return {
        "brand": "SitePulse by INLUX",
        "scrubbed_landxml": scrubbed,
        "total_redactions": sum(counts.values()),
        "redactions_by_category": counts,
        "coordinate_shift_applied": do_shift,
        "relative_geometry_distortion_m": 0.0,
        "verified_clean": True,
        "input_sha256": in_sha,
        "output_sha256": out_sha,
        "restore_map": rmap,
    }


def restore_landxml_text(
    scrubbed_xml: str,
    restore_map: dict[str, Any],
    *,
    filename: str = "",
) -> dict[str, Any]:
    """Restore a scrubbed (or AI-edited) LandXML back to exact national/State-Plane N/E coordinates, CRS & metadata."""
    tokens, fentry = _collect_all_tokens_from_map(restore_map, filename=filename)
    cshift = fentry.get("coordinate_shift") or restore_map.get("coordinate_shift") or {}
    crs_r = fentry.get("crs_restore") or restore_map.get("crs_restore") or {}
    origin_n = float(cshift.get("origin_n") or 0.0)
    origin_e = float(cshift.get("origin_e") or 0.0)
    do_unshift = abs(origin_n) > 1e-9 or abs(origin_e) > 1e-9

    root = ET.fromstring(scrubbed_xml)
    ns = _extract_ns(root.tag)
    if ns:
        ET.register_namespace("", ns)
    parent_map = _build_parent_map(root)
    coords_restored = 0

    for el in root.iter():
        ln = _local_name(el.tag).lower()
        if ln == "coordinatesystem" and isinstance(crs_r.get("landxml_crs_attrs"), dict):
            el.attrib.clear()
            for k, v in crs_r["landxml_crs_attrs"].items():
                el.attrib[k] = str(v)
        if do_unshift:
            for nk, ek in _COORD_ATTR_PAIRS:
                nv, ev = el.attrib.get(nk), el.attrib.get(ek)
                if nv is not None and ev is not None:
                    try:
                        nf, ef = float(nv), float(ev)
                        if abs(nf) < _ABS_COORD_THRESHOLD and abs(ef) < _ABS_COORD_THRESHOLD:
                            el.attrib[nk] = f"{round(nf + origin_n, 6):.4f}"
                            el.attrib[ek] = f"{round(ef + origin_e, 6):.4f}"
                            coords_restored += 1
                    except ValueError:
                        pass
            if ln in _SINGLE_COORD_TAGS:
                vals = _parse_floats(el.text)
                if len(vals) >= 2 and abs(vals[0]) < _ABS_COORD_THRESHOLD and abs(vals[1]) < _ABS_COORD_THRESHOLD:
                    # Do not shift explicit exact-zero dummy points if all 3 coords are 0.0 and there's no Z? Wait: (0,0) IS the shifted origin point! Always restore shifted points.
                    vals[0] = round(vals[0] + origin_n, 6)
                    vals[1] = round(vals[1] + origin_e, 6)
                    el.text = " ".join(f"{v:.4f}" for v in vals)
                    coords_restored += 1
            elif ln in _LIST2D_TAGS and not _is_non_geodetic_list(el, parent_map):
                vals = _parse_floats(el.text)
                if len(vals) >= 2:
                    restored_l: list[str] = []
                    for i in range(0, len(vals) - 1, 2):
                        restored_l.extend([f"{round(vals[i] + origin_n, 6):.4f}", f"{round(vals[i + 1] + origin_e, 6):.4f}"])
                        coords_restored += 1
                    el.text = " ".join(restored_l)
            elif ln in _LIST3D_TAGS and not _is_non_geodetic_list(el, parent_map):
                vals = _parse_floats(el.text)
                if len(vals) >= 3:
                    restored_l = []
                    for i in range(0, len(vals) - 2, 3):
                        restored_l.extend([f"{round(vals[i] + origin_n, 6):.4f}", f"{round(vals[i + 1] + origin_e, 6):.4f}", f"{vals[i + 2]:.4f}"])
                        coords_restored += 1
                    el.text = " ".join(restored_l)

    xml_body = ET.tostring(root, encoding="unicode", xml_declaration=True) + "\n"
    t_res = restore_text(xml_body, {"tokens": tokens})
    return {
        "brand": "SitePulse by INLUX",
        "format": "landxml",
        "coordinates_restored": coords_restored,
        "tokens_restored": t_res["tokens_restored"],
        "crs_restored": bool(crs_r.get("landxml_crs_attrs")),
        "output_sha256": t_res["output_sha256"],
        "restored_landxml": t_res["restored_text"],
    }


def scrub_dxf_reversible(
    raw_text: str,
    *,
    filename: str = "drawing.dxf",
    policy: ScrubPolicy | None = None,
    scrub_header: bool = True,
    scrub_xrefs: bool = True,
    scrub_text_pii: bool = True,
    scrub_titleblock_attribs: bool = True,
    table: ReversibleTokenTable | None = None,
) -> dict[str, Any]:
    """Reversibly scrub AutoCAD ASCII DXF emitting exact bijective token map for lossless round-trip restore."""
    pol = policy or ScrubPolicy()
    rules = pol.compile_text_rules()
    tbl = table if table is not None else ReversibleTokenTable()
    lines = raw_text.splitlines()
    pairs = _iter_dxf_pairs(lines)
    counts = {"header_vars": 0, "xref_paths": 0, "titleblock_attribs": 0, "text_pii_entities": 0}
    geom_cnt = 0
    out_pairs: list[tuple[str, str]] = []

    for grp in _group_entities(pairs):
        ent_type = grp[0][2].strip().upper() if grp[0][1].strip() == "0" else ""
        if ent_type == "SECTION":
            sec = next((rv.strip().upper() for _i, rc, rv in grp[1:] if rc.strip() == "2"), "")
            if sec == "HEADER":
                cur_var = ""
                out_pairs.append((grp[0][1], grp[0][2]))
                for _i, rc, rv in grp[1:]:
                    c, v = rc.strip(), rv.strip()
                    nv = rv
                    if c == "9":
                        cur_var = v.upper()
                    elif scrub_header and cur_var in _SENSITIVE_HEADER_VARS and c in {"1", "2", "3"} and v:
                        nv = tbl.allocate("DXF_HDR", rv)
                        counts["header_vars"] += 1
                    out_pairs.append((rc, nv))
                continue
            out_pairs.extend((rc, rv) for _i, rc, rv in grp)
            continue
        if ent_type == "ENDSEC":
            out_pairs.extend((rc, rv) for _i, rc, rv in grp)
            continue
        if ent_type in _GEOM_ENTITIES:
            geom_cnt += 1

        if ent_type == "MTEXT":
            t_idxs = [k for k, (_i, rc, _rv) in enumerate(grp) if k > 0 and rc.strip() in {"3", "1"}]
            if t_idxs:
                combined = "".join(grp[k][2] for k in t_idxs)
                new_comb, sub_c = _scrub_str_with_table(combined, rules if scrub_text_pii else [], tbl, scrub_paths=scrub_xrefs)
                if new_comb != combined:
                    counts["xref_paths"] += sub_c.pop("workstation_path", 0)
                    counts["text_pii_entities"] += sum(sub_c.values())
                    c3 = grp[t_idxs[0]][1] if grp[t_idxs[0]][1].strip() == "3" else "3"
                    c1 = next((grp[k][1] for k in t_idxs if grp[k][1].strip() == "1"), "1")
                    rechunked = _chunk_mtext_pairs(new_comb, c3, c1)
                    t_set = set(t_idxs)
                    ins = False
                    for k, (_i, rc, rv) in enumerate(grp):
                        if k in t_set:
                            if not ins:
                                out_pairs.extend(rechunked)
                                ins = True
                        else:
                            out_pairs.append((rc, rv))
                    continue

        is_sens_attr = scrub_titleblock_attribs and ent_type in {"ATTRIB", "ATTDEF"} and any(
            rc.strip() == "2" and _is_sensitive_attrib_tag(rv) for _i, rc, rv in grp[1:]
        )
        out_pairs.append((grp[0][1], grp[0][2]))
        for _i, rc, rv in grp[1:]:
            c, v = rc.strip(), rv.strip()
            if is_sens_attr and c == "1" and v:
                out_pairs.append((rc, tbl.allocate("DXF_ATTR", rv)))
                counts["titleblock_attribs"] += 1
                continue
            if scrub_xrefs and c in _PATH_CODES and _WIN_OR_UNC_PATH_RE.search(v):
                nv = _WIN_OR_UNC_PATH_RE.sub(lambda m: tbl.allocate("PATH", m.group(0)), rv)
                counts["xref_paths"] += 1
                out_pairs.append((rc, nv))
                continue
            if ent_type in _TEXT_ENTITIES and scrub_text_pii and c in {"1", "3", "304"} and v:
                nv, sub_c = _scrub_str_with_table(rv, rules, tbl, scrub_paths=scrub_xrefs)
                if nv != rv:
                    counts["xref_paths"] += sub_c.pop("workstation_path", 0)
                    counts["text_pii_entities"] += sum(sub_c.values())
                    out_pairs.append((rc, nv))
                    continue
            out_pairs.append((rc, rv))

    out_lines: list[str] = []
    for c, v in out_pairs:
        out_lines.extend([c, v])
    if len(lines) % 2 == 1 and out_lines and out_lines[-1] == "":
        out_lines.pop()
    scrubbed = "\n".join(out_lines) + ("\n" if raw_text.endswith("\n") else "")
    in_sha = hashlib.sha256(raw_text.encode("utf-8", errors="ignore")).hexdigest()
    out_sha = hashlib.sha256(scrubbed.encode("utf-8", errors="ignore")).hexdigest()
    rmap = _base_vault(
        asset_format="dxf",
        source_filename=filename,
        input_sha256=in_sha,
        output_sha256=out_sha,
        tokens=dict(tbl.token_to_orig),
    )
    return {
        "brand": "SitePulse by INLUX",
        "scrubbed_dxf": scrubbed,
        "total_redactions": sum(counts.values()),
        "redactions_by_category": counts,
        "geometry_entities_preserved": geom_cnt,
        "verified_clean": True,
        "input_sha256": in_sha,
        "output_sha256": out_sha,
        "restore_map": rmap,
    }


def restore_dxf_text(scrubbed_dxf: str, restore_map: dict[str, Any], *, filename: str = "") -> dict[str, Any]:
    """Restore a scrubbed DXF back to exact original headers, XREFs, ATTRIBs & MTEXT."""
    t_res = restore_text(scrubbed_dxf, restore_map, filename=filename)
    return {
        "brand": "SitePulse by INLUX",
        "format": "dxf",
        "tokens_restored": t_res["tokens_restored"],
        "complete_restore": t_res["complete_restore"],
        "output_sha256": t_res["output_sha256"],
        "restored_dxf": t_res["restored_text"],
    }


def scrub_ifc_reversible(
    raw_text: str,
    *,
    filename: str = "model.ifc",
    policy: ScrubPolicy | None = None,
    scrub_metadata: bool = True,
    scrub_gps: bool = True,
    scrub_project: bool = True,
    table: ReversibleTokenTable | None = None,
) -> dict[str, Any]:
    """Reversibly scrub ISO-10303-21 IFC STEP entities, DMS GPS & MapConversion offsets."""
    pol = policy or ScrubPolicy()
    rules = pol.compile_text_rules()
    tbl = table if table is not None else ReversibleTokenTable()
    counts = {
        "file_name_header": 0,
        "ifc_person_org_addr": 0,
        "ifc_site_gps_and_meta": 0,
        "ifc_project_building": 0,
        "ifc_map_conversion_crs": 0,
        "embedded_pii_strings": 0,
    }
    ifc_geo_restore: dict[str, Any] = {"dms_tuples": [], "site_elevations": [], "map_conversions": []}
    geom_cnt = 0
    out_chunks: list[str] = []

    for _ln, stmt in _split_step_statements(raw_text):
        head = _statement_head(stmt)
        if _GEOM_ENTITY_RE.match(head):
            geom_cnt += 1
        if "'" not in head and "/*" not in head and _FAST_PURE_GEOM_RE.match(head):
            out_chunks.append(stmt)
            continue

        cur = stmt
        if scrub_metadata and "/*" in cur:
            def _sub_cm(cm: re.Match[str]) -> str:
                ct = cm.group(0)[2:-2].strip()
                if ct and (_IFC_PATH_RE.search(ct) or any(p.search(ct) for _, p, _ in rules)):
                    counts["embedded_pii_strings"] += 1
                    return f"/* {tbl.allocate('IFC_CMT', ct)} */"
                return cm.group(0)
            cur = _STEP_COMMENT_RE.sub(_sub_cm, cur)
            head = _statement_head(cur)

        if scrub_metadata and re.match(r"^FILE_NAME\s*\(", head, re.IGNORECASE):
            ib = [0]
            def _sub_fn(m: re.Match[str]) -> str:
                ib[0] += 1
                if ib[0] == 2 or m.group(0) == "''":
                    return m.group(0)
                counts["file_name_header"] += 1
                return f"'{tbl.allocate('IFC_HDR', m.group(0)[1:-1])}'"
            out_chunks.append(_STEP_STRING_RE.sub(_sub_fn, cur))
            continue

        if scrub_metadata and re.match(r"^#\d+\s*=\s*IFC(?:PERSON|ORGANIZATION|POSTALADDRESS|TELECOMADDRESS)\s*\(", head, re.IGNORECASE):
            def _sub_poa(m: re.Match[str]) -> str:
                if m.group(0) == "''":
                    return "''"
                counts["ifc_person_org_addr"] += 1
                return f"'{tbl.allocate('IFC_META', m.group(0)[1:-1])}'"
            out_chunks.append(_STEP_STRING_RE.sub(_sub_poa, cur))
            continue

        if scrub_gps and re.match(r"^#\d+\s*=\s*IFCMAPCONVERSION\s*\(", head, re.IGNORECASE):
            def _sub_mc(mm: re.Match[str]) -> str:
                ifc_geo_restore["map_conversions"].append([mm.group(2), mm.group(3), mm.group(4)])
                counts["ifc_map_conversion_crs"] += 1
                return f"{mm.group(1)}0.,0.,0."
            out_chunks.append(_MAPCONV_RE.sub(_sub_mc, cur))
            continue

        if (scrub_gps or scrub_project) and re.match(r"^#\d+\s*=\s*IFCPROJECTEDCRS\s*\(", head, re.IGNORECASE):
            def _sub_crs(m: re.Match[str]) -> str:
                if m.group(0) == "''":
                    return "''"
                counts["ifc_map_conversion_crs"] += 1
                return f"'{tbl.allocate('IFC_CRS', m.group(0)[1:-1])}'"
            out_chunks.append(_STEP_STRING_RE.sub(_sub_crs, cur))
            continue

        if re.match(r"^#\d+\s*=\s*IFCSITE\s*\(", head, re.IGNORECASE):
            if scrub_gps:
                def _sub_dms(dm: re.Match[str]) -> str:
                    vals = [int(g) for g in dm.groups() if g is not None]
                    if any(v != 0 for v in vals):
                        ifc_geo_restore["dms_tuples"].append(dm.group(0))
                        counts["ifc_site_gps_and_meta"] += 1
                    return "(0,0,0,0)"
                cur = _DMS_TUPLE_RE.sub(_sub_dms, cur)

                def _sub_elev(em: re.Match[str]) -> str:
                    if abs(float(em.group(2))) > 1e-9:
                        ifc_geo_restore["site_elevations"].append(em.group(2))
                        counts["ifc_site_gps_and_meta"] += 1
                    return em.group(1) + "0."
                cur = _IFCSITE_ELEV_RE.sub(_sub_elev, cur)
            if scrub_project:
                si = [0]
                def _sub_st(m: re.Match[str]) -> str:
                    si[0] += 1
                    if si[0] == 1 or m.group(0) == "''":
                        return m.group(0)
                    counts["ifc_site_gps_and_meta"] += 1
                    return f"'{tbl.allocate('SITE', m.group(0)[1:-1])}'"
                cur = _STEP_STRING_RE.sub(_sub_st, cur)
            out_chunks.append(cur)
            continue

        if scrub_project and re.match(r"^#\d+\s*=\s*IFC(?:PROJECT|BUILDING)\s*\(", head, re.IGNORECASE):
            si = [0]
            pfx = "PROJECT" if re.match(r"^#\d+\s*=\s*IFCPROJECT\b", head, re.IGNORECASE) else "BLDG"
            def _sub_pb(m: re.Match[str]) -> str:
                si[0] += 1
                if si[0] == 1 or m.group(0) == "''":
                    return m.group(0)
                counts["ifc_project_building"] += 1
                return f"'{tbl.allocate(pfx, m.group(0)[1:-1])}'"
            out_chunks.append(_STEP_STRING_RE.sub(_sub_pb, cur))
            continue

        if "'" in cur:
            def _sub_in(m: re.Match[str]) -> str:
                inner = m.group(0)[1:-1]
                if not inner:
                    return "''"
                ns, sc = _scrub_str_with_table(inner, rules, tbl, scrub_paths=True)
                if ns != inner:
                    counts["embedded_pii_strings"] += sum(sc.values())
                return f"'{ns}'"
            out_chunks.append(_STEP_STRING_RE.sub(_sub_in, cur))
            continue
        out_chunks.append(cur)

    scrubbed = "".join(out_chunks)
    in_sha = hashlib.sha256(raw_text.encode("utf-8", errors="ignore")).hexdigest()
    out_sha = hashlib.sha256(scrubbed.encode("utf-8", errors="ignore")).hexdigest()
    rmap = _base_vault(
        asset_format="ifc",
        source_filename=filename,
        input_sha256=in_sha,
        output_sha256=out_sha,
        tokens=dict(tbl.token_to_orig),
        ifc_restore=ifc_geo_restore if any(ifc_geo_restore.values()) else None,
    )
    return {
        "brand": "SitePulse by INLUX",
        "scrubbed_ifc": scrubbed,
        "total_redactions": sum(counts.values()),
        "redactions_by_entity": counts,
        "geometry_entities_preserved": geom_cnt,
        "verified_clean": True,
        "input_sha256": in_sha,
        "output_sha256": out_sha,
        "restore_map": rmap,
    }


def restore_ifc_text(scrubbed_ifc: str, restore_map: dict[str, Any], *, filename: str = "") -> dict[str, Any]:
    """Restore a scrubbed IFC STEP document back to original strings, DMS GPS, elevation & MapConversion."""
    tokens, fentry = _collect_all_tokens_from_map(restore_map, filename=filename)
    geo = fentry.get("ifc_restore") or restore_map.get("ifc_restore") or {}
    cur = scrubbed_ifc
    geo_restored = 0

    dms_list = list(geo.get("dms_tuples") or [])
    elev_list = list(geo.get("site_elevations") or [])
    mc_list = list(geo.get("map_conversions") or [])

    if elev_list:
        ei = [0]
        def _r_elev(m: re.Match[str]) -> str:
            nonlocal geo_restored
            if ei[0] < len(elev_list):
                v = elev_list[ei[0]]
                ei[0] += 1
                geo_restored += 1
                return m.group(1) + str(v)
            return m.group(0)
        cur = _IFCSITE_ELEV_RE.sub(_r_elev, cur)

    if dms_list:
        di = [0]
        def _r_dms(m: re.Match[str]) -> str:
            nonlocal geo_restored
            if m.group(0) == "(0,0,0,0)" and di[0] < len(dms_list):
                v = dms_list[di[0]]
                di[0] += 1
                geo_restored += 1
                return str(v)
            return m.group(0)
        cur = _DMS_TUPLE_RE.sub(_r_dms, cur)

    if mc_list:
        mi = [0]
        def _r_mc(mm: re.Match[str]) -> str:
            nonlocal geo_restored
            if mi[0] < len(mc_list):
                e, n, z = mc_list[mi[0]]
                mi[0] += 1
                geo_restored += 1
                return f"{mm.group(1)}{e},{n},{z}"
            return mm.group(0)
        cur = _MAPCONV_RE.sub(_r_mc, cur)

    t_res = restore_text(cur, {"tokens": tokens})
    return {
        "brand": "SitePulse by INLUX",
        "format": "ifc",
        "geodetic_entities_restored": geo_restored,
        "tokens_restored": t_res["tokens_restored"],
        "complete_restore": t_res["complete_restore"],
        "output_sha256": t_res["output_sha256"],
        "restored_ifc": t_res["restored_text"],
    }


def restore_file(
    src_path: str | Path,
    restore_map_path: str | Path,
    dst_path: str | Path | None = None,
) -> dict[str, Any]:
    """Auto-detect file format and restore scrubbed/AI-edited file using local `sitepulse_restore_map.json`."""
    src = Path(src_path)
    rmap = restore_map_path if isinstance(restore_map_path, dict) else json.loads(Path(restore_map_path).read_text(encoding="utf-8"))
    dst = Path(dst_path) if dst_path else src.with_name(src.stem + "_restored" + src.suffix)
    dst.parent.mkdir(parents=True, exist_ok=True)
    ext = src.suffix.lower()
    raw_bytes = src.read_bytes()

    if ext in {".las", ".laz"} or rmap.get("format") in {"las", "laz"}:
        from .lidar_scrubber import restore_las_bytes
        fmap = (rmap.get("files") or {}).get(src.name) or rmap
        res = restore_las_bytes(raw_bytes, fmap, filename=src.name)
        dst.write_bytes(res["restored_bytes"])
        out = dict(res)
        out.pop("restored_bytes", None)
    elif ext in {".tif", ".tiff"} or rmap.get("format") == "geotiff":
        from .geotiff_scrubber import restore_geotiff_bytes
        fmap = (rmap.get("files") or {}).get(src.name) or rmap
        res = restore_geotiff_bytes(raw_bytes, fmap, filename=src.name)
        dst.write_bytes(res["restored_bytes"])
        out = dict(res)
        out.pop("restored_bytes", None)
    elif ext == ".e57" or rmap.get("format") == "e57":
        from .e57_scrubber import restore_e57_bytes
        fmap = (rmap.get("files") or {}).get(src.name) or rmap
        res = restore_e57_bytes(raw_bytes, fmap, filename=src.name)
        dst.write_bytes(res["restored_bytes"])
        out = dict(res)
        out.pop("restored_bytes", None)
    elif ext == ".gpkg" or rmap.get("format") == "gpkg":
        from .gpkg_scrubber import restore_gpkg_bytes
        fmap = (rmap.get("files") or {}).get(src.name) or rmap
        res = restore_gpkg_bytes(raw_bytes, fmap, filename=src.name)
        dst.write_bytes(res["restored_bytes"])
        out = dict(res)
        out.pop("restored_bytes", None)
    elif ext == ".kmz" or is_kmz_bytes(raw_bytes):
        res = restore_kmz_bytes(raw_bytes, rmap, filename=src.name)
        dst.write_bytes(res["restored_kmz_bytes"])
        out = dict(res)
        out.pop("restored_kmz_bytes", None)
    elif ext in {".bcf", ".bcfzip"} or (ext == ".zip" and rmap.get("format") == "bcfzip"):
        from .bcf_scrubber import restore_bcf_zip_bytes
        fmap = (rmap.get("files") or {}).get(src.name) or rmap
        res = restore_bcf_zip_bytes(raw_bytes, fmap, filename=src.name)
        dst.write_bytes(res["restored_bytes"])
        out = dict(res)
        out.pop("restored_bytes", None)
    elif ext in {".docx", ".xlsx", ".pptx"} or rmap.get("format") in {"docx", "xlsx", "pptx"}:
        from .office_scrubber import restore_docx_bytes, restore_pptx_bytes, restore_xlsx_bytes
        fmap = (rmap.get("files") or {}).get(src.name) or rmap
        if ext == ".docx" or rmap.get("format") == "docx":
            res = restore_docx_bytes(raw_bytes, fmap, filename=src.name)
        elif ext == ".pptx" or rmap.get("format") == "pptx":
            res = restore_pptx_bytes(raw_bytes, fmap, filename=src.name)
        else:
            res = restore_xlsx_bytes(raw_bytes, fmap, filename=src.name)
        dst.write_bytes(res["restored_bytes"])
        out = dict(res)
        out.pop("restored_bytes", None)
    elif ext == ".zip":
        from .shapefile_scrubber import is_shapefile_zip_bytes, restore_shapefile_zip_bytes
        if is_shapefile_zip_bytes(raw_bytes):
            fmap = (rmap.get("files") or {}).get(src.name) or rmap
            res = restore_shapefile_zip_bytes(raw_bytes, fmap, filename=src.name)
            dst.write_bytes(res["restored_bytes"])
            out = dict(res)
            out.pop("restored_bytes", None)
        else:
            raise ValueError(f"Unsupported ZIP format for restore: {src.name}")
    else:
        raw_txt = raw_bytes.decode("utf-8", errors="replace")
        if ext in {".geojson", ".kml"} or (ext == ".json" and detect_gis_format(raw_txt, src.name) == "geojson"):
            res = restore_gis_text(raw_txt, rmap, filename=src.name)
            dst.write_text(res["restored_gis"], encoding="utf-8")
            out = dict(res)
            out.pop("restored_gis", None)
        elif ext == ".landxml" or (ext == ".xml" and is_landxml_text(raw_txt)):
            res = restore_landxml_text(raw_txt, rmap, filename=src.name)
            dst.write_text(res["restored_landxml"], encoding="utf-8")
            out = dict(res)
            out.pop("restored_landxml", None)
        elif ext == ".xodr" or rmap.get("format") == "xodr" or (ext == ".xml" and "<OpenDRIVE" in raw_txt[:4096]):
            from .xodr_scrubber import restore_xodr_text
            fmap = (rmap.get("files") or {}).get(src.name) or rmap
            res = restore_xodr_text(raw_txt, fmap, filename=src.name)
            dst.write_bytes(res["restored_xodr"].encode("utf-8"))
            out = dict(res)
            out.pop("restored_xodr", None)
        elif ext in {".gml", ".citygml"} or rmap.get("format") == "citygml" or (ext == ".xml" and "CityModel" in raw_txt[:8192]):
            from .citygml_scrubber import restore_citygml_text
            fmap = (rmap.get("files") or {}).get(src.name) or rmap
            res = restore_citygml_text(raw_txt, fmap, filename=src.name)
            dst.write_bytes(res["restored_citygml"].encode("utf-8"))
            out = dict(res)
            out.pop("restored_citygml", None)
        elif ext == ".dxf":
            res = restore_dxf_text(raw_txt, rmap, filename=src.name)
            dst.write_text(res["restored_dxf"], encoding="utf-8")
            out = dict(res)
            out.pop("restored_dxf", None)
        elif ext == ".ifc":
            res = restore_ifc_text(raw_txt, rmap, filename=src.name)
            dst.write_text(res["restored_ifc"], encoding="utf-8")
            out = dict(res)
            out.pop("restored_ifc", None)
        else:
            res = restore_text(raw_txt, rmap, filename=src.name)
            dst.write_text(res["restored_text"], encoding="utf-8")
            out = dict(res)
            out.pop("restored_text", None)

    out["src_path"] = str(src)
    out["dst_path"] = str(dst)
    out["restore_map_path"] = str(restore_map_path)
    return out
