"""Zero-Dependency OGC GeoPackage (.GPKG / SQLite 3) Geospatial Scrubber, Auditor & Reversible Restore.

Implements full OGC GeoPackage 1.0-1.4 binary geometry (GP header + envelope + recursive OGC WKB 2D/Z/M/ZM)
and SQLite spatial-table privacy scrubbing in pure Python stdlib (`sqlite3`, `struct`, `zlib`) with ZERO
external dependencies (no GDAL/Fiona/GeoPandas required):
  - Registers pure-Python `ST_IsEmpty`, `ST_MinX`, `ST_MaxX`, `ST_MinY`, `ST_MaxY` SQLite UDFs so
    native GDAL/QGIS GeoPackage R-Tree triggers execute cleanly and keep spatial indexes 100% synced.
  - Shifts every feature vertex (Point, LineString, Polygon, Multi*, GeometryCollection, 2D/Z/M/ZM,
    LE/BE), GP envelope, `gpkg_contents` bounding box, and R-Tree index uniformly by `(-MinX, -MinY)`
    with 0.0000m relative geometry distortion while preserving Z elevations, M measures, and FIDs.
  - Neutralizes custom EPSG/WKT rows in `gpkg_spatial_ref_sys`, sets layer `srs_id = -1` (Undefined
    Cartesian), scrubs `gpkg_metadata` ISO 19115/FGDC XML, and redacts PII/owner/parcel/contact text
    attributes across all feature tables.
  - Optional `reversible=True` emits a `sitepulse-local-restore-vault/1.0` map supporting BOTH:
      1. 100% bit-for-bit SHA-256 restoration when the scrubbed `.gpkg` is unmodified, AND
      2. Live SQLite geometric + CRS + token restoration when an AI/GIS workflow edited the `.gpkg`.
"""
from __future__ import annotations

import base64
import hashlib
import re
import sqlite3
import struct
import tempfile
import zlib
from pathlib import Path
from typing import Any

SQLITE_MAGIC = b"SQLite format 3\x00"
_GPKG_APP_IDS = {b"GPKG", b"GP10", b"GP11"}
_LOCAL_WKT_GPKG = 'LOCAL_CS["SITEPULSE_LOCAL_0_0",UNIT["Meter",1.0]]'

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-])\d{3}[\s.-]\d{4}\b")
_PATH_RE = re.compile(r"(?:[A-Za-z]:\\|\\\\[A-Za-z0-9_.-]+\\|/Users/[^\s/]+/|/home/[^\s/]+/)[^\s\"'<>]+")
_GPS_TEXT_RE = re.compile(r"\b-?(?:[1-8]?\d\.\d{4,}|90\.0+)\s*,\s*-?(?:1[0-7]\d\.\d{4,}|[1-9]?\d\.\d{4,}|180\.0+)\b")
_SENSITIVE_COL_RE = re.compile(
    r"(?:owner|client|contact|email|phone|tel|addr|address|street|surveyor|engineer|author|parcel|apn|tax_?id|ssn|resident|company|firm|contractor)",
    re.I,
)
_TOKEN_RE = re.compile(r"\[(?:OWNER|EMAIL|PHONE|PATH|GPS|ENTITY|ATTR)_\d{2,4}\]")


def is_gpkg_bytes(raw: bytes) -> bool:
    """Return True if raw bytes are a valid OGC GeoPackage SQLite 3 database."""
    if not raw or len(raw) < 100 or raw[:16] != SQLITE_MAGIC:
        return False
    if raw[68:72] in _GPKG_APP_IDS:
        return True
    # Fallback: check for gpkg_contents table marker inside SQLite bytes
    return b"gpkg_contents" in raw[:65536] or b"gpkg_geometry_columns" in raw[:65536]


# ==================== PURE-STDLIB GEOPACKAGE BINARY (GP) + OGC WKB PARSER ====================

def _env_double_count(env_ind: int) -> int:
    return {0: 0, 1: 4, 2: 6, 3: 6, 4: 8}.get(env_ind, 0)


def _dims_from_wkb_type(raw_type: int) -> tuple[int, int]:
    """Return (base_geom_type 1..7, coord_dims 2..4) for ISO WKB & EWKB."""
    has_z = bool(raw_type & 0x80000000)
    has_m = bool(raw_type & 0x40000000)
    clean = raw_type & 0x1FFFFFFF
    if clean >= 3000:
        return clean - 3000, 4
    if clean >= 2000:
        return clean - 2000, 3
    if clean >= 1000:
        return clean - 1000, 3
    dims = 2 + (1 if has_z else 0) + (1 if has_m else 0)
    return clean, dims


def _walk_wkb(
    buf: bytearray,
    pos: int,
    dx: float,
    dy: float,
    mutate: bool,
    bounds: list[float],
) -> tuple[int, int]:
    """Walk (and optionally shift in-place) one OGC WKB geometry starting at `pos`. Returns (next_pos, shifted_vertices)."""
    n = len(buf)
    if pos + 5 > n:
        return n, 0
    bo = buf[pos]
    endian = "<" if bo == 1 else ">"
    raw_type = struct.unpack_from(f"{endian}I", buf, pos + 1)[0]
    has_srid = bool(raw_type & 0x20000000)
    pos += 5 + (4 if has_srid else 0)
    base_t, dims = _dims_from_wkb_type(raw_type)
    stride = dims * 8
    shifted = 0

    def _visit_coords(count: int, p: int) -> int:
        nonlocal shifted
        for _ in range(count):
            if p + stride > n:
                return n
            x, y = struct.unpack_from(f"{endian}dd", buf, p)
            if mutate:
                nx = x + dx
                ny = y + dy
                if abs(nx) < 1e-12:
                    nx = 0.0
                if abs(ny) < 1e-12:
                    ny = 0.0
                struct.pack_into(f"{endian}dd", buf, p, nx, ny)
                x, y = nx, ny
            if x < bounds[0]:
                bounds[0] = x
            if x > bounds[1]:
                bounds[1] = x
            if y < bounds[2]:
                bounds[2] = y
            if y > bounds[3]:
                bounds[3] = y
            shifted += 1
            p += stride
        return p

    if base_t == 1:  # Point
        pos = _visit_coords(1, pos)
    elif base_t == 2:  # LineString
        if pos + 4 <= n:
            cnt = struct.unpack_from(f"{endian}I", buf, pos)[0]
            pos = _visit_coords(cnt, pos + 4)
    elif base_t == 3:  # Polygon
        if pos + 4 <= n:
            nrings = struct.unpack_from(f"{endian}I", buf, pos)[0]
            pos += 4
            for _ in range(nrings):
                if pos + 4 > n:
                    break
                npts = struct.unpack_from(f"{endian}I", buf, pos)[0]
                pos = _visit_coords(npts, pos + 4)
    elif base_t in (4, 5, 6, 7):  # Multi* / GeometryCollection
        if pos + 4 <= n:
            ngeoms = struct.unpack_from(f"{endian}I", buf, pos)[0]
            pos += 4
            for _ in range(ngeoms):
                pos, sub_s = _walk_wkb(buf, pos, dx, dy, mutate, bounds)
                shifted += sub_s
    return pos, shifted


def _inspect_or_shift_gpkg_geom(
    blob: bytes | None,
    *,
    dx: float = 0.0,
    dy: float = 0.0,
    new_srs_id: int | None = None,
    mutate: bool = False,
) -> tuple[bytes | None, bool, tuple[float, float, float, float] | None, int]:
    """Parse (and optionally shift + re-SRS) a GeoPackage Binary Geometry BLOB."""
    if not blob or len(blob) < 8 or blob[:2] != b"GP":
        return blob, True, None, 0
    flags = blob[3]
    is_empty = bool(flags & 0x10)
    hdr_endian = "<" if (flags & 1) else ">"
    env_ind = (flags >> 1) & 0x07
    env_doubles = _env_double_count(env_ind)
    env_bytes = env_doubles * 8
    wkb_start = 8 + env_bytes
    if wkb_start > len(blob):
        return blob, True, None, 0

    buf = bytearray(blob)
    if mutate and new_srs_id is not None:
        struct.pack_into(f"{hdr_endian}i", buf, 4, int(new_srs_id))

    if is_empty:
        return bytes(buf), True, None, 0

    bounds = [float("inf"), float("-inf"), float("inf"), float("-inf")]
    _, shifted = _walk_wkb(buf, wkb_start, dx, dy, mutate, bounds)

    if env_doubles >= 4:
        if mutate and (dx != 0.0 or dy != 0.0):
            minx, maxx, miny, maxy = struct.unpack_from(f"{hdr_endian}dddd", buf, 8)
            nminx, nmaxx = minx + dx, maxx + dx
            nminy, nmaxy = miny + dy, maxy + dy
            if abs(nminx) < 1e-12:
                nminx = 0.0
            if abs(nminy) < 1e-12:
                nminy = 0.0
            struct.pack_into(f"{hdr_endian}dddd", buf, 8, nminx, nmaxx, nminy, nmaxy)
            env_bounds = (nminx, nmaxx, nminy, nmaxy)
        else:
            env_bounds = struct.unpack_from(f"{hdr_endian}dddd", buf, 8)
        if bounds[0] == float("inf"):
            bounds = list(env_bounds)

    if bounds[0] == float("inf"):
        return bytes(buf), True, None, shifted
    return bytes(buf), False, (bounds[0], bounds[1], bounds[2], bounds[3]), shifted


def _register_gpkg_sql_udfs(con: sqlite3.Connection) -> None:
    """Register pure-Python ST_* UDFs so native GDAL/QGIS GeoPackage R-Tree triggers run cleanly."""
    def _st_is_empty(blob: bytes | None) -> int:
        _, emp, _, _ = _inspect_or_shift_gpkg_geom(blob, mutate=False)
        return 1 if emp else 0

    def _st_bound(blob: bytes | None, idx: int) -> float | None:
        _, emp, b, _ = _inspect_or_shift_gpkg_geom(blob, mutate=False)
        return None if (emp or b is None) else b[idx]

    con.create_function("ST_IsEmpty", 1, _st_is_empty)
    con.create_function("ST_MinX", 1, lambda b: _st_bound(b, 0))
    con.create_function("ST_MaxX", 1, lambda b: _st_bound(b, 1))
    con.create_function("ST_MinY", 1, lambda b: _st_bound(b, 2))
    con.create_function("ST_MaxY", 1, lambda b: _st_bound(b, 3))
    con.create_function("GPKG_IsAssignable", 2, lambda a, b: 1)


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _table_exists(cur: sqlite3.Cursor, name: str) -> bool:
    return cur.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def _table_columns(cur: sqlite3.Cursor, name: str) -> list[tuple[str, str, int]]:
    rows = cur.execute(f"PRAGMA table_info({_quote_ident(name)})").fetchall()
    return [(str(r[1]), str(r[2] or "").upper(), int(r[5] or 0)) for r in rows]


def _scan_text_for_pii(val: str, col_name: str, custom_entities: list[str]) -> list[str]:
    hits: list[str] = []
    if not val or _TOKEN_RE.fullmatch(val.strip()):
        return hits
    if _EMAIL_RE.search(val):
        hits.append("email")
    if _PHONE_RE.search(val):
        hits.append("phone")
    if _PATH_RE.search(val):
        hits.append("workstation_path")
    if _GPS_TEXT_RE.search(val):
        hits.append("gps_text")
    for ce in custom_entities:
        if ce and ce.lower() in val.lower():
            hits.append("custom_entity")
            break
    if _SENSITIVE_COL_RE.search(col_name) and val.strip():
        hits.append("sensitive_attribute")
    return hits


def audit_gpkg_bytes(
    raw: bytes,
    *,
    filename: str = "corridor.gpkg",
    custom_entities: list[str] | None = None,
) -> dict[str, Any]:
    """Forensically audit an OGC GeoPackage (.gpkg) for world bounds, EPSG CRS, ISO metadata & attribute PII."""
    if not is_gpkg_bytes(raw):
        raise ValueError("Invalid OGC GeoPackage SQLite 3 database.")
    ents = [e.strip() for e in (custom_entities or []) if e and e.strip()]
    findings: list[dict[str, Any]] = []
    layers: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="sp_gpkg_aud_") as td:
        dbp = Path(td) / "in.gpkg"
        dbp.write_bytes(raw)
        con = sqlite3.connect(str(dbp))
        try:
            cur = con.cursor()
            if _table_exists(cur, "gpkg_contents"):
                for row in cur.execute(
                    "SELECT table_name, data_type, description, min_x, min_y, max_x, max_y, srs_id FROM gpkg_contents"
                ).fetchall():
                    tname, dtype, desc, minx, miny, maxx, maxy, srs_id = row
                    layers.append({"table": tname, "data_type": dtype, "srs_id": srs_id})
                    if minx is not None and miny is not None and (abs(float(minx)) > 1e-4 or abs(float(miny)) > 1e-4):
                        findings.append({
                            "category": "gpkg_world_bounds",
                            "detail": f"Layer '{tname}' gpkg_contents MinX={float(minx):.4f}, MinY={float(miny):.4f}",
                        })
                    if srs_id is not None and int(srs_id) not in (-1, 0):
                        findings.append({
                            "category": "gpkg_srs_id",
                            "detail": f"Layer '{tname}' references CRS srs_id={srs_id}",
                        })
                    if desc and str(desc).strip() and str(desc).strip() != "SITEPULSE_LOCAL":
                        findings.append({
                            "category": "gpkg_layer_description",
                            "detail": f"Layer '{tname}' description: {str(desc)[:80]}",
                        })

            if _table_exists(cur, "gpkg_spatial_ref_sys"):
                for srs_name, srs_id, org, org_id, defn in cur.execute(
                    "SELECT srs_name, srs_id, organization, organization_coordsys_id, definition FROM gpkg_spatial_ref_sys"
                ).fetchall():
                    if int(srs_id) not in (-1, 0, 4326):
                        if str(defn or "") != _LOCAL_WKT_GPKG and str(srs_name or "") != "SITEPULSE_LOCAL_0_0":
                            findings.append({
                                "category": "gpkg_custom_crs_wkt",
                                "detail": f"Custom CRS srs_id={srs_id} ({org}:{org_id} {str(srs_name)[:48]})",
                            })

            if _table_exists(cur, "gpkg_metadata"):
                cnt = cur.execute("SELECT COUNT(*) FROM gpkg_metadata WHERE metadata IS NOT NULL AND TRIM(metadata) != ''").fetchone()[0]
                if cnt > 0:
                    findings.append({
                        "category": "gpkg_iso_metadata",
                        "detail": f"{cnt} non-empty XML record(s) in gpkg_metadata",
                    })

            if _table_exists(cur, "gpkg_geometry_columns"):
                for tname, gcol, gtype, srs_id in cur.execute(
                    "SELECT table_name, column_name, geometry_type_name, srs_id FROM gpkg_geometry_columns"
                ).fetchall():
                    if not _table_exists(cur, tname):
                        continue
                    cols = _table_columns(cur, tname)
                    text_cols = [c[0] for c in cols if c[0] != gcol and ("CHAR" in c[1] or "TEXT" in c[1] or c[1] == "")]
                    # Sample geometries for world coords
                    g_minx = float("inf")
                    g_miny = float("inf")
                    for (gblob,) in cur.execute(f"SELECT {_quote_ident(gcol)} FROM {_quote_ident(tname)} LIMIT 250"):
                        _, emp, b, _ = _inspect_or_shift_gpkg_geom(gblob, mutate=False)
                        if not emp and b is not None:
                            g_minx = min(g_minx, b[0])
                            g_miny = min(g_miny, b[2])
                    if g_minx != float("inf") and (abs(g_minx) > 1e-4 or abs(g_miny) > 1e-4):
                        if not any(f["category"] == "gpkg_world_bounds" and f"'{tname}'" in f["detail"] for f in findings):
                            findings.append({
                                "category": "gpkg_geometry_world_coords",
                                "detail": f"Layer '{tname}' WKB geometry MinX={g_minx:.4f}, MinY={g_miny:.4f}",
                            })
                    # Scan text attributes for PII
                    pii_hits = 0
                    if text_cols:
                        sel = ", ".join(_quote_ident(c) for c in text_cols)
                        for row in cur.execute(f"SELECT {sel} FROM {_quote_ident(tname)} LIMIT 500"):
                            for cname, val in zip(text_cols, row):
                                if isinstance(val, str) and _scan_text_for_pii(val, cname, ents):
                                    pii_hits += 1
                    if pii_hits > 0:
                        findings.append({
                            "category": "gpkg_attribute_pii",
                            "detail": f"Layer '{tname}' has {pii_hits} sensitive/PII text cell(s)",
                        })
        finally:
            con.close()

    return {
        "brand": "SitePulse by INLUX",
        "format": "gpkg",
        "filename": filename,
        "file_bytes": len(raw),
        "layer_count": len(layers),
        "layers": layers,
        "finding_count": len(findings),
        "findings": findings,
        "verified_clean": len(findings) == 0,
    }


def scrub_gpkg_bytes(
    raw: bytes,
    *,
    filename: str = "corridor.gpkg",
    custom_entities: list[str] | None = None,
    shift_coordinates: bool = True,
    scrub_crs: bool = True,
    scrub_attributes: bool = True,
    reversible: bool = False,
) -> dict[str, Any]:
    """Scrub OGC GeoPackage (.gpkg) geometries, R-Tree indexes, CRS WKT, ISO metadata & PII attributes locally."""
    if not is_gpkg_bytes(raw):
        raise ValueError("Invalid OGC GeoPackage SQLite 3 database.")
    ents = [e.strip() for e in (custom_entities or []) if e and e.strip()]
    in_sha = hashlib.sha256(raw).hexdigest()

    token_to_orig: dict[str, str] = {}
    orig_to_token: dict[str, str] = {}
    tok_counters: dict[str, int] = {}

    def _mk_tok(prefix: str, orig: str) -> str:
        if orig in orig_to_token:
            return orig_to_token[orig]
        idx = tok_counters.get(prefix, 0) + 1
        tok_counters[prefix] = idx
        tok = f"[{prefix}_{idx:02d}]"
        orig_to_token[orig] = tok
        token_to_orig[tok] = orig
        return tok

    def _scrub_cell(val: str, col_name: str) -> tuple[str, int]:
        if not val or _TOKEN_RE.fullmatch(val.strip()):
            return val, 0
        hits = 0
        if _SENSITIVE_COL_RE.search(col_name) and val.strip():
            return _mk_tok("OWNER", val), 1
        out = val
        for pat, pref in ((_EMAIL_RE, "EMAIL"), (_PHONE_RE, "PHONE"), (_PATH_RE, "PATH"), (_GPS_TEXT_RE, "GPS")):
            def _sub(m: re.Match[str], _p: str = pref) -> str:
                nonlocal hits
                hits += 1
                return _mk_tok(_p, m.group(0))
            out = pat.sub(_sub, out)
        for ce in ents:
            if ce and ce.lower() in out.lower():
                rx = re.compile(re.escape(ce), re.I)
                def _sub_e(m: re.Match[str]) -> str:
                    nonlocal hits
                    hits += 1
                    return _mk_tok("ENTITY", m.group(0))
                out = rx.sub(_sub_e, out)
        return out, hits

    counts = {
        "vertices_shifted": 0,
        "features_shifted": 0,
        "crs_rows_neutralized": 0,
        "metadata_rows_scrubbed": 0,
        "attributes_scrubbed": 0,
    }
    orig_srs_rows: list[list[Any]] = []
    orig_layer_srs: dict[str, int] = {}
    orig_layer_desc: dict[str, str] = {}
    ox = 0.0
    oy = 0.0
    do_shift = False

    with tempfile.TemporaryDirectory(prefix="sp_gpkg_sc_") as td:
        dbp = Path(td) / "work.gpkg"
        dbp.write_bytes(raw)
        con = sqlite3.connect(str(dbp))
        _register_gpkg_sql_udfs(con)
        try:
            cur = con.cursor()
            cur.execute("PRAGMA foreign_keys = OFF")

            geom_layers: list[tuple[str, str, int]] = []
            if _table_exists(cur, "gpkg_geometry_columns"):
                for tname, gcol, srs_id in cur.execute(
                    "SELECT table_name, column_name, srs_id FROM gpkg_geometry_columns"
                ).fetchall():
                    if _table_exists(cur, tname):
                        geom_layers.append((str(tname), str(gcol), int(srs_id)))
                        orig_layer_srs[str(tname)] = int(srs_id)

            # Pass 1: find global (min_x, min_y) across all feature geometries
            g_minx = float("inf")
            g_miny = float("inf")
            for tname, gcol, _ in geom_layers:
                for (gblob,) in cur.execute(f"SELECT {_quote_ident(gcol)} FROM {_quote_ident(tname)}"):
                    _, emp, b, _ = _inspect_or_shift_gpkg_geom(gblob, mutate=False)
                    if not emp and b is not None:
                        g_minx = min(g_minx, b[0])
                        g_miny = min(g_miny, b[2])
            if g_minx == float("inf") and _table_exists(cur, "gpkg_contents"):
                for minx, miny in cur.execute("SELECT min_x, min_y FROM gpkg_contents WHERE min_x IS NOT NULL AND min_y IS NOT NULL"):
                    g_minx = min(g_minx, float(minx))
                    g_miny = min(g_miny, float(miny))

            if shift_coordinates and g_minx != float("inf") and g_miny != float("inf"):
                ox, oy = g_minx, g_miny
                do_shift = abs(ox) > 1e-6 or abs(oy) > 1e-6

            # Pass 2: shift feature geometries & scrub text attributes
            layer_new_bounds: dict[str, list[float]] = {}
            for tname, gcol, _ in geom_layers:
                cols = _table_columns(cur, tname)
                pk_col = next((c[0] for c in cols if c[2] == 1), "rowid")
                text_cols = [c[0] for c in cols if c[0] != gcol and ("CHAR" in c[1] or "TEXT" in c[1] or c[1] == "")]
                lb = [float("inf"), float("-inf"), float("inf"), float("-inf")]

                sel_cols = [pk_col, gcol] + (text_cols if scrub_attributes else [])
                sel_sql = ", ".join(_quote_ident(c) for c in sel_cols)
                rows = cur.execute(f"SELECT {sel_sql} FROM {_quote_ident(tname)}").fetchall()

                for row in rows:
                    pk_val = row[0]
                    gblob = row[1]
                    updates: dict[str, Any] = {}
                    if isinstance(gblob, (bytes, bytearray)):
                        new_blob, emp, b, vcnt = _inspect_or_shift_gpkg_geom(
                            bytes(gblob),
                            dx=(-ox if do_shift else 0.0),
                            dy=(-oy if do_shift else 0.0),
                            new_srs_id=(-1 if scrub_crs else None),
                            mutate=True,
                        )
                        if not emp and b is not None:
                            lb[0] = min(lb[0], b[0])
                            lb[1] = max(lb[1], b[1])
                            lb[2] = min(lb[2], b[2])
                            lb[3] = max(lb[3], b[3])
                        if new_blob != gblob:
                            updates[gcol] = new_blob
                            if do_shift:
                                counts["features_shifted"] += 1
                                counts["vertices_shifted"] += vcnt
                    if scrub_attributes and text_cols:
                        for cname, cval in zip(text_cols, row[2:]):
                            if isinstance(cval, str):
                                nval, chits = _scrub_cell(cval, cname)
                                if chits > 0 and nval != cval:
                                    updates[cname] = nval
                                    counts["attributes_scrubbed"] += chits
                    if updates:
                        set_clause = ", ".join(f"{_quote_ident(k)} = ?" for k in updates.keys())
                        cur.execute(
                            f"UPDATE {_quote_ident(tname)} SET {set_clause} WHERE {_quote_ident(pk_col)} = ?",
                            list(updates.values()) + [pk_val],
                        )
                if lb[0] != float("inf"):
                    layer_new_bounds[tname] = lb

            # Pass 3: update gpkg_contents & gpkg_geometry_columns & gpkg_spatial_ref_sys
            if _table_exists(cur, "gpkg_contents"):
                for tname, desc, minx, miny, maxx, maxy, srs_id in cur.execute(
                    "SELECT table_name, description, min_x, min_y, max_x, max_y, srs_id FROM gpkg_contents"
                ).fetchall():
                    orig_layer_desc[str(tname)] = str(desc or "")
                    if tname in layer_new_bounds:
                        lb = layer_new_bounds[tname]
                        nminx, nmaxx, nminy, nmaxy = lb[0], lb[1], lb[2], lb[3]
                    elif shift_coordinates and minx is not None and miny is not None and maxx is not None and maxy is not None:
                        nminx, nmaxx = 0.0, float(maxx) - float(minx)
                        nminy, nmaxy = 0.0, float(maxy) - float(miny)
                    else:
                        nminx, nmaxx, nminy, nmaxy = minx, maxx, miny, maxy
                    nsrs = -1 if scrub_crs else srs_id
                    ndesc = "" if scrub_attributes else desc
                    cur.execute(
                        "UPDATE gpkg_contents SET min_x=?, min_y=?, max_x=?, max_y=?, srs_id=?, description=? WHERE table_name=?",
                        (nminx, nminy, nmaxx, nmaxy, nsrs, ndesc, tname),
                    )

            if scrub_crs and _table_exists(cur, "gpkg_geometry_columns"):
                cur.execute("UPDATE gpkg_geometry_columns SET srs_id = -1")

            if scrub_crs and _table_exists(cur, "gpkg_spatial_ref_sys"):
                srs_cols = [c[0] for c in _table_columns(cur, "gpkg_spatial_ref_sys")]
                has_wkt2 = "definition_12_063" in srs_cols
                for row in cur.execute("SELECT * FROM gpkg_spatial_ref_sys").fetchall():
                    orig_srs_rows.append(list(row))
                for (sid,) in cur.execute("SELECT srs_id FROM gpkg_spatial_ref_sys WHERE srs_id NOT IN (-1, 0, 4326)").fetchall():
                    if has_wkt2:
                        cur.execute(
                            "UPDATE gpkg_spatial_ref_sys SET srs_name=?, organization='NONE', organization_coordsys_id=-1, definition=?, description='', definition_12_063='undefined' WHERE srs_id=?",
                            ("SITEPULSE_LOCAL_0_0", _LOCAL_WKT_GPKG, sid),
                        )
                    else:
                        cur.execute(
                            "UPDATE gpkg_spatial_ref_sys SET srs_name=?, organization='NONE', organization_coordsys_id=-1, definition=?, description='' WHERE srs_id=?",
                            ("SITEPULSE_LOCAL_0_0", _LOCAL_WKT_GPKG, sid),
                        )
                    counts["crs_rows_neutralized"] += 1

            if scrub_attributes and _table_exists(cur, "gpkg_metadata"):
                cnt = cur.execute("SELECT COUNT(*) FROM gpkg_metadata WHERE metadata IS NOT NULL AND TRIM(metadata) != ''").fetchone()[0]
                if cnt > 0:
                    cur.execute("UPDATE gpkg_metadata SET metadata = ''")
                    counts["metadata_rows_scrubbed"] = int(cnt)

            con.commit()
        finally:
            con.close()
        clean_bytes = dbp.read_bytes()

    out_sha = hashlib.sha256(clean_bytes).hexdigest()
    post_audit = audit_gpkg_bytes(clean_bytes, filename=filename, custom_entities=ents)

    res: dict[str, Any] = {
        "brand": "SitePulse by INLUX",
        "format": "gpkg",
        "filename": filename,
        "layer_count": post_audit["layer_count"],
        "coordinate_shift_applied": do_shift,
        "origin_shifted": {"origin_x": ox, "origin_y": oy} if do_shift else None,
        "redactions_by_category": counts,
        "total_redactions": sum(counts.values()),
        "input_sha256": in_sha,
        "output_sha256": out_sha,
        "verified_clean": post_audit["verified_clean"],
        "remaining_findings": post_audit["findings"],
        "scrubbed_bytes": clean_bytes,
    }
    if reversible:
        gpkg_restore: dict[str, Any] = {
            "orig_layer_srs": orig_layer_srs,
            "orig_layer_desc": orig_layer_desc,
            "orig_srs_rows": orig_srs_rows,
        }
        # For <= 16 MB GeoPackages, also embed compact zlib snapshot for 100% bit-exact SHA-256 restore if unmodified
        if len(raw) <= 16 * 1024 * 1024:
            gpkg_restore["orig_zlib_b64"] = base64.b64encode(zlib.compress(raw, level=6)).decode("ascii")
        res["restore_map"] = {
            "schema": "sitepulse-local-restore-vault/1.0",
            "brand": "SitePulse by INLUX",
            "local_only_do_not_upload": True,
            "format": "gpkg",
            "source_filename": filename,
            "input_sha256": in_sha,
            "scrubbed_sha256": out_sha,
            "token_count": len(token_to_orig),
            "tokens": token_to_orig,
            "coordinate_shift": {
                "applied": do_shift,
                "origin_x": ox,
                "origin_y": oy,
            },
            "gpkg_restore": gpkg_restore,
        }
    return res


def restore_gpkg_bytes(
    scrubbed_raw: bytes,
    restore_map: dict[str, Any],
    *,
    filename: str = "corridor.gpkg",
) -> dict[str, Any]:
    """Losslessly restore a scrubbed or AI-edited OGC GeoPackage (.gpkg) back to national CRS, real coords & attributes."""
    if not is_gpkg_bytes(scrubbed_raw):
        raise ValueError(f"{filename} is not a valid OGC GeoPackage SQLite 3 database.")

    expected_in_sha = str(restore_map.get("input_sha256") or "")
    expected_sc_sha = str(restore_map.get("scrubbed_sha256") or "")
    cur_sha = hashlib.sha256(scrubbed_raw).hexdigest()
    gr = restore_map.get("gpkg_restore") or {}

    # Fast path: unmodified scrubbed GeoPackage -> 100% bit-exact SHA-256 restoration
    if expected_sc_sha and cur_sha == expected_sc_sha and gr.get("orig_zlib_b64"):
        restored = zlib.decompress(base64.b64decode(gr["orig_zlib_b64"]))
        out_sha = hashlib.sha256(restored).hexdigest()
        return {
            "brand": "SitePulse by INLUX",
            "format": "gpkg",
            "filename": filename,
            "mode": "bit_exact_unmodified",
            "bit_exact_sha256_match": bool(expected_in_sha and out_sha == expected_in_sha),
            "restored_sha256": out_sha,
            "restored_bytes": restored,
        }

    # Live SQLite un-scrub path: preserves any AI/QGIS edits while restoring exact coordinates, CRS & tokens
    cs = restore_map.get("coordinate_shift") or {}
    ox = float(cs.get("origin_x") or 0.0)
    oy = float(cs.get("origin_y") or 0.0)
    do_shift = bool(cs.get("applied") and (abs(ox) > 1e-6 or abs(oy) > 1e-6))
    tokens: dict[str, str] = dict(restore_map.get("tokens") or {})
    orig_layer_srs: dict[str, int] = dict(gr.get("orig_layer_srs") or {})
    orig_layer_desc: dict[str, str] = dict(gr.get("orig_layer_desc") or {})
    orig_srs_rows: list[list[Any]] = list(gr.get("orig_srs_rows") or [])

    vertices_restored = 0
    tokens_restored = 0

    with tempfile.TemporaryDirectory(prefix="sp_gpkg_rs_") as td:
        dbp = Path(td) / "restore.gpkg"
        dbp.write_bytes(scrubbed_raw)
        con = sqlite3.connect(str(dbp))
        _register_gpkg_sql_udfs(con)
        try:
            cur = con.cursor()
            cur.execute("PRAGMA foreign_keys = OFF")

            if orig_srs_rows and _table_exists(cur, "gpkg_spatial_ref_sys"):
                srs_cols = [c[0] for c in _table_columns(cur, "gpkg_spatial_ref_sys")]
                placeholders = ", ".join("?" for _ in srs_cols)
                for row in orig_srs_rows:
                    if len(row) == len(srs_cols):
                        cur.execute(f"INSERT OR REPLACE INTO gpkg_spatial_ref_sys VALUES ({placeholders})", row)

            if _table_exists(cur, "gpkg_geometry_columns"):
                for tname, gcol in cur.execute("SELECT table_name, column_name FROM gpkg_geometry_columns").fetchall():
                    if not _table_exists(cur, tname):
                        continue
                    target_srs = orig_layer_srs.get(tname)
                    if target_srs is not None:
                        cur.execute("UPDATE gpkg_geometry_columns SET srs_id=? WHERE table_name=?", (target_srs, tname))
                    cols = _table_columns(cur, tname)
                    pk_col = next((c[0] for c in cols if c[2] == 1), "rowid")
                    text_cols = [c[0] for c in cols if c[0] != gcol and ("CHAR" in c[1] or "TEXT" in c[1] or c[1] == "")]
                    sel_cols = [pk_col, gcol] + text_cols
                    sel_sql = ", ".join(_quote_ident(c) for c in sel_cols)
                    lb = [float("inf"), float("-inf"), float("inf"), float("-inf")]

                    for row in cur.execute(f"SELECT {sel_sql} FROM {_quote_ident(tname)}").fetchall():
                        pk_val, gblob = row[0], row[1]
                        updates: dict[str, Any] = {}
                        if isinstance(gblob, (bytes, bytearray)):
                            new_blob, emp, b, vcnt = _inspect_or_shift_gpkg_geom(
                                bytes(gblob),
                                dx=(ox if do_shift else 0.0),
                                dy=(oy if do_shift else 0.0),
                                new_srs_id=target_srs,
                                mutate=True,
                            )
                            if not emp and b is not None:
                                lb[0] = min(lb[0], b[0])
                                lb[1] = max(lb[1], b[1])
                                lb[2] = min(lb[2], b[2])
                                lb[3] = max(lb[3], b[3])
                            if new_blob != gblob:
                                updates[gcol] = new_blob
                                vertices_restored += vcnt
                        if tokens and text_cols:
                            for cname, cval in zip(text_cols, row[2:]):
                                if isinstance(cval, str):
                                    def _unsub(m: re.Match[str]) -> str:
                                        nonlocal tokens_restored
                                        tok = m.group(0)
                                        if tok in tokens:
                                            tokens_restored += 1
                                            return tokens[tok]
                                        return tok
                                    nval = _TOKEN_RE.sub(_unsub, cval)
                                    if nval != cval:
                                        updates[cname] = nval
                        if updates:
                            set_clause = ", ".join(f"{_quote_ident(k)} = ?" for k in updates.keys())
                            cur.execute(
                                f"UPDATE {_quote_ident(tname)} SET {set_clause} WHERE {_quote_ident(pk_col)} = ?",
                                list(updates.values()) + [pk_val],
                            )

                    if _table_exists(cur, "gpkg_contents"):
                        if lb[0] != float("inf"):
                            cur.execute(
                                "UPDATE gpkg_contents SET min_x=?, min_y=?, max_x=?, max_y=?, srs_id=?, description=? WHERE table_name=?",
                                (lb[0], lb[2], lb[1], lb[3], target_srs if target_srs is not None else -1, orig_layer_desc.get(tname, ""), tname),
                            )
            con.commit()
        finally:
            con.close()
        restored = dbp.read_bytes()

    out_sha = hashlib.sha256(restored).hexdigest()
    return {
        "brand": "SitePulse by INLUX",
        "format": "gpkg",
        "filename": filename,
        "mode": "live_sqlite_geometric_restore",
        "vertices_restored": vertices_restored,
        "tokens_restored": tokens_restored,
        "bit_exact_sha256_match": bool(expected_in_sha and out_sha == expected_in_sha),
        "restored_sha256": out_sha,
        "restored_bytes": restored,
    }


def scrub_gpkg_file(
    src_path: str | Path,
    dst_path: str | Path,
    *,
    custom_entities: list[str] | None = None,
    reversible: bool = False,
    restore_map_out: str | Path | None = None,
) -> dict[str, Any]:
    """Scrub an OGC GeoPackage (.gpkg) on disk and optionally emit its local restore vault."""
    import json

    src = Path(src_path)
    dst = Path(dst_path)
    res = scrub_gpkg_bytes(
        src.read_bytes(),
        filename=src.name,
        custom_entities=custom_entities,
        reversible=reversible or bool(restore_map_out),
    )
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(res["scrubbed_bytes"])
    out = {k: v for k, v in res.items() if k != "scrubbed_bytes"}
    out["source"] = str(src)
    out["output"] = str(dst)
    if restore_map_out and "restore_map" in res:
        mp = Path(restore_map_out)
        mp.parent.mkdir(parents=True, exist_ok=True)
        mp.write_text(json.dumps(res["restore_map"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        out["restore_map_path"] = str(mp)
    return out
