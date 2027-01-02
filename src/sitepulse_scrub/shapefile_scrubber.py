"""Zero-Dependency Binary ESRI Shapefile (.zip / .shp + .dbf + .prj) Reversible Scrubber & Auditor.

Implements the official ESRI Shapefile (1998) & dBASE III/IV binary specifications in pure Python
stdlib (`struct` + `zipfile`) with ZERO external dependencies:
  - Shifts every 2D/3D/M vertex and file/shape bounding box inside `.shp` uniformly to local `(0,0)`
    with `0.000000` relative distortion (preserves Z elevation, M measures, parts, rings & `.shx` byte offsets).
  - Scrubs sensitive attribute columns (`OWNER`, `APN`, `PARCEL_ID`, `ADDRESS`, `EMAIL`, `PHONE`, `CLIENT`,
    workstation paths & embedded PII) inside binary `.dbf` while preserving exact fixed-width byte strides
    so QGIS, ArcGIS Pro, Civil 3D, and GDAL open the scrubbed archive cleanly.
  - Neutralizes `.prj` EPSG/WKT projection headers to `LOCAL_CS["SITEPULSE_LOCAL_RELATIVE_0_0"]`.
  - Optional `reversible=True` emits a never-uploaded local `sitepulse-local-restore-vault/1.0` map
    enabling 100% lossless restoration of real coordinates, `.dbf` attributes, and original `.prj` WKT.
"""
from __future__ import annotations

import hashlib
import io
import re
import struct
import zipfile
from pathlib import Path
from typing import Any

from .geojson_scrubber import SENSITIVE_PROP_KEY_RE, WIN_OR_UNC_PATH_RE
from .rules import ScrubPolicy
from .text_scrubber import audit_text_leaks, scrub_text

SHP_MAGIC = 9994
LOCAL_PRJ_WKT = 'LOCAL_CS["SITEPULSE_LOCAL_RELATIVE_0_0",LOCAL_DATUM["Local",32767],UNIT["Meter",1.0]]'
_INDEXED_SAFE_TOKEN_RE = re.compile(r"^\[[A-Z][A-Z0-9_]{1,24}_\d{2,4}\]$")

# ESRI Shape Type constants
_POINT_TYPES = {1, 11, 21}       # Point, PointZ, PointM
_MULTIPOINT_TYPES = {8, 18, 28}  # MultiPoint, MultiPointZ, MultiPointM
_POLY_TYPES = {3, 5, 13, 15, 23, 25}  # PolyLine/Polygon + Z/M


def is_shapefile_zip_bytes(raw: bytes) -> bool:
    """Return True if raw bytes are a ZIP archive containing at least one valid ESRI .shp entry."""
    if not raw or len(raw) < 22 or raw[:4] != b"PK\x03\x04":
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            names = [n.lower() for n in zf.namelist()]
            return any(n.endswith(".shp") for n in names)
    except Exception:
        return False


def _iter_shp_records(raw: bytes) -> list[tuple[int, int, int, int]]:
    """Return list of (rec_num, content_offset, content_bytes_len, shape_type) for a .shp file."""
    if len(raw) < 100 or struct.unpack(">i", raw[0:4])[0] != SHP_MAGIC:
        raise ValueError("Invalid ESRI .shp header (magic != 9994).")
    records: list[tuple[int, int, int, int]] = []
    pos = 100
    n = len(raw)
    while pos + 8 <= n:
        rec_num, content_words = struct.unpack(">ii", raw[pos : pos + 8])
        c_len = content_words * 2
        c_off = pos + 8
        if c_len < 4 or c_off + c_len > n:
            break
        stype = struct.unpack("<i", raw[c_off : c_off + 4])[0]
        records.append((rec_num, c_off, c_len, stype))
        pos = c_off + c_len
    return records


def _collect_shp_xy(raw: bytes) -> tuple[list[float], list[float], int]:
    """Collect all X, Y coordinates and feature count from a binary ESRI .shp buffer."""
    recs = _iter_shp_records(raw)
    xs: list[float] = []
    ys: list[float] = []
    for _, c_off, c_len, stype in recs:
        if stype == 0:
            continue
        if stype in _POINT_TYPES and c_len >= 20:
            x, y = struct.unpack("<dd", raw[c_off + 4 : c_off + 20])
            xs.append(x)
            ys.append(y)
        elif stype in _MULTIPOINT_TYPES and c_len >= 40:
            num_pts = struct.unpack("<i", raw[c_off + 36 : c_off + 40])[0]
            p_off = c_off + 40
            for i in range(max(0, num_pts)):
                o = p_off + i * 16
                if o + 16 > c_off + c_len:
                    break
                x, y = struct.unpack("<dd", raw[o : o + 16])
                xs.append(x)
                ys.append(y)
        elif stype in _POLY_TYPES and c_len >= 44:
            num_parts, num_pts = struct.unpack("<ii", raw[c_off + 36 : c_off + 44])
            p_off = c_off + 44 + max(0, num_parts) * 4
            for i in range(max(0, num_pts)):
                o = p_off + i * 16
                if o + 16 > c_off + c_len:
                    break
                x, y = struct.unpack("<dd", raw[o : o + 16])
                xs.append(x)
                ys.append(y)
    return xs, ys, len(recs)


def _translate_shp_bytes(raw: bytes, dx: float, dy: float) -> tuple[bytes, int, int]:
    """Translate all X, Y vertices and header/record bounding boxes in a .shp by (+dx, +dy).

    Preserves exact byte length, `.shx` offsets, Z elevations, M measures, and topology.
    Returns (new_bytes, vertices_shifted, features_count).
    """
    recs = _iter_shp_records(raw)
    buf = bytearray(raw)
    # Header bounding box at bytes 36..68: Xmin, Ymin, Xmax, Ymax (4 little-endian doubles)
    h_xmin, h_ymin, h_xmax, h_ymax = struct.unpack("<dddd", buf[36:68])
    struct.pack_into("<dddd", buf, 36, h_xmin + dx, h_ymin + dy, h_xmax + dx, h_ymax + dy)

    verts = 0
    for _, c_off, c_len, stype in recs:
        if stype == 0:
            continue
        if stype in _POINT_TYPES and c_len >= 20:
            x, y = struct.unpack("<dd", buf[c_off + 4 : c_off + 20])
            struct.pack_into("<dd", buf, c_off + 4, x + dx, y + dy)
            verts += 1
        elif stype in _MULTIPOINT_TYPES and c_len >= 40:
            bx1, by1, bx2, by2 = struct.unpack("<dddd", buf[c_off + 4 : c_off + 36])
            struct.pack_into("<dddd", buf, c_off + 4, bx1 + dx, by1 + dy, bx2 + dx, by2 + dy)
            num_pts = struct.unpack("<i", buf[c_off + 36 : c_off + 40])[0]
            p_off = c_off + 40
            for i in range(max(0, num_pts)):
                o = p_off + i * 16
                if o + 16 > c_off + c_len:
                    break
                x, y = struct.unpack("<dd", buf[o : o + 16])
                struct.pack_into("<dd", buf, o, x + dx, y + dy)
                verts += 1
        elif stype in _POLY_TYPES and c_len >= 44:
            bx1, by1, bx2, by2 = struct.unpack("<dddd", buf[c_off + 4 : c_off + 36])
            struct.pack_into("<dddd", buf, c_off + 4, bx1 + dx, by1 + dy, bx2 + dx, by2 + dy)
            num_parts, num_pts = struct.unpack("<ii", buf[c_off + 36 : c_off + 44])
            p_off = c_off + 44 + max(0, num_parts) * 4
            for i in range(max(0, num_pts)):
                o = p_off + i * 16
                if o + 16 > c_off + c_len:
                    break
                x, y = struct.unpack("<dd", buf[o : o + 16])
                struct.pack_into("<dd", buf, o, x + dx, y + dy)
                verts += 1
    return bytes(buf), verts, len(recs)


def _parse_dbf_schema(raw: bytes) -> tuple[int, int, int, list[tuple[str, str, int, int]]]:
    """Parse dBASE III/IV binary header.

    Returns (num_records, header_len, rec_len, [(field_name, field_type, field_len, offset_in_rec), ...]).
    """
    if len(raw) < 33:
        raise ValueError("Invalid .dbf file (too short).")
    num_records, header_len, rec_len = struct.unpack("<IHH", raw[4:12])
    fields: list[tuple[str, str, int, int]] = []
    pos = 32
    cur_off = 1  # byte 0 of each record is deletion flag (0x20 active, 0x2A deleted)
    while pos + 32 <= min(len(raw), header_len) and raw[pos] != 0x0D:
        desc = raw[pos : pos + 32]
        fname = desc[0:11].split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()
        ftype = chr(desc[11])
        flen = int(desc[16])
        fields.append((fname, ftype, flen, cur_off))
        cur_off += flen
        pos += 32
    return num_records, header_len, rec_len, fields


def _is_safe_dbf_val(val: str) -> bool:
    s = val.strip()
    if not s:
        return True
    if s in ("[REDACTED]", "[REDACTED_PROP]", "[WORKSTATION_PATH]"):
        return True
    if _INDEXED_SAFE_TOKEN_RE.match(s):
        return True
    if s.startswith("[DBF_") and s.endswith("]"):
        return True
    if s.startswith("SP_") and s[3:].isdigit():
        return True
    return False


def _encode_dbf_cell(text: str, flen: int) -> bytes:
    """Encode string strictly into `flen` bytes padded with ASCII spaces."""
    b = text.encode("utf-8", errors="replace")
    if len(b) > flen:
        # Truncate safely on byte boundary without breaking UTF-8 sequence
        b = b[:flen]
        while b and (b[-1] & 0xC0) == 0x80:
            b = b[:-1]
    return b.ljust(flen, b" ")


def _make_short_token(prefix: str, idx: int, flen: int) -> str:
    """Create a bijective indexed token guaranteed to fit inside `flen` DBF bytes."""
    full = f"[{prefix}_{idx:02d}]"
    if len(full) <= flen:
        return full
    compact = f"SP_{idx:02d}"
    if len(compact) <= flen:
        return compact
    tiny = f"X{idx}"
    return tiny[:flen]


def audit_dbf_bytes(raw: bytes, *, policy: ScrubPolicy | None = None, filename: str = "layer.dbf") -> list[dict[str, Any]]:
    """Forensically audit a binary .dbf attribute table for owner/APN/address/email/PII leaks."""
    pol = policy or ScrubPolicy()
    findings: list[dict[str, Any]] = []
    try:
        num_records, header_len, rec_len, fields = _parse_dbf_schema(raw)
    except Exception as exc:
        return [{"rule": "dbf_parse_error", "severity": "warning", "message": f"{filename}: {exc}"}]

    for r_idx in range(num_records):
        r_off = header_len + r_idx * rec_len
        if r_off + rec_len > len(raw):
            break
        if raw[r_off] == 0x2A:  # deleted record
            continue
        for fname, ftype, flen, f_off in fields:
            if ftype not in ("C", "M"):
                continue
            cell = raw[r_off + f_off : r_off + f_off + flen].decode("utf-8", errors="replace").strip()
            if not cell or _is_safe_dbf_val(cell):
                continue
            if SENSITIVE_PROP_KEY_RE.search(fname):
                findings.append({
                    "rule": "shapefile_sensitive_dbf_field",
                    "severity": "error",
                    "message": f"{filename} row {r_idx + 1} column `{fname}` exposes landowner/client/APN metadata.",
                })
            elif WIN_OR_UNC_PATH_RE.search(cell):
                findings.append({
                    "rule": "shapefile_dbf_workstation_path",
                    "severity": "error",
                    "message": f"{filename} row {r_idx + 1} column `{fname}` exposes workstation file path.",
                })
            else:
                for h in audit_text_leaks(cell, policy=pol)[:2]:
                    findings.append({
                        "rule": f"shapefile_dbf_{h['rule']}",
                        "severity": "error",
                        "message": f"{filename} row {r_idx + 1} column `{fname}` leaks {h['rule']}: {h['match_preview']}",
                    })
            if len(findings) >= 80:
                return findings
    return findings


def _scrub_dbf_bytes(
    raw: bytes,
    *,
    policy: ScrubPolicy,
    reversible: bool = False,
    token_map: dict[str, str] | None = None,
    rev_lookup: dict[str, str] | None = None,
    cell_restore: dict[str, str] | None = None,
    dbf_name: str = "layer.dbf",
) -> tuple[bytes, dict[str, int]]:
    """Scrub sensitive columns & PII cells in binary .dbf while preserving exact fixed-width byte length."""
    num_records, header_len, rec_len, fields = _parse_dbf_schema(raw)
    buf = bytearray(raw)
    counts: dict[str, int] = {}
    tmap = token_map if token_map is not None else {}
    rlook = rev_lookup if rev_lookup is not None else {}
    crest = cell_restore if cell_restore is not None else {}
    seq = len(tmap) + 1

    for r_idx in range(num_records):
        r_off = header_len + r_idx * rec_len
        if r_off + rec_len > len(buf):
            break
        if buf[r_off] == 0x2A:
            continue
        for fname, ftype, flen, f_off in fields:
            if ftype not in ("C", "M") or flen <= 0:
                continue
            raw_cell = bytes(buf[r_off + f_off : r_off + f_off + flen])
            cell = raw_cell.decode("utf-8", errors="replace").strip()
            if not cell or _is_safe_dbf_val(cell):
                continue

            new_val: str | None = None
            if SENSITIVE_PROP_KEY_RE.search(fname):
                if reversible:
                    if cell in rlook and len(rlook[cell]) <= flen:
                        tok = rlook[cell]
                    else:
                        tok = _make_short_token("DBF", seq, flen)
                        seq += 1
                        tmap[tok] = cell
                        rlook[cell] = tok
                    crest[f"{dbf_name}::{r_idx}::{fname}"] = cell
                    new_val = tok
                else:
                    new_val = "[REDACTED_PROP]" if flen >= 15 else "[REDACTED]" if flen >= 10 else "REDACTED"[:flen]
                counts["sensitive_dbf_cells"] = counts.get("sensitive_dbf_cells", 0) + 1
            else:
                changed = False
                out_cell = cell
                if WIN_OR_UNC_PATH_RE.search(out_cell):
                    out_cell = WIN_OR_UNC_PATH_RE.sub("[WORKSTATION_PATH]" if flen >= 18 else "[PATH]", out_cell)
                    counts["workstation_paths"] = counts.get("workstation_paths", 0) + 1
                    changed = True
                sr = scrub_text(out_cell, policy=policy)
                if sr["total_redactions"] > 0:
                    out_cell = sr["scrubbed_text"]
                    counts["dbf_text_pii"] = counts.get("dbf_text_pii", 0) + sr["total_redactions"]
                    changed = True
                if changed:
                    if reversible:
                        crest[f"{dbf_name}::{r_idx}::{fname}"] = cell
                        tok = _make_short_token("DBF", seq, flen)
                        seq += 1
                        tmap[tok] = cell
                        new_val = tok if len(out_cell) > flen else out_cell
                        if new_val == out_cell:
                            tmap.pop(tok, None)
                    else:
                        new_val = out_cell

            if new_val is not None:
                enc = _encode_dbf_cell(new_val, flen)
                buf[r_off + f_off : r_off + f_off + flen] = enc
    return bytes(buf), counts


def audit_shapefile_zip_bytes(
    raw: bytes,
    *,
    policy: ScrubPolicy | None = None,
    filename: str = "layer.zip",
) -> list[dict[str, Any]]:
    """Forensically audit a zipped ESRI Shapefile (.shp + .dbf + .prj) for coords, CRS & PII."""
    pol = policy or ScrubPolicy()
    findings: list[dict[str, Any]] = []
    if not is_shapefile_zip_bytes(raw):
        return [{"rule": "shapefile_invalid_zip", "severity": "error", "message": f"{filename} is not a valid zipped ESRI Shapefile."}]

    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            low = info.filename.lower()
            data = zf.read(info.filename)
            if low.endswith(".shp"):
                try:
                    xs, ys, n_feat = _collect_shp_xy(data)
                    if xs and ys and (abs(min(xs)) > 1e-3 or abs(min(ys)) > 1e-3):
                        findings.append({
                            "rule": "shapefile_absolute_coordinates",
                            "severity": "error",
                            "message": f"{info.filename} contains {len(xs)} absolute vertices across {n_feat} features exposing exact site location.",
                        })
                except Exception as exc:
                    findings.append({"rule": "shapefile_shp_parse_error", "severity": "warning", "message": f"{info.filename}: {exc}"})
            elif low.endswith(".dbf"):
                findings.extend(audit_dbf_bytes(data, policy=pol, filename=info.filename))
            elif low.endswith(".prj"):
                txt = data.decode("utf-8", errors="replace").strip()
                if txt and "SITEPULSE_LOCAL_RELATIVE_0_0" not in txt:
                    findings.append({
                        "rule": "shapefile_geodetic_prj",
                        "severity": "warning",
                        "message": f"{info.filename} exposes exact EPSG/WKT geodetic coordinate reference system.",
                    })
    return findings[:100]


def scrub_shapefile_zip_bytes(
    raw: bytes,
    *,
    policy: ScrubPolicy | None = None,
    filename: str = "layer.zip",
    shift_coordinates: bool = True,
    scrub_attributes: bool = True,
    scrub_prj: bool = True,
    reversible: bool = False,
) -> dict[str, Any]:
    """Scrub a zipped ESRI Shapefile (.shp/.shx/.dbf/.prj/.cpg) locally with optional reversible vault."""
    pol = policy or ScrubPolicy()
    if not is_shapefile_zip_bytes(raw):
        raise ValueError(f"{filename} is not a valid zipped ESRI Shapefile (.zip containing .shp).")

    # Pass 1: collect shared global origin across all .shp layers inside the ZIP
    all_xs: list[float] = []
    all_ys: list[float] = []
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zin:
        entries = [(info, zin.read(info.filename)) for info in zin.infolist()]
        for info, data in entries:
            if not info.is_dir() and info.filename.lower().endswith(".shp"):
                xs, ys, _ = _collect_shp_xy(data)
                all_xs.extend(xs)
                all_ys.extend(ys)

    ox = min(all_xs) if (shift_coordinates and all_xs) else 0.0
    oy = min(all_ys) if (shift_coordinates and all_ys) else 0.0
    do_shift = bool(shift_coordinates and all_xs and (abs(ox) > 1e-9 or abs(oy) > 1e-9))

    counts: dict[str, int] = {}
    verts_total = 0
    feats_total = 0
    shp_layers = 0
    dbf_layers = 0
    token_map: dict[str, str] = {}
    rev_lookup: dict[str, str] = {}
    cell_restore: dict[str, str] = {}
    orig_prj: dict[str, str] = {}

    out_buf = io.BytesIO()
    with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for info, data in entries:
            if info.is_dir():
                continue
            low = info.filename.lower()
            out_data = data
            if low.endswith(".shp"):
                shp_layers += 1
                if do_shift:
                    out_data, v_cnt, f_cnt = _translate_shp_bytes(data, -ox, -oy)
                    verts_total += v_cnt
                    feats_total += f_cnt
                else:
                    _, _, f_cnt = _collect_shp_xy(data)
                    feats_total += f_cnt
            elif low.endswith(".dbf") and scrub_attributes:
                dbf_layers += 1
                out_data, dbf_counts = _scrub_dbf_bytes(
                    data,
                    policy=pol,
                    reversible=reversible,
                    token_map=token_map,
                    rev_lookup=rev_lookup,
                    cell_restore=cell_restore,
                    dbf_name=info.filename,
                )
                for k, v in dbf_counts.items():
                    counts[k] = counts.get(k, 0) + v
            elif low.endswith(".prj") and scrub_prj:
                orig_txt = data.decode("utf-8", errors="replace").strip()
                if orig_txt and "SITEPULSE_LOCAL_RELATIVE_0_0" not in orig_txt:
                    orig_prj[info.filename] = orig_txt
                    out_data = LOCAL_PRJ_WKT.encode("utf-8")
                    counts["prj_headers_neutralized"] = counts.get("prj_headers_neutralized", 0) + 1
            elif low.endswith(".xml"):
                # ESRI .shp.xml metadata sidecars often leak author/path/bbox — scrub text safely
                txt = data.decode("utf-8", errors="replace")
                sr = scrub_text(WIN_OR_UNC_PATH_RE.sub("[WORKSTATION_PATH]", txt), policy=pol)
                if sr["scrubbed_text"] != txt:
                    out_data = sr["scrubbed_text"].encode("utf-8")
                    counts["xml_sidecar_redactions"] = counts.get("xml_sidecar_redactions", 0) + max(1, sr["total_redactions"])

            zi = zipfile.ZipInfo(info.filename)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(zi, out_data)

    clean_bytes = out_buf.getvalue()
    post = audit_shapefile_zip_bytes(clean_bytes, policy=pol, filename=filename)

    if do_shift:
        counts["coordinates_shifted"] = verts_total

    res: dict[str, Any] = {
        "brand": "SitePulse by INLUX",
        "format": "shapefile_zip",
        "shp_layers_processed": shp_layers,
        "dbf_layers_processed": dbf_layers,
        "features_preserved": feats_total,
        "coordinates_shifted": verts_total,
        "coordinate_shift_applied": do_shift,
        "local_origin_offset_redacted": do_shift,
        "total_redactions": sum(counts.values()),
        "redactions_by_category": counts,
        "original_sha256": hashlib.sha256(raw).hexdigest(),
        "scrubbed_sha256": hashlib.sha256(clean_bytes).hexdigest(),
        "residual_findings": len(post),
        "verified_clean": len(post) == 0,
        "scrubbed_bytes": clean_bytes,
    }

    if reversible:
        res["restore_map"] = {
            "schema": "sitepulse-local-restore-vault/1.0",
            "local_only_do_not_upload": True,
            "format": "shapefile_zip",
            "source_filename": filename,
            "tokens": token_map,
            "coordinate_shift": {
                "applied": do_shift,
                "origin_x": ox,
                "origin_y": oy,
                "original_prj": orig_prj,
            },
            "dbf_cell_restore": cell_restore,
        }
    return res


def restore_shapefile_zip_bytes(
    scrubbed_raw: bytes,
    restore_map: dict[str, Any],
    *,
    filename: str = "layer.zip",
) -> dict[str, Any]:
    """Losslessly restore a scrubbed zipped ESRI Shapefile back to exact original coordinates, DBF cells & PRJ."""
    if not is_shapefile_zip_bytes(scrubbed_raw):
        raise ValueError(f"{filename} is not a valid zipped ESRI Shapefile.")

    cs = restore_map.get("coordinate_shift") or {}
    ox = float(cs.get("origin_x") or 0.0)
    oy = float(cs.get("origin_y") or 0.0)
    do_shift = bool(cs.get("applied") and (abs(ox) > 1e-9 or abs(oy) > 1e-9))
    orig_prj: dict[str, str] = cs.get("original_prj") or {}
    cell_restore: dict[str, str] = restore_map.get("dbf_cell_restore") or {}
    tokens: dict[str, str] = restore_map.get("tokens") or {}

    verts_restored = 0
    cells_restored = 0
    prj_restored = 0

    out_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(scrubbed_raw), "r") as zin, zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            if info.is_dir():
                continue
            data = zin.read(info.filename)
            low = info.filename.lower()
            out_data = data
            if low.endswith(".shp") and do_shift:
                out_data, v_cnt, _ = _translate_shp_bytes(data, ox, oy)
                verts_restored += v_cnt
            elif low.endswith(".dbf") and (cell_restore or tokens):
                num_records, header_len, rec_len, fields = _parse_dbf_schema(data)
                buf = bytearray(data)
                for r_idx in range(num_records):
                    r_off = header_len + r_idx * rec_len
                    if r_off + rec_len > len(buf) or buf[r_off] == 0x2A:
                        continue
                    for fname, ftype, flen, f_off in fields:
                        if ftype not in ("C", "M") or flen <= 0:
                            continue
                        key = f"{info.filename}::{r_idx}::{fname}"
                        if key in cell_restore:
                            buf[r_off + f_off : r_off + f_off + flen] = _encode_dbf_cell(cell_restore[key], flen)
                            cells_restored += 1
                        else:
                            cur = bytes(buf[r_off + f_off : r_off + f_off + flen]).decode("utf-8", errors="replace").strip()
                            if cur in tokens:
                                buf[r_off + f_off : r_off + f_off + flen] = _encode_dbf_cell(tokens[cur], flen)
                                cells_restored += 1
                out_data = bytes(buf)
            elif low.endswith(".prj") and info.filename in orig_prj:
                out_data = orig_prj[info.filename].encode("utf-8")
                prj_restored += 1

            zi = zipfile.ZipInfo(info.filename)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(zi, out_data)

    restored_bytes = out_buf.getvalue()
    return {
        "brand": "SitePulse by INLUX",
        "format": "shapefile_zip",
        "filename": filename,
        "coordinates_restored": verts_restored,
        "dbf_cells_restored": cells_restored,
        "prj_headers_restored": prj_restored,
        "restored_sha256": hashlib.sha256(restored_bytes).hexdigest(),
        "restored_bytes": restored_bytes,
    }


def scrub_shapefile_file(
    src_path: str | Path,
    dst_path: str | Path,
    *,
    policy: ScrubPolicy | None = None,
    reversible: bool = False,
    restore_map_out: str | Path | None = None,
) -> dict[str, Any]:
    """Scrub a zipped ESRI Shapefile on disk and optionally write its local restore map."""
    import json

    src = Path(src_path)
    dst = Path(dst_path)
    res = scrub_shapefile_zip_bytes(src.read_bytes(), policy=policy, filename=src.name, reversible=reversible or bool(restore_map_out))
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
