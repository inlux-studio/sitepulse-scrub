"""Zero-Dependency Binary OGC GeoTIFF (.TIF / .TIFF) Drone Orthophoto & DEM Reversible Scrubber.

Implements Classic TIFF 6.0 + OGC GeoTIFF 1.1 binary IFD inspection & in-place scrubbing in pure Python
stdlib (`struct`) with ZERO external dependencies and ZERO pixel recompression:
  - Shifts `ModelTiepointTag` (33922) world (X, Y) tiepoints to local (0.0, 0.0) while preserving
    exact pixel scale (`ModelPixelScaleTag` 33550), elevation Z, and image dimensions.
  - Neutralizes `ModelTransformationTag` (34264) world translation terms (tx, ty) to 0.0.
  - Scrubs `GeoAsciiParamsTag` (34737), `GeoKeyDirectoryTag` (34735) EPSG codes -> 32767 (local user-defined),
    `GDAL_METADATA` (42112), `ImageDescription` (270), `Make` (271), `Model` (272), `Software` (305),
    `DateTime` (306), `Artist` (315), `Copyright` (33432), `XMP` (700), and `GPSInfo` IFD (34853).
  - Preserves exact byte offsets across the entire file so QGIS, ArcGIS Pro, GDAL, and Pix4D open the
    scrubbed GeoTIFF losslessly — and `restore_geotiff_bytes` restores 100% bit-for-bit SHA-256 parity.
"""
from __future__ import annotations

import base64
import hashlib
import struct
from pathlib import Path
from typing import Any

_TYPE_SIZES = {
    1: 1,   # BYTE
    2: 1,   # ASCII
    3: 2,   # SHORT
    4: 4,   # LONG
    5: 8,   # RATIONAL
    6: 1,   # SBYTE
    7: 1,   # UNDEFINED
    8: 2,   # SSHORT
    9: 4,   # SLONG
    10: 8,  # SRATIONAL
    11: 4,  # FLOAT
    12: 8,  # DOUBLE
}

_TEXT_METADATA_TAGS: dict[int, str] = {
    270: "ImageDescription",
    271: "Make",
    272: "Model",
    305: "Software",
    306: "DateTime",
    315: "Artist",
    33432: "Copyright",
    700: "XMP",
    42112: "GDAL_METADATA",
}

_TAG_MODEL_TIEPOINT = 33922
_TAG_MODEL_TRANSFORM = 34264
_TAG_GEO_KEY_DIR = 34735
_TAG_GEO_ASCII_PARAMS = 34737
_TAG_GPS_IFD = 34853
_EPSG_GEO_KEYS = {2048, 2049, 2050, 3072, 3073, 3074, 3075}


def is_tiff_bytes(raw: bytes) -> bool:
    """Return True if raw bytes are a valid Classic TIFF / GeoTIFF file."""
    if not raw or len(raw) < 16:
        return False
    if raw[:2] == b"II":
        return struct.unpack_from("<H", raw, 2)[0] == 42
    if raw[:2] == b"MM":
        return struct.unpack_from(">H", raw, 2)[0] == 42
    return False


def _parse_ifds(raw: bytes) -> tuple[str, list[dict[str, Any]]]:
    if not is_tiff_bytes(raw):
        raise ValueError("Invalid TIFF/GeoTIFF header.")
    endian = "<" if raw[:2] == b"II" else ">"
    ifd_off = struct.unpack_from(f"{endian}I", raw, 4)[0]
    entries: list[dict[str, Any]] = []
    visited: set[int] = set()
    n = len(raw)
    while ifd_off and ifd_off not in visited and ifd_off + 2 <= n:
        visited.add(ifd_off)
        count = struct.unpack_from(f"{endian}H", raw, ifd_off)[0]
        pos = ifd_off + 2
        for _ in range(min(count, 512)):
            if pos + 12 > n:
                break
            tag, ftype, cnt = struct.unpack_from(f"{endian}HHI", raw, pos)
            val_field_off = pos + 8
            tsz = _TYPE_SIZES.get(ftype, 1)
            byte_len = cnt * tsz
            if byte_len <= 4:
                data_off = val_field_off
            else:
                data_off = struct.unpack_from(f"{endian}I", raw, val_field_off)[0]
            entries.append({
                "entry_offset": pos,
                "tag": tag,
                "ftype": ftype,
                "count": cnt,
                "byte_len": byte_len,
                "data_offset": data_off,
                "inline": byte_len <= 4,
            })
            pos += 12
        if pos + 4 <= n:
            ifd_off = struct.unpack_from(f"{endian}I", raw, pos)[0]
        else:
            break
    return endian, entries


def audit_geotiff_bytes(raw: bytes, *, filename: str = "orthophoto.tif") -> dict[str, Any]:
    """Forensically inspect a TIFF / GeoTIFF for world tiepoints, EPSG CRS, GPS IFD, and camera/GDAL metadata."""
    endian, entries = _parse_ifds(raw)
    n = len(raw)
    findings: list[dict[str, Any]] = []
    is_geotiff = False

    for e in entries:
        tag = e["tag"]
        doff = e["data_offset"]
        blen = e["byte_len"]
        if doff < 0 or doff + blen > n:
            continue
        chunk = raw[doff : doff + blen]

        if tag == _TAG_MODEL_TIEPOINT and e["ftype"] == 12 and e["count"] >= 6:
            is_geotiff = True
            vals = struct.unpack_from(f"{endian}{e['count']}d", raw, doff)
            for i in range(0, len(vals) - 5, 6):
                wx, wy = vals[i + 3], vals[i + 4]
                if abs(wx) > 1e-4 or abs(wy) > 1e-4:
                    findings.append({
                        "tag": tag,
                        "category": "geotiff_world_tiepoint",
                        "detail": f"ModelTiepoint world (X={wx:.4f}, Y={wy:.4f}) exposes site location",
                    })
                    break
        elif tag == _TAG_MODEL_TRANSFORM and e["ftype"] == 12 and e["count"] == 16:
            is_geotiff = True
            vals = struct.unpack_from(f"{endian}16d", raw, doff)
            if abs(vals[3]) > 1e-4 or abs(vals[7]) > 1e-4:
                findings.append({
                    "tag": tag,
                    "category": "geotiff_transform_origin",
                    "detail": f"ModelTransformation translation (tx={vals[3]:.4f}, ty={vals[7]:.4f})",
                })
        elif tag == _TAG_GEO_ASCII_PARAMS:
            is_geotiff = True
            txt = chunk.decode("ascii", errors="ignore").strip("\x00 ")
            if txt and not txt.startswith("SITEPULSE_LOCAL_CS"):
                findings.append({"tag": tag, "category": "geotiff_crs_ascii", "detail": txt[:90]})
        elif tag == _TAG_GEO_KEY_DIR and e["ftype"] == 3 and e["count"] >= 4:
            is_geotiff = True
            shorts = struct.unpack_from(f"{endian}{e['count']}H", raw, doff)
            num_keys = shorts[3]
            for k in range(num_keys):
                ko = 4 + k * 4
                if ko + 4 > len(shorts):
                    break
                key_id, tiff_tag_loc, _cnt, val_off = shorts[ko : ko + 4]
                if key_id in _EPSG_GEO_KEYS and tiff_tag_loc == 0 and val_off not in (0, 32767):
                    findings.append({
                        "tag": tag,
                        "category": "geotiff_epsg_key",
                        "detail": f"GeoKey {key_id} exposes EPSG:{val_off}",
                    })
        elif tag == _TAG_GPS_IFD:
            ptr = struct.unpack_from(f"{endian}I", raw, e["entry_offset"] + 8)[0]
            if ptr != 0:
                findings.append({"tag": tag, "category": "gps_ifd_pointer", "detail": f"Non-zero GPS IFD pointer @ {ptr}"})
        elif tag in _TEXT_METADATA_TAGS:
            txt = chunk.decode("utf-8", errors="ignore").strip("\x00 ")
            if txt:
                findings.append({
                    "tag": tag,
                    "category": _TEXT_METADATA_TAGS[tag].lower(),
                    "detail": f"{_TEXT_METADATA_TAGS[tag]}: {txt[:80]}",
                })

    return {
        "brand": "SitePulse by INLUX",
        "format": "geotiff" if is_geotiff else "tiff",
        "filename": filename,
        "byte_order": "little_endian" if endian == "<" else "big_endian",
        "ifd_entries": len(entries),
        "finding_count": len(findings),
        "findings": findings,
        "verified_clean": len(findings) == 0,
    }


def scrub_geotiff_bytes(
    raw: bytes,
    *,
    filename: str = "orthophoto.tif",
    shift_coordinates: bool = True,
    scrub_crs: bool = True,
    scrub_metadata: bool = True,
    reversible: bool = False,
) -> dict[str, Any]:
    """Scrub OGC GeoTIFF / TIFF binary headers in-place with 0% pixel loss and optional lossless restore."""
    endian, entries = _parse_ifds(raw)
    buf = bytearray(raw)
    n = len(buf)
    in_sha = hashlib.sha256(raw).hexdigest()
    patches: list[dict[str, Any]] = []

    def _patch(offset: int, new_bytes: bytes) -> None:
        old = bytes(buf[offset : offset + len(new_bytes)])
        if old != new_bytes:
            patches.append({
                "offset": offset,
                "orig_b64": base64.b64encode(old).decode("ascii"),
            })
            buf[offset : offset + len(new_bytes)] = new_bytes

    counts = {
        "tiepoints_shifted": 0,
        "crs_tags_neutralized": 0,
        "metadata_tags_scrubbed": 0,
        "gps_ifds_zeroed": 0,
    }
    origin_x = 0.0
    origin_y = 0.0
    shifted = False

    # Collect world origin across tiepoints / transform first
    xs: list[float] = []
    ys: list[float] = []
    for e in entries:
        doff, blen = e["data_offset"], e["byte_len"]
        if doff < 0 or doff + blen > n:
            continue
        if e["tag"] == _TAG_MODEL_TIEPOINT and e["ftype"] == 12 and e["count"] >= 6:
            vals = struct.unpack_from(f"{endian}{e['count']}d", buf, doff)
            for i in range(0, len(vals) - 5, 6):
                xs.append(vals[i + 3])
                ys.append(vals[i + 4])
        elif e["tag"] == _TAG_MODEL_TRANSFORM and e["ftype"] == 12 and e["count"] == 16:
            vals = struct.unpack_from(f"{endian}16d", buf, doff)
            xs.append(vals[3])
            ys.append(vals[7])

    if shift_coordinates and xs and ys:
        origin_x = min(xs)
        origin_y = min(ys)
        shifted = abs(origin_x) > 1e-6 or abs(origin_y) > 1e-6

    for e in entries:
        tag = e["tag"]
        doff = e["data_offset"]
        blen = e["byte_len"]
        if doff < 0 or doff + blen > n:
            continue

        if tag == _TAG_MODEL_TIEPOINT and shifted and e["ftype"] == 12 and e["count"] >= 6:
            vals = list(struct.unpack_from(f"{endian}{e['count']}d", buf, doff))
            for i in range(0, len(vals) - 5, 6):
                vals[i + 3] -= origin_x
                vals[i + 4] -= origin_y
                counts["tiepoints_shifted"] += 1
            _patch(doff, struct.pack(f"{endian}{len(vals)}d", *vals))

        elif tag == _TAG_MODEL_TRANSFORM and shifted and e["ftype"] == 12 and e["count"] == 16:
            vals = list(struct.unpack_from(f"{endian}16d", buf, doff))
            vals[3] -= origin_x
            vals[7] -= origin_y
            counts["tiepoints_shifted"] += 1
            _patch(doff, struct.pack(f"{endian}16d", *vals))

        elif tag == _TAG_GEO_ASCII_PARAMS and scrub_crs and blen > 0:
            marker = b"SITEPULSE_LOCAL_CS|"[:blen]
            repl = marker + b"\x00" * (blen - len(marker))
            _patch(doff, repl)
            counts["crs_tags_neutralized"] += 1

        elif tag == _TAG_GEO_KEY_DIR and scrub_crs and e["ftype"] == 3 and e["count"] >= 4:
            shorts = list(struct.unpack_from(f"{endian}{e['count']}H", buf, doff))
            num_keys = shorts[3]
            changed = False
            for k in range(num_keys):
                ko = 4 + k * 4
                if ko + 4 > len(shorts):
                    break
                key_id, tiff_tag_loc, _cnt, val_off = shorts[ko : ko + 4]
                if key_id in _EPSG_GEO_KEYS and tiff_tag_loc == 0 and val_off not in (0, 32767):
                    shorts[ko + 3] = 32767
                    changed = True
            if changed:
                _patch(doff, struct.pack(f"{endian}{len(shorts)}H", *shorts))
                counts["crs_tags_neutralized"] += 1

        elif tag == _TAG_GPS_IFD and scrub_metadata:
            ptr_off = e["entry_offset"] + 8
            ptr = struct.unpack_from(f"{endian}I", buf, ptr_off)[0]
            if ptr != 0:
                _patch(ptr_off, struct.pack(f"{endian}I", 0))
                counts["gps_ifds_zeroed"] += 1

        elif tag in _TEXT_METADATA_TAGS and scrub_metadata and blen > 0:
            raw_slice = bytes(buf[doff : doff + blen])
            if raw_slice.strip(b"\x00 "):
                _patch(doff, b"\x00" * blen)
                counts["metadata_tags_scrubbed"] += 1

    clean_bytes = bytes(buf)
    out_sha = hashlib.sha256(clean_bytes).hexdigest()
    post_audit = audit_geotiff_bytes(clean_bytes, filename=filename)

    res: dict[str, Any] = {
        "brand": "SitePulse by INLUX",
        "format": post_audit["format"],
        "filename": filename,
        "coordinate_shift_applied": shifted,
        "origin_shifted": {"origin_x": origin_x, "origin_y": origin_y} if shifted else None,
        "redactions_by_category": counts,
        "total_redactions": sum(counts.values()),
        "input_sha256": in_sha,
        "output_sha256": out_sha,
        "verified_clean": post_audit["verified_clean"],
        "remaining_findings": post_audit["findings"],
        "scrubbed_bytes": clean_bytes,
    }
    if reversible:
        res["restore_map"] = {
            "schema": "sitepulse-local-restore-vault/1.0",
            "brand": "SitePulse by INLUX",
            "local_only_do_not_upload": True,
            "format": "geotiff",
            "source_filename": filename,
            "input_sha256": in_sha,
            "scrubbed_sha256": out_sha,
            "token_count": len(patches),
            "tokens": {},
            "coordinate_shift": {
                "applied": shifted,
                "origin_x": origin_x,
                "origin_y": origin_y,
            },
            "binary_patches": patches,
        }
    return res


def restore_geotiff_bytes(
    scrubbed_raw: bytes,
    restore_map: dict[str, Any],
    *,
    filename: str = "orthophoto.tif",
) -> dict[str, Any]:
    """Losslessly restore a scrubbed GeoTIFF / TIFF back to exact original coordinates & metadata."""
    if not is_tiff_bytes(scrubbed_raw):
        raise ValueError(f"{filename} is not a valid TIFF/GeoTIFF file.")
    buf = bytearray(scrubbed_raw)
    patches = restore_map.get("binary_patches") or []
    applied = 0
    for p in patches:
        off = int(p["offset"])
        orig = base64.b64decode(p["orig_b64"])
        if 0 <= off and off + len(orig) <= len(buf):
            buf[off : off + len(orig)] = orig
            applied += 1
    restored = bytes(buf)
    out_sha = hashlib.sha256(restored).hexdigest()
    expected_sha = str(restore_map.get("input_sha256") or "")
    return {
        "brand": "SitePulse by INLUX",
        "format": "geotiff",
        "filename": filename,
        "patches_restored": applied,
        "coordinates_restored": 1 if (restore_map.get("coordinate_shift") or {}).get("applied") else 0,
        "bit_exact_sha256_match": bool(expected_sha and out_sha == expected_sha),
        "restored_sha256": out_sha,
        "restored_bytes": restored,
    }


def scrub_geotiff_file(
    src_path: str | Path,
    dst_path: str | Path,
    *,
    reversible: bool = False,
    restore_map_out: str | Path | None = None,
) -> dict[str, Any]:
    """Scrub a .tif/.tiff GeoTIFF on disk and optionally emit its local restore vault."""
    import json

    src = Path(src_path)
    dst = Path(dst_path)
    res = scrub_geotiff_bytes(src.read_bytes(), filename=src.name, reversible=reversible or bool(restore_map_out))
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
