"""Zero-Dependency Binary ASTM E57 (.E57 / ASTM E2807) Terrestrial LiDAR Scrubber & Auditor.

Implements the official ASTM E2807-11 (.e57) binary paged file format + Castagnoli CRC-32C checksums
in pure Python stdlib (`struct`, `re`, `zlib`) with ZERO external dependencies:
  - Leaves binary CompressedVector 3D point-cloud packets 100% UNTOUCHED (O(XML) speed even on
    multi-gigabyte FARO, Leica BLK/RTC360, Trimble X7/X9, and Riegl terrestrial laser scans).
  - Extracts the CRC-32C-paged XML section starting at `xmlPhysicalOffset`, scrubs sensitive
    metadata (`guid`, `coordinateMetadata` WKT/EPSG, `sensorVendor`, `sensorModel`,
    `sensorSerialNumber`, `sensorHardwareVersion`, `sensorSoftwareVersion`, `sensorFirmwareVersion`,
    `e57LibraryVersion`, `name`, `description`, `creationDateTime`, `acquisitionStart/End`,
    workstation paths & embedded PII), and shifts every scanner station `<pose><translation>`
    and `<cartesianBounds>` X/Y uniformly to local `(0, 0)` preserving Z elevations & relative
    multi-station registration with 0.0000m distortion.
  - Re-encodes the modified XML into valid 1024-byte ASTM E2807 physical pages with recomputed
    big-endian Castagnoli CRC-32C checksums and updated 48-byte file header lengths.
  - Optional `reversible=True` emits a compact `sitepulse-local-restore-vault/1.0` map supporting
    100% bit-for-bit SHA-256 lossless restoration (`restore_e57_bytes`).
"""
from __future__ import annotations

import base64
import hashlib
import re
import struct
import zlib
from pathlib import Path
from typing import Any

E57_MAGIC = b"ASTM-E57"
E57_DEFAULT_PAGE_SIZE = 1024
_LOCAL_WKT_E57 = 'LOCAL_CS["SITEPULSE_LOCAL_0_0",UNIT["Meter",1.0]]'
_ZERO_GUID = "{00000000-0000-0000-0000-000000000000}"

# Reflected Castagnoli CRC-32C table (polynomial 0x82F63B78, big-endian trailing 4 bytes per ASTM E2807)
def _build_crc32c_table() -> tuple[int, ...]:
    tbl: list[int] = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if (c & 1) else (c >> 1)
        tbl.append(c)
    return tuple(tbl)


_CRC32C_TABLE = _build_crc32c_table()


def crc32c(data: bytes | bytearray | memoryview) -> int:
    """Compute ASTM E2807 Castagnoli CRC-32C checksum."""
    c = 0xFFFFFFFF
    tbl = _CRC32C_TABLE
    for b in data:
        c = tbl[(c ^ b) & 0xFF] ^ (c >> 8)
    return (c ^ 0xFFFFFFFF) & 0xFFFFFFFF


def is_e57_bytes(raw: bytes) -> bool:
    """Return True if raw bytes begin with a valid ASTM E57 48-byte file header."""
    if not raw or len(raw) < 48 or raw[:8] != E57_MAGIC:
        return False
    page_sz = struct.unpack_from("<Q", raw, 40)[0]
    return page_sz >= 64 and page_sz <= 65536


def _parse_e57_header(raw: bytes) -> dict[str, Any]:
    if not is_e57_bytes(raw):
        raise ValueError("Invalid ASTM E57 header (missing ASTM-E57 magic or < 48 bytes).")
    sig, ver_maj, ver_min, phys_len, xml_phys_off, xml_log_len, page_sz = struct.unpack_from("<8sIIQQQQ", raw, 0)
    return {
        "signature": sig.decode("ascii", errors="replace"),
        "version": f"{ver_maj}.{ver_min}",
        "file_physical_length": phys_len,
        "xml_physical_offset": xml_phys_off,
        "xml_logical_length": xml_log_len,
        "page_size": page_sz,
    }


def _extract_e57_xml(raw: bytes, hdr: dict[str, Any]) -> tuple[bytes, int, int]:
    """Read logical XML bytes across ASTM E2807 CRC-32C physical pages and verify page CRCs."""
    page_sz = int(hdr["page_size"])
    payload_sz = page_sz - 4
    xml_off = int(hdr["xml_physical_offset"])
    xml_len = int(hdr["xml_logical_length"])
    n = len(raw)
    if xml_off >= n or xml_len == 0 or xml_len > 64 * 1024 * 1024:
        return b"", 0, 0
    out = bytearray()
    p_off = xml_off
    pages_checked = 0
    crc_errors = 0
    while len(out) < xml_len and p_off < n:
        page_idx = p_off // page_sz
        page_start = page_idx * page_sz
        in_page = p_off - page_start
        if in_page >= payload_sz:
            p_off = (page_idx + 1) * page_sz
            continue
        if page_start + page_sz <= n:
            pages_checked += 1
            stored_crc = struct.unpack_from(">I", raw, page_start + payload_sz)[0]
            if crc32c(raw[page_start : page_start + payload_sz]) != stored_crc:
                crc_errors += 1
        avail = min(payload_sz - in_page, n - p_off)
        take = min(avail, xml_len - len(out))
        out.extend(raw[p_off : p_off + take])
        p_off = (page_idx + 1) * page_sz
    return bytes(out), pages_checked, crc_errors


def _pack_e57_with_xml(raw: bytes, hdr: dict[str, Any], new_xml_bytes: bytes) -> bytes:
    """Replace the paged XML section of an E57 archive and recompute all affected page CRC-32Cs + header."""
    page_sz = int(hdr["page_size"])
    payload_sz = page_sz - 4
    xml_off = int(hdr["xml_physical_offset"])
    start_page_idx = xml_off // page_sz
    start_page_byte = start_page_idx * page_sz
    in_page_off = xml_off - start_page_byte

    # Preserve all complete physical pages before the XML start page intact
    prefix = bytearray(raw[:start_page_byte])

    # Build the first XML page preserving any binary bytes before xml_off on that page
    first_page_payload = bytearray(raw[start_page_byte : start_page_byte + in_page_off])
    rem = memoryview(new_xml_bytes)
    xml_pages = bytearray()

    take0 = min(payload_sz - len(first_page_payload), len(rem))
    first_page_payload.extend(rem[:take0])
    rem = rem[take0:]
    if len(first_page_payload) < payload_sz:
        first_page_payload.extend(b"\x00" * (payload_sz - len(first_page_payload)))
    xml_pages.extend(first_page_payload)
    xml_pages.extend(struct.pack(">I", crc32c(first_page_payload)))

    pos = 0
    while pos < len(rem):
        chunk = bytearray(rem[pos : pos + payload_sz])
        pos += payload_sz
        if len(chunk) < payload_sz:
            chunk.extend(b"\x00" * (payload_sz - len(chunk)))
        xml_pages.extend(chunk)
        xml_pages.extend(struct.pack(">I", crc32c(chunk)))

    out = prefix + xml_pages
    new_phys_len = len(out)
    new_xml_len = len(new_xml_bytes)

    # Update filePhysicalLength (offset 16) and xmlLogicalLength (offset 32) in page 0, then refresh page 0 CRC
    struct.pack_into("<Q", out, 16, new_phys_len)
    struct.pack_into("<Q", out, 32, new_xml_len)
    if len(out) >= page_sz:
        p0_crc = crc32c(out[:payload_sz])
        struct.pack_into(">I", out, payload_sz, p0_crc)

    return bytes(out)


def _strip_cdata(val: str) -> str:
    s = val.strip()
    if s.startswith("<![CDATA[") and s.endswith("]]>"):
        return s[9:-3]
    return s


def _wrap_cdata(val: str) -> str:
    return f"<![CDATA[{val}]]>"


_TAG_RE_CACHE: dict[str, re.Pattern[str]] = {}


def _tag_re(tag: str) -> re.Pattern[str]:
    if tag not in _TAG_RE_CACHE:
        _TAG_RE_CACHE[tag] = re.compile(rf"(<{tag}\b[^>]*>)(.*?)(</{tag}>)", re.DOTALL)
    return _TAG_RE_CACHE[tag]


_SENSITIVE_STRING_TAGS: dict[str, str] = {
    "guid": _ZERO_GUID,
    "coordinateMetadata": _LOCAL_WKT_E57,
    "e57LibraryVersion": "SitePulse Guard",
    "name": "SITEPULSE_SCAN",
    "description": "Redacted by SitePulse Guard",
    "sensorVendor": "REDACTED_VENDOR",
    "sensorModel": "REDACTED_MODEL",
    "sensorSerialNumber": "REDACTED_SERIAL",
    "sensorHardwareVersion": "REDACTED",
    "sensorSoftwareVersion": "REDACTED",
    "sensorFirmwareVersion": "REDACTED",
}

_DATE_VALUE_RE = re.compile(r"(<(?:creationDateTime|acquisitionStart|acquisitionEnd)\b[^>]*>.*?<dateTimeValue\b[^>]*>)([^<]+)(</dateTimeValue>)", re.DOTALL)
_POSE_TRANS_RE = re.compile(
    r"(<translation\b[^>]*>)(.*?)(</translation>)",
    re.DOTALL,
)
_BOUNDS_RE = re.compile(
    r"(<cartesianBounds\b[^>]*>)(.*?)(</cartesianBounds>)",
    re.DOTALL,
)
_FLOAT_TAG_RE = re.compile(r"(<(x|y|xMinimum|xMaximum|yMinimum|yMaximum)\b[^>]*>)([^<]+)(</\2>)")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_WIN_PATH_RE = re.compile(r"(?:[A-Za-z]:\\|\\\\[A-Za-z0-9_.-]+\\)[^\s<>\"']+")


def audit_e57_bytes(raw: bytes, *, filename: str = "scan.e57") -> dict[str, Any]:
    """Forensically inspect an ASTM E57 terrestrial LiDAR scan for CRS, pose coordinates, GUIDs, and scanner PII."""
    hdr = _parse_e57_header(raw)
    xml_bytes, pages_checked, crc_errors = _extract_e57_xml(raw, hdr)
    xml_txt = xml_bytes.decode("utf-8", errors="replace")
    findings: list[dict[str, Any]] = []

    # Check global coordinates in pose translations and cartesian bounds
    xs: list[float] = []
    ys: list[float] = []
    for block_re in (_POSE_TRANS_RE, _BOUNDS_RE):
        for bm in block_re.finditer(xml_txt):
            for fm in _FLOAT_TAG_RE.finditer(bm.group(2)):
                try:
                    v = float(fm.group(3).strip())
                except ValueError:
                    continue
                if fm.group(2).startswith("x"):
                    xs.append(v)
                else:
                    ys.append(v)

    if xs and ys:
        min_x, min_y = min(xs), min(ys)
        if abs(min_x) > 1e-3 or abs(min_y) > 1e-3:
            findings.append({
                "category": "e57_world_coordinates",
                "detail": f"Scan pose/bounds MinX={min_x:.4f}, MinY={min_y:.4f} expose site coordinates",
            })

    # Check sensitive metadata tags
    for tag, safe_val in _SENSITIVE_STRING_TAGS.items():
        for m in _tag_re(tag).finditer(xml_txt):
            inner = _strip_cdata(m.group(2)).strip()
            if inner and inner != safe_val:
                findings.append({
                    "category": f"e57_{tag}",
                    "detail": f"<{tag}>: {inner[:80]}",
                })

    for m in _DATE_VALUE_RE.finditer(xml_txt):
        raw_v = m.group(2).strip()
        try:
            if abs(float(raw_v)) > 1e-6:
                findings.append({"category": "e57_timestamp", "detail": f"Non-zero acquisition/creation GPS timestamp ({raw_v})"})
        except ValueError:
            pass

    if _EMAIL_RE.search(xml_txt):
        findings.append({"category": "e57_email", "detail": "Embedded email address found in E57 XML"})
    if _WIN_PATH_RE.search(xml_txt):
        findings.append({"category": "e57_workstation_path", "detail": "Embedded local workstation path found in E57 XML"})

    scan_count = len(re.findall(r"<points\b[^>]*type=\"CompressedVector\"", xml_txt))
    return {
        "brand": "SitePulse by INLUX",
        "format": "e57",
        "filename": filename,
        "e57_version": hdr["version"],
        "file_bytes": len(raw),
        "xml_logical_bytes": hdr["xml_logical_length"],
        "xml_pages_checked": pages_checked,
        "xml_crc_errors": crc_errors,
        "scan_stations": scan_count,
        "bounds_xy": {"min_x": min(xs), "max_x": max(xs), "min_y": min(ys), "max_y": max(ys)} if xs and ys else None,
        "finding_count": len(findings),
        "findings": findings,
        "verified_clean": len(findings) == 0,
    }


def scrub_e57_bytes(
    raw: bytes,
    *,
    filename: str = "scan.e57",
    shift_coordinates: bool = True,
    scrub_metadata: bool = True,
    reversible: bool = False,
) -> dict[str, Any]:
    """Scrub ASTM E57 terrestrial LiDAR scan in O(XML) time leaving binary CompressedVector packets intact."""
    hdr = _parse_e57_header(raw)
    xml_bytes, _, _ = _extract_e57_xml(raw, hdr)
    xml_txt = xml_bytes.decode("utf-8", errors="replace")
    in_sha = hashlib.sha256(raw).hexdigest()

    counts = {
        "coordinates_shifted": 0,
        "metadata_tags_scrubbed": 0,
        "timestamps_zeroed": 0,
        "pii_patterns_scrubbed": 0,
    }

    # Compute uniform global origin across pose translations and cartesian bounds
    xs: list[float] = []
    ys: list[float] = []
    for block_re in (_POSE_TRANS_RE, _BOUNDS_RE):
        for bm in block_re.finditer(xml_txt):
            for fm in _FLOAT_TAG_RE.finditer(bm.group(2)):
                try:
                    v = float(fm.group(3).strip())
                except ValueError:
                    continue
                if fm.group(2).startswith("x"):
                    xs.append(v)
                else:
                    ys.append(v)

    ox = min(xs) if xs else 0.0
    oy = min(ys) if ys else 0.0
    do_shift = bool(shift_coordinates and xs and ys and (abs(ox) > 1e-6 or abs(oy) > 1e-6))

    if do_shift:
        def _shift_block(bm: re.Match[str]) -> str:
            def _shift_val(fm: re.Match[str]) -> str:
                tname = fm.group(2)
                try:
                    v = float(fm.group(3).strip())
                except ValueError:
                    return fm.group(0)
                nv = v - (ox if tname.startswith("x") else oy)
                if abs(nv) < 1e-12:
                    nv = 0.0
                counts["coordinates_shifted"] += 1
                return f"{fm.group(1)}{nv:.9f}{fm.group(4)}"

            return f"{bm.group(1)}{_FLOAT_TAG_RE.sub(_shift_val, bm.group(2))}{bm.group(3)}"

        xml_txt = _POSE_TRANS_RE.sub(_shift_block, xml_txt)
        xml_txt = _BOUNDS_RE.sub(_shift_block, xml_txt)

    if scrub_metadata:
        for tag, safe_val in _SENSITIVE_STRING_TAGS.items():
            def _repl_tag(m: re.Match[str], _safe: str = safe_val) -> str:
                inner = _strip_cdata(m.group(2)).strip()
                if not inner or inner == _safe:
                    return m.group(0)
                counts["metadata_tags_scrubbed"] += 1
                return f"{m.group(1)}{_wrap_cdata(_safe)}{m.group(3)}"

            xml_txt = _tag_re(tag).sub(_repl_tag, xml_txt)

        def _repl_date(m: re.Match[str]) -> str:
            try:
                if abs(float(m.group(2).strip())) > 1e-6:
                    counts["timestamps_zeroed"] += 1
                    return f"{m.group(1)}0.0{m.group(3)}"
            except ValueError:
                pass
            return m.group(0)

        xml_txt = _DATE_VALUE_RE.sub(_repl_date, xml_txt)

        xml_txt, n_em = _EMAIL_RE.subn("[REDACTED_EMAIL]", xml_txt)
        xml_txt, n_wp = _WIN_PATH_RE.subn("[REDACTED_PATH]", xml_txt)
        counts["pii_patterns_scrubbed"] += n_em + n_wp

    new_xml_bytes = xml_txt.encode("utf-8")
    clean_bytes = _pack_e57_with_xml(raw, hdr, new_xml_bytes)
    out_sha = hashlib.sha256(clean_bytes).hexdigest()
    post_audit = audit_e57_bytes(clean_bytes, filename=filename)

    res: dict[str, Any] = {
        "brand": "SitePulse by INLUX",
        "format": "e57",
        "filename": filename,
        "e57_version": hdr["version"],
        "scan_stations": post_audit["scan_stations"],
        "xml_crc_errors_after": post_audit["xml_crc_errors"],
        "coordinate_shift_applied": do_shift,
        "origin_shifted": {"origin_x": ox, "origin_y": oy} if do_shift else None,
        "redactions_by_category": counts,
        "total_redactions": sum(counts.values()),
        "input_sha256": in_sha,
        "output_sha256": out_sha,
        "verified_clean": post_audit["verified_clean"] and post_audit["xml_crc_errors"] == 0,
        "remaining_findings": post_audit["findings"],
        "scrubbed_bytes": clean_bytes,
    }
    if reversible:
        page_sz = int(hdr["page_size"])
        xml_page_start = (int(hdr["xml_physical_offset"]) // page_sz) * page_sz
        orig_tail = raw[xml_page_start:]
        res["restore_map"] = {
            "schema": "sitepulse-local-restore-vault/1.0",
            "brand": "SitePulse by INLUX",
            "local_only_do_not_upload": True,
            "format": "e57",
            "source_filename": filename,
            "input_sha256": in_sha,
            "scrubbed_sha256": out_sha,
            "token_count": sum(counts.values()),
            "tokens": {},
            "coordinate_shift": {
                "applied": do_shift,
                "origin_x": ox,
                "origin_y": oy,
            },
            "e57_restore": {
                "page_size": page_sz,
                "xml_page_start": xml_page_start,
                "orig_header_48_b64": base64.b64encode(raw[:48]).decode("ascii"),
                "orig_page0_crc_b64": base64.b64encode(raw[page_sz - 4 : page_sz]).decode("ascii") if len(raw) >= page_sz else "",
                "orig_tail_zlib_b64": base64.b64encode(zlib.compress(orig_tail, level=6)).decode("ascii"),
            },
        }
    return res


def restore_e57_bytes(
    scrubbed_raw: bytes,
    restore_map: dict[str, Any],
    *,
    filename: str = "scan.e57",
) -> dict[str, Any]:
    """Losslessly restore a scrubbed ASTM E57 archive back to 100% bit-exact original SHA-256."""
    if not is_e57_bytes(scrubbed_raw):
        raise ValueError(f"{filename} is not a valid ASTM E57 archive.")
    er = restore_map.get("e57_restore") or {}
    if not er or ("orig_tail_zlib_b64" not in er and "orig_tail_b64" not in er):
        raise ValueError("Missing e57_restore block in restore_map.")
    page_sz = int(er["page_size"])
    xml_page_start = int(er["xml_page_start"])
    orig_hdr = base64.b64decode(er["orig_header_48_b64"])
    if er.get("orig_tail_zlib_b64"):
        orig_tail = zlib.decompress(base64.b64decode(er["orig_tail_zlib_b64"]))
    else:
        orig_tail = base64.b64decode(er["orig_tail_b64"])

    out = bytearray(scrubbed_raw[:xml_page_start])
    out.extend(orig_tail)
    out[:48] = orig_hdr
    if er.get("orig_page0_crc_b64") and len(out) >= page_sz:
        out[page_sz - 4 : page_sz] = base64.b64decode(er["orig_page0_crc_b64"])

    restored = bytes(out)
    out_sha = hashlib.sha256(restored).hexdigest()
    expected_sha = str(restore_map.get("input_sha256") or "")
    return {
        "brand": "SitePulse by INLUX",
        "format": "e57",
        "filename": filename,
        "bit_exact_sha256_match": bool(expected_sha and out_sha == expected_sha),
        "restored_sha256": out_sha,
        "restored_bytes": restored,
    }


def scrub_e57_file(
    src_path: str | Path,
    dst_path: str | Path,
    *,
    reversible: bool = False,
    restore_map_out: str | Path | None = None,
) -> dict[str, Any]:
    """Scrub an ASTM .e57 terrestrial point cloud on disk and optionally emit its local restore vault."""
    import json

    src = Path(src_path)
    dst = Path(dst_path)
    res = scrub_e57_bytes(src.read_bytes(), filename=src.name, reversible=reversible or bool(restore_map_out))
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
