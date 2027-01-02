"""Zero-dependency forensic binary & text leak auditor for AEC/Civil AI assets.

Checks:
  - JPEG: Scans raw marker segments before SOS for APP1..APP15 (EXIF/GPS/XMP/IPTC/ICC) and COM comments.
  - PDF:  Scans binary structure for embedded text operators, Info/XMP metadata, and ASCII PII/coordinates.
  - MP4:  Scans ISO BMFF boxes for `soun` audio tracks and GPS (`©xyz`, `location`, `meta`) atoms.
  - Text: Audits TXT/MD/JSON/JSONL/CSV/XML/YAML files against active ScrubPolicy rules.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .bcf_scrubber import audit_bcf_zip_bytes, is_bcf_zip_bytes
from .cad_binary_audit import inspect_dwg_binary, inspect_rvt_binary
from .citygml_scrubber import audit_citygml_text, is_citygml_text
from .dxf_scrubber import audit_dxf_text
from .e57_scrubber import audit_e57_bytes, is_e57_bytes
from .geojson_scrubber import audit_gis_text, audit_kmz_bytes, is_geojson_text, is_kml_text, is_kmz_bytes
from .geotiff_scrubber import audit_geotiff_bytes, is_tiff_bytes
from .gpkg_scrubber import audit_gpkg_bytes, is_gpkg_bytes
from .ifc_scrubber import audit_ifc_text
from .landxml_scrubber import audit_landxml_text, is_landxml_text
from .lidar_scrubber import audit_las_bytes, is_las_bytes
from .rules import ScrubPolicy
from .shapefile_scrubber import audit_shapefile_zip_bytes, is_shapefile_zip_bytes
from .text_scrubber import audit_text_leaks
from .xodr_scrubber import audit_xodr_text, is_xodr_text

IMAGE_EXTS = {".jpg", ".jpeg"}
PDF_EXTS = {".pdf"}
VIDEO_EXTS = {".mp4", ".mov", ".m4v"}
IFC_EXTS = {".ifc"}
DXF_EXTS = {".dxf"}
LANDXML_EXTS = {".landxml"}
GIS_EXTS = {".geojson", ".kml", ".kmz"}
LIDAR_EXTS = {".las", ".laz"}
GEOTIFF_EXTS = {".tif", ".tiff"}
E57_EXTS = {".e57"}
GPKG_EXTS = {".gpkg"}
XODR_EXTS = {".xodr"}
CITYGML_EXTS = {".gml", ".citygml"}
BCF_EXTS = {".bcf", ".bcfzip"}
ARCHIVE_EXTS = {".zip"}
DWG_EXTS = {".dwg"}
RVT_EXTS = {".rvt", ".rfa", ".rte"}
OFFICE_EXTS = {".docx", ".xlsx", ".pptx"}
TEXT_EXTS = {".txt", ".md", ".json", ".jsonl", ".csv", ".tsv", ".yaml", ".yml", ".xml", ".log"}

_PDF_TEXT_RE = re.compile(rb"\bBT\b[\x20-\x7e\r\n\t]{1,800}?\b(?:Tj|TJ)\b")
_PDF_FONT_RE = re.compile(rb"/(?:Type\s*/Font\b|BaseFont\b|ToUnicode\b)")
_PDF_IMAGE_STREAM_RE = re.compile(rb"/Subtype\s*/Image[\s\S]{0,500}?stream\r?\n[\s\S]*?endstream")
_PDF_META_RE = re.compile(rb"/(Author|Creator|Producer|Title|Subject|Keywords|CreationDate|ModDate)\s*\(([^)]{1,200})\)")
_PDF_EMAIL_OR_GPS_RE = re.compile(
    rb"[A-Za-z0-9._%+\-]{2,}@[A-Za-z0-9.\-]{2,}\.(?:com|org|net|gov|edu|io|co|tw|uk|de|jp|au|ca|fr|ai|dev|us|eu|ch)\b"
    rb"|[-+]?[1-8]?\d\.\d{5,8}\s*,\s*[-+]?1?\d{1,2}\.\d{5,8}",
    re.IGNORECASE,
)


def inspect_jpeg_binary_markers(raw_bytes: bytes) -> dict[str, Any]:
    """Inspect raw JPEG bytes for EXIF/GPS/XMP/IPTC (APP1..APP15) and COM markers before SOS."""
    if len(raw_bytes) < 4 or raw_bytes[:2] != b"\xff\xd8":
        return {"valid_jpeg": False, "metadata_markers": ["NOT_JPEG"], "clean": False}

    markers: list[str] = []
    has_exif_header = False
    has_gps_ifd_hint = False
    i = 2
    n = len(raw_bytes)
    while i < n:
        if raw_bytes[i] != 0xFF:
            break
        while i < n and raw_bytes[i] == 0xFF:
            i += 1
        if i >= n:
            break
        marker = raw_bytes[i]
        i += 1
        if marker == 0xDA:  # Start of Scan (compressed image data follows)
            break
        if marker in (0xD8, 0xD9) or (0xD0 <= marker <= 0xD7) or marker == 0x01:
            continue
        if i + 2 > n:
            break
        seg_len = int.from_bytes(raw_bytes[i : i + 2], "big")
        if seg_len < 2 or i + seg_len > n:
            break
        seg_body = raw_bytes[i + 2 : i + seg_len]
        if (0xE1 <= marker <= 0xEF) or marker == 0xFE:
            tag = f"0xFF{marker:02X}"
            markers.append(tag)
            if marker == 0xE1 and seg_body.startswith(b"Exif\x00\x00"):
                has_exif_header = True
                if b"GPS" in seg_body or b"\x88\x25" in seg_body or b"\x25\x88" in seg_body:
                    has_gps_ifd_hint = True
        i += seg_len

    return {
        "valid_jpeg": True,
        "metadata_markers": markers,
        "has_exif": has_exif_header,
        "has_gps_hint": has_gps_ifd_hint,
        "clean": len(markers) == 0,
    }


def inspect_pdf_binary(raw_bytes: bytes) -> dict[str, Any]:
    """Zero-dependency binary inspection of a PDF for embedded text layers, metadata, and ASCII PII."""
    if not raw_bytes.startswith(b"%PDF-"):
        return {
            "valid_pdf": False,
            "has_embedded_text_layer": False,
            "metadata_fields": [],
            "ascii_pii_hits": [],
            "clean": False,
        }

    # Strip embedded raster image streams before scanning PDF dictionaries/content for text & ASCII PII
    non_image_bytes = _PDF_IMAGE_STREAM_RE.sub(b"/Subtype /Image <<REDACTED_STREAM>>", raw_bytes)
    has_text_ops = bool(_PDF_TEXT_RE.search(non_image_bytes)) or bool(_PDF_FONT_RE.search(non_image_bytes))
    meta_fields: list[str] = []
    for m in _PDF_META_RE.finditer(non_image_bytes):
        val = m.group(2).decode("latin-1", errors="ignore").strip()
        if val:
            meta_fields.append(f"{m.group(1).decode('ascii')}={val[:48]}")

    ascii_hits = [m.group(0).decode("latin-1", errors="ignore") for m in _PDF_EMAIL_OR_GPS_RE.finditer(non_image_bytes)][:10]

    extracted_chars = 0
    _SENSITIVE_META_KEYS = {"author", "creator", "title", "subject", "keywords", "creationDate", "modDate"}
    try:
        try:
            import pymupdf as _pdf_mod  # type: ignore
        except ImportError:
            import fitz as _pdf_mod  # type: ignore

        doc = _pdf_mod.open(stream=raw_bytes, filetype="pdf")
        try:
            for pg in doc:
                extracted_chars += len((pg.get_text() or "").strip())
            dmeta = doc.metadata or {}
            for k, v in dmeta.items():
                if not v:
                    continue
                if k in _SENSITIVE_META_KEYS or (k == "producer" and not str(v).lower().startswith("mupdf")):
                    if f"{k}=" not in " ".join(meta_fields).lower():
                        meta_fields.append(f"{k}={str(v)[:48]}")
        finally:
            doc.close()
    except ImportError:
        pass
    except Exception:
        pass

    # Filter out neutral rasterizer Producer=MuPDF from raw binary regex match too
    meta_fields = [m for m in meta_fields if not m.lower().startswith("producer=mupdf")]

    has_text_layer = has_text_ops or (extracted_chars > 0)
    clean = (not has_text_layer) and (len(meta_fields) == 0) and (len(ascii_hits) == 0)
    return {
        "valid_pdf": True,
        "has_embedded_text_layer": has_text_layer,
        "extracted_text_chars": extracted_chars,
        "metadata_fields": meta_fields,
        "ascii_pii_hits": ascii_hits,
        "clean": clean,
    }


def inspect_mp4_binary(raw_bytes: bytes) -> dict[str, Any]:
    """Zero-dependency ISO BMFF inspection for MP4 audio streams (`soun`) and GPS metadata atoms."""
    if len(raw_bytes) < 12 or b"ftyp" not in raw_bytes[:32]:
        return {"valid_mp4": False, "has_audio_stream": False, "has_gps_metadata": False, "clean": False}

    has_audio = (b"hdlr" in raw_bytes and b"soun" in raw_bytes) or (b"mp4a" in raw_bytes)
    gps_tokens = [b"\xa9xyz", b"com.apple.quicktime.location.ISO6709", b"location-eng"]
    has_gps = any(tok in raw_bytes for tok in gps_tokens)
    return {
        "valid_mp4": True,
        "has_audio_stream": has_audio,
        "has_gps_metadata": has_gps,
        "clean": (not has_audio) and (not has_gps),
    }


def audit_file(path: str | Path, *, policy: ScrubPolicy | None = None) -> dict[str, Any]:
    """Run deterministic forensic privacy audit on a single file (JPEG/PDF/MP4/Text)."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"File not found: {p}")
    raw = p.read_bytes()
    sha256 = hashlib.sha256(raw).hexdigest()
    ext = p.suffix.lower()

    result: dict[str, Any] = {
        "path": str(p),
        "filename": p.name,
        "size_bytes": len(raw),
        "sha256": sha256,
        "asset_type": "unknown",
        "clean": True,
        "findings": [],
    }

    if ext in IMAGE_EXTS:
        result["asset_type"] = "jpeg"
        chk = inspect_jpeg_binary_markers(raw)
        result["details"] = chk
        result["clean"] = bool(chk["clean"])
        if not chk["valid_jpeg"]:
            result["findings"].append({"rule": "invalid_jpeg", "severity": "error", "message": "Invalid JPEG header"})
        for mk in chk["metadata_markers"]:
            result["findings"].append({
                "rule": "jpeg_metadata_marker",
                "severity": "error" if mk in ("0xFFE1", "0xFFED", "0xFFFE") else "warning",
                "message": f"Residual JPEG metadata marker {mk} (EXIF/GPS/XMP/IPTC/COM) detected.",
            })
        return result

    if ext in IFC_EXTS:
        result["asset_type"] = "ifc"
        txt = raw.decode("utf-8", errors="replace")
        ifc_findings = audit_ifc_text(txt, policy=policy)
        result["findings"] = ifc_findings
        result["clean"] = len(ifc_findings) == 0
        return result

    if ext in DXF_EXTS:
        result["asset_type"] = "dxf"
        txt = raw.decode("utf-8", errors="replace")
        dxf_findings = audit_dxf_text(txt, policy=policy)
        result["findings"] = dxf_findings
        result["clean"] = len(dxf_findings) == 0
        return result

    if ext in LANDXML_EXTS or (ext == ".xml" and is_landxml_text(raw[:4096].decode("utf-8", errors="ignore"))):
        result["asset_type"] = "landxml"
        txt = raw.decode("utf-8", errors="replace")
        lxml_findings = audit_landxml_text(txt, policy=policy)
        result["findings"] = lxml_findings
        result["clean"] = len(lxml_findings) == 0
        return result

    if ext in XODR_EXTS or (ext == ".xml" and is_xodr_text(raw[:4096].decode("utf-8", errors="ignore"))):
        ents = list(policy.custom_entities) if policy else None
        txt = raw.decode("utf-8", errors="replace")
        xodr_rep = audit_xodr_text(txt, filename=p.name, custom_entities=ents)
        result["asset_type"] = "xodr"
        result["findings"] = [
            {"rule": f["category"], "severity": "error", "message": f["detail"]}
            for f in xodr_rep["findings"]
        ]
        result["clean"] = xodr_rep["verified_clean"]
        return result

    if ext in CITYGML_EXTS or (ext == ".xml" and is_citygml_text(raw[:8192].decode("utf-8", errors="ignore"))):
        ents = list(policy.custom_entities) if policy else None
        txt = raw.decode("utf-8", errors="replace")
        cg_rep = audit_citygml_text(txt, filename=p.name, custom_entities=ents)
        result["asset_type"] = "citygml"
        result["findings"] = [
            {"rule": f["category"], "severity": "error", "message": f["detail"]}
            for f in cg_rep["findings"]
        ]
        result["clean"] = cg_rep["verified_clean"]
        return result

    if ext == ".kmz" or (ext in GIS_EXTS and is_kmz_bytes(raw)):
        result["asset_type"] = "kmz"
        kmz_findings = audit_kmz_bytes(raw, policy=policy)
        result["findings"] = kmz_findings
        result["clean"] = len(kmz_findings) == 0
        return result

    if ext in LIDAR_EXTS or is_las_bytes(raw):
        las_rep = audit_las_bytes(raw, filename=p.name)
        result["asset_type"] = las_rep["format"]
        result["findings"] = [
            {"rule": f"las_{f['category']}", "severity": "error", "message": f["detail"]}
            for f in las_rep["findings"]
        ]
        result["clean"] = las_rep["verified_clean"]
        return result

    if ext in GEOTIFF_EXTS or is_tiff_bytes(raw):
        tif_rep = audit_geotiff_bytes(raw, filename=p.name)
        result["asset_type"] = tif_rep["format"]
        result["findings"] = [
            {"rule": f"geotiff_{f['category']}", "severity": "error", "message": f["detail"]}
            for f in tif_rep["findings"]
        ]
        result["clean"] = tif_rep["verified_clean"]
        return result

    if ext in E57_EXTS or is_e57_bytes(raw):
        e57_rep = audit_e57_bytes(raw, filename=p.name)
        result["asset_type"] = "e57"
        result["findings"] = [
            {"rule": f["category"], "severity": "error", "message": f["detail"]}
            for f in e57_rep["findings"]
        ]
        result["clean"] = e57_rep["verified_clean"]
        return result

    if ext in GPKG_EXTS or is_gpkg_bytes(raw):
        ents = list(policy.custom_entities) if policy else None
        gpkg_rep = audit_gpkg_bytes(raw, filename=p.name, custom_entities=ents)
        result["asset_type"] = "gpkg"
        result["findings"] = [
            {"rule": f["category"], "severity": "error", "message": f["detail"]}
            for f in gpkg_rep["findings"]
        ]
        result["clean"] = gpkg_rep["verified_clean"]
        return result

    if ext in BCF_EXTS or (ext in ARCHIVE_EXTS and is_bcf_zip_bytes(raw)):
        result["asset_type"] = "bcfzip"
        bcf_findings = audit_bcf_zip_bytes(raw, policy=policy, filename=p.name)
        result["findings"] = bcf_findings
        result["clean"] = len(bcf_findings) == 0
        return result

    if ext in ARCHIVE_EXTS and is_shapefile_zip_bytes(raw):
        result["asset_type"] = "shapefile_zip"
        shp_findings = audit_shapefile_zip_bytes(raw, policy=policy, filename=p.name)
        result["findings"] = shp_findings
        result["clean"] = len(shp_findings) == 0
        return result

    if ext in GIS_EXTS or (ext == ".json" and is_geojson_text(raw.decode("utf-8", errors="ignore"))):
        txt = raw.decode("utf-8", errors="replace")
        result["asset_type"] = "kml" if (ext == ".kml" or is_kml_text(txt)) else "geojson"
        gis_findings = audit_gis_text(txt, policy=policy, filename=p.name)
        result["findings"] = gis_findings
        result["clean"] = len(gis_findings) == 0
        return result

    if ext in DWG_EXTS:
        result["asset_type"] = "dwg"
        chk = inspect_dwg_binary(raw, policy=policy)
        result["details"] = {
            "valid_dwg": chk["valid_dwg"],
            "dwg_version_code": chk["dwg_version_code"],
            "autocad_release": chk["autocad_release"],
            "exposed_paths_count": chk["exposed_paths_count"],
        }
        result["findings"] = chk["findings"]
        result["clean"] = bool(chk["clean"])
        return result

    if ext in RVT_EXTS:
        result["asset_type"] = "rvt"
        chk = inspect_rvt_binary(raw, policy=policy)
        result["details"] = {
            "valid_ole2_rvt": chk["valid_ole2_rvt"],
            "revit_markers_detected": chk["revit_markers_detected"],
            "basic_file_info": chk["basic_file_info"],
            "exposed_paths_count": chk["exposed_paths_count"],
        }
        result["findings"] = chk["findings"]
        result["clean"] = bool(chk["clean"])
        return result

    if ext in PDF_EXTS:
        result["asset_type"] = "pdf"
        chk = inspect_pdf_binary(raw)
        result["details"] = chk
        result["clean"] = bool(chk["clean"])
        if chk["has_embedded_text_layer"]:
            result["findings"].append({
                "rule": "pdf_embedded_text_layer",
                "severity": "error",
                "message": f"PDF contains embedded vector text layer ({chk['extracted_text_chars']} chars); CAD title-block/PII redaction required.",
            })
        for mf in chk["metadata_fields"]:
            result["findings"].append({
                "rule": "pdf_metadata_leak",
                "severity": "warning",
                "message": f"PDF document metadata present: {mf}",
            })
        for hit in chk["ascii_pii_hits"]:
            result["findings"].append({
                "rule": "pdf_ascii_pii",
                "severity": "error",
                "message": f"Raw ASCII PII/GPS pattern inside PDF binary: {hit}",
            })
        return result

    if ext in VIDEO_EXTS:
        result["asset_type"] = "mp4"
        chk = inspect_mp4_binary(raw)
        result["details"] = chk
        result["clean"] = bool(chk["clean"])
        if chk["has_audio_stream"]:
            result["findings"].append({
                "rule": "mp4_audio_stream",
                "severity": "error",
                "message": "MP4 contains audio track (`soun`/`mp4a`); strip via ffmpeg `-map_metadata -1 -an`.",
            })
        if chk["has_gps_metadata"]:
            result["findings"].append({
                "rule": "mp4_gps_atom",
                "severity": "error",
                "message": "MP4 contains embedded GPS location metadata atom.",
            })
        return result

    if ext in OFFICE_EXTS:
        from .office_scrubber import audit_office_bytes

        result["asset_type"] = ext.lstrip(".")
        off_findings = audit_office_bytes(raw, filename=p.name, policy=policy)
        result["findings"] = off_findings
        result["clean"] = len(off_findings) == 0
        return result

    if ext in TEXT_EXTS:
        result["asset_type"] = "text"
        text = raw.decode("utf-8", errors="replace")
        hits = audit_text_leaks(text, policy=policy)
        result["details"] = {"leak_count": len(hits)}
        result["clean"] = len(hits) == 0
        for h in hits:
            result["findings"].append({
                "rule": h["rule"],
                "severity": "error",
                "line": h["line"],
                "message": f"Detected {h['rule']}: {h['match_preview']}",
            })
        return result

    result["asset_type"] = "binary_other"
    result["details"] = {"note": "Unsupported binary extension for deep scan; SHA-256 recorded."}
    return result
