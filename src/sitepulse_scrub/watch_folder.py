"""Zero-Code Folder Auto-Scrubber & Environment Doctor (`sitepulse-scrub watch` / `doctor`).

Turns SitePulse Guard into a daily zero-friction drop-folder daemon for AEC/BIM teams:
engineers drop raw CAD PDFs, DXF, IFC, LandXML, GeoJSON/KML/KMZ, Shapefiles, BCF,
LiDAR, GeoTIFF, E57, GeoPackage, OpenDRIVE, CityGML, or site photos into `in_dir/`
and clean 0-leak outputs appear automatically in `out_dir/` while local-only restore maps
stay isolated outside `out_dir/`.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .batch_compliance import SUPPORTED_EXTS
from .bcf_scrubber import scrub_bcf_file
from .binary_audit import (
    ARCHIVE_EXTS,
    BCF_EXTS,
    CITYGML_EXTS,
    DWG_EXTS,
    DXF_EXTS,
    E57_EXTS,
    GEOTIFF_EXTS,
    GIS_EXTS,
    GPKG_EXTS,
    IFC_EXTS,
    IMAGE_EXTS,
    LANDXML_EXTS,
    LIDAR_EXTS,
    PDF_EXTS,
    RVT_EXTS,
    TEXT_EXTS,
    XODR_EXTS,
)
from .cad_binary_audit import audit_cad_binary_file
from .citygml_scrubber import scrub_citygml_file
from .dxf_scrubber import scrub_dxf_file
from .e57_scrubber import scrub_e57_file
from .exif_stripper import strip_jpeg_file
from .geojson_scrubber import scrub_gis_file
from .geotiff_scrubber import scrub_geotiff_file
from .gpkg_scrubber import scrub_gpkg_file
from .ifc_scrubber import scrub_ifc_file
from .landxml_scrubber import scrub_landxml_file
from .licensing import verify_license
from .lidar_scrubber import scrub_las_file
from .project_vault import scrub_file_with_vault
from .rules import ScrubPolicy
from .shapefile_scrubber import is_shapefile_zip_bytes, scrub_shapefile_file
from .text_scrubber import scrub_text_file
from .xodr_scrubber import scrub_xodr_file


def _has_mod(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def run_environment_doctor(*, license_key: str | None = None, allow_network: bool = False) -> dict[str, Any]:
    """Return instant actionable diagnostics for buyers installing `sitepulse-scrub`."""
    has_pymupdf = _has_mod("pymupdf") or _has_mod("fitz")
    has_cv2 = _has_mod("cv2")
    has_pil = _has_mod("PIL")
    has_np = _has_mod("numpy")
    has_rapidocr = _has_mod("rapidocr_onnxruntime")
    yunet_path = Path(__file__).resolve().parent / "models" / "face_detection_yunet_2023mar.onnx"
    has_yunet = yunet_path.is_file() and yunet_path.stat().st_size > 100_000

    cad_ready = has_pymupdf and has_cv2 and has_pil and has_np
    photo_ready = has_cv2 and has_pil and has_np
    lic = verify_license(license_key, allow_network=allow_network)

    fixes: list[str] = []
    if not cad_ready:
        fixes.append('Install CAD PDF & Photo redaction dependencies: pip install "sitepulse-scrub[cad]"')
    if not has_rapidocr:
        fixes.append('Optional — enable offline OCR for scanned 0-text PDFs: pip install "sitepulse-scrub[all]"')
    if not lic.allows("redact_cad"):
        fixes.append("Pro/Team key unlocks multi-page CAD PDF redaction, photo redaction & batch-scrub: https://starter.sitepulsefoundry.com/#licensing")

    return {
        "ok": True,
        "package": "sitepulse-scrub",
        "version": __version__,
        "python": sys.version.split()[0],
        "capabilities": {
            "core_17_format_engine": "READY (zero external dependencies)",
            "cad_pdf_redactor": "READY (PyMuPDF + OpenCV + Pillow + NumPy)" if cad_ready else 'MISSING -> run: pip install "sitepulse-scrub[cad]"',
            "scanned_pdf_ocr": "READY (RapidOCR auto-triggered on scanned sheets)" if has_rapidocr else 'OPTIONAL -> run: pip install "sitepulse-scrub[all]"',
            "site_photo_yunet_dnn": (
                f"READY (bundled {yunet_path.stat().st_size // 1024} KB MIT YuNet ONNX + OpenCV)"
                if (has_yunet and photo_ready)
                else (f"MODEL BUNDLED ({yunet_path.stat().st_size // 1024} KB), install OpenCV via pip install \"sitepulse-scrub[cad]\"" if has_yunet else "MODEL MISSING")
            ),
            "multilingual_pdf_cert": "READY (Native WinAnsi EU + PyMuPDF CJK TrueType subsetting)" if has_pymupdf else "READY (Zero-dep WinAnsi + ASCII fallback; install [cad] for CJK TrueType)",
            "folder_watch_daemon": "READY (`sitepulse-scrub watch <in_dir> -o <out_dir>`)",
        },
        "license": {
            "tier": lic.tier,
            "valid": lic.valid,
            "key_id": lic.key_id,
            "expires_at": lic.expires_at,
            "days_remaining": lic.days_remaining,
            "reason": lic.reason,
        },
        "recommended_actions": fixes,
        "browser_studio_url": "https://starter.sitepulsefoundry.com/",
        "key_recovery_url": "https://starter.sitepulsefoundry.com/#key-recovery-box",
    }


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 18), b""):
            h.update(chunk)
    return h.hexdigest()


def process_watch_folder_once(
    in_dir: str | Path,
    out_dir: str | Path,
    *,
    policy: ScrubPolicy | None = None,
    vault_path: str | Path | None = None,
    restore_dir: str | Path | None = None,
    state_file: str | Path | None = None,
    license_key: str | None = None,
    redact_cad: bool = False,
    redact_photos: bool = False,
    ocr_mode: str = "auto",
    allow_network: bool = False,
) -> dict[str, Any]:
    """Single deterministic pass over `in_dir`: scrubs new/changed supported files into `out_dir`."""
    src_root = Path(in_dir).resolve()
    dst_root = Path(out_dir).resolve()
    if not src_root.is_dir():
        raise FileNotFoundError(f"Watch input folder not found: {src_root}")
    dst_root.mkdir(parents=True, exist_ok=True)
    if restore_dir:
        Path(restore_dir).resolve().mkdir(parents=True, exist_ok=True)

    st_path = Path(state_file) if state_file else (src_root / ".sitepulse_watch_state.json")
    seen: dict[str, str] = {}
    if st_path.is_file():
        try:
            seen = json.loads(st_path.read_text(encoding="utf-8"))
            if not isinstance(seen, dict):
                seen = {}
        except Exception:
            seen = {}

    pol = policy or ScrubPolicy()
    processed: list[dict[str, Any]] = []
    skipped = 0
    errors: list[dict[str, str]] = []

    for fp in sorted(src_root.rglob("*")):
        if not fp.is_file():
            continue
        if fp.name.startswith(".") or fp.name.endswith(".tmp") or fp.name.endswith(".part"):
            continue
        # Never recurse into out_dir if nested inside in_dir
        try:
            fp.resolve().relative_to(dst_root)
            continue
        except ValueError:
            pass
        ext = fp.suffix.lower()
        if ext not in SUPPORTED_EXTS:
            continue
        rel = fp.relative_to(src_root).as_posix()
        try:
            sig = _file_sha256(fp)
        except Exception:
            continue
        if seen.get(rel) == sig:
            skipped += 1
            continue

        dst = dst_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        rmap_out = (Path(restore_dir).resolve() / f"{rel}.restore_map.json") if restore_dir else None
        if rmap_out:
            rmap_out.parent.mkdir(parents=True, exist_ok=True)

        try:
            action = "scrubbed"
            if vault_path and ext in (TEXT_EXTS | IFC_EXTS | DXF_EXTS | LANDXML_EXTS | GIS_EXTS | XODR_EXTS | CITYGML_EXTS):
                scrub_file_with_vault(vault_path, fp, dst, policy=pol)
                action = "vault_scrubbed"
            elif ext in PDF_EXTS and redact_cad:
                from .cad_redactor import redact_cad_pdf

                redact_cad_pdf(fp, dst, policy=pol, license_key=license_key, ocr_mode=ocr_mode, allow_network=allow_network)
                action = "cad_pdf_redacted"
            elif ext in IMAGE_EXTS:
                if redact_photos:
                    from .photo_redactor import redact_site_photo

                    redact_site_photo(fp, dst, license_key=license_key, allow_network=allow_network)
                    action = "photo_redacted"
                else:
                    strip_jpeg_file(fp, dst)
                    action = "exif_stripped"
            elif ext in IFC_EXTS:
                scrub_ifc_file(fp, dst, policy=pol)
            elif ext in DXF_EXTS:
                scrub_dxf_file(fp, dst, policy=pol)
            elif ext in LANDXML_EXTS:
                scrub_landxml_file(fp, dst, policy=pol)
            elif ext in GIS_EXTS:
                scrub_gis_file(fp, dst, policy=pol)
            elif ext in BCF_EXTS:
                scrub_bcf_file(fp, dst, policy=pol, reversible=bool(rmap_out), restore_map_out=rmap_out)
            elif ext in LIDAR_EXTS:
                scrub_las_file(fp, dst, reversible=bool(rmap_out), restore_map_out=rmap_out)
            elif ext in GEOTIFF_EXTS:
                scrub_geotiff_file(fp, dst, reversible=bool(rmap_out), restore_map_out=rmap_out)
            elif ext in E57_EXTS:
                scrub_e57_file(fp, dst, reversible=bool(rmap_out), restore_map_out=rmap_out)
            elif ext in GPKG_EXTS:
                scrub_gpkg_file(fp, dst, custom_entities=list(pol.custom_entities), reversible=bool(rmap_out), restore_map_out=rmap_out)
            elif ext in XODR_EXTS:
                scrub_xodr_file(fp, dst, policy=pol, reversible=bool(rmap_out), restore_map_out=rmap_out)
            elif ext in CITYGML_EXTS:
                scrub_citygml_file(fp, dst, policy=pol, reversible=bool(rmap_out), restore_map_out=rmap_out)
            elif ext in ARCHIVE_EXTS and is_shapefile_zip_bytes(fp.read_bytes()):
                scrub_shapefile_file(fp, dst, policy=pol, reversible=bool(rmap_out), restore_map_out=rmap_out)
            elif ext in (DWG_EXTS | RVT_EXTS):
                rep = audit_cad_binary_file(fp, policy=pol)
                (dst.with_suffix(dst.suffix + ".audit.json")).write_text(json.dumps(rep, ensure_ascii=False, indent=2), encoding="utf-8")
                action = "binary_audited_only"
            elif ext in TEXT_EXTS:
                scrub_text_file(fp, dst, policy=pol)
            else:
                skipped += 1
                continue

            seen[rel] = sig
            processed.append({
                "file": rel,
                "action": action,
                "output": str(dst),
                "processed_at_utc": datetime.now(timezone.utc).isoformat(),
            })
        except Exception as exc:
            errors.append({"file": rel, "error": f"{type(exc).__name__}: {exc}"})

    st_path.write_text(json.dumps(seen, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "ok": len(errors) == 0,
        "in_dir": str(src_root),
        "out_dir": str(dst_root),
        "processed_count": len(processed),
        "skipped_unchanged": skipped,
        "error_count": len(errors),
        "processed": processed,
        "errors": errors,
    }


def watch_folder_loop(
    in_dir: str | Path,
    out_dir: str | Path,
    *,
    interval_sec: float = 2.0,
    once: bool = False,
    **kwargs: Any,
) -> dict[str, Any]:
    """Run continuous drop-folder polling loop (or single pass when `once=True`)."""
    if once:
        return process_watch_folder_once(in_dir, out_dir, **kwargs)
    print(
        json.dumps(
            {
                "ok": True,
                "service": "sitepulse-watch-folder",
                "in_dir": str(Path(in_dir).resolve()),
                "out_dir": str(Path(out_dir).resolve()),
                "interval_sec": interval_sec,
                "hint": "Drop any supported CAD/BIM/GIS/photo file into in_dir; clean 0-leak outputs appear automatically in out_dir. Press Ctrl+C to stop.",
            },
            ensure_ascii=False,
            indent=2,
        ),
        flush=True,
    )
    last_summary: dict[str, Any] = {"ok": True, "processed_count": 0}
    try:
        while True:
            res = process_watch_folder_once(in_dir, out_dir, **kwargs)
            last_summary = res
            if res["processed_count"] > 0 or res["error_count"] > 0:
                print(json.dumps(res, ensure_ascii=False), flush=True)
            time.sleep(max(0.5, float(interval_sec)))
    except KeyboardInterrupt:
        pass
    return last_summary
