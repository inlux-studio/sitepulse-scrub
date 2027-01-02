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
import zipfile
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
    OFFICE_EXTS,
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
from .office_scrubber import scrub_csv_text, scrub_office_file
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
        fixes.append('Install CAD PDF & offline scanned-PDF OCR dependencies (~50 MB, 0 PyTorch): pip install "sitepulse-scrub[ocr]"')
    elif not has_rapidocr:
        fixes.append('Enable offline RapidOCR for scanned 0-text PDFs (~20 MB, 0 PyTorch): pip install "sitepulse-scrub[ocr]"')
    if not lic.allows("redact_cad"):
        fixes.append("Free mode includes Page 1 clean unwatermarked CAD PDF redaction + all 16 other formats; Pro/Team key unlocks multi-page CAD PDFs, photo redaction & batch-scrub: https://starter.sitepulsefoundry.com/#licensing")

    return {
        "ok": True,
        "package": "sitepulse-scrub",
        "version": __version__,
        "python": sys.version.split()[0],
        "capabilities": {
            "core_21_format_engine": "READY (zero external dependencies — incl. Word .docx, Excel .xlsx live-formula/tabs/charts/pivotCache, PowerPoint .pptx & CSV)",
            "office_docx_xlsx_pptx_reversible": "READY (format-preserving .docx + live-formula/sheet-tab/chart/pivotCache .xlsx + .pptx + .csv)",
            "cad_pdf_redactor": "READY (PyMuPDF + OpenCV + Pillow + NumPy · Hybrid Vector-Preserving + Extreme 0-Text Raster + Corner Logo Guard)" if cad_ready else 'MISSING -> run: pip install "sitepulse-scrub[ocr]"',
            "scanned_pdf_ocr": "READY (RapidOCR auto-triggered on scanned sheets)" if has_rapidocr else 'OPTIONAL -> run: pip install "sitepulse-scrub[ocr]"',
            "site_photo_yunet_dnn": (
                f"READY (bundled {yunet_path.stat().st_size // 1024} KB MIT YuNet ONNX + OpenCV)"
                if (has_yunet and photo_ready)
                else (f"MODEL BUNDLED ({yunet_path.stat().st_size // 1024} KB), install OpenCV via pip install \"sitepulse-scrub[ocr]\"" if has_yunet else "MODEL MISSING")
            ),
            "multilingual_pdf_cert": "READY (Native WinAnsi EU + PyMuPDF CJK TrueType subsetting)" if has_pymupdf else "READY (Zero-dep WinAnsi + ASCII fallback; install [ocr] for CJK TrueType)",
            "folder_watch_daemon": "READY (`sitepulse-scrub watch <in_dir> -o <out_dir> --redact-cad --max-mb 25`)",
            "reversible_llm_proxy": "READY (JSON-aware SSE streaming v2, zero JSON corruption)",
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
    cad_mode: str = "raster",
    redact_photos: bool = False,
    ocr_mode: str = "auto",
    max_mb: float | None = 25.0,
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
            extra_note = ""
            if vault_path and ext in (TEXT_EXTS | OFFICE_EXTS | IFC_EXTS | DXF_EXTS | LANDXML_EXTS | GIS_EXTS | XODR_EXTS | CITYGML_EXTS):
                scrub_file_with_vault(vault_path, fp, dst, policy=pol)
                action = "vault_scrubbed"
            elif ext in PDF_EXTS and redact_cad:
                from .cad_redactor import redact_cad_pdf

                cad_res = redact_cad_pdf(
                    fp,
                    dst,
                    policy=pol,
                    license_key=license_key,
                    ocr_mode=ocr_mode,
                    allow_network=allow_network,
                    allow_free_page1=True,
                    max_mb=max_mb,
                    mode=cad_mode,
                )
                action = "cad_pdf_redacted_page1_free" if cad_res.get("free_page1_mode") else "cad_pdf_redacted"
                extra_note = str(cad_res.get("free_tier_notice") or cad_res.get("ocr_recommendation") or "")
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
            elif ext in OFFICE_EXTS or ext == ".csv":
                scrub_office_file(fp, dst, policy=pol, reversible=bool(rmap_out), restore_map_path=rmap_out)
                action = f"office_{ext.lstrip('.')}_scrubbed"
            elif ext in TEXT_EXTS:
                scrub_text_file(fp, dst, policy=pol)
            else:
                skipped += 1
                continue

            seen[rel] = sig
            rec_item: dict[str, Any] = {
                "file": rel,
                "action": action,
                "output": str(dst),
                "processed_at_utc": datetime.now(timezone.utc).isoformat(),
            }
            if extra_note:
                rec_item["note"] = extra_note
            processed.append(rec_item)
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


def generate_team_starter_kit(
    out_path: str | Path,
    *,
    preset: str = "iso-19650",
    custom_entities: list[str] | None = None,
    custom_sites: list[str] | None = None,
    ocr_mode: str = "auto",
    proxy_upstream: str = "https://api.openai.com",
    proxy_port: int = 8765,
    license_key: str = "",
    as_zip: bool = False,
) -> dict[str, Any]:
    """Generate a Zero-Code Team Watch & Reversible LLM Proxy Starter Kit (Win .bat + macOS .command + policy JSON)."""
    entities = [s.strip() for s in (custom_entities or []) if s and s.strip()]
    sites = [s.strip() for s in (custom_sites or []) if s and s.strip()]
    key_clean = (license_key or "").strip()
    policy_obj = {
        "schema": "sitepulse-policy/1.0",
        "preset": preset,
        "custom_entities": entities or ["Apex Civil Consultants LLC"],
        "custom_sites": sites or ["Pier 7 West Overpass"],
        "custom_projects": [],
        "scrub_dates": True,
        "ocr_mode": ocr_mode,
    }
    policy_json = json.dumps(policy_obj, ensure_ascii=False, indent=2) + "\n"

    key_bat_line = f'set "SITEPULSE_LICENSE_KEY={key_clean}"\r\n' if key_clean else 'rem Optional: set "SITEPULSE_LICENSE_KEY=SPG-PRO-..." for multi-page CAD PDF redaction\r\n'
    key_sh_line = f'export SITEPULSE_LICENSE_KEY="{key_clean}"\n' if key_clean else '# Optional: export SITEPULSE_LICENSE_KEY="SPG-PRO-..." for multi-page CAD PDF redaction\n'

    watch_bat = (
        "@echo off\r\n"
        "setlocal enabledelayedexpansion\r\n"
        "cd /d \"%~dp0\"\r\n"
        "title SitePulse Guard - Zero-Code Drop-Folder Auto-Scrubber\r\n"
        "echo ============================================================\r\n"
        "echo   SitePulse Guard v" + __version__ + " - Zero-Code Folder Auto-Scrubber\r\n"
        "echo   0 Bytes Uploaded ^| Local Air-Gapped Privacy Engine\r\n"
        "echo ============================================================\r\n"
        + key_bat_line
        + "set \"PY_CMD=\"\r\n"
        "where py >nul 2>nul && set \"PY_CMD=py -3\"\r\n"
        "if not defined PY_CMD where python >nul 2>nul && set \"PY_CMD=python\"\r\n"
        "if not defined PY_CMD if exist \"%LOCALAPPDATA%\\Programs\\Python\\Python312\\python.exe\" set \"PY_CMD=%LOCALAPPDATA%\\Programs\\Python\\Python312\\python.exe\"\r\n"
        "if not defined PY_CMD if exist \"C:\\Python312\\python.exe\" set \"PY_CMD=C:\\Python312\\python.exe\"\r\n"
        "if not defined PY_CMD (\r\n"
        "  echo [0/3] Python 3.12 not found. Attempting 1-click zero-admin install via Windows winget...\r\n"
        "  where winget >nul 2>nul && winget install -e --id Python.Python.3.12 --scope user --silent --accept-package-agreements --accept-source-agreements\r\n"
        "  if exist \"%LOCALAPPDATA%\\Programs\\Python\\Python312\\python.exe\" set \"PY_CMD=%LOCALAPPDATA%\\Programs\\Python\\Python312\\python.exe\"\r\n"
        "  if not defined PY_CMD where py >nul 2>nul && set \"PY_CMD=py -3\"\r\n"
        "  if not defined PY_CMD (\r\n"
        "    echo [ACTION] Please install Python 3.12 once from https://www.python.org/downloads/ ^(check 'Add Python to PATH'^) and re-run.\r\n"
        "    echo          Or use the 0-install Browser Studio right now: https://starter.sitepulsefoundry.com/#cad-redactor\r\n"
        "    pause & exit /b 1\r\n"
        "  )\r\n"
        ")\r\n"
        "if not exist \".sitepulse_venv\\Scripts\\python.exe\" (\r\n"
        "  echo [1/3] Creating isolated local runtime (.sitepulse_venv)...\r\n"
        "  %PY_CMD% -m venv .sitepulse_venv\r\n"
        ")\r\n"
        "set \"VENV_PY=.sitepulse_venv\\Scripts\\python.exe\"\r\n"
        "\"%VENV_PY%\" -c \"import sitepulse_scrub, rapidocr_onnxruntime\" >nul 2>nul\r\n"
        "if errorlevel 1 (\r\n"
        "  echo [2/3] Installing sitepulse-scrub[ocr] locally (CAD + Offline RapidOCR, ~50MB, 0 PyTorch)...\r\n"
        "  \"%VENV_PY%\" -m pip install --upgrade \"sitepulse-scrub[ocr]\"\r\n"
        "  if errorlevel 1 (\r\n"
        "    echo [WARN] RapidOCR wheel unavailable on this Python build; installing sitepulse-scrub[cad] fallback...\r\n"
        "    \"%VENV_PY%\" -m pip install --upgrade \"sitepulse-scrub[cad]\"\r\n"
        "  )\r\n"
        ")\r\n"
        "if not exist \"01_Raw_Drop_Here\" mkdir \"01_Raw_Drop_Here\"\r\n"
        "if not exist \"02_Clean_For_AI\" mkdir \"02_Clean_For_AI\"\r\n"
        "if not exist \"99_Local_Restore_Maps_DO_NOT_UPLOAD\" mkdir \"99_Local_Restore_Maps_DO_NOT_UPLOAD\"\r\n"
        "echo [3/3] Running environment doctor & starting drop-folder watch...\r\n"
        "\"%VENV_PY%\" -m sitepulse_scrub doctor\r\n"
        "echo.\r\n"
        "echo Free mode: Page 1 CAD PDFs (unwatermarked) + Word .docx / Excel .xlsx / CSV + all 16 BIM/GIS/LiDAR/photo formats run free.\r\n"
        "echo Pro/Team key: unlocks unlimited multi-page CAD PDFs (set SITEPULSE_LICENSE_KEY above).\r\n"
        "echo Drop files into: %CD%\\01_Raw_Drop_Here  -^>  AI-safe (^<=25MB) outputs in: %CD%\\02_Clean_For_AI\r\n"
        "echo Keep 99_Local_Restore_Maps_DO_NOT_UPLOAD strictly private on this machine.\r\n"
        "echo Press Ctrl+C to stop.\r\n"
        "\"%VENV_PY%\" -m sitepulse_scrub watch \"01_Raw_Drop_Here\" -o \"02_Clean_For_AI\" --policy \"sitepulse_policy.json\" --restore-dir \"99_Local_Restore_Maps_DO_NOT_UPLOAD\" --redact-cad --cad-mode hybrid --max-mb 25 --ocr-mode "
        + ocr_mode
        + "\r\n"
        "pause\r\n"
    )

    watch_sh = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        'cd "$(dirname "$0")"\n'
        'echo "============================================================"\n'
        f'echo "  SitePulse Guard v{__version__} - Zero-Code Folder Auto-Scrubber"\n'
        'echo "  0 Bytes Uploaded | AI-Safe <=25MB | Local OCR Engine"\n'
        'echo "============================================================"\n'
        + key_sh_line
        + 'if ! command -v python3 >/dev/null 2>&1; then\n'
        '  echo "[ERROR] python3 (3.10+) not found. Install from https://www.python.org/downloads/ or brew install python."\n'
        '  exit 1\n'
        'fi\n'
        'if [ ! -x ".sitepulse_venv/bin/python" ]; then\n'
        '  echo "[1/3] Creating isolated local runtime (.sitepulse_venv)..."\n'
        '  python3 -m venv .sitepulse_venv\n'
        'fi\n'
        'if ! .sitepulse_venv/bin/python -c "import sitepulse_scrub, rapidocr_onnxruntime" >/dev/null 2>&1; then\n'
        '  echo "[2/3] Installing sitepulse-scrub[ocr] locally (CAD + Offline RapidOCR, ~50MB, 0 PyTorch)..."\n'
        '  .sitepulse_venv/bin/python -m pip install --upgrade "sitepulse-scrub[ocr]" || .sitepulse_venv/bin/python -m pip install --upgrade "sitepulse-scrub[cad]"\n'
        'fi\n'
        'mkdir -p 01_Raw_Drop_Here 02_Clean_For_AI 99_Local_Restore_Maps_DO_NOT_UPLOAD\n'
        'echo "[3/3] Running environment doctor & starting drop-folder watch..."\n'
        '.sitepulse_venv/bin/python -m sitepulse_scrub doctor\n'
        'echo ""\n'
        'echo "Free mode: Page 1 CAD PDFs (unwatermarked) + all 16 BIM/GIS/LiDAR/photo formats run free."\n'
        'echo "Drop CAD/BIM/GIS/photo files into: $(pwd)/01_Raw_Drop_Here"\n'
        'echo "AI-safe (<=25MB) clean outputs in: $(pwd)/02_Clean_For_AI"\n'
        f'exec .sitepulse_venv/bin/python -m sitepulse_scrub watch "01_Raw_Drop_Here" -o "02_Clean_For_AI" --policy "sitepulse_policy.json" --restore-dir "99_Local_Restore_Maps_DO_NOT_UPLOAD" --redact-cad --cad-mode hybrid --max-mb 25 --ocr-mode {ocr_mode}\n'
    )

    proxy_bat = (
        "@echo off\r\n"
        "setlocal enabledelayedexpansion\r\n"
        "cd /d \"%~dp0\"\r\n"
        "title SitePulse Guard - Local 127.0.0.1 Reversible LLM Proxy\r\n"
        + key_bat_line
        + "set \"PY_CMD=\"\r\n"
        "where py >nul 2>nul && set \"PY_CMD=py -3\"\r\n"
        "if not defined PY_CMD where python >nul 2>nul && set \"PY_CMD=python\"\r\n"
        "if not defined PY_CMD if exist \"%LOCALAPPDATA%\\Programs\\Python\\Python312\\python.exe\" set \"PY_CMD=%LOCALAPPDATA%\\Programs\\Python\\Python312\\python.exe\"\r\n"
        "if not defined PY_CMD (\r\n"
        "  echo [0/2] Python 3.12 not found. Attempting 1-click install via winget...\r\n"
        "  where winget >nul 2>nul && winget install -e --id Python.Python.3.12 --scope user --silent --accept-package-agreements --accept-source-agreements\r\n"
        "  if exist \"%LOCALAPPDATA%\\Programs\\Python\\Python312\\python.exe\" set \"PY_CMD=%LOCALAPPDATA%\\Programs\\Python\\Python312\\python.exe\"\r\n"
        ")\r\n"
        "if not exist \".sitepulse_venv\\Scripts\\python.exe\" (\r\n"
        "  %PY_CMD% -m venv .sitepulse_venv\r\n"
        "  .sitepulse_venv\\Scripts\\python.exe -m pip install --upgrade \"sitepulse-scrub\"\r\n"
        ")\r\n"
        "if not exist \"99_Local_Restore_Maps_DO_NOT_UPLOAD\" mkdir \"99_Local_Restore_Maps_DO_NOT_UPLOAD\"\r\n"
        f"echo Point your AI tool to http://127.0.0.1:{proxy_port}/v1 (OpenAI) or http://127.0.0.1:{proxy_port} (Anthropic)\r\n"
        f".sitepulse_venv\\Scripts\\python.exe -m sitepulse_scrub proxy --upstream \"{proxy_upstream}\" --host 127.0.0.1 --port {proxy_port} --policy \"sitepulse_policy.json\" --vault \"99_Local_Restore_Maps_DO_NOT_UPLOAD\\sitepulse_proxy_vault.json\"\r\n"
        "pause\r\n"
    )

    proxy_sh = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        'cd "$(dirname "$0")"\n'
        + key_sh_line
        + 'if [ ! -x ".sitepulse_venv/bin/python" ]; then\n'
        '  python3 -m venv .sitepulse_venv\n'
        '  .sitepulse_venv/bin/python -m pip install --upgrade "sitepulse-scrub"\n'
        'fi\n'
        'mkdir -p 99_Local_Restore_Maps_DO_NOT_UPLOAD\n'
        f'echo "Point your AI tool to http://127.0.0.1:{proxy_port}/v1 (OpenAI) or http://127.0.0.1:{proxy_port} (Anthropic)"\n'
        f'exec .sitepulse_venv/bin/python -m sitepulse_scrub proxy --upstream "{proxy_upstream}" --host 127.0.0.1 --port {proxy_port} --policy "sitepulse_policy.json" --vault "99_Local_Restore_Maps_DO_NOT_UPLOAD/sitepulse_proxy_vault.json"\n'
    )

    readme_txt = (
        f"SitePulse Guard v{__version__} - Zero-Code Team Watch & Reversible LLM Proxy Kit\n"
        "==============================================================================\n\n"
        "2-MINUTE SETUP (NO PYTHON COMMANDS NEEDED)\n"
        "1. Unzip this folder onto your desktop or shared project drive.\n"
        "2. Double-click:\n"
        "   - Windows: Start_SitePulse_Watch_Windows.bat\n"
        "   - macOS:   Start_SitePulse_Watch_macOS.command\n"
        "3. Drop raw CAD PDFs, DXF, IFC, LandXML, GeoJSON/KML/KMZ, Shapefiles, BCF,\n"
        "   LiDAR, GeoTIFF, E57, GeoPackage, OpenDRIVE, CityGML, or site photos into:\n"
        "     01_Raw_Drop_Here/\n"
        "   Clean 0-leak files appear automatically in:\n"
        "     02_Clean_For_AI/\n"
        "   Private restore maps stay strictly local in:\n"
        "     99_Local_Restore_Maps_DO_NOT_UPLOAD/\n\n"
        "OPTIONAL REVERSIBLE LLM PROXY (CLAUDE / CHATGPT / CURSOR)\n"
        "Double-click Start_SitePulse_LLM_Proxy_Windows.bat or Start_SitePulse_LLM_Proxy_macOS.command.\n"
        f"Local proxy endpoint: http://127.0.0.1:{proxy_port} -> {proxy_upstream}\n\n"
        "UNLOCK MULTI-PAGE CAD PDF & PHOTO REDACTION\n"
        "Paste your Ed25519 key ($19 Pass / $29 Pro / $99 Team) into SITEPULSE_LICENSE_KEY\n"
        "inside the launcher script, or visit: https://starter.sitepulsefoundry.com/#licensing\n"
    )

    entries: list[tuple[str, bytes, bool]] = [
        ("sitepulse_policy.json", policy_json.encode("utf-8"), False),
        ("Start_SitePulse_Watch_Windows.bat", watch_bat.encode("utf-8"), False),
        ("Start_SitePulse_Watch_macOS.command", watch_sh.encode("utf-8"), True),
        ("Start_SitePulse_LLM_Proxy_Windows.bat", proxy_bat.encode("utf-8"), False),
        ("Start_SitePulse_LLM_Proxy_macOS.command", proxy_sh.encode("utf-8"), True),
        ("README_2MIN_SETUP.txt", readme_txt.encode("utf-8"), False),
    ]

    dest = Path(out_path)
    if as_zip or dest.suffix.lower() == ".zip":
        dest.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name, data, is_exec in entries:
                zi = zipfile.ZipInfo(f"SitePulse_ZeroCode_Team_Kit/{name}")
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.create_system = 3  # Unix permissions preserved on macOS/Linux
                zi.external_attr = ((0o100755 if is_exec else 0o100644) << 16)
                zf.writestr(zi, data)
        return {
            "ok": True,
            "mode": "zip",
            "output": str(dest),
            "files": [f"SitePulse_ZeroCode_Team_Kit/{n}" for n, _, _ in entries],
            "preset": preset,
            "ocr_mode": ocr_mode,
            "proxy_port": proxy_port,
        }

    dest.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for name, data, is_exec in entries:
        fp = dest / name
        fp.write_bytes(data)
        if is_exec:
            try:
                fp.chmod(0o755)
            except Exception:
                pass
        written.append(str(fp))
    return {
        "ok": True,
        "mode": "directory",
        "output": str(dest),
        "files": written,
        "preset": preset,
        "ocr_mode": ocr_mode,
        "proxy_port": proxy_port,
    }
