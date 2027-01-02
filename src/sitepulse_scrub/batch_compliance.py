"""Directory forensic audit, Pro batch compliance scrubbing, SARIF 2.1.0 & Zero-Leak Certificates."""
from __future__ import annotations

import hashlib
import html
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .bcf_scrubber import is_bcf_zip_bytes, scrub_bcf_zip_bytes
from .binary_audit import ARCHIVE_EXTS, BCF_EXTS, CITYGML_EXTS, DWG_EXTS, DXF_EXTS, E57_EXTS, GEOTIFF_EXTS, GIS_EXTS, GPKG_EXTS, IFC_EXTS, IMAGE_EXTS, LANDXML_EXTS, LIDAR_EXTS, OFFICE_EXTS, PDF_EXTS, RVT_EXTS, TEXT_EXTS, VIDEO_EXTS, XODR_EXTS, audit_file
from .certificate_pdf import write_compliance_certificate_pdf
from .citygml_scrubber import is_citygml_text, scrub_citygml_text
from .dxf_scrubber import scrub_dxf_file
from .e57_scrubber import is_e57_bytes, scrub_e57_bytes
from .exif_stripper import strip_jpeg_file
from .geojson_scrubber import is_geojson_text, scrub_gis_file
from .geotiff_scrubber import is_tiff_bytes, scrub_geotiff_bytes
from .gpkg_scrubber import is_gpkg_bytes, scrub_gpkg_bytes
from .ifc_scrubber import scrub_ifc_file
from .landxml_scrubber import is_landxml_text, scrub_landxml_file
from .lidar_scrubber import is_las_bytes, scrub_las_bytes
from .licensing import FREE_AUDIT_FILE_LIMIT, UPGRADE_URL, require_entitlement, verify_license
from .restore_vault import (
    RESTORE_MAP_SCHEMA,
    ReversibleTokenTable,
    scrub_dxf_reversible,
    scrub_gis_reversible,
    scrub_ifc_reversible,
    scrub_landxml_reversible,
    scrub_text_reversible,
)
from .rules import ScrubPolicy
from .shapefile_scrubber import is_shapefile_zip_bytes, scrub_shapefile_zip_bytes
from .text_scrubber import scrub_text_file
from .xodr_scrubber import is_xodr_text, scrub_xodr_text

SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".venv", "node_modules"}
SUPPORTED_EXTS = IMAGE_EXTS | PDF_EXTS | VIDEO_EXTS | IFC_EXTS | DXF_EXTS | LANDXML_EXTS | XODR_EXTS | CITYGML_EXTS | GIS_EXTS | LIDAR_EXTS | GEOTIFF_EXTS | E57_EXTS | GPKG_EXTS | BCF_EXTS | ARCHIVE_EXTS | DWG_EXTS | RVT_EXTS | OFFICE_EXTS | TEXT_EXTS


def _collect_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for root, dirs, filenames in os.walk(target, onerror=lambda _e: None):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            fp = Path(root) / fn
            if fp.suffix.lower() in SUPPORTED_EXTS:
                files.append(fp)
    return files


def audit_path(
    target_path: str | Path,
    *,
    policy: ScrubPolicy | None = None,
    license_key: str | None = None,
    allow_network: bool = True,
) -> dict[str, Any]:
    """Forensically audit a file or directory (Free scans up to 100 files; Pro/Team unlimited)."""
    target = Path(target_path)
    if not target.exists():
        raise FileNotFoundError(f"Path not found: {target}")

    lic = verify_license(license_key, allow_network=allow_network)
    all_files = _collect_files(target)
    truncated = False
    scanned_files = all_files
    if (not lic.allows("batch_scrub")) and len(all_files) > FREE_AUDIT_FILE_LIMIT:
        scanned_files = all_files[:FREE_AUDIT_FILE_LIMIT]
        truncated = True

    results: list[dict[str, Any]] = []
    leak_files = 0
    total_findings = 0
    for fp in scanned_files:
        rec = audit_file(fp, policy=policy)
        results.append(rec)
        if not rec["clean"]:
            leak_files += 1
            total_findings += len(rec["findings"])

    return {
        "brand": "SitePulse by INLUX",
        "audited_at_utc": datetime.now(timezone.utc).isoformat(),
        "target": str(target),
        "license_tier": lic.tier,
        "total_discovered_files": len(all_files),
        "files_scanned": len(scanned_files),
        "truncated_by_free_limit": truncated,
        "free_limit": FREE_AUDIT_FILE_LIMIT,
        "clean_files": len(scanned_files) - leak_files,
        "files_with_leaks": leak_files,
        "total_findings": total_findings,
        "overall_zero_leak_passed": leak_files == 0 and not truncated,
        "upgrade_hint": (
            f"Found {total_findings} privacy/metadata findings across {leak_files} files. "
            f"Auto-remediate entire directories (CAD PDFs, site photos, text) + emit SARIF & Zero-Leak Certificate "
            f"with SitePulse Guard Pro ($29/mo): {UPGRADE_URL}"
            if (leak_files > 0 or truncated) and not lic.allows("batch_scrub")
            else ""
        ),
        "files": results,
    }


def to_sarif_210(audit_report: dict[str, Any]) -> dict[str, Any]:
    """Convert an audit report into a GitHub Code Scanning / CI compliant SARIF 2.1.0 document."""
    sarif_results: list[dict[str, Any]] = []
    rule_ids: set[str] = set()
    for fobj in audit_report.get("files", []):
        rel_uri = str(fobj.get("filename") or fobj.get("path") or "unknown").replace("\\", "/")
        for finding in fobj.get("findings", []):
            rid = f"SPG/{finding.get('rule', 'privacy_leak')}"
            rule_ids.add(rid)
            level = "error" if finding.get("severity") == "error" else "warning"
            loc: dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": rel_uri}}}
            if "line" in finding:
                loc["physicalLocation"]["region"] = {"startLine": int(finding["line"])}
            sarif_results.append({
                "ruleId": rid,
                "level": level,
                "message": {"text": str(finding.get("message", "Privacy leak detected"))},
                "locations": [loc],
            })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SitePulse Guard",
                        "informationUri": "https://starter.sitepulsefoundry.com/",
                        "version": __version__,
                        "rules": [
                            {"id": rid, "shortDescription": {"text": f"SitePulse AEC Privacy Gate ({rid})"}}
                            for rid in sorted(rule_ids)
                        ],
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def build_compliance_certificate(
    audit_report: dict[str, Any],
    *,
    license_tier: str,
    license_key_id: str,
) -> tuple[dict[str, Any], str]:
    """Generate a tamper-evident JSON + standalone HTML Zero-Leak Compliance Certificate."""
    ts = datetime.now(timezone.utc).isoformat()
    digest_src = json.dumps(
        {
            "audited_at_utc": audit_report.get("audited_at_utc"),
            "files": [
                {"filename": f.get("filename"), "sha256": f.get("sha256"), "clean": f.get("clean")}
                for f in audit_report.get("files", [])
            ],
        },
        sort_keys=True,
    ).encode("utf-8")
    cert_id = "SPG-CERT-" + hashlib.sha256(digest_src).hexdigest()[:16].upper()
    passed = bool(audit_report.get("overall_zero_leak_passed"))

    cert_json = {
        "certificate_id": cert_id,
        "schema": "sitepulse-zero-leak-certificate/1.0",
        "issuer": "SitePulse Guard by INLUX",
        "issued_at_utc": ts,
        "verdict": "ZERO_LEAK_PASSED" if passed else "LEAKS_REMAINING",
        "license_tier": license_tier,
        "license_key_id": license_key_id,
        "files_verified": audit_report.get("files_scanned", 0),
        "clean_files": audit_report.get("clean_files", 0),
        "files_with_leaks": audit_report.get("files_with_leaks", 0),
        "manifest_sha256": hashlib.sha256(digest_src).hexdigest(),
        "assets": [
            {
                "filename": f.get("filename"),
                "asset_type": f.get("asset_type"),
                "sha256": f.get("sha256"),
                "clean": f.get("clean"),
                "finding_count": len(f.get("findings", [])),
            }
            for f in audit_report.get("files", [])
        ],
    }

    badge_bg = "#059669" if passed else "#DC2626"
    rows_html = "\n".join(
        f"<tr><td>{html.escape(str(a['filename']))}</td><td>{html.escape(str(a['asset_type']))}</td>"
        f"<td style='font-family:monospace;font-size:12px;'>{html.escape(str(a['sha256'])[:16])}...</td>"
        f"<td>{'PASS' if a['clean'] else 'FAIL (' + str(a['finding_count']) + ')'}</td></tr>"
        for a in cert_json["assets"]
    )
    cert_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><title>SitePulse Zero-Leak Compliance Certificate ({cert_id})</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,'Inter',sans-serif;background:#F5F4F0;color:#0F172A;margin:0;padding:32px;}}
.card{{max-width:860px;margin:auto;background:#fff;border:1px solid #E4E2DC;border-radius:14px;padding:32px;}}
.badge{{display:inline-block;padding:5px 12px;border-radius:999px;background:{badge_bg};color:#fff;font-weight:700;font-size:12px;}}
table{{width:100%;border-collapse:collapse;margin-top:20px;font-size:13.5px;}}
th,td{{padding:10px 12px;border-bottom:1px solid #E4E2DC;text-align:left;}}
th{{background:#F8FAFC;font-size:12px;color:#64748B;text-transform:uppercase;}}
</style>
</head>
<body>
<div class="card">
  <div style="display:flex;justify-content:space-between;align-items:center;">
    <div><strong>SITEPULSE GUARD BY INLUX</strong><h1 style="margin:6px 0 4px;">Zero-Leak Compliance Certificate</h1></div>
    <span class="badge">{cert_json['verdict']}</span>
  </div>
  <p style="color:#475569;font-size:13.5px;">Certificate ID: <code>{cert_id}</code> &middot; Issued: {ts} &middot; Tier: {license_tier.upper()} &middot; Manifest SHA-256: <code>{cert_json['manifest_sha256']}</code></p>
  <p>Files Verified: <strong>{cert_json['files_verified']}</strong> &middot; Clean: <strong>{cert_json['clean_files']}</strong> &middot; Remaining Leaks: <strong>{cert_json['files_with_leaks']}</strong></p>
  <table><thead><tr><th>File</th><th>Type</th><th>SHA-256</th><th>Status</th></tr></thead><tbody>{rows_html}</tbody></table>
</div>
</body></html>"""
    return cert_json, cert_html


def batch_scrub_directory(
    src_dir: str | Path,
    out_dir: str | Path,
    *,
    policy: ScrubPolicy | None = None,
    license_key: str | None = None,
    allow_network: bool = True,
    redact_cad: bool = False,
    cad_mode: str = "raster",
    redact_photos: bool = False,
    emit_sarif: bool = True,
    emit_certificate: bool = True,
    restore_map_out: str | Path | None = None,
) -> dict[str, Any]:
    """Pro recursive directory scrubber + post-scrub zero-leak verification + SARIF/Certificate + optional local-only Restore Vault."""
    lic = require_entitlement("batch_scrub", license_key, allow_network=allow_network)
    src = Path(src_dir)
    out = Path(out_dir)
    if not src.exists():
        raise FileNotFoundError(f"Source directory not found: {src}")
    out.mkdir(parents=True, exist_ok=True)
    pol = policy or ScrubPolicy()

    files = _collect_files(src)
    processed: list[dict[str, Any]] = []
    use_vault = restore_map_out is not None
    shared_table = ReversibleTokenTable() if use_vault else None
    bundle_files_map: dict[str, Any] = {}

    for fp in files:
        rel = fp.relative_to(src) if src.is_dir() else Path(fp.name)
        rel_posix = rel.as_posix()
        dst = out / rel
        ext = fp.suffix.lower()

        if ext in IMAGE_EXTS:
            if redact_photos:
                from .photo_redactor import redact_site_photo

                info = redact_site_photo(fp, dst, policy=pol, license_key=license_key, allow_network=allow_network)
                processed.append({"file": str(rel), "action": "redact_photo", "ok": info["verified_zero_exif"]})
            else:
                info = strip_jpeg_file(fp, dst)
                processed.append({"file": str(rel), "action": "strip_exif_lossless", "ok": info["verified_clean"]})
        elif ext in IFC_EXTS:
            if use_vault:
                raw_t = fp.read_text(encoding="utf-8", errors="replace")
                info = scrub_ifc_reversible(raw_t, filename=rel_posix, policy=pol, table=shared_table)
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(info["scrubbed_ifc"], encoding="utf-8")
                bundle_files_map[rel_posix] = info["restore_map"]
            else:
                info = scrub_ifc_file(fp, dst, policy=pol)
            processed.append({"file": str(rel), "action": "scrub_ifc_bim", "ok": info["verified_clean"], "redactions": info["total_redactions"]})
        elif ext in DXF_EXTS:
            if use_vault:
                raw_t = fp.read_text(encoding="utf-8", errors="replace")
                info = scrub_dxf_reversible(raw_t, filename=rel_posix, policy=pol, table=shared_table)
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(info["scrubbed_dxf"], encoding="utf-8")
                bundle_files_map[rel_posix] = info["restore_map"]
            else:
                info = scrub_dxf_file(fp, dst, policy=pol)
            processed.append({"file": str(rel), "action": "scrub_dxf_cad", "ok": info["verified_clean"], "redactions": info["total_redactions"]})
        elif ext in LANDXML_EXTS or (ext == ".xml" and is_landxml_text(fp.read_bytes()[:4096].decode("utf-8", errors="ignore"))):
            if use_vault:
                raw_t = fp.read_text(encoding="utf-8", errors="replace")
                info = scrub_landxml_reversible(raw_t, filename=rel_posix, policy=pol, table=shared_table)
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(info["scrubbed_landxml"], encoding="utf-8")
                bundle_files_map[rel_posix] = info["restore_map"]
            else:
                info = scrub_landxml_file(fp, dst, policy=pol)
            processed.append({"file": str(rel), "action": "scrub_landxml_survey", "ok": info["verified_clean"], "redactions": info["total_redactions"]})
        elif ext in XODR_EXTS or (ext == ".xml" and is_xodr_text(fp.read_bytes()[:4096].decode("utf-8", errors="ignore"))):
            raw_t = fp.read_text(encoding="utf-8", errors="replace")
            info = scrub_xodr_text(raw_t, filename=rel_posix, custom_entities=list(pol.custom_entities) if pol else None, reversible=use_vault)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(info["scrubbed_xodr"], encoding="utf-8")
            if use_vault and "restore_map" in info:
                bundle_files_map[rel_posix] = info["restore_map"]
            processed.append({"file": str(rel), "action": "scrub_opendrive_xodr", "ok": info["verified_clean"], "redactions": info["total_redactions"]})
        elif ext in CITYGML_EXTS or (ext == ".xml" and is_citygml_text(fp.read_bytes()[:8192].decode("utf-8", errors="ignore"))):
            raw_t = fp.read_text(encoding="utf-8", errors="replace")
            info = scrub_citygml_text(raw_t, filename=rel_posix, custom_entities=list(pol.custom_entities) if pol else None, reversible=use_vault)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(info["scrubbed_citygml"], encoding="utf-8")
            if use_vault and "restore_map" in info:
                bundle_files_map[rel_posix] = info["restore_map"]
            processed.append({"file": str(rel), "action": "scrub_citygml_3d", "ok": info["verified_clean"], "redactions": info["total_redactions"]})
        elif ext in GIS_EXTS or (ext == ".json" and is_geojson_text(fp.read_text(encoding="utf-8", errors="ignore"))):
            if use_vault:
                raw_b = fp.read_bytes()
                info = scrub_gis_reversible(raw_b, filename=rel_posix, policy=pol, table=shared_table)
                dst.parent.mkdir(parents=True, exist_ok=True)
                if info["format"] == "kmz":
                    dst.write_bytes(info["scrubbed_kmz_bytes"])
                else:
                    dst.write_text(info["scrubbed_gis"], encoding="utf-8")
                bundle_files_map[rel_posix] = info["restore_map"]
            else:
                info = scrub_gis_file(fp, dst, policy=pol)
            processed.append({"file": str(rel), "action": f"scrub_gis_{info['format']}", "ok": info["verified_clean"], "redactions": info["total_redactions"]})
        elif ext in LIDAR_EXTS or is_las_bytes(fp.read_bytes()):
            info = scrub_las_bytes(fp.read_bytes(), filename=rel_posix, reversible=use_vault)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(info["scrubbed_bytes"])
            if use_vault and "restore_map" in info:
                bundle_files_map[rel_posix] = info["restore_map"]
            processed.append({"file": str(rel), "action": "scrub_lidar_las", "ok": info["verified_clean"], "redactions": info["total_redactions"]})
        elif ext in GEOTIFF_EXTS or is_tiff_bytes(fp.read_bytes()):
            info = scrub_geotiff_bytes(fp.read_bytes(), filename=rel_posix, reversible=use_vault)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(info["scrubbed_bytes"])
            if use_vault and "restore_map" in info:
                bundle_files_map[rel_posix] = info["restore_map"]
            processed.append({"file": str(rel), "action": "scrub_geotiff_raster", "ok": info["verified_clean"], "redactions": info["total_redactions"]})
        elif ext in E57_EXTS or is_e57_bytes(fp.read_bytes()):
            info = scrub_e57_bytes(fp.read_bytes(), filename=rel_posix, reversible=use_vault)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(info["scrubbed_bytes"])
            if use_vault and "restore_map" in info:
                bundle_files_map[rel_posix] = info["restore_map"]
            processed.append({"file": str(rel), "action": "scrub_e57_pointcloud", "ok": info["verified_clean"], "redactions": info["total_redactions"]})
        elif ext in GPKG_EXTS or is_gpkg_bytes(fp.read_bytes()):
            info = scrub_gpkg_bytes(fp.read_bytes(), filename=rel_posix, custom_entities=list(pol.custom_entities) if pol else None, reversible=use_vault)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(info["scrubbed_bytes"])
            if use_vault and "restore_map" in info:
                bundle_files_map[rel_posix] = info["restore_map"]
            processed.append({"file": str(rel), "action": "scrub_geopackage_gpkg", "ok": info["verified_clean"], "redactions": info["total_redactions"]})
        elif ext in BCF_EXTS or (ext in ARCHIVE_EXTS and is_bcf_zip_bytes(fp.read_bytes())):
            info = scrub_bcf_zip_bytes(fp.read_bytes(), policy=pol, filename=rel_posix, reversible=use_vault)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(info["scrubbed_bytes"])
            if use_vault and "restore_map" in info:
                bundle_files_map[rel_posix] = info["restore_map"]
            processed.append({"file": str(rel), "action": "scrub_bcf_bim", "ok": info["verified_clean"], "redactions": info["total_redactions"]})
        elif ext in ARCHIVE_EXTS and is_shapefile_zip_bytes(fp.read_bytes()):
            info = scrub_shapefile_zip_bytes(fp.read_bytes(), policy=pol, filename=rel_posix, reversible=use_vault)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(info["scrubbed_bytes"])
            if use_vault and "restore_map" in info:
                bundle_files_map[rel_posix] = info["restore_map"]
            processed.append({"file": str(rel), "action": "scrub_shapefile_gis", "ok": info["verified_clean"], "redactions": info["total_redactions"]})
        elif ext in OFFICE_EXTS:
            from .office_scrubber import scrub_docx_bytes, scrub_pptx_bytes, scrub_xlsx_bytes
            raw_b = fp.read_bytes()
            if ext == ".docx":
                info = scrub_docx_bytes(raw_b, filename=rel_posix, policy=pol, reversible=use_vault, token_table=shared_table)
            elif ext == ".pptx":
                info = scrub_pptx_bytes(raw_b, filename=rel_posix, policy=pol, reversible=use_vault, token_table=shared_table)
            else:
                info = scrub_xlsx_bytes(raw_b, filename=rel_posix, policy=pol, reversible=use_vault, token_table=shared_table)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(info["scrubbed_bytes"])
            if use_vault and info.get("restore_map"):
                bundle_files_map[rel_posix] = info["restore_map"]
            processed.append({"file": str(rel), "action": f"scrub_office_{ext.lstrip('.')}", "ok": True, "redactions": info["total_redactions"]})
        elif ext in TEXT_EXTS:
            if use_vault:
                raw_t = fp.read_text(encoding="utf-8", errors="replace")
                info = scrub_text_reversible(raw_t, policy=pol, filename=rel_posix, table=shared_table)
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(info["scrubbed_text"], encoding="utf-8")
                bundle_files_map[rel_posix] = info["restore_map"]
            else:
                info = scrub_text_file(fp, dst, policy=pol)
            processed.append({"file": str(rel), "action": "scrub_text", "ok": info["verified_clean"], "redactions": info["total_redactions"]})
        elif ext in PDF_EXTS:
            if redact_cad:
                from .cad_redactor import redact_cad_pdf

                info = redact_cad_pdf(fp, dst, policy=pol, license_key=license_key, allow_network=allow_network, mode=cad_mode)
                processed.append({"file": str(rel), "action": f"redact_cad_pdf_{cad_mode}", "ok": info["verified_zero_pii_and_metadata"]})
            else:
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(fp.read_bytes())
                processed.append({"file": str(rel), "action": "copied_pdf_audit_only", "ok": True})
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(fp.read_bytes())
            processed.append({"file": str(rel), "action": "copied_binary", "ok": True})

    post_audit = audit_path(out, policy=pol, license_key=license_key, allow_network=allow_network)
    outputs_written: dict[str, str] = {}

    if use_vault and restore_map_out is not None and shared_table is not None:
        rm_path = Path(restore_map_out)
        rm_path.parent.mkdir(parents=True, exist_ok=True)
        bundle_vault = {
            "schema": RESTORE_MAP_SCHEMA,
            "brand": "SitePulse by INLUX",
            "local_only_do_not_upload": True,
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "format": "bundle",
            "source_dir": str(src),
            "token_count": len(shared_table.token_to_orig),
            "tokens": dict(shared_table.token_to_orig),
            "files": bundle_files_map,
        }
        rm_path.write_text(json.dumps(bundle_vault, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        outputs_written["restore_map_local_only"] = str(rm_path)

    if emit_sarif:
        sarif_path = out / "sitepulse_audit.sarif.json"
        sarif_path.write_text(json.dumps(to_sarif_210(post_audit), indent=2) + "\n", encoding="utf-8")
        outputs_written["sarif"] = str(sarif_path)

    cert_summary: dict[str, Any] | None = None
    if emit_certificate:
        cert_json, cert_html = build_compliance_certificate(
            post_audit, license_tier=lic.tier, license_key_id=lic.key_id or "POLAR"
        )
        cj_path = out / "zero_leak_certificate.json"
        ch_path = out / "zero_leak_certificate.html"
        cp_path = out / "zero_leak_certificate.pdf"
        cj_path.write_text(json.dumps(cert_json, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        ch_path.write_text(cert_html, encoding="utf-8")
        total_reds = sum(int(a.get("redactions") or 0) for a in processed)
        pdf_meta = write_compliance_certificate_pdf(
            post_audit,
            cp_path,
            certificate_id=cert_json["certificate_id"],
            manifest_sha256=cert_json["manifest_sha256"],
            license_tier=lic.tier,
            license_key_id=lic.key_id or "POLAR",
            total_redactions=total_reds,
        )
        outputs_written["certificate_json"] = str(cj_path)
        outputs_written["certificate_html"] = str(ch_path)
        outputs_written["certificate_pdf"] = str(cp_path)
        cert_summary = {
            "certificate_id": cert_json["certificate_id"],
            "verdict": cert_json["verdict"],
            "manifest_sha256": cert_json["manifest_sha256"],
            "certificate_pdf_sha256": pdf_meta["sha256"],
        }

    return {
        "brand": "SitePulse by INLUX",
        "license_tier": lic.tier,
        "source": str(src),
        "output": str(out),
        "files_processed": len(processed),
        "overall_zero_leak_passed": post_audit["overall_zero_leak_passed"],
        "remaining_leaks": post_audit["total_findings"],
        "artifacts": outputs_written,
        "certificate": cert_summary,
        "actions": processed,
    }
