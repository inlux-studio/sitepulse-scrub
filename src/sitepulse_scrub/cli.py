"""Unified CLI for `sitepulse-scrub` (SitePulse Guard & Eval by INLUX)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .batch_compliance import audit_path, batch_scrub_directory, to_sarif_210
from .bcf_scrubber import scrub_bcf_file
from .cad_binary_audit import audit_cad_binary_file
from .certificate_pdf import write_compliance_certificate_pdf
from .citygml_scrubber import scrub_citygml_file
from .dxf_scrubber import scrub_dxf_file
from .e57_scrubber import scrub_e57_file
from .eval_runner import evaluate_predictions, load_jsonl, load_open_tasks, run_demo_benchmark
from .exif_stripper import strip_jpeg_file
from .geojson_scrubber import scrub_gis_file
from .geotiff_scrubber import scrub_geotiff_file
from .gpkg_scrubber import scrub_gpkg_file
from .ifc_scrubber import scrub_ifc_file, scrub_ifc_text
from .landxml_scrubber import scrub_landxml_file
from .licensing import EDGE_VERIFY_URL, refresh_license_key, verify_license
from .lidar_scrubber import scrub_las_file
from .llm_proxy import create_reversible_proxy_server
from .mcp_server import run_stdio_server
from .office_scrubber import restore_office_file, scrub_office_file
from .project_vault import (
    add_vault_terms,
    init_project_vault,
    load_project_vault,
    restore_file_with_vault,
    restore_text_with_vault,
    scrub_file_with_vault,
)
from .restore_vault import (
    restore_file,
    restore_text,
    scrub_dxf_reversible,
    scrub_gis_reversible,
    scrub_ifc_reversible,
    scrub_landxml_reversible,
    scrub_text_reversible,
)
from .rules import CAD_LAYOUT_PRESETS, load_policy, sample_policy_template
from .shapefile_scrubber import scrub_shapefile_file
from .text_scrubber import scrub_text, scrub_text_file
from .watch_folder import generate_team_starter_kit, run_environment_doctor, watch_folder_loop
from .xodr_scrubber import scrub_xodr_file


def _dump(obj: object, out_path: Path | None = None) -> None:
    txt = json.dumps(obj, ensure_ascii=False, indent=2)
    if out_path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(txt + "\n", encoding="utf-8")
    print(txt)


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(
        prog="sitepulse-scrub",
        description="SitePulse Guard & Eval — AEC/Civil AI privacy scrubber, binary leak gate, VLM eval harness & MCP server.",
    )
    parser.add_argument("--version", action="version", version=f"sitepulse-scrub {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    # audit
    p_aud = sub.add_parser("audit", help="Forensically audit a file or directory for EXIF/GPS/PDF-text/MP4-audio/PII leaks.")
    p_aud.add_argument("target", type=Path)
    p_aud.add_argument("--policy", type=Path, default=None)
    p_aud.add_argument("--license-key", default=None)
    p_aud.add_argument("--sarif-out", type=Path, default=None, help="Optional SARIF 2.1.0 output file.")
    p_aud.add_argument("--out", type=Path, default=None)

    # strip-exif
    p_ex = sub.add_parser("strip-exif", help="Losslessly strip EXIF/GPS/XMP/IPTC/COM markers from a JPEG file.")
    p_ex.add_argument("src", type=Path)
    p_ex.add_argument("-o", "--out", type=Path, default=None)

    # scrub-text
    p_txt = sub.add_parser("scrub-text", help="Deterministically scrub AEC PII/coords from text file or stdin.")
    p_txt.add_argument("src", nargs="?", type=Path, default=None)
    p_txt.add_argument("-o", "--out", type=Path, default=None)
    p_txt.add_argument("--policy", type=Path, default=None)
    p_txt.add_argument("--entity", action="append", default=[], help="Custom company/agency name to redact (repeatable).")
    p_txt.add_argument("--site", action="append", default=[], help="Custom site/landmark name to redact (repeatable).")
    p_txt.add_argument("--restore-map", type=Path, default=None, help="Emit local-only sitepulse_restore_map.json for 1-click AI output restore.")

    # scrub-ifc
    p_ifc = sub.add_parser("scrub-ifc", help="Deterministically scrub ISO-10303-21 IFC/Revit BIM paths, PII & GPS (0 geometry loss).")
    p_ifc.add_argument("src", type=Path)
    p_ifc.add_argument("-o", "--out", type=Path, default=None)
    p_ifc.add_argument("--policy", type=Path, default=None)
    p_ifc.add_argument("--keep-gps", action="store_true", help="Keep IFCSITE DMS GPS coordinates.")
    p_ifc.add_argument("--keep-project", action="store_true", help="Keep IFCPROJECT/IFCBUILDING titles.")
    p_ifc.add_argument("--restore-map", type=Path, default=None, help="Emit local-only restore map JSON for lossless round-trip restore.")

    # scrub-dxf
    p_dxf = sub.add_parser("scrub-dxf", help="Deterministically scrub AutoCAD ASCII .DXF header vars, XREF paths, title-block ATTRIBs & text PII (0 geometry loss).")
    p_dxf.add_argument("src", type=Path)
    p_dxf.add_argument("-o", "--out", type=Path, default=None)
    p_dxf.add_argument("--policy", type=Path, default=None)
    p_dxf.add_argument("--keep-attribs", action="store_true", help="Keep title-block ATTRIB tag values.")
    p_dxf.add_argument("--restore-map", type=Path, default=None, help="Emit local-only restore map JSON for lossless round-trip restore.")

    # scrub-landxml
    p_lxml = sub.add_parser("scrub-landxml", help="Deterministically scrub LandXML civil survey/terrain CRS, Author/Project PII & shift coordinates to local (0,0) frame (0.0m distortion).")
    p_lxml.add_argument("src", type=Path)
    p_lxml.add_argument("-o", "--out", type=Path, default=None)
    p_lxml.add_argument("--policy", type=Path, default=None)
    p_lxml.add_argument("--keep-coords", action="store_true", help="Do not shift absolute survey Northing/Easting coordinates.")
    p_lxml.add_argument("--keep-crs", action="store_true", help="Keep geodetic CoordinateSystem attributes.")
    p_lxml.add_argument("--restore-map", type=Path, default=None, help="Emit local-only restore map JSON for lossless coordinate + entity restore.")

    # scrub-gis
    p_gis = sub.add_parser("scrub-gis", help="Deterministically anonymize Civil GIS GeoJSON (.geojson/.json), OGC KML (.kml), or Google Earth KMZ (.kmz) coordinates to local (0,0), strip CRS/LookAt & redact owner/PII properties.")
    p_gis.add_argument("src", type=Path)
    p_gis.add_argument("-o", "--out", type=Path, default=None)
    p_gis.add_argument("--policy", type=Path, default=None)
    p_gis.add_argument("--keep-coords", action="store_true", help="Do not shift WGS84 / projected coordinates.")
    p_gis.add_argument("--keep-crs", action="store_true", help="Keep geodetic CRS / KML LookAt tags.")
    p_gis.add_argument("--keep-properties", action="store_true", help="Keep feature properties / ExtendedData unredacted.")
    p_gis.add_argument("--restore-map", type=Path, default=None, help="Emit local-only restore map JSON for lossless coordinate + property restore.")

    # restore (Local Reversible Vault Un-Scrub)
    p_res = sub.add_parser("restore", help="Losslessly restore AI-modified text, GeoJSON, KML, KMZ, LandXML, DXF, or IFC back to real entity names & national coordinates using local sitepulse_restore_map.json.")
    p_res.add_argument("src", nargs="?", type=Path, default=None, help="Scrubbed or AI-edited file to restore (or omit to read text from stdin).")
    p_res.add_argument("--map", required=True, type=Path, dest="restore_map", help="Path to local sitepulse_restore_map.json.")
    p_res.add_argument("-o", "--out", type=Path, default=None, help="Output path for restored file.")

    # audit-cad-binary
    p_cbin = sub.add_parser("audit-cad-binary", help="Forensically inspect binary AutoCAD .DWG or Revit .RVT/.RFA files for usernames, central model paths, XREF paths & PII (0 upload).")
    p_cbin.add_argument("src", type=Path)
    p_cbin.add_argument("--policy", type=Path, default=None)
    p_cbin.add_argument("--out", type=Path, default=None)

    # redact-cad (Hybrid Vector-Preserving Default + Extreme 0-Text Raster Mode; Page 1 Free Unwatermarked)
    p_cad = sub.add_parser("redact-cad", help="Deep-redact a CAD PDF (Hybrid vector-preserving mode by default: razor-sharp linework & 5-10x smaller files; or --mode raster for extreme 0-text DOT/CMMC).")
    p_cad.add_argument("src", type=Path)
    p_cad.add_argument("-o", "--out", type=Path, required=True)
    p_cad.add_argument("--mode", choices=["hybrid", "raster"], default="hybrid", help="Redaction engine: 'hybrid' (default: vector-preserving PyMuPDF burn, sharp lines, 5-10x smaller) or 'raster' (extreme 0-text CMMC/DOT).")
    p_cad.add_argument("--preset", choices=sorted(CAD_LAYOUT_PRESETS.keys()), default="iso-19650")
    p_cad.add_argument("--policy", type=Path, default=None)
    p_cad.add_argument("--template", type=Path, default=None, help="Reusable company title-block template (.spg-template.json).")
    p_cad.add_argument("--format", dest="output_format", choices=["png", "jpeg"], default="png", help="Raster mode encoding: 'png' (lossless sharp CAD linework, default) or 'jpeg' (compact).")
    p_cad.add_argument("--max-mb", type=float, default=25.0, help="AI Upload Size Guard target in MB (default 25.0 for Claude 32MB/ChatGPT 50MB; 0 = unlimited).")
    p_cad.add_argument("--ocr", action="store_true", help="Force RapidOCR on all pages (alias for --ocr-mode always).")
    p_cad.add_argument("--ocr-mode", choices=["auto", "always", "off"], default="auto", help="OCR strategy: 'auto' (default: auto-runs on scanned <40-word sheets), 'always', or 'off'.")
    p_cad.add_argument("--require-all-pages", action="store_true", help="Fail with exit code 3 if unlicensed instead of exporting Page 1 free.")
    p_cad.add_argument("--license-key", default=None)

    # doctor
    p_doc = sub.add_parser("doctor", help="Check local dependencies (CAD PDF, OCR, bundled YuNet DNN) and license readiness.")
    p_doc.add_argument("--license-key", default=None)
    p_doc.add_argument("--online", action="store_true", help="Also verify/refresh license key online.")

    # watch (Zero-Code Drop-Folder Auto-Scrubber)
    p_wtc = sub.add_parser("watch", help="Zero-code drop-folder auto-scrubber daemon: drop raw CAD/BIM/GIS/photo files into in_dir -> clean 0-leak outputs appear in out_dir.")
    p_wtc.add_argument("in_dir", type=Path, help="Input drop folder watched for new/modified files.")
    p_wtc.add_argument("-o", "--out-dir", type=Path, required=True, help="Output folder for 0-leak cleaned files.")
    p_wtc.add_argument("--policy", type=Path, default=None)
    p_wtc.add_argument("--vault", type=Path, default=None, help="Optional Persistent Project Vault JSON (stored outside out-dir).")
    p_wtc.add_argument("--restore-dir", type=Path, default=None, help="Optional local-only folder outside out-dir for per-file restore maps.")
    p_wtc.add_argument("--redact-cad", action="store_true", help="Deep-redact dropped CAD PDFs (Page 1 free unwatermarked; Pro/Team unlocks all pages).")
    p_wtc.add_argument("--cad-mode", choices=["hybrid", "raster"], default="hybrid", help="CAD PDF redaction mode: 'hybrid' (vector-preserving, default) or 'raster' (extreme 0-text).")
    p_wtc.add_argument("--redact-photos", action="store_true", help="[Pro] Visually redact faces & signboards in dropped photos.")
    p_wtc.add_argument("--ocr-mode", choices=["auto", "always", "off"], default="auto")
    p_wtc.add_argument("--max-mb", type=float, default=25.0, help="AI Upload Size Guard in MB for redacted CAD PDFs (default 25.0; 0 = unlimited).")
    p_wtc.add_argument("--interval", type=float, default=2.0, help="Polling interval in seconds (default 2.0).")
    p_wtc.add_argument("--once", action="store_true", help="Run a single pass and exit (ideal for CI/cron).")
    p_wtc.add_argument("--license-key", default=None)

    # generate-kit (Zero-Code Team Watch & Proxy Starter Kit)
    p_kit = sub.add_parser("generate-kit", help="Generate a Zero-Code Team Watch & LLM Proxy Starter Kit (Win .bat + macOS .command + sitepulse_policy.json).")
    p_kit.add_argument("-o", "--out", type=Path, default=Path("SitePulse_ZeroCode_Team_Kit.zip"), help="Output .zip path or directory.")
    p_kit.add_argument("--preset", choices=sorted(CAD_LAYOUT_PRESETS.keys()), default="iso-19650")
    p_kit.add_argument("--entity", action="append", default=[], help="Custom company/agency name to pre-fill (repeatable).")
    p_kit.add_argument("--site", action="append", default=[], help="Custom site/project name to pre-fill (repeatable).")
    p_kit.add_argument("--ocr-mode", choices=["auto", "always", "off"], default="auto")
    p_kit.add_argument("--upstream", default="https://api.openai.com")
    p_kit.add_argument("--port", type=int, default=8765)
    p_kit.add_argument("--license-key", default="")
    p_kit.add_argument("--zip", action="store_true", dest="as_zip", help="Force ZIP output.")

    # redact-photo (Pro)
    p_pho = sub.add_parser("redact-photo", help="[Pro] Visually redact faces & signboards in a construction site photo.")
    p_pho.add_argument("src", type=Path)
    p_pho.add_argument("-o", "--out", type=Path, required=True)
    p_pho.add_argument("--no-ocr", action="store_true")
    p_pho.add_argument("--license-key", default=None)

    # batch-scrub (Pro)
    p_bat = sub.add_parser("batch-scrub", help="[Pro] Recursively scrub directory + emit SARIF 2.1.0 & Zero-Leak Certificate.")
    p_bat.add_argument("src_dir", type=Path)
    p_bat.add_argument("-o", "--out-dir", type=Path, required=True)
    p_bat.add_argument("--policy", type=Path, default=None)
    p_bat.add_argument("--redact-cad", action="store_true")
    p_bat.add_argument("--cad-mode", choices=["hybrid", "raster"], default="hybrid")
    p_bat.add_argument("--redact-photos", action="store_true")
    p_bat.add_argument("--restore-map-out", type=Path, default=None, help="Optional path OUTSIDE out-dir to save local-only bundle restore map JSON.")
    p_bat.add_argument("--license-key", default=None)

    # eval
    p_ev = sub.add_parser("eval", help="Run the deterministic Civil & Physical AI VLM Evaluation Harness.")
    p_ev.add_argument("--demo", action="store_true")
    p_ev.add_argument("--list-tasks", action="store_true")
    p_ev.add_argument("--track", choices=["qaqc_causal_closure", "cad_rfi_reasoning"], default=None)
    p_ev.add_argument("--predictions", type=Path, default=None)
    p_ev.add_argument("--out", type=Path, default=None)

    # mcp
    sub.add_parser("mcp", help="Start native JSON-RPC 2.0 MCP server over stdio (Claude Code / Cursor / Codex).")

    # license (status or refresh)
    p_lic = sub.add_parser("license", help="Check, verify, or refresh SitePulse Guard license key (offline Ed25519 or Polar).")
    p_lic.add_argument("license_action", nargs="?", choices=["status", "refresh"], default="status", help="'status' (default) or 'refresh' to rotate an active monthly subscription key.")
    p_lic.add_argument("--key", default=None)
    p_lic.add_argument("--offline", action="store_true")
    p_lic.add_argument("--no-save", action="store_true", help="When refreshing, do not write rotated key to ~/.sitepulse/license.key.")
    p_lic.add_argument("--endpoint", default=EDGE_VERIFY_URL, help="Optional license verify/refresh API URL.")

    # init-policy
    p_pol = sub.add_parser("init-policy", help="Write a starter AEC privacy policy JSON file.")
    p_pol.add_argument("--preset", choices=sorted(CAD_LAYOUT_PRESETS.keys()), default="iso-19650")
    p_pol.add_argument("-o", "--out", type=Path, default=Path("sitepulse_policy.json"))

    # scrub-shapefile
    p_shp = sub.add_parser("scrub-shapefile", help="Zero-dependency binary ESRI Shapefile (.zip: .shp/.dbf/.prj) coordinate shifter & DBF attribute scrubber.")
    p_shp.add_argument("src", type=Path)
    p_shp.add_argument("-o", "--out", type=Path, required=True)
    p_shp.add_argument("--policy", type=Path, default=None)
    p_shp.add_argument("--restore-map", type=Path, default=None, help="Save local-only restore vault JSON for lossless coordinate/DBF/PRJ restore.")

    # scrub-bcf
    p_bcf = sub.add_parser("scrub-bcf", help="Zero-dependency buildingSMART BCF (.bcf/.bcfzip) BIM issue/author/viewpoint/snapshot scrubber.")
    p_bcf.add_argument("src", type=Path)
    p_bcf.add_argument("-o", "--out", type=Path, required=True)
    p_bcf.add_argument("--policy", type=Path, default=None)
    p_bcf.add_argument("--restore-map", type=Path, default=None, help="Save local-only restore vault JSON for lossless BCF restore.")

    # scrub-lidar
    p_las = sub.add_parser("scrub-lidar", help="Zero-dependency O(1) ASPRS LiDAR (.las/.laz) coordinate, GUID, software & CRS VLR scrubber.")
    p_las.add_argument("src", type=Path)
    p_las.add_argument("-o", "--out", type=Path, required=True)
    p_las.add_argument("--restore-map", type=Path, default=None, help="Save local-only restore vault JSON for bit-exact SHA-256 lossless LiDAR restore.")

    # scrub-geotiff
    p_tif = sub.add_parser("scrub-geotiff", help="Zero-dependency OGC GeoTIFF (.tif/.tiff) tiepoint, EPSG CRS, GPS IFD & camera metadata scrubber (0% pixel loss).")
    p_tif.add_argument("src", type=Path)
    p_tif.add_argument("-o", "--out", type=Path, required=True)
    p_tif.add_argument("--restore-map", type=Path, default=None, help="Save local-only restore vault JSON for bit-exact SHA-256 lossless GeoTIFF restore.")

    # scrub-e57
    p_e57 = sub.add_parser("scrub-e57", help="Zero-dependency ASTM E57 (.e57) terrestrial LiDAR point-cloud pose/CRS/scanner-serial scrubber with ASTM CRC-32C & bit-exact restore.")
    p_e57.add_argument("src", type=Path)
    p_e57.add_argument("-o", "--out", type=Path, required=True)
    p_e57.add_argument("--restore-map", type=Path, default=None, help="Save local-only restore vault JSON for bit-exact SHA-256 lossless E57 restore.")

    # scrub-gpkg
    p_gpkg = sub.add_parser("scrub-gpkg", help="Zero-dependency OGC GeoPackage (.gpkg) SQLite geometry/R-Tree/CRS/ISO-metadata & PII scrubber with reversible restore.")
    p_gpkg.add_argument("src", type=Path)
    p_gpkg.add_argument("-o", "--out", type=Path, required=True)
    p_gpkg.add_argument("--policy", type=Path, default=None)
    p_gpkg.add_argument("--restore-map", type=Path, default=None, help="Save local-only restore vault JSON for lossless GeoPackage coordinate, CRS & token restore.")

    # scrub-xodr
    p_xodr = sub.add_parser("scrub-xodr", help="Zero-dependency ASAM OpenDRIVE (.xodr v1.4-1.8) HD highway map dual-mode coordinate, geoReference, vendor/road-name & PII scrubber with reversible restore.")
    p_xodr.add_argument("src", type=Path)
    p_xodr.add_argument("-o", "--out", type=Path, required=True)
    p_xodr.add_argument("--policy", type=Path, default=None)
    p_xodr.add_argument("--keep-coords", action="store_true", help="Do not zero <offset> or shift <planView><geometry> coordinates.")
    p_xodr.add_argument("--keep-crs", action="store_true", help="Keep <geoReference> PROJ.4/WKT.")
    p_xodr.add_argument("--restore-map", type=Path, default=None, help="Save local-only restore vault JSON for lossless OpenDRIVE restore.")

    # scrub-citygml
    p_cgml = sub.add_parser("scrub-citygml", help="Zero-dependency OGC CityGML 2.0/3.0 (.gml/.citygml) 3D city twin coordinate shifter (Z intact), srsName, xAL address & generic-attribute scrubber with reversible restore.")
    p_cgml.add_argument("src", type=Path)
    p_cgml.add_argument("-o", "--out", type=Path, required=True)
    p_cgml.add_argument("--policy", type=Path, default=None)
    p_cgml.add_argument("--keep-coords", action="store_true", help="Do not shift GML horizontal coordinates.")
    p_cgml.add_argument("--keep-crs", action="store_true", help="Keep EPSG srsName attributes.")
    p_cgml.add_argument("--restore-map", type=Path, default=None, help="Save local-only restore vault JSON for lossless CityGML restore.")

    # proxy
    p_prx = sub.add_parser("proxy", help="Start local 127.0.0.1 transparent reversible LLM privacy proxy (OpenAI / Anthropic / Claude Code / Cursor).")
    p_prx.add_argument("--upstream", default="https://api.openai.com", help="Upstream LLM base URL (e.g. https://api.openai.com or https://api.anthropic.com).")
    p_prx.add_argument("--host", default="127.0.0.1")
    p_prx.add_argument("--port", type=int, default=8765)
    p_prx.add_argument("--policy", type=Path, default=None)
    p_prx.add_argument("--vault", type=Path, default=Path("sitepulse_proxy_vault.json"), help="Local-only token vault JSON path.")

    # vault (Persistent Cross-Session Project Vault v2.0)
    p_vlt = sub.add_parser("vault", help="Manage a Persistent Project Vault (stable cross-week entity tokens & shared site origin across all 17 formats).")
    vsub = p_vlt.add_subparsers(dest="vault_cmd", required=True)

    pv_init = vsub.add_parser("init", help="Initialize a new local-only Project Vault JSON.")
    pv_init.add_argument("vault_path", type=Path)
    pv_init.add_argument("--project", required=True, help="Human project name (e.g. 'Pier-7-Seismic-Retrofit').")
    pv_init.add_argument("--preset", choices=sorted(CAD_LAYOUT_PRESETS.keys()), default="iso-19650")
    pv_init.add_argument("--entity", action="append", default=[])
    pv_init.add_argument("--site", action="append", default=[])
    pv_init.add_argument("--project-alias", action="append", default=[])
    pv_init.add_argument("--origin-x", type=float, default=None)
    pv_init.add_argument("--origin-y", type=float, default=None)
    pv_init.add_argument("--crs", default="")

    pv_st = vsub.add_parser("status", help="Inspect tokens, shared coordinate origin & audit ledger in a Project Vault.")
    pv_st.add_argument("vault_path", type=Path)

    pv_add = vsub.add_parser("add", help="Add custom firm/site/project terms to an existing Project Vault.")
    pv_add.add_argument("vault_path", type=Path)
    pv_add.add_argument("--entity", action="append", default=[])
    pv_add.add_argument("--site", action="append", default=[])
    pv_add.add_argument("--project-alias", action="append", default=[])

    pv_sc = vsub.add_parser("scrub", help="Scrub any of the 17 formats using the vault's persistent token dictionary & shared origin.")
    pv_sc.add_argument("vault_path", type=Path)
    pv_sc.add_argument("src", type=Path)
    pv_sc.add_argument("-o", "--out", type=Path, required=True)
    pv_sc.add_argument("--policy", type=Path, default=None)

    pv_rs = vsub.add_parser("restore", help="Losslessly restore an AI-modified or scrubbed file/text using a Project Vault.")
    pv_rs.add_argument("vault_path", type=Path)
    pv_rs.add_argument("src", nargs="?", type=Path, default=None)
    pv_rs.add_argument("-o", "--out", type=Path, default=None)

    # cert-pdf (Swiss-grid Executive PDF Zero-Leak Compliance Certificate)
    p_cpdf = sub.add_parser("cert-pdf", help="Generate a 1-page Swiss-grid Executive PDF Zero-Leak Compliance Certificate from an audited path.")
    p_cpdf.add_argument("target", type=Path, help="Audited file or clean output directory.")
    p_cpdf.add_argument("-o", "--out", type=Path, required=True, help="Output PDF path.")
    p_cpdf.add_argument("--policy", type=Path, default=None)
    p_cpdf.add_argument("--project-ref", default="")
    p_cpdf.add_argument("--vault-id", default="")
    p_cpdf.add_argument("--license-key", default=None)

    # scrub-office & restore-office (.docx / .xlsx live-formula+tabs+charts+pivotCache / .pptx / .csv)
    p_off = sub.add_parser("scrub-office", help="Zero-dep reversible scrub for Word (.docx), Excel (.xlsx — preserves 100% live formulas + syncs renamed sheet tabs, charts & pivotCache!), PowerPoint (.pptx) & CSV.")
    p_off.add_argument("src", type=Path, help="Input .docx, .xlsx, .pptx, or .csv file.")
    p_off.add_argument("-o", "--out", type=Path, default=None, help="Output scrubbed file path.")
    p_off.add_argument("--policy", type=Path, default=None)
    p_off.add_argument("--entity", action="append", default=[], help="Custom company/client name to scrub.")
    p_off.add_argument("--site", action="append", default=[], help="Custom project/site name to scrub.")
    p_off.add_argument("--restore-map", type=Path, default=None, help="Local-only path to save sitepulse_restore_map.json.")

    p_off_r = sub.add_parser("restore-office", help="Losslessly restore a scrubbed or AI-edited Word (.docx), Excel (.xlsx), PowerPoint (.pptx) or CSV using local restore map.")
    p_off_r.add_argument("src", type=Path, help="Scrubbed or AI-modified .docx, .xlsx, .pptx, or .csv file.")
    p_off_r.add_argument("--map", dest="restore_map", type=Path, required=True, help="Path to local sitepulse_restore_map.json.")
    p_off_r.add_argument("-o", "--out", type=Path, default=None, help="Output restored file path.")

    args = parser.parse_args(argv)

    try:
        if args.cmd == "mcp":
            return run_stdio_server()

        if args.cmd == "license":
            if args.license_action == "refresh":
                res = refresh_license_key(
                    args.key,
                    verify_url=args.endpoint,
                    save_to_disk=not args.no_save,
                )
                _dump(res)
                return 0 if res.get("ok") else 1
            st = verify_license(args.key, allow_network=not args.offline, verify_url=args.endpoint)
            _dump(st.to_dict())
            return 0 if (st.valid or st.reason == "NO_LICENSE_KEY") else 1

        if args.cmd == "init-policy":
            tpl = sample_policy_template(args.preset)
            args.out.write_text(json.dumps(tpl, indent=2) + "\n", encoding="utf-8")
            _dump({"written": str(args.out), "preset": args.preset})
            return 0

        if args.cmd == "audit":
            pol = load_policy(args.policy)
            rep = audit_path(args.target, policy=pol, license_key=args.license_key, allow_network=False)
            if args.sarif_out:
                args.sarif_out.parent.mkdir(parents=True, exist_ok=True)
                args.sarif_out.write_text(json.dumps(to_sarif_210(rep), indent=2) + "\n", encoding="utf-8")
            _dump(rep, args.out)
            return 0 if rep["overall_zero_leak_passed"] else 2

        if args.cmd == "strip-exif":
            res = strip_jpeg_file(args.src, args.out)
            _dump(res)
            return 0 if res["verified_clean"] else 2

        if args.cmd == "scrub-text":
            pol = load_policy(args.policy)
            if args.entity:
                pol.custom_entities.extend(args.entity)
            if args.site:
                pol.custom_sites.extend(args.site)
            if args.restore_map:
                raw_txt = sys.stdin.read() if args.src is None else args.src.read_text(encoding="utf-8", errors="replace")
                res = scrub_text_reversible(raw_txt, policy=pol, filename=args.src.name if args.src else "stdin.txt")
                args.restore_map.parent.mkdir(parents=True, exist_ok=True)
                args.restore_map.write_text(json.dumps(res["restore_map"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                if args.src is not None:
                    dst = args.out or args.src
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_text(res["scrubbed_text"], encoding="utf-8")
                    out_meta = {k: v for k, v in res.items() if k not in {"scrubbed_text", "restore_map"}}
                    out_meta.update({"source": str(args.src), "output": str(dst), "restore_map_written": str(args.restore_map)})
                    _dump(out_meta)
                else:
                    out_meta = {k: v for k, v in res.items() if k != "restore_map"}
                    out_meta["restore_map_written"] = str(args.restore_map)
                    _dump(out_meta)
                return 0 if res["verified_clean"] else 2
            if args.src is None:
                res = scrub_text(sys.stdin.read(), policy=pol)
                _dump(res)
                return 0 if res["verified_clean"] else 2
            res = scrub_text_file(args.src, args.out, policy=pol)
            _dump(res)
            return 0 if res["verified_clean"] else 2

        if args.cmd == "scrub-ifc":
            pol = load_policy(args.policy)
            if args.restore_map:
                raw_t = args.src.read_text(encoding="utf-8", errors="replace")
                res = scrub_ifc_reversible(raw_t, filename=args.src.name, policy=pol, scrub_gps=not args.keep_gps, scrub_project=not args.keep_project)
                dst = args.out or args.src
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(res["scrubbed_ifc"], encoding="utf-8")
                args.restore_map.parent.mkdir(parents=True, exist_ok=True)
                args.restore_map.write_text(json.dumps(res["restore_map"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                out_meta = {k: v for k, v in res.items() if k not in {"scrubbed_ifc", "restore_map"}}
                out_meta.update({"src": str(args.src), "dst": str(dst), "restore_map_written": str(args.restore_map)})
                _dump(out_meta)
                return 0 if res["verified_clean"] else 2
            res = scrub_ifc_file(
                args.src,
                args.out,
                policy=pol,
                scrub_gps=not args.keep_gps,
                scrub_project=not args.keep_project,
            )
            _dump(res)
            return 0 if res["verified_clean"] else 2

        if args.cmd == "scrub-dxf":
            pol = load_policy(args.policy)
            if args.restore_map:
                raw_t = args.src.read_text(encoding="utf-8", errors="replace")
                res = scrub_dxf_reversible(raw_t, filename=args.src.name, policy=pol, scrub_titleblock_attribs=not args.keep_attribs)
                dst = args.out or args.src
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(res["scrubbed_dxf"], encoding="utf-8")
                args.restore_map.parent.mkdir(parents=True, exist_ok=True)
                args.restore_map.write_text(json.dumps(res["restore_map"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                out_meta = {k: v for k, v in res.items() if k not in {"scrubbed_dxf", "restore_map"}}
                out_meta.update({"src": str(args.src), "dst": str(dst), "restore_map_written": str(args.restore_map)})
                _dump(out_meta)
                return 0 if res["verified_clean"] else 2
            res = scrub_dxf_file(
                args.src,
                args.out,
                policy=pol,
                scrub_titleblock_attribs=not args.keep_attribs,
            )
            _dump(res)
            return 0 if res["verified_clean"] else 2

        if args.cmd == "scrub-landxml":
            pol = load_policy(args.policy)
            if args.restore_map:
                raw_t = args.src.read_text(encoding="utf-8", errors="replace")
                res = scrub_landxml_reversible(raw_t, filename=args.src.name, policy=pol, shift_coordinates=not args.keep_coords, scrub_crs=not args.keep_crs)
                dst = args.out or args.src
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(res["scrubbed_landxml"], encoding="utf-8")
                args.restore_map.parent.mkdir(parents=True, exist_ok=True)
                args.restore_map.write_text(json.dumps(res["restore_map"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                out_meta = {k: v for k, v in res.items() if k not in {"scrubbed_landxml", "restore_map"}}
                out_meta.update({"src": str(args.src), "dst": str(dst), "restore_map_written": str(args.restore_map)})
                _dump(out_meta)
                return 0 if res["verified_clean"] else 2
            res = scrub_landxml_file(
                args.src,
                args.out,
                policy=pol,
                shift_coordinates=not args.keep_coords,
                scrub_crs=not args.keep_crs,
            )
            _dump(res)
            return 0 if res["verified_clean"] else 2

        if args.cmd == "scrub-gis":
            pol = load_policy(args.policy)
            if args.restore_map:
                raw_b = args.src.read_bytes()
                res = scrub_gis_reversible(
                    raw_b,
                    filename=args.src.name,
                    policy=pol,
                    shift_coordinates=not args.keep_coords,
                    scrub_crs=not args.keep_crs,
                    scrub_properties=not args.keep_properties,
                )
                dst = args.out or args.src
                dst.parent.mkdir(parents=True, exist_ok=True)
                if res["format"] == "kmz":
                    dst.write_bytes(res["scrubbed_kmz_bytes"])
                else:
                    dst.write_text(res["scrubbed_gis"], encoding="utf-8")
                args.restore_map.parent.mkdir(parents=True, exist_ok=True)
                args.restore_map.write_text(json.dumps(res["restore_map"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                out_meta = {k: v for k, v in res.items() if k not in {"scrubbed_gis", "scrubbed_kmz_bytes", "restore_map"}}
                out_meta.update({"src_path": str(args.src), "dst_path": str(dst), "restore_map_written": str(args.restore_map)})
                _dump(out_meta)
                return 0 if res["verified_clean"] else 2
            res = scrub_gis_file(
                args.src,
                args.out,
                policy=pol,
                shift_coordinates=not args.keep_coords,
                scrub_crs=not args.keep_crs,
                scrub_properties=not args.keep_properties,
            )
            _dump(res)
            return 0 if res["verified_clean"] else 2

        if args.cmd == "scrub-shapefile":
            pol = load_policy(args.policy)
            res = scrub_shapefile_file(args.src, args.out, policy=pol, reversible=bool(args.restore_map), restore_map_out=args.restore_map)
            _dump({k: v for k, v in res.items() if k != "restore_map"})
            return 0 if res["verified_clean"] else 2

        if args.cmd == "scrub-bcf":
            pol = load_policy(args.policy)
            res = scrub_bcf_file(args.src, args.out, policy=pol, reversible=bool(args.restore_map), restore_map_out=args.restore_map)
            _dump({k: v for k, v in res.items() if k != "restore_map"})
            return 0 if res["verified_clean"] else 2

        if args.cmd == "scrub-lidar":
            res = scrub_las_file(args.src, args.out, reversible=bool(args.restore_map), restore_map_out=args.restore_map)
            _dump({k: v for k, v in res.items() if k != "restore_map"})
            return 0 if res["verified_clean"] else 2

        if args.cmd == "scrub-geotiff":
            res = scrub_geotiff_file(args.src, args.out, reversible=bool(args.restore_map), restore_map_out=args.restore_map)
            _dump({k: v for k, v in res.items() if k != "restore_map"})
            return 0 if res["verified_clean"] else 2

        if args.cmd == "scrub-e57":
            res = scrub_e57_file(args.src, args.out, reversible=bool(args.restore_map), restore_map_out=args.restore_map)
            _dump({k: v for k, v in res.items() if k != "restore_map"})
            return 0 if res["verified_clean"] else 2

        if args.cmd == "scrub-gpkg":
            pol = load_policy(args.policy)
            res = scrub_gpkg_file(
                args.src,
                args.out,
                custom_entities=list(pol.custom_entities) if pol else None,
                reversible=bool(args.restore_map),
                restore_map_out=args.restore_map,
            )
            _dump({k: v for k, v in res.items() if k != "restore_map"})
            return 0 if res["verified_clean"] else 2

        if args.cmd == "scrub-xodr":
            pol = load_policy(args.policy)
            res = scrub_xodr_file(
                args.src,
                args.out,
                custom_entities=list(pol.custom_entities) if pol else None,
                shift_coordinates=not args.keep_coords,
                scrub_crs=not args.keep_crs,
                reversible=bool(args.restore_map),
                restore_map_out=args.restore_map,
            )
            _dump({k: v for k, v in res.items() if k != "restore_map"})
            return 0 if res["verified_clean"] else 2

        if args.cmd == "scrub-citygml":
            pol = load_policy(args.policy)
            res = scrub_citygml_file(
                args.src,
                args.out,
                custom_entities=list(pol.custom_entities) if pol else None,
                shift_coordinates=not args.keep_coords,
                scrub_crs=not args.keep_crs,
                reversible=bool(args.restore_map),
                restore_map_out=args.restore_map,
            )
            _dump({k: v for k, v in res.items() if k != "restore_map"})
            return 0 if res["verified_clean"] else 2

        if args.cmd == "proxy":
            pol = load_policy(args.policy)
            srv, _ = create_reversible_proxy_server(
                upstream_url=args.upstream,
                host=args.host,
                port=args.port,
                policy=pol,
                vault_path=args.vault,
            )
            print(json.dumps({
                "ok": True,
                "service": "sitepulse-reversible-llm-proxy",
                "listen": f"http://{args.host}:{args.port}",
                "upstream": args.upstream,
                "vault": str(args.vault),
                "hint": f"Set OPENAI_BASE_URL=http://{args.host}:{args.port}/v1 or ANTHROPIC_BASE_URL=http://{args.host}:{args.port}",
            }, indent=2), flush=True)
            try:
                srv.serve_forever()
            except KeyboardInterrupt:
                srv.shutdown()
            return 0

        if args.cmd == "restore":
            if args.src is None:
                rmap = json.loads(args.restore_map.read_text(encoding="utf-8"))
                res = restore_text(sys.stdin.read(), rmap)
                _dump(res, args.out)
                return 0
            res = restore_file(args.src, args.restore_map, args.out)
            _dump(res)
            return 0

        if args.cmd == "audit-cad-binary":
            pol = load_policy(args.policy)
            res = audit_cad_binary_file(args.src, policy=pol)
            _dump(res, args.out)
            return 0 if res["clean"] else 2

        if args.cmd == "vault":
            if args.vault_cmd == "init":
                v = init_project_vault(
                    args.vault_path,
                    project_name=args.project,
                    custom_entities=args.entity,
                    custom_sites=args.site,
                    custom_projects=args.project_alias,
                    origin_x=args.origin_x,
                    origin_y=args.origin_y,
                    crs_label=args.crs,
                    preset=args.preset,
                )
                _dump({"ok": True, "vault_path": str(args.vault_path), "vault_id": v["vault_id"], "project_name": v["project_name"]})
                return 0
            if args.vault_cmd == "status":
                v = load_project_vault(args.vault_path)
                _dump({
                    "vault_id": v.get("vault_id"),
                    "project_name": v.get("project_name"),
                    "token_count": len(v.get("tokens") or {}),
                    "files_tracked": len(v.get("files") or {}),
                    "history_entries": len(v.get("history") or []),
                    "shared_origin": v.get("shared_origin"),
                    "dictionary": v.get("dictionary"),
                })
                return 0
            if args.vault_cmd == "add":
                v = add_vault_terms(args.vault_path, entities=args.entity, sites=args.site, projects=args.project_alias)
                _dump({"ok": True, "vault_id": v["vault_id"], "dictionary": v["dictionary"]})
                return 0
            if args.vault_cmd == "scrub":
                pol = load_policy(args.policy) if args.policy else None
                res = scrub_file_with_vault(args.vault_path, args.src, args.out, policy=pol)
                _dump(res)
                return 0
            if args.vault_cmd == "restore":
                if args.src is None:
                    res = restore_text_with_vault(args.vault_path, sys.stdin.read())
                    _dump(res, args.out)
                    return 0
                res = restore_file_with_vault(args.vault_path, args.src, args.out)
                _dump(res)
                return 0

        if args.cmd == "cert-pdf":
            pol = load_policy(args.policy)
            rep = audit_path(args.target, policy=pol, license_key=args.license_key, allow_network=False)
            lic = verify_license(args.license_key, allow_network=False)
            meta = write_compliance_certificate_pdf(
                rep,
                args.out,
                license_tier=lic.tier,
                license_key_id=lic.key_id or "LOCAL",
                project_ref=args.project_ref,
                vault_id=args.vault_id,
            )
            _dump({"ok": True, "overall_zero_leak_passed": rep["overall_zero_leak_passed"], **meta})
            return 0 if rep["overall_zero_leak_passed"] else 2

        if args.cmd == "doctor":
            _dump(run_environment_doctor(license_key=args.license_key, allow_network=args.online))
            return 0

        if args.cmd == "generate-kit":
            res = generate_team_starter_kit(
                args.out,
                preset=args.preset,
                custom_entities=args.entity,
                custom_sites=args.site,
                ocr_mode=args.ocr_mode,
                proxy_upstream=args.upstream,
                proxy_port=args.port,
                license_key=args.license_key or "",
                as_zip=args.as_zip,
            )
            _dump(res)
            return 0

        if args.cmd == "scrub-office":
            pol = load_policy(args.policy)
            if args.entity:
                pol.custom_entities.extend(args.entity)
            if args.site:
                pol.custom_sites.extend(args.site)
            res = scrub_office_file(
                args.src,
                args.out,
                policy=pol,
                reversible=True,
                restore_map_path=args.restore_map,
            )
            out_meta = {k: v for k, v in res.items() if k != "restore_map"}
            if not args.restore_map and res.get("restore_map"):
                out_meta["token_count"] = len((res["restore_map"].get("tokens") or {}))
            _dump(out_meta)
            return 0 if res.get("ok") else 2

        if args.cmd == "restore-office":
            res = restore_office_file(args.src, args.out, args.restore_map)
            _dump(res)
            return 0 if res.get("ok") else 2

        if args.cmd == "watch":
            pol = load_policy(args.policy)
            res = watch_folder_loop(
                args.in_dir,
                args.out_dir,
                policy=pol,
                vault_path=args.vault,
                restore_dir=args.restore_dir,
                license_key=args.license_key,
                redact_cad=args.redact_cad,
                cad_mode=args.cad_mode,
                redact_photos=args.redact_photos,
                ocr_mode=args.ocr_mode,
                max_mb=args.max_mb,
                interval_sec=args.interval,
                once=args.once,
            )
            if args.once:
                _dump(res)
            return 0 if res.get("ok", True) else 2

        if args.cmd == "redact-cad":
            from .cad_redactor import redact_cad_pdf

            pol = load_policy(args.policy, preset=args.preset, template_path=args.template)
            eff_mode = "always" if args.ocr else args.ocr_mode
            res = redact_cad_pdf(
                args.src,
                args.out,
                policy=pol,
                template_path=args.template,
                license_key=args.license_key,
                ocr_mode=eff_mode,
                output_format=args.output_format,
                allow_free_page1=not args.require_all_pages,
                max_mb=args.max_mb,
                mode=args.mode,
            )
            _dump(res)
            return 0 if res["verified_zero_pii_and_metadata"] else 2

        if args.cmd == "redact-photo":
            from .photo_redactor import redact_site_photo

            res = redact_site_photo(args.src, args.out, license_key=args.license_key, use_ocr=not args.no_ocr)
            _dump(res)
            return 0 if res["verified_zero_exif"] else 2

        if args.cmd == "batch-scrub":
            pol = load_policy(args.policy)
            res = batch_scrub_directory(
                args.src_dir,
                args.out_dir,
                policy=pol,
                license_key=args.license_key,
                redact_cad=args.redact_cad,
                cad_mode=args.cad_mode,
                redact_photos=args.redact_photos,
                restore_map_out=args.restore_map_out,
            )
            _dump(res)
            return 0 if res["overall_zero_leak_passed"] else 2

        if args.cmd == "eval":
            tasks = load_open_tasks(track=args.track)
            if args.list_tasks:
                _dump({"task_count": len(tasks), "tasks": tasks}, args.out)
                return 0
            if args.demo:
                rep = run_demo_benchmark(tasks)
                _dump(rep, args.out)
                return 0
            if not args.predictions:
                parser.error("eval requires --demo, --list-tasks, or --predictions <file.jsonl>")
            preds = load_jsonl(args.predictions)
            by_id = {str(r["task_id"]): r for r in preds if "task_id" in r}
            rep = evaluate_predictions(tasks, by_id)
            _dump(rep, args.out)
            return 0
    except PermissionError as exc:
        _dump({"ok": False, "error": "PRO_LICENSE_REQUIRED", "message": str(exc)})
        return 3
    except Exception as exc:
        _dump({"ok": False, "error": type(exc).__name__, "message": str(exc)})
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
