"""Unified CLI for `sitepulse-scrub` (SitePulse Guard & Eval by INLUX)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .batch_compliance import audit_path, batch_scrub_directory, to_sarif_210
from .cad_binary_audit import audit_cad_binary_file
from .dxf_scrubber import scrub_dxf_file
from .eval_runner import evaluate_predictions, load_jsonl, load_open_tasks, run_demo_benchmark
from .exif_stripper import strip_jpeg_file
from .geojson_scrubber import scrub_gis_file
from .ifc_scrubber import scrub_ifc_file, scrub_ifc_text
from .landxml_scrubber import scrub_landxml_file
from .licensing import verify_license
from .mcp_server import run_stdio_server
from .rules import CAD_LAYOUT_PRESETS, load_policy, sample_policy_template
from .text_scrubber import scrub_text, scrub_text_file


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

    # scrub-ifc
    p_ifc = sub.add_parser("scrub-ifc", help="Deterministically scrub ISO-10303-21 IFC/Revit BIM paths, PII & GPS (0 geometry loss).")
    p_ifc.add_argument("src", type=Path)
    p_ifc.add_argument("-o", "--out", type=Path, default=None)
    p_ifc.add_argument("--policy", type=Path, default=None)
    p_ifc.add_argument("--keep-gps", action="store_true", help="Keep IFCSITE DMS GPS coordinates.")
    p_ifc.add_argument("--keep-project", action="store_true", help="Keep IFCPROJECT/IFCBUILDING titles.")

    # scrub-dxf
    p_dxf = sub.add_parser("scrub-dxf", help="Deterministically scrub AutoCAD ASCII .DXF header vars, XREF paths, title-block ATTRIBs & text PII (0 geometry loss).")
    p_dxf.add_argument("src", type=Path)
    p_dxf.add_argument("-o", "--out", type=Path, default=None)
    p_dxf.add_argument("--policy", type=Path, default=None)
    p_dxf.add_argument("--keep-attribs", action="store_true", help="Keep title-block ATTRIB tag values.")

    # scrub-landxml
    p_lxml = sub.add_parser("scrub-landxml", help="Deterministically scrub LandXML civil survey/terrain CRS, Author/Project PII & shift coordinates to local (0,0) frame (0.0m distortion).")
    p_lxml.add_argument("src", type=Path)
    p_lxml.add_argument("-o", "--out", type=Path, default=None)
    p_lxml.add_argument("--policy", type=Path, default=None)
    p_lxml.add_argument("--keep-coords", action="store_true", help="Do not shift absolute survey Northing/Easting coordinates.")
    p_lxml.add_argument("--keep-crs", action="store_true", help="Keep geodetic CoordinateSystem attributes.")

    # scrub-gis
    p_gis = sub.add_parser("scrub-gis", help="Deterministically anonymize Civil GIS GeoJSON (.geojson/.json) or OGC KML (.kml) coordinates to local (0,0), strip CRS/LookAt & redact owner/PII properties.")
    p_gis.add_argument("src", type=Path)
    p_gis.add_argument("-o", "--out", type=Path, default=None)
    p_gis.add_argument("--policy", type=Path, default=None)
    p_gis.add_argument("--keep-coords", action="store_true", help="Do not shift WGS84 / projected coordinates.")
    p_gis.add_argument("--keep-crs", action="store_true", help="Keep geodetic CRS / KML LookAt tags.")
    p_gis.add_argument("--keep-properties", action="store_true", help="Keep feature properties / ExtendedData unredacted.")

    # audit-cad-binary
    p_cbin = sub.add_parser("audit-cad-binary", help="Forensically inspect binary AutoCAD .DWG or Revit .RVT/.RFA files for usernames, central model paths, XREF paths & PII (0 upload).")
    p_cbin.add_argument("src", type=Path)
    p_cbin.add_argument("--policy", type=Path, default=None)
    p_cbin.add_argument("--out", type=Path, default=None)

    # redact-cad (Pro)
    p_cad = sub.add_parser("redact-cad", help="[Pro] Deep-redact a CAD PDF (title block + PE seals + 0-text raster rebuild).")
    p_cad.add_argument("src", type=Path)
    p_cad.add_argument("-o", "--out", type=Path, required=True)
    p_cad.add_argument("--preset", choices=sorted(CAD_LAYOUT_PRESETS.keys()), default="iso-19650")
    p_cad.add_argument("--policy", type=Path, default=None)
    p_cad.add_argument("--ocr", action="store_true")
    p_cad.add_argument("--license-key", default=None)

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
    p_bat.add_argument("--redact-photos", action="store_true")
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

    # license
    p_lic = sub.add_parser("license", help="Check or verify SitePulse Guard license key (offline Ed25519 or Polar).")
    p_lic.add_argument("--key", default=None)
    p_lic.add_argument("--offline", action="store_true")

    # init-policy
    p_pol = sub.add_parser("init-policy", help="Write a starter AEC privacy policy JSON file.")
    p_pol.add_argument("--preset", choices=sorted(CAD_LAYOUT_PRESETS.keys()), default="iso-19650")
    p_pol.add_argument("-o", "--out", type=Path, default=Path("sitepulse_policy.json"))

    args = parser.parse_args(argv)

    try:
        if args.cmd == "mcp":
            return run_stdio_server()

        if args.cmd == "license":
            st = verify_license(args.key, allow_network=not args.offline)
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
            if args.src is None:
                res = scrub_text(sys.stdin.read(), policy=pol)
                _dump(res)
                return 0 if res["verified_clean"] else 2
            res = scrub_text_file(args.src, args.out, policy=pol)
            _dump(res)
            return 0 if res["verified_clean"] else 2

        if args.cmd == "scrub-ifc":
            pol = load_policy(args.policy)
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

        if args.cmd == "audit-cad-binary":
            pol = load_policy(args.policy)
            res = audit_cad_binary_file(args.src, policy=pol)
            _dump(res, args.out)
            return 0 if res["clean"] else 2

        if args.cmd == "redact-cad":
            from .cad_redactor import redact_cad_pdf

            pol = load_policy(args.policy, preset=args.preset)
            res = redact_cad_pdf(args.src, args.out, policy=pol, license_key=args.license_key, use_ocr=args.ocr)
            _dump(res)
            return 0 if res["verified_zero_text_and_metadata"] else 2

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
                redact_photos=args.redact_photos,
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
