"""Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 Stdio Server for SitePulse Guard & Eval.

Connects directly to Claude Code, Cursor, Windsurf, Codex CLI, and any MCP client over local stdio
so confidential blueprints, site photos, and contract logs are audited and scrubbed 100% locally.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .batch_compliance import audit_path, batch_scrub_directory
from .bcf_scrubber import scrub_bcf_file, scrub_bcf_markup_text
from .binary_audit import audit_file
from .cad_binary_audit import audit_cad_binary_file, inspect_cad_binary_bytes
from .certificate_pdf import write_compliance_certificate_pdf
from .citygml_scrubber import restore_citygml_text, scrub_citygml_file, scrub_citygml_text
from .dxf_scrubber import scrub_dxf_file, scrub_dxf_text
from .e57_scrubber import audit_e57_bytes, scrub_e57_file
from .eval_runner import evaluate_predictions, load_open_tasks, run_demo_benchmark
from .exif_stripper import strip_jpeg_file
from .geotiff_scrubber import audit_geotiff_bytes, scrub_geotiff_file
from .gpkg_scrubber import audit_gpkg_bytes, scrub_gpkg_file
from .lidar_scrubber import audit_las_bytes, scrub_las_file
from .geojson_scrubber import scrub_gis_file, scrub_gis_text
from .ifc_scrubber import audit_ifc_text, scrub_ifc_file, scrub_ifc_text
from .landxml_scrubber import scrub_landxml_file, scrub_landxml_text
from .licensing import UPGRADE_URL, verify_license
from .project_vault import (
    add_vault_terms,
    init_project_vault,
    load_project_vault,
    restore_file_with_vault,
    restore_text_with_vault,
    scrub_file_with_vault,
)
from .restore_vault import (
    restore_dxf_text,
    restore_file,
    restore_gis_text,
    restore_ifc_text,
    restore_landxml_text,
    restore_text,
    scrub_dxf_reversible,
    scrub_gis_reversible,
    scrub_ifc_reversible,
    scrub_landxml_reversible,
    scrub_text_reversible,
)
from .rules import CAD_LAYOUT_PRESETS, ScrubPolicy, load_policy, sample_policy_template
from .shapefile_scrubber import scrub_shapefile_file
from .text_scrubber import audit_text_leaks, scrub_text
from .xodr_scrubber import restore_xodr_text, scrub_xodr_file, scrub_xodr_text

MCP_PROTOCOL_VERSION = "2025-03-26"

SERVER_INFO: dict[str, Any] = {
    "name": "sitepulse-guard-eval-mcp",
    "version": __version__,
    "title": "SitePulse Guard & Eval by INLUX — Local AEC Privacy Scrubber, Forensic Leak Gate & Civil VLM Eval",
    "websiteUrl": "https://starter.sitepulsefoundry.com/",
}

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_aec_asset",
        "description": (
            "Free local forensic leak gate. Inspect a local file or directory (JPEG EXIF/GPS markers, "
            "PDF embedded text layers/metadata/PII, MP4 audio/GPS atoms, or text/JSONL/CSV PII & coordinates) "
            "BEFORE uploading to any LLM, VLM, client portal, or training pipeline."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Absolute or relative path to a file or directory."},
                "policy_path": {"type": "string", "description": "Optional JSON/YAML custom blocklist policy path."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Audit Local AEC File or Directory", "readOnlyHint": True, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "strip_image_metadata",
        "description": (
            "Free lossless binary JPEG EXIF/GPS/XMP/IPTC/Comment stripper. Removes all metadata segments "
            "without recompressing pixels and verifies 0 residual metadata markers."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_path": {"type": "string", "description": "Input JPEG file path."},
                "dst_path": {"type": "string", "description": "Output JPEG file path (defaults to in-place if omitted)."},
            },
            "required": ["src_path"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Strip JPEG EXIF & GPS Losslessly", "readOnlyHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "scrub_aec_text",
        "description": (
            "Free deterministic AEC text/RFI/JSONL scrubber. Redacts emails, phones, GPS/survey coordinates, "
            "contract/permit IDs, street addresses, dates, and optional custom client/site/project blocklists."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Raw engineering text, RFI note, or JSONL snippet."},
                "custom_entities": {"type": "array", "items": {"type": "string"}, "description": "Optional company/agency names to replace with [ORG_01]."},
                "custom_sites": {"type": "array", "items": {"type": "string"}, "description": "Optional site/bridge/station names to replace with [SITE_01]."},
                "custom_projects": {"type": "array", "items": {"type": "string"}, "description": "Optional project IDs to replace with [PROJECT_01]."},
                "audit_only": {"type": "boolean", "default": False, "description": "If true, only report leaks without returning scrubbed text."},
                "reversible": {"type": "boolean", "default": False, "description": "If true, emit indexed tokens + local-only restore_map for 1-click AI output restoration."},
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Scrub AEC Text & Coordinates", "readOnlyHint": True, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "scrub_ifc_bim",
        "description": (
            "Free local ISO-10303-21 IFC / Revit / ArchiCAD / Tekla BIM privacy scrubber. Strips FILE_NAME workstation paths, "
            "IFCPERSON, IFCORGANIZATION, IFCPOSTALADDRESS, IFCTELECOMADDRESS, IFCSITE DMS GPS coordinates & project names while "
            "preserving 100% of STEP entity IDs, GUIDs, 3D geometry, and structural rebar properties."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_path": {"type": "string", "description": "Optional local .ifc file path to scrub."},
                "dst_path": {"type": "string", "description": "Optional output .ifc path (defaults to in-place when src_path is given)."},
                "ifc_text": {"type": "string", "description": "Optional raw IFC STEP text snippet when scrubbing inline."},
                "scrub_gps": {"type": "boolean", "default": True},
                "scrub_project": {"type": "boolean", "default": True},
                "custom_entities": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "Scrub IFC / Revit BIM Metadata & GPS", "readOnlyHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "scrub_dxf_cad",
        "description": (
            "Free local AutoCAD / Civil 3D ASCII .DXF privacy scrubber. Strips $PROJECTNAME, $LASTSAVEDBY, "
            "XREF/image workstation paths, title-block ATTRIB tags, and PII/GPS inside TEXT/MTEXT while "
            "preserving 100% of CAD vector geometry (LINE, LWPOLYLINE, CIRCLE, ARC, DIMENSION) and layers."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_path": {"type": "string", "description": "Optional local .dxf file path to scrub."},
                "dst_path": {"type": "string", "description": "Optional output .dxf path (defaults to in-place when src_path is given)."},
                "dxf_text": {"type": "string", "description": "Optional raw ASCII DXF snippet when scrubbing inline."},
                "scrub_titleblock_attribs": {"type": "boolean", "default": True},
                "custom_entities": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "Scrub AutoCAD DXF Paths, Attribs & PII", "readOnlyHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "scrub_landxml_survey",
        "description": (
            "Free local LandXML (.xml / .landxml) Civil 3D / OpenRoads / Trimble survey & terrain privacy scrubber. "
            "Shifts absolute State Plane / UTM / national-grid coordinates in CgPoint, P, Start, End, PI, PntList2D/3D "
            "to a local relative (0,0) frame with 0.0000m geometry distortion, strips geodetic CoordinateSystem CRS, "
            "and redacts Author/Project metadata & workstation paths."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_path": {"type": "string", "description": "Optional local .xml / .landxml file path to scrub."},
                "dst_path": {"type": "string", "description": "Optional output path (defaults to in-place when src_path is given)."},
                "landxml_text": {"type": "string", "description": "Optional raw LandXML snippet when scrubbing inline."},
                "shift_coordinates": {"type": "boolean", "default": True},
                "scrub_crs": {"type": "boolean", "default": True},
                "custom_entities": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "Scrub LandXML Survey Coords & CRS", "readOnlyHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "scrub_gis_geojson_kml",
        "description": (
            "Free local Civil GIS GeoJSON (RFC 7946), OGC KML 2.2 & Google Earth KMZ (.kmz) privacy scrubber. Shifts absolute WGS84 / projected "
            "coordinates across Point, LineString, Polygon, MultiPolygon, bbox & KML/KMZ <coordinates>/<gx:coord> to a local "
            "(0,0) frame with 0.0000m distortion, zeros KML LookAt/Camera GPS, strips EPSG CRS headers & embedded KMZ JPEG EXIF, and redacts "
            "landowner/client/APN/address/email properties while preserving 100% of engineering attributes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_path": {"type": "string", "description": "Optional local .geojson, .json, .kml, or .kmz file path to scrub."},
                "dst_path": {"type": "string", "description": "Optional output file path (defaults to in-place when src_path is given)."},
                "gis_text": {"type": "string", "description": "Optional raw GeoJSON or KML text snippet when scrubbing inline."},
                "filename": {"type": "string", "description": "Optional filename hint (e.g., corridor.geojson, utilities.kml, or site.kmz)."},
                "shift_coordinates": {"type": "boolean", "default": True},
                "scrub_crs": {"type": "boolean", "default": True},
                "scrub_properties": {"type": "boolean", "default": True},
                "reversible": {"type": "boolean", "default": False, "description": "If true, emit local-only restore_map containing exact coordinate offset & entity map."},
                "restore_map_path": {"type": "string", "description": "Optional local path to save sitepulse_restore_map.json when reversible=true."},
                "custom_entities": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "Scrub Civil GIS GeoJSON, KML & KMZ Coords/PII", "readOnlyHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "restore_scrubbed_output",
        "description": (
            "Local Reversible Vault Un-Scrubber. Restores AI-generated text replies or AI-modified GeoJSON, KML, KMZ, LandXML, "
            "DXF, or IFC files back to exact original entity names, CRS headers, and national/WGS84 coordinates using a strictly "
            "local sitepulse_restore_map.json (file path or inline JSON object)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_path": {"type": "string", "description": "Optional local scrubbed/AI-edited file path to restore (.txt/.geojson/.kml/.kmz/.xml/.dxf/.ifc)."},
                "dst_path": {"type": "string", "description": "Optional output path for restored file."},
                "scrubbed_text": {"type": "string", "description": "Optional inline scrubbed text/GeoJSON/KML/LandXML/DXF/IFC string to restore."},
                "format": {"type": "string", "enum": ["auto", "text", "geojson", "kml", "landxml", "dxf", "ifc", "xodr", "citygml"], "default": "auto"},
                "restore_map_path": {"type": "string", "description": "Path to local sitepulse_restore_map.json."},
                "restore_map": {"type": "object", "additionalProperties": True, "description": "Optional inline restore_map object from a prior reversible scrub call."},
                "filename": {"type": "string", "description": "Optional filename hint for multi-file bundle restore maps."},
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "Restore AI Output to Real Entities & National Coords", "readOnlyHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "audit_cad_binary_metadata",
        "description": (
            "Free local forensic binary metadata auditor for proprietary AutoCAD .DWG (AC1009-AC1032) and Autodesk Revit "
            ".RVT / .RFA (OLE2 CFBF) files. Scans UTF-16LE BasicFileInfo, TransmissionData & DWGPROPS streams locally "
            "without Autodesk software to expose Username, Central Model Path, BIM 360/ACC links, XREF paths & PII."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_path": {"type": "string", "description": "Local .dwg, .rvt, or .rfa file path to inspect."},
                "base64_bytes": {"type": "string", "description": "Optional base64-encoded binary payload snippet."},
                "filename": {"type": "string", "description": "Optional filename hint (e.g., model.rvt or plan.dwg)."},
                "custom_entities": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "Audit Binary AutoCAD .DWG / Revit .RVT Metadata", "readOnlyHint": True, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "eval_aec_benchmark",
        "description": (
            "Free deterministic Civil & Physical AI VLM Evaluation Harness. Fetch the 12 clean open benchmark tasks "
            "(Track A: QA/QC Causal Closure, Track B: CAD RFI Spec-Delta), run the smoke demo, or score model predictions."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list_tasks", "demo", "score"], "default": "list_tasks"},
                "track": {"type": "string", "enum": ["qaqc_causal_closure", "cad_rfi_reasoning"]},
                "predictions": {
                    "type": "array",
                    "description": "Array of prediction objects keyed by task_id (required when action='score').",
                    "items": {"type": "object", "additionalProperties": True},
                },
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "Run Deterministic Civil AI Eval Harness", "readOnlyHint": True, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "redact_cad_pdf",
        "description": (
            "SitePulse Guard Pro ($29/mo) local CAD drawing deep redactor. Supports Vector-Preserving Hybrid mode "
            "(default: razor-sharp vector linework & 5-10x smaller files via PyMuPDF physical redaction + corner logo guard) "
            "or Extreme 0-Text Raster mode (for air-gapped CMMC/DOT mandates). Auto-blackouts ISO-19650 / ANSI-US / APAC-Metric "
            "title blocks, protruding red/blue & monochrome PE seals, 90-deg plot stamps, cover sheets & vector/OCR PII."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_pdf": {"type": "string"},
                "dst_pdf": {"type": "string"},
                "mode": {"type": "string", "enum": ["hybrid", "raster"], "default": "hybrid"},
                "preset": {"type": "string", "enum": sorted(CAD_LAYOUT_PRESETS.keys()), "default": "iso-19650"},
                "policy_path": {"type": "string"},
                "template_path": {"type": "string"},
                "license_key": {"type": "string", "description": "Optional SPG- or Polar license key (defaults to SITEPULSE_LICENSE_KEY env)."},
            },
            "required": ["src_pdf", "dst_pdf"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Deep-Redact CAD PDF Drawing (Hybrid Vector / 0-Text Raster)", "readOnlyHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "redact_site_photo",
        "description": (
            "SitePulse Guard Pro ($29/mo) local construction site photo redactor. Masks faces, whiteboards/signboards "
            "(when OCR extra installed), and strips all EXIF/GPS metadata locally."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_image": {"type": "string"},
                "dst_image": {"type": "string"},
                "license_key": {"type": "string"},
            },
            "required": ["src_image", "dst_image"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Visually Redact Construction Site Photo (Pro)", "readOnlyHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "batch_compliance_scrub",
        "description": (
            "SitePulse Guard Pro/Team ($29/$99/mo) recursive directory sanitizer. Scrubs an entire AEC project folder "
            "and emits a GitHub-compatible SARIF 2.1.0 report + SHA-256 Zero-Leak Compliance Certificate (JSON & HTML)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_dir": {"type": "string"},
                "out_dir": {"type": "string"},
                "policy_path": {"type": "string"},
                "redact_cad": {"type": "boolean", "default": False},
                "redact_photos": {"type": "boolean", "default": False},
                "license_key": {"type": "string"},
            },
            "required": ["src_dir", "out_dir"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Batch Directory Scrub + SARIF & Certificate (Pro)", "readOnlyHint": False, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "check_license_status",
        "description": (
            "Verify current SitePulse Guard license status (offline Ed25519 SPG- key or Polar.sh native key), "
            "inspect unlocked entitlements, and view pricing tiers for Pro ($29/mo), Team ($99/mo), and v3 Eval Packs ($199/$790)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "license_key": {"type": "string", "description": "Optional key to validate instead of env/config key."},
                "allow_network": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "Check SitePulse License & Tiers", "readOnlyHint": True, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "scrub_shapefile_gis",
        "description": (
            "Zero-dependency local ESRI Shapefile (.zip containing .shp + .dbf + .prj) scrubber. "
            "Uniformly shifts binary .shp 2D/3D vertices & bounding boxes to local (0,0) with 0.000000 distortion, "
            "scrubs landowner/APN/address columns inside fixed-width binary .dbf tables, neutralizes .prj EPSG WKT, "
            "and optionally emits a local-only restore_map JSON for lossless restoration."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_path": {"type": "string", "description": "Path to zipped ESRI Shapefile (.zip)."},
                "dst_path": {"type": "string", "description": "Output path for scrubbed zipped Shapefile."},
                "reversible": {"type": "boolean", "default": False},
                "restore_map_path": {"type": "string", "description": "Optional local JSON path to save restore map."},
                "custom_entities": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["src_path", "dst_path"],
        },
        "annotations": {"title": "Scrub ESRI Shapefile (.zip/.shp/.dbf/.prj)", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "scrub_bcf_bim_issues",
        "description": (
            "Zero-dependency buildingSMART BIM Collaboration Format (.bcf / .bcfzip / markup.bcf) scrubber. "
            "Redacts author emails, assignees, ACC/BIM360 links, and comment PII while keeping Topic & IFC GUIDs intact, "
            "shifts viewpoint.bcfv coordinates to local (0,0), losslessly strips snapshot PNG metadata chunks, "
            "and optionally emits a local-only restore map for lossless restoration."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_path": {"type": "string", "description": "Path to local .bcf or .bcfzip archive."},
                "dst_path": {"type": "string", "description": "Output path for scrubbed .bcfzip archive."},
                "markup_xml": {"type": "string", "description": "Or pass raw markup.bcf XML text directly."},
                "reversible": {"type": "boolean", "default": False},
                "restore_map_path": {"type": "string"},
                "custom_entities": {"type": "array", "items": {"type": "string"}},
            },
        },
        "annotations": {"title": "Scrub buildingSMART BCF (.bcf/.bcfzip)", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "scrub_lidar_las",
        "description": (
            "Zero-dependency O(1) ASPRS LiDAR (.las / .laz v1.0-1.4) point cloud reversible privacy scrubber. "
            "Shifts global X/Y offsets & bounding boxes to local (0,0) in <1ms keeping Z elevations and LASzip intact, "
            "scrubs Project GUID, System Identifier, Generating Software, Creation Date & CRS projection VLRs, "
            "and optionally emits a local-only restore vault for bit-exact SHA-256 lossless restore."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_path": {"type": "string", "description": "Path to local .las or .laz point cloud."},
                "dst_path": {"type": "string", "description": "Output path for scrubbed .las/.laz point cloud."},
                "reversible": {"type": "boolean", "default": False},
                "restore_map_path": {"type": "string"},
            },
            "required": ["src_path"],
        },
        "annotations": {"title": "Scrub ASPRS LiDAR (.las/.laz)", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "scrub_geotiff_raster",
        "description": (
            "Zero-dependency OGC GeoTIFF (.tif / .tiff) drone orthophoto & DEM reversible privacy scrubber (0% pixel loss). "
            "Shifts ModelTiepointTag (33922) / ModelTransformationTag (34264) world coordinates to local (0,0), "
            "neutralizes EPSG GeoKeys & GeoAsciiParamsTag, strips GPS IFD, GDAL_METADATA, XMP & camera tags in-place, "
            "and optionally emits a local-only restore vault for bit-exact SHA-256 lossless restore."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_path": {"type": "string", "description": "Path to local .tif or .tiff GeoTIFF."},
                "dst_path": {"type": "string", "description": "Output path for scrubbed .tif/.tiff."},
                "reversible": {"type": "boolean", "default": False},
                "restore_map_path": {"type": "string"},
            },
            "required": ["src_path"],
        },
        "annotations": {"title": "Scrub OGC GeoTIFF (.tif/.tiff)", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "scrub_e57_pointcloud",
        "description": (
            "Zero-dependency ASTM E57 (.e57 / ASTM E2807) terrestrial laser scan (FARO, Leica, Trimble, Riegl) reversible privacy scrubber. "
            "Leaves binary CompressedVector 3D point data untouched (O(XML) speed), shifts multi-station <pose> & <cartesianBounds> "
            "to local (0,0), scrubs GUIDs, WKT coordinateMetadata, scanner vendor/model/serial & timestamps, recomputes ASTM CRC-32C pages, "
            "and optionally emits a local-only restore vault for 100% bit-exact SHA-256 lossless restore."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_path": {"type": "string", "description": "Path to local .e57 terrestrial point cloud."},
                "dst_path": {"type": "string", "description": "Output path for scrubbed .e57 archive."},
                "reversible": {"type": "boolean", "default": False},
                "restore_map_path": {"type": "string"},
            },
            "required": ["src_path"],
        },
        "annotations": {"title": "Scrub ASTM E57 Terrestrial Point Cloud (.e57)", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "scrub_geopackage_gpkg",
        "description": (
            "Zero-dependency OGC GeoPackage (.gpkg / SQLite 3) geospatial database reversible privacy scrubber. "
            "Shifts all WKB feature geometries (Point/Line/Polygon/Multi* 2D/Z/M/ZM), GP envelopes, gpkg_contents bounds & "
            "native SQLite R-Tree spatial indexes to local (0,0), neutralizes custom EPSG/WKT CRS & ISO metadata, redacts PII/owner/parcel "
            "text attributes, and optionally emits a local-only restore vault supporting both bit-exact and AI-edited live restore."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_path": {"type": "string", "description": "Path to local .gpkg GeoPackage."},
                "dst_path": {"type": "string", "description": "Output path for scrubbed .gpkg."},
                "custom_entities": {"type": "array", "items": {"type": "string"}},
                "reversible": {"type": "boolean", "default": False},
                "restore_map_path": {"type": "string"},
            },
            "required": ["src_path"],
        },
        "annotations": {"title": "Scrub OGC GeoPackage (.gpkg)", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "scrub_opendrive_xodr",
        "description": (
            "Zero-dependency ASAM OpenDRIVE (.xodr v1.4-v1.8) HD highway map reversible privacy scrubber for AV / CARLA / SUMO / DOT twins. "
            "Dual-mode coordinate normalization (zeros <offset x/y> leaving clothoids/spirals/arcs untouched OR shifts <planView><geometry> "
            "uniformly with 0.0000m curvature distortion), neutralizes <geoReference> PROJ.4/WKT, scrubs header vendor/date/bounds, "
            "<road>/<junction> names, <include> paths & PII, with optional bit-exact & live reversible restore vault."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_path": {"type": "string", "description": "Optional path to local .xodr OpenDRIVE map."},
                "dst_path": {"type": "string", "description": "Optional output path for scrubbed .xodr."},
                "xodr_text": {"type": "string", "description": "Optional inline OpenDRIVE XML text."},
                "filename": {"type": "string", "default": "highway.xodr"},
                "shift_coordinates": {"type": "boolean", "default": True},
                "scrub_crs": {"type": "boolean", "default": True},
                "custom_entities": {"type": "array", "items": {"type": "string"}},
                "reversible": {"type": "boolean", "default": False},
                "restore_map_path": {"type": "string"},
            },
        },
        "annotations": {"title": "Scrub ASAM OpenDRIVE (.xodr) Highway Map", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "scrub_citygml_3d",
        "description": (
            "Zero-dependency OGC CityGML 2.0 / 3.0 (.gml / .citygml) 3D city digital twin reversible privacy scrubber (PLATEAU / INSPIRE / LoD1-LoD4). "
            "Preserves all XML namespace prefixes, shifts horizontal (c0,c1) in posList/pos/Envelope to local (0,0) keeping Z elevation intact "
            "(0.0000m 3D mesh distortion), neutralizes EPSG srsName, redacts OASIS xAL physical addresses & sensitive generic attributes, "
            "with optional bit-exact & live reversible restore vault."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_path": {"type": "string", "description": "Optional path to local .gml / .citygml file."},
                "dst_path": {"type": "string", "description": "Optional output path for scrubbed CityGML."},
                "citygml_text": {"type": "string", "description": "Optional inline CityGML 2.0/3.0 XML text."},
                "filename": {"type": "string", "default": "city.gml"},
                "shift_coordinates": {"type": "boolean", "default": True},
                "scrub_crs": {"type": "boolean", "default": True},
                "custom_entities": {"type": "array", "items": {"type": "string"}},
                "reversible": {"type": "boolean", "default": False},
                "restore_map_path": {"type": "string"},
            },
        },
        "annotations": {"title": "Scrub OGC CityGML 2.0/3.0 (.gml) 3D City Twin", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "manage_project_vault",
        "description": (
            "Manage a Persistent Project Vault (`sitepulse-project-vault/2.0`) for multi-month AEC engagements. "
            "Maintains ONE deterministic entity token map (`[ORG_01]`, `[SITE_01]`, ...) and shared local `(0,0)` "
            "coordinate origin across weeks and across all 17 formats (`init`, `status`, `add_terms`, `scrub`, `restore`, `restore_text`)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["init", "status", "add_terms", "scrub", "restore", "restore_text"]},
                "vault_path": {"type": "string", "description": "Local-only path to project vault JSON."},
                "project_name": {"type": "string"},
                "src_path": {"type": "string"},
                "dst_path": {"type": "string"},
                "text": {"type": "string"},
                "entities": {"type": "array", "items": {"type": "string"}},
                "sites": {"type": "array", "items": {"type": "string"}},
                "projects": {"type": "array", "items": {"type": "string"}},
                "origin_x": {"type": "number"},
                "origin_y": {"type": "number"},
                "crs": {"type": "string"},
                "preset": {"type": "string", "default": "iso-19650"},
            },
            "required": ["action", "vault_path"],
        },
        "annotations": {"title": "Persistent Project Vault (Cross-Session Continuity)", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "generate_compliance_certificate_pdf",
        "description": (
            "Generate a zero-dependency, Swiss-grid A4 executive PDF Zero-Leak Compliance Certificate "
            "with cryptographic SHA-256 asset manifest and legal/PM sign-off block from any local file or clean submittal folder."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string", "description": "Audited file or directory."},
                "out_pdf_path": {"type": "string", "description": "Destination PDF certificate path."},
                "project_ref": {"type": "string", "default": ""},
                "vault_id": {"type": "string", "default": ""},
                "policy_path": {"type": "string"},
                "license_key": {"type": "string"},
            },
            "required": ["target_path", "out_pdf_path"],
        },
        "annotations": {"title": "Generate Executive PDF Zero-Leak Certificate", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "scrub_office_document",
        "description": (
            "Zero-dependency reversible privacy scrubber for Word (.docx RFIs/specs/textboxes/charts), Excel (.xlsx BOQs/takeoffs "
            "— preserves 100% live formulas + syncs renamed sheet tabs, charts & pivotCache!), PowerPoint (.pptx slides/notes/masters/comments) & CSV. "
            "Emits a strictly local restore map for 1-click restoration after AI edits."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_path": {"type": "string", "description": "Local .docx, .xlsx, .pptx, or .csv path."},
                "dst_path": {"type": "string", "description": "Output scrubbed file path."},
                "restore_map_path": {"type": "string", "description": "Optional local-only path for sitepulse_restore_map.json."},
                "custom_entities": {"type": "array", "items": {"type": "string"}},
                "custom_sites": {"type": "array", "items": {"type": "string"}},
                "policy_path": {"type": "string"},
            },
            "required": ["src_path"],
        },
        "annotations": {"title": "Scrub Word .docx, Excel .xlsx (Live Formulas+Tabs), PowerPoint .pptx & CSV", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "restore_office_document",
        "description": (
            "Losslessly restore a scrubbed or AI-modified Word (.docx), Excel (.xlsx — preserves 100% live formulas & restores sheet tab names), "
            "PowerPoint (.pptx) or CSV back to real client/firm/project names using a local sitepulse_restore_map.json."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_path": {"type": "string", "description": "Scrubbed or AI-edited .docx, .xlsx, .pptx, or .csv path."},
                "dst_path": {"type": "string", "description": "Output restored file path."},
                "restore_map_path": {"type": "string", "description": "Local path to sitepulse_restore_map.json."},
            },
            "required": ["src_path", "restore_map_path"],
        },
        "annotations": {"title": "Restore AI-Edited Word .docx / Excel .xlsx / PowerPoint .pptx / CSV", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
]


def _ok(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _err(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


class SitePulseMCPHandler:
    """Stateless JSON-RPC 2.0 handler for SitePulse Guard & Eval MCP server."""

    def handle_request(self, payload: Any) -> dict[str, Any] | list[dict[str, Any]] | None:
        if isinstance(payload, list):
            out = [r for r in (self._handle_one(item) for item in payload) if r is not None]
            return out if out else None
        return self._handle_one(payload)

    def _handle_one(self, req: Any) -> dict[str, Any] | None:
        if not isinstance(req, dict) or req.get("jsonrpc") != "2.0":
            return _err(None, -32600, "Invalid Request: expected JSON-RPC 2.0 object.")

        req_id = req.get("id")
        method = req.get("method")
        params = req.get("params") or {}

        if not isinstance(method, str):
            return _err(req_id, -32600, "Invalid Request: missing string 'method'.")

        if method.startswith("notifications/"):
            return None

        if method == "initialize":
            cver = params.get("protocolVersion") if isinstance(params, dict) else None
            ver = cver if cver in ("2024-11-05", "2025-03-26") else MCP_PROTOCOL_VERSION
            return _ok(
                req_id,
                {
                    "protocolVersion": ver,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": SERVER_INFO,
                    "instructions": (
                        "Always run `audit_aec_asset` or `scrub_aec_text` BEFORE sending civil engineering photos, "
                        "CAD PDFs, RFIs, or site logs to external LLMs/VLMs. Use `eval_aec_benchmark` to score "
                        "model reasoning deterministically against SitePulse Civil AI tasks."
                    ),
                },
            )

        if method == "ping":
            return _ok(req_id, {})

        if method == "tools/list":
            return _ok(req_id, {"tools": MCP_TOOLS})

        if method == "resources/list":
            return _ok(
                req_id,
                {
                    "resources": [
                        {
                            "uri": "sitepulse://policy-template/iso-19650",
                            "name": "Sample AEC Privacy Policy (ISO-19650)",
                            "description": "Ready-to-edit JSON privacy policy for civil/AEC scrubbing.",
                            "mimeType": "application/json",
                        },
                        {
                            "uri": "sitepulse://eval/open-tasks",
                            "name": "SitePulse 12 Open Civil AI Benchmark Tasks",
                            "description": "Track A (QA/QC Causal Closure) + Track B (CAD RFI Spec-Delta).",
                            "mimeType": "application/json",
                        },
                    ]
                },
            )

        if method == "resources/read":
            uri = params.get("uri") if isinstance(params, dict) else None
            if uri == "sitepulse://policy-template/iso-19650":
                return _ok(req_id, {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps(sample_policy_template("iso-19650"), indent=2)}]})
            if uri == "sitepulse://eval/open-tasks":
                return _ok(req_id, {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps(load_open_tasks(), ensure_ascii=False, indent=2)}]})
            return _err(req_id, -32602, f"Unknown resource URI: {uri!r}")

        if method == "tools/call":
            if not isinstance(params, dict):
                return _err(req_id, -32602, "tools/call requires an object 'params'.")
            name = str(params.get("name") or "")
            args = params.get("arguments") or {}
            if not isinstance(args, dict):
                return _err(req_id, -32602, "tools/call 'arguments' must be an object.")
            return _ok(req_id, self._exec_tool(name, args))

        return _err(req_id, -32601, f"Method not found: {method!r}")

    def _wrap(self, data: Any, is_error: bool = False) -> dict[str, Any]:
        return {
            "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False, indent=2)}],
            "structuredContent": data if isinstance(data, dict) else {"result": data},
            "isError": is_error,
        }

    def _exec_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        try:
            if name == "audit_aec_asset":
                pol = load_policy(args.get("policy_path"))
                p = Path(str(args["path"]))
                data = audit_file(p, policy=pol) if p.is_file() else audit_path(p, policy=pol, allow_network=False)
                return self._wrap(data)

            if name == "strip_image_metadata":
                data = strip_jpeg_file(args["src_path"], args.get("dst_path"))
                return self._wrap(data)

            if name == "scrub_aec_text":
                pol = ScrubPolicy(
                    custom_entities=list(args.get("custom_entities") or []),
                    custom_sites=list(args.get("custom_sites") or []),
                    custom_projects=list(args.get("custom_projects") or []),
                )
                txt = str(args.get("text") or "")
                if args.get("audit_only"):
                    leaks = audit_text_leaks(txt, policy=pol)
                    return self._wrap({"leak_count": len(leaks), "verified_clean": len(leaks) == 0, "leaks": leaks})
                if args.get("reversible"):
                    return self._wrap(scrub_text_reversible(txt, policy=pol))
                return self._wrap(scrub_text(txt, policy=pol))

            if name == "scrub_ifc_bim":
                pol = ScrubPolicy(custom_entities=list(args.get("custom_entities") or []))
                scrub_gps = bool(args.get("scrub_gps", True))
                scrub_project = bool(args.get("scrub_project", True))
                if args.get("src_path"):
                    return self._wrap(
                        scrub_ifc_file(
                            args["src_path"],
                            args.get("dst_path"),
                            policy=pol,
                            scrub_gps=scrub_gps,
                            scrub_project=scrub_project,
                        )
                    )
                raw_ifc = str(args.get("ifc_text") or "")
                if not raw_ifc:
                    return self._wrap({"error": "Provide either src_path or ifc_text"}, is_error=True)
                return self._wrap(
                    scrub_ifc_text(raw_ifc, policy=pol, scrub_gps=scrub_gps, scrub_project=scrub_project)
                )

            if name == "scrub_dxf_cad":
                pol = ScrubPolicy(custom_entities=list(args.get("custom_entities") or []))
                scrub_attribs = bool(args.get("scrub_titleblock_attribs", True))
                if args.get("src_path"):
                    return self._wrap(
                        scrub_dxf_file(
                            args["src_path"],
                            args.get("dst_path"),
                            policy=pol,
                            scrub_titleblock_attribs=scrub_attribs,
                        )
                    )
                raw_dxf = str(args.get("dxf_text") or "")
                if not raw_dxf:
                    return self._wrap({"error": "Provide either src_path or dxf_text"}, is_error=True)
                return self._wrap(
                    scrub_dxf_text(raw_dxf, policy=pol, scrub_titleblock_attribs=scrub_attribs)
                )

            if name == "scrub_landxml_survey":
                pol = ScrubPolicy(custom_entities=list(args.get("custom_entities") or []))
                shift_coords = bool(args.get("shift_coordinates", True))
                scrub_crs = bool(args.get("scrub_crs", True))
                if args.get("src_path"):
                    return self._wrap(
                        scrub_landxml_file(
                            args["src_path"],
                            args.get("dst_path"),
                            policy=pol,
                            shift_coordinates=shift_coords,
                            scrub_crs=scrub_crs,
                        )
                    )
                raw_xml = str(args.get("landxml_text") or "")
                if not raw_xml:
                    return self._wrap({"error": "Provide either src_path or landxml_text"}, is_error=True)
                return self._wrap(
                    scrub_landxml_text(raw_xml, policy=pol, shift_coordinates=shift_coords, scrub_crs=scrub_crs)
                )

            if name == "scrub_gis_geojson_kml":
                pol = ScrubPolicy(custom_entities=list(args.get("custom_entities") or []))
                shift_coords = bool(args.get("shift_coordinates", True))
                scrub_crs = bool(args.get("scrub_crs", True))
                scrub_props = bool(args.get("scrub_properties", True))
                reversible = bool(args.get("reversible", False)) or bool(args.get("restore_map_path"))
                if args.get("src_path"):
                    if reversible:
                        sp = Path(str(args["src_path"]))
                        dp = Path(str(args["dst_path"])) if args.get("dst_path") else sp
                        res = scrub_gis_reversible(
                            sp.read_bytes(),
                            filename=sp.name,
                            policy=pol,
                            shift_coordinates=shift_coords,
                            scrub_crs=scrub_crs,
                            scrub_properties=scrub_props,
                        )
                        dp.parent.mkdir(parents=True, exist_ok=True)
                        if res["format"] == "kmz":
                            dp.write_bytes(res["scrubbed_kmz_bytes"])
                        else:
                            dp.write_text(res["scrubbed_gis"], encoding="utf-8")
                        out_d = {k: v for k, v in res.items() if k not in {"scrubbed_gis", "scrubbed_kmz_bytes"}}
                        out_d["src_path"] = str(sp)
                        out_d["dst_path"] = str(dp)
                        if args.get("restore_map_path"):
                            rmp = Path(str(args["restore_map_path"]))
                            rmp.parent.mkdir(parents=True, exist_ok=True)
                            rmp.write_text(json.dumps(res["restore_map"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                            out_d["restore_map_written"] = str(rmp)
                        return self._wrap(out_d)
                    return self._wrap(
                        scrub_gis_file(
                            args["src_path"],
                            args.get("dst_path"),
                            policy=pol,
                            shift_coordinates=shift_coords,
                            scrub_crs=scrub_crs,
                            scrub_properties=scrub_props,
                        )
                    )
                raw_gis = str(args.get("gis_text") or "")
                if not raw_gis:
                    return self._wrap({"error": "Provide either src_path or gis_text"}, is_error=True)
                if reversible:
                    return self._wrap(
                        scrub_gis_reversible(
                            raw_gis,
                            filename=str(args.get("filename") or ""),
                            policy=pol,
                            shift_coordinates=shift_coords,
                            scrub_crs=scrub_crs,
                            scrub_properties=scrub_props,
                        )
                    )
                return self._wrap(
                    scrub_gis_text(
                        raw_gis,
                        policy=pol,
                        filename=str(args.get("filename") or ""),
                        shift_coordinates=shift_coords,
                        scrub_crs=scrub_crs,
                        scrub_properties=scrub_props,
                    )
                )

            if name == "restore_scrubbed_output":
                rmap: dict[str, Any] | None = args.get("restore_map") if isinstance(args.get("restore_map"), dict) else None
                rmap_path = args.get("restore_map_path")
                if rmap is None and rmap_path:
                    rmap = json.loads(Path(str(rmap_path)).read_text(encoding="utf-8"))
                if not isinstance(rmap, dict):
                    return self._wrap({"error": "Provide either restore_map (object) or restore_map_path (file path)."}, is_error=True)
                if args.get("src_path"):
                    if not rmap_path:
                        import tempfile
                        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
                            json.dump(rmap, tf, ensure_ascii=False)
                            tmp_map = tf.name
                        try:
                            return self._wrap(restore_file(args["src_path"], tmp_map, args.get("dst_path")))
                        finally:
                            Path(tmp_map).unlink(missing_ok=True)
                    return self._wrap(restore_file(args["src_path"], str(rmap_path), args.get("dst_path")))
                stxt = str(args.get("scrubbed_text") or "")
                if not stxt:
                    return self._wrap({"error": "Provide either src_path or scrubbed_text."}, is_error=True)
                fmt = str(args.get("format") or "auto").lower()
                fname = str(args.get("filename") or rmap.get("source_filename") or "")
                if fmt == "auto":
                    fmt = str(rmap.get("format") or "text").lower()
                    if stxt.lstrip().startswith("{") and '"type"' in stxt[:512]:
                        fmt = "geojson"
                    elif "<kml" in stxt[:2048].lower():
                        fmt = "kml"
                    elif "<landxml" in stxt[:2048].lower():
                        fmt = "landxml"
                    elif "<opendrive" in stxt[:4096].lower():
                        fmt = "xodr"
                    elif "citymodel" in stxt[:8192].lower() or "opengis.net/citygml" in stxt[:8192].lower():
                        fmt = "citygml"
                    elif "ISO-10303-21;" in stxt[:256]:
                        fmt = "ifc"
                    elif stxt.lstrip().startswith("0\nSECTION"):
                        fmt = "dxf"
                if fmt in ("geojson", "kml"):
                    return self._wrap(restore_gis_text(stxt, rmap, filename=fname))
                if fmt == "landxml":
                    return self._wrap(restore_landxml_text(stxt, rmap, filename=fname))
                if fmt == "xodr":
                    return self._wrap(restore_xodr_text(stxt, rmap, filename=fname or "highway.xodr"))
                if fmt == "citygml":
                    return self._wrap(restore_citygml_text(stxt, rmap, filename=fname or "city.gml"))
                if fmt == "dxf":
                    return self._wrap(restore_dxf_text(stxt, rmap, filename=fname))
                if fmt == "ifc":
                    return self._wrap(restore_ifc_text(stxt, rmap, filename=fname))
                return self._wrap(restore_text(stxt, rmap, filename=fname))

            if name == "audit_cad_binary_metadata":
                import base64

                pol = ScrubPolicy(custom_entities=list(args.get("custom_entities") or []))
                if args.get("src_path"):
                    return self._wrap(audit_cad_binary_file(args["src_path"], policy=pol))
                b64 = str(args.get("base64_bytes") or "").strip()
                if not b64:
                    return self._wrap({"error": "Provide either src_path or base64_bytes"}, is_error=True)
                raw_b = base64.b64decode(b64)
                return self._wrap(inspect_cad_binary_bytes(raw_b, filename=str(args.get("filename") or ""), policy=pol))

            if name == "scrub_shapefile_gis":
                pol = ScrubPolicy(custom_entities=list(args.get("custom_entities") or []))
                res = scrub_shapefile_file(
                    args["src_path"],
                    args["dst_path"],
                    policy=pol,
                    reversible=bool(args.get("reversible", False)) or bool(args.get("restore_map_path")),
                    restore_map_out=args.get("restore_map_path"),
                )
                return self._wrap(res)

            if name == "scrub_bcf_bim_issues":
                pol = ScrubPolicy(custom_entities=list(args.get("custom_entities") or []))
                if args.get("src_path"):
                    dst = args.get("dst_path") or (str(args["src_path"]) + ".clean.bcfzip")
                    res = scrub_bcf_file(
                        args["src_path"],
                        dst,
                        policy=pol,
                        reversible=bool(args.get("reversible", False)) or bool(args.get("restore_map_path")),
                        restore_map_out=args.get("restore_map_path"),
                    )
                    return self._wrap(res)
                raw_m = str(args.get("markup_xml") or "")
                if not raw_m:
                    return self._wrap({"error": "Provide either src_path or markup_xml"}, is_error=True)
                return self._wrap(scrub_bcf_markup_text(raw_m, policy=pol, reversible=bool(args.get("reversible", False))))

            if name == "scrub_lidar_las":
                src = str(args.get("src_path") or "")
                if not src:
                    return self._wrap({"error": "src_path is required"}, is_error=True)
                dst = args.get("dst_path") or (src + ".clean.las")
                res = scrub_las_file(
                    src,
                    dst,
                    reversible=bool(args.get("reversible", False)) or bool(args.get("restore_map_path")),
                    restore_map_out=args.get("restore_map_path"),
                )
                return self._wrap(res)

            if name == "scrub_geotiff_raster":
                src = str(args.get("src_path") or "")
                if not src:
                    return self._wrap({"error": "src_path is required"}, is_error=True)
                dst = args.get("dst_path") or (src + ".clean.tif")
                res = scrub_geotiff_file(
                    src,
                    dst,
                    reversible=bool(args.get("reversible", False)) or bool(args.get("restore_map_path")),
                    restore_map_out=args.get("restore_map_path"),
                )
                return self._wrap(res)

            if name == "scrub_e57_pointcloud":
                src = str(args.get("src_path") or "")
                if not src:
                    return self._wrap({"error": "src_path is required"}, is_error=True)
                dst = args.get("dst_path") or (src + ".clean.e57")
                res = scrub_e57_file(
                    src,
                    dst,
                    reversible=bool(args.get("reversible", False)) or bool(args.get("restore_map_path")),
                    restore_map_out=args.get("restore_map_path"),
                )
                return self._wrap(res)

            if name == "scrub_geopackage_gpkg":
                src = str(args.get("src_path") or "")
                if not src:
                    return self._wrap({"error": "src_path is required"}, is_error=True)
                dst = args.get("dst_path") or (src + ".clean.gpkg")
                res = scrub_gpkg_file(
                    src,
                    dst,
                    custom_entities=list(args.get("custom_entities") or []) or None,
                    reversible=bool(args.get("reversible", False)) or bool(args.get("restore_map_path")),
                    restore_map_out=args.get("restore_map_path"),
                )
                return self._wrap(res)

            if name == "scrub_opendrive_xodr":
                if args.get("src_path"):
                    src = str(args["src_path"])
                    dst = args.get("dst_path") or (src + ".clean.xodr")
                    res = scrub_xodr_file(
                        src,
                        dst,
                        custom_entities=list(args.get("custom_entities") or []) or None,
                        shift_coordinates=bool(args.get("shift_coordinates", True)),
                        scrub_crs=bool(args.get("scrub_crs", True)),
                        reversible=bool(args.get("reversible", False)) or bool(args.get("restore_map_path")),
                        restore_map_out=args.get("restore_map_path"),
                    )
                    return self._wrap(res)
                raw_x = str(args.get("xodr_text") or "")
                if not raw_x:
                    return self._wrap({"error": "Provide either src_path or xodr_text"}, is_error=True)
                return self._wrap(
                    scrub_xodr_text(
                        raw_x,
                        filename=str(args.get("filename") or "highway.xodr"),
                        custom_entities=list(args.get("custom_entities") or []) or None,
                        shift_coordinates=bool(args.get("shift_coordinates", True)),
                        scrub_crs=bool(args.get("scrub_crs", True)),
                        reversible=bool(args.get("reversible", False)),
                    )
                )

            if name == "scrub_citygml_3d":
                if args.get("src_path"):
                    src = str(args["src_path"])
                    dst = args.get("dst_path") or (src + ".clean.gml")
                    res = scrub_citygml_file(
                        src,
                        dst,
                        custom_entities=list(args.get("custom_entities") or []) or None,
                        shift_coordinates=bool(args.get("shift_coordinates", True)),
                        scrub_crs=bool(args.get("scrub_crs", True)),
                        reversible=bool(args.get("reversible", False)) or bool(args.get("restore_map_path")),
                        restore_map_out=args.get("restore_map_path"),
                    )
                    return self._wrap(res)
                raw_c = str(args.get("citygml_text") or "")
                if not raw_c:
                    return self._wrap({"error": "Provide either src_path or citygml_text"}, is_error=True)
                return self._wrap(
                    scrub_citygml_text(
                        raw_c,
                        filename=str(args.get("filename") or "city.gml"),
                        custom_entities=list(args.get("custom_entities") or []) or None,
                        shift_coordinates=bool(args.get("shift_coordinates", True)),
                        scrub_crs=bool(args.get("scrub_crs", True)),
                        reversible=bool(args.get("reversible", False)),
                    )
                )

            if name == "eval_aec_benchmark":
                action = str(args.get("action") or "list_tasks")
                tasks = load_open_tasks(track=args.get("track"))
                if action == "list_tasks":
                    return self._wrap({"task_count": len(tasks), "tasks": tasks})
                if action == "demo":
                    return self._wrap(run_demo_benchmark(tasks))
                if action == "score":
                    preds = args.get("predictions") or []
                    by_id = {str(p["task_id"]): p for p in preds if isinstance(p, dict) and "task_id" in p}
                    return self._wrap(evaluate_predictions(tasks, by_id))
                return self._wrap({"error": f"Unknown action: {action}"}, is_error=True)

            if name == "redact_cad_pdf":
                from .cad_redactor import redact_cad_pdf

                pol = load_policy(args.get("policy_path"), preset=str(args.get("preset") or "iso-19650"))
                res = redact_cad_pdf(
                    args["src_pdf"],
                    args["dst_pdf"],
                    policy=pol,
                    template_path=args.get("template_path"),
                    license_key=args.get("license_key"),
                    allow_network=False,
                    mode=str(args.get("mode") or "hybrid"),
                )
                return self._wrap(res)

            if name == "redact_site_photo":
                from .photo_redactor import redact_site_photo

                res = redact_site_photo(
                    args["src_image"],
                    args["dst_image"],
                    license_key=args.get("license_key"),
                    allow_network=False,
                )
                return self._wrap(res)

            if name == "batch_compliance_scrub":
                pol = load_policy(args.get("policy_path"))
                res = batch_scrub_directory(
                    args["src_dir"],
                    args["out_dir"],
                    policy=pol,
                    license_key=args.get("license_key"),
                    allow_network=False,
                    redact_cad=bool(args.get("redact_cad", False)),
                    redact_photos=bool(args.get("redact_photos", False)),
                )
                return self._wrap(res)

            if name == "manage_project_vault":
                act = str(args.get("action") or "status")
                vp = args["vault_path"]
                if act == "init":
                    v = init_project_vault(
                        vp,
                        project_name=str(args.get("project_name") or "AEC Project"),
                        custom_entities=args.get("entities"),
                        custom_sites=args.get("sites"),
                        custom_projects=args.get("projects"),
                        origin_x=args.get("origin_x"),
                        origin_y=args.get("origin_y"),
                        crs_label=str(args.get("crs") or ""),
                        preset=str(args.get("preset") or "iso-19650"),
                    )
                    return self._wrap({"ok": True, "vault_id": v["vault_id"], "vault_path": vp, "project_name": v["project_name"]})
                if act == "status":
                    v = load_project_vault(vp)
                    return self._wrap({
                        "vault_id": v.get("vault_id"),
                        "project_name": v.get("project_name"),
                        "token_count": len(v.get("tokens") or {}),
                        "files_tracked": len(v.get("files") or {}),
                        "shared_origin": v.get("shared_origin"),
                        "dictionary": v.get("dictionary"),
                    })
                if act == "add_terms":
                    v = add_vault_terms(vp, entities=args.get("entities"), sites=args.get("sites"), projects=args.get("projects"))
                    return self._wrap({"ok": True, "vault_id": v["vault_id"], "dictionary": v["dictionary"]})
                if act == "scrub":
                    return self._wrap(scrub_file_with_vault(vp, args["src_path"], args["dst_path"]))
                if act == "restore":
                    return self._wrap(restore_file_with_vault(vp, args["src_path"], args["dst_path"]))
                if act == "restore_text":
                    return self._wrap(restore_text_with_vault(vp, str(args.get("text") or "")))
                return self._wrap({"error": f"Unknown vault action: {act}"}, is_error=True)

            if name == "scrub_office_document":
                from .office_scrubber import scrub_office_file

                pol = load_policy(args.get("policy_path"))
                if args.get("custom_entities"):
                    pol.custom_entities.extend(list(args["custom_entities"]))
                if args.get("custom_sites"):
                    pol.custom_sites.extend(list(args["custom_sites"]))
                res = scrub_office_file(
                    args["src_path"],
                    args.get("dst_path"),
                    policy=pol,
                    reversible=True,
                    restore_map_path=args.get("restore_map_path"),
                )
                out_meta = {k: v for k, v in res.items() if k != "restore_map"}
                if res.get("restore_map"):
                    out_meta["token_count"] = len((res["restore_map"].get("tokens") or {}))
                return self._wrap(out_meta)

            if name == "restore_office_document":
                from .office_scrubber import restore_office_file

                res = restore_office_file(args["src_path"], args.get("dst_path"), args["restore_map_path"])
                return self._wrap(res)

            if name == "generate_compliance_certificate_pdf":
                pol = load_policy(args.get("policy_path"))
                rep = audit_path(args["target_path"], policy=pol, license_key=args.get("license_key"), allow_network=False)
                st = verify_license(args.get("license_key"), allow_network=False)
                meta = write_compliance_certificate_pdf(
                    rep,
                    args["out_pdf_path"],
                    license_tier=st.tier,
                    license_key_id=st.key_id or "LOCAL",
                    project_ref=str(args.get("project_ref") or ""),
                    vault_id=str(args.get("vault_id") or ""),
                )
                return self._wrap({"ok": True, "overall_zero_leak_passed": rep["overall_zero_leak_passed"], **meta})

            if name == "check_license_status":
                st = verify_license(args.get("license_key"), allow_network=bool(args.get("allow_network", False)))
                payload = st.to_dict()
                payload["pricing"] = {
                    "guard_free": "$0/mo (OSS core: single-file audit, lossless EXIF strip, text scrub, 12-task eval, local MCP)",
                    "guard_pro": "$29/mo (CAD title-block/PE-seal redaction, photo face/whiteboard redaction, batch dir scrub, SARIF & Zero-Leak Certificate)",
                    "guard_team": "$99/mo (5 CI seats, policy inheritance, air-gapped offline Ed25519 keys)",
                    "eval_academic_v3": "$199 one-time (100 Gold Civil QA/QC + CAD RFI pairs + deterministic harness)",
                    "eval_commercial_v3": "$790 one-time (Full cleaned v3 Eval & SFT Seed corpus)",
                    "storefront": UPGRADE_URL,
                }
                return self._wrap(payload)

            return self._wrap({"error": f"Unknown tool: {name!r}"}, is_error=True)
        except PermissionError as exc:
            return self._wrap({"error": "PRO_LICENSE_REQUIRED", "message": str(exc), "upgrade_url": UPGRADE_URL}, is_error=True)
        except Exception as exc:
            return self._wrap({"error": type(exc).__name__, "message": str(exc)}, is_error=True)


def run_stdio_server() -> int:
    """Run line-delimited JSON-RPC 2.0 MCP server on stdin/stdout."""
    handler = SitePulseMCPHandler()
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp: Any = _err(None, -32700, f"Parse error: {exc}")
        else:
            resp = handler.handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(run_stdio_server())
