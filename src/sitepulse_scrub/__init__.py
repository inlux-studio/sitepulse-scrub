"""SitePulse Guard & Eval (`sitepulse-scrub`) by SitePulse by INLUX.

Zero-dependency AEC/Civil AI privacy scrubber (CAD PDFs, AutoCAD DXF, Revit IFC,
LandXML civil surveys, binary DWG/RVT metadata audit, JPEG EXIF/GPS, RFIs),
binary forensic leak gate, deterministic VLM evaluation harness, and
native JSON-RPC 2.0 Model Context Protocol (MCP) stdio server.
"""
from __future__ import annotations

__version__ = "0.6.0"
__brand__ = "SitePulse by INLUX"

from .binary_audit import (
    audit_file,
    inspect_jpeg_binary_markers,
    inspect_mp4_binary,
    inspect_pdf_binary,
)
from .cad_binary_audit import (
    audit_cad_binary_file,
    inspect_cad_binary_bytes,
    inspect_dwg_binary,
    inspect_rvt_binary,
)
from .dxf_scrubber import audit_dxf_text, scrub_dxf_file, scrub_dxf_text
from .exif_stripper import strip_jpeg_bytes, strip_jpeg_file
from .geojson_scrubber import (
    audit_gis_text,
    audit_kmz_bytes,
    is_geojson_text,
    is_kml_text,
    is_kmz_bytes,
    scrub_gis_file,
    scrub_gis_text,
    scrub_kmz_bytes,
)
from .ifc_scrubber import audit_ifc_text, scrub_ifc_file, scrub_ifc_text
from .landxml_scrubber import audit_landxml_text, is_landxml_text, scrub_landxml_file, scrub_landxml_text
from .licensing import LicenseStatus, verify_license
from .restore_vault import (
    RESTORE_MAP_SCHEMA,
    restore_dxf_text,
    restore_file,
    restore_gis_text,
    restore_ifc_text,
    restore_kmz_bytes,
    restore_landxml_text,
    restore_text,
    scrub_dxf_reversible,
    scrub_gis_reversible,
    scrub_ifc_reversible,
    scrub_landxml_reversible,
    scrub_text_reversible,
)
from .rules import ScrubPolicy, load_policy
from .text_scrubber import audit_text_leaks, scrub_text

__all__ = [
    "__version__",
    "__brand__",
    "RESTORE_MAP_SCHEMA",
    "LicenseStatus",
    "ScrubPolicy",
    "audit_cad_binary_file",
    "audit_dxf_text",
    "audit_file",
    "audit_gis_text",
    "audit_ifc_text",
    "audit_kmz_bytes",
    "audit_landxml_text",
    "audit_text_leaks",
    "inspect_cad_binary_bytes",
    "inspect_dwg_binary",
    "inspect_jpeg_binary_markers",
    "inspect_mp4_binary",
    "inspect_pdf_binary",
    "inspect_rvt_binary",
    "is_geojson_text",
    "is_kml_text",
    "is_kmz_bytes",
    "is_landxml_text",
    "load_policy",
    "restore_dxf_text",
    "restore_file",
    "restore_gis_text",
    "restore_ifc_text",
    "restore_kmz_bytes",
    "restore_landxml_text",
    "restore_text",
    "scrub_dxf_file",
    "scrub_dxf_reversible",
    "scrub_dxf_text",
    "scrub_gis_file",
    "scrub_gis_reversible",
    "scrub_gis_text",
    "scrub_ifc_file",
    "scrub_ifc_reversible",
    "scrub_ifc_text",
    "scrub_kmz_bytes",
    "scrub_landxml_file",
    "scrub_landxml_reversible",
    "scrub_landxml_text",
    "scrub_text",
    "scrub_text_reversible",
    "strip_jpeg_bytes",
    "strip_jpeg_file",
    "verify_license",
]
