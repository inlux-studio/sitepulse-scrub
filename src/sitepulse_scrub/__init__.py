"""SitePulse Guard & Eval (`sitepulse-scrub`) by SitePulse by INLUX.

Zero-dependency AEC/Civil AI privacy scrubber (CAD PDFs, AutoCAD DXF, Revit IFC,
LandXML civil surveys, binary DWG/RVT metadata audit, JPEG EXIF/GPS, RFIs),
binary forensic leak gate, deterministic VLM evaluation harness, and
native JSON-RPC 2.0 Model Context Protocol (MCP) stdio server.
"""
from __future__ import annotations

__version__ = "0.17.0"
__brand__ = "SitePulse by INLUX"

from .bcf_scrubber import (
    audit_bcf_markup_text,
    audit_bcf_zip_bytes,
    is_bcf_zip_bytes,
    restore_bcf_zip_bytes,
    scrub_bcf_file,
    scrub_bcf_markup_text,
    scrub_bcf_zip_bytes,
    strip_png_metadata_bytes,
)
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
from .certificate_pdf import build_compliance_certificate_pdf, write_compliance_certificate_pdf
from .citygml_scrubber import (
    audit_citygml_text,
    is_citygml_text,
    restore_citygml_text,
    scrub_citygml_file,
    scrub_citygml_text,
)
from .dxf_scrubber import audit_dxf_text, scrub_dxf_file, scrub_dxf_text
from .e57_scrubber import (
    audit_e57_bytes,
    is_e57_bytes,
    restore_e57_bytes,
    scrub_e57_bytes,
    scrub_e57_file,
)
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
from .geotiff_scrubber import (
    audit_geotiff_bytes,
    is_tiff_bytes,
    restore_geotiff_bytes,
    scrub_geotiff_bytes,
    scrub_geotiff_file,
)
from .gpkg_scrubber import (
    audit_gpkg_bytes,
    is_gpkg_bytes,
    restore_gpkg_bytes,
    scrub_gpkg_bytes,
    scrub_gpkg_file,
)
from .ifc_scrubber import audit_ifc_text, scrub_ifc_file, scrub_ifc_text
from .landxml_scrubber import audit_landxml_text, is_landxml_text, scrub_landxml_file, scrub_landxml_text
from .licensing import LicenseStatus, refresh_license_key, verify_license
from .lidar_scrubber import (
    audit_las_bytes,
    is_las_bytes,
    restore_las_bytes,
    scrub_las_bytes,
    scrub_las_file,
)
from .llm_proxy import ReversibleProxyEngine, create_reversible_proxy_server
from .office_scrubber import (
    audit_office_bytes,
    restore_csv_text,
    restore_docx_bytes,
    restore_office_file,
    restore_pptx_bytes,
    restore_xlsx_bytes,
    scrub_csv_text,
    scrub_docx_bytes,
    scrub_office_file,
    scrub_pptx_bytes,
    scrub_xlsx_bytes,
)
from .project_vault import (
    PROJECT_VAULT_SCHEMA,
    add_vault_terms,
    init_project_vault,
    load_project_vault,
    restore_file_with_vault,
    restore_text_with_vault,
    scrub_file_with_vault,
    vault_to_restore_map,
)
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
from .rules import ScrubPolicy, load_cad_template, load_policy
from .shapefile_scrubber import (
    audit_dbf_bytes,
    audit_shapefile_zip_bytes,
    is_shapefile_zip_bytes,
    restore_shapefile_zip_bytes,
    scrub_shapefile_file,
    scrub_shapefile_zip_bytes,
)
from .text_scrubber import audit_text_leaks, scrub_text
from .watch_folder import process_watch_folder_once, run_environment_doctor, watch_folder_loop
from .xodr_scrubber import (
    audit_xodr_text,
    is_xodr_text,
    restore_xodr_text,
    scrub_xodr_file,
    scrub_xodr_text,
)

__all__ = [
    "__version__",
    "__brand__",
    "RESTORE_MAP_SCHEMA",
    "ReversibleProxyEngine",
    "LicenseStatus",
    "ScrubPolicy",
    "audit_bcf_markup_text",
    "audit_bcf_zip_bytes",
    "audit_cad_binary_file",
    "audit_citygml_text",
    "audit_dbf_bytes",
    "audit_dxf_text",
    "audit_e57_bytes",
    "audit_file",
    "audit_geotiff_bytes",
    "audit_gis_text",
    "audit_gpkg_bytes",
    "audit_ifc_text",
    "audit_kmz_bytes",
    "audit_landxml_text",
    "audit_las_bytes",
    "audit_shapefile_zip_bytes",
    "audit_text_leaks",
    "audit_xodr_text",
    "create_reversible_proxy_server",
    "inspect_cad_binary_bytes",
    "inspect_dwg_binary",
    "inspect_jpeg_binary_markers",
    "inspect_mp4_binary",
    "inspect_pdf_binary",
    "inspect_rvt_binary",
    "is_bcf_zip_bytes",
    "is_citygml_text",
    "is_e57_bytes",
    "is_geojson_text",
    "is_gpkg_bytes",
    "is_kml_text",
    "is_kmz_bytes",
    "is_landxml_text",
    "is_las_bytes",
    "is_shapefile_zip_bytes",
    "is_tiff_bytes",
    "is_xodr_text",
    "load_policy",
    "process_watch_folder_once",
    "refresh_license_key",
    "run_environment_doctor",
    "watch_folder_loop",
    "restore_bcf_zip_bytes",
    "restore_citygml_text",
    "restore_dxf_text",
    "restore_e57_bytes",
    "restore_file",
    "restore_geotiff_bytes",
    "restore_gis_text",
    "restore_gpkg_bytes",
    "restore_ifc_text",
    "restore_kmz_bytes",
    "restore_landxml_text",
    "restore_las_bytes",
    "restore_shapefile_zip_bytes",
    "restore_text",
    "restore_xodr_text",
    "scrub_bcf_file",
    "scrub_bcf_markup_text",
    "scrub_bcf_zip_bytes",
    "scrub_citygml_file",
    "scrub_citygml_text",
    "scrub_dxf_file",
    "scrub_dxf_reversible",
    "scrub_dxf_text",
    "scrub_e57_bytes",
    "scrub_e57_file",
    "scrub_geotiff_bytes",
    "scrub_geotiff_file",
    "scrub_gis_file",
    "scrub_gis_reversible",
    "scrub_gis_text",
    "scrub_gpkg_bytes",
    "scrub_gpkg_file",
    "scrub_ifc_file",
    "scrub_ifc_reversible",
    "scrub_ifc_text",
    "scrub_kmz_bytes",
    "scrub_landxml_file",
    "scrub_landxml_reversible",
    "scrub_landxml_text",
    "scrub_las_bytes",
    "scrub_las_file",
    "scrub_shapefile_file",
    "scrub_shapefile_zip_bytes",
    "scrub_text",
    "scrub_xodr_file",
    "scrub_xodr_text",
    "scrub_text_reversible",
    "strip_jpeg_bytes",
    "strip_jpeg_file",
    "strip_png_metadata_bytes",
    "verify_license",
]
