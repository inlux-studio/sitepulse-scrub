"""Zero-dependency binary forensic metadata & path auditor for AutoCAD `.DWG` and Revit `.RVT` / `.RFA`.

Proprietary binary `.DWG` and OLE2 CFBF `.RVT`/`.RFA` files use internal checksums and compressed streams
that corrupt if naively regex-edited. Before sharing `.DWG` or `.RVT` files externally or ingesting them into
AI/BIM pipelines, this deterministic binary auditor extracts ASCII & UTF-16LE streams locally (zero Autodesk
license required, zero cloud upload) to expose:
  - AutoCAD `.DWG` (`AC1009`..`AC1032`): exact release version, DWGPROPS/SummaryInfo authors & titles,
    embedded workstation/UNC XREF & plot-style (`.ctb`/`.stb`/`.dwg`/`.tif`) paths, emails, phones,
    GPS coordinates, contract IDs, and custom blocklists.
  - Revit `.RVT` / `.RFA` (OLE2 CFBF `D0 CF 11 E0 A1 B1 1A E1`): `BasicFileInfo` UTF-16LE metadata
    (`Username`, `Central Model Path`, `Format`, `Build`, `Worksharing`), `TransmissionData` cloud/local
    linked paths (`BIM 360://`, `Autodesk Docs://`, `C:\\Users\\...`, `\\\\server\\...`), emails, GPS & PII.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .rules import ScrubPolicy

OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

DWG_VERSION_MAP: dict[str, str] = {
    "AC1009": "AutoCAD R11/R12",
    "AC1012": "AutoCAD R13",
    "AC1014": "AutoCAD R14",
    "AC1015": "AutoCAD 2000/2000i/2002",
    "AC1018": "AutoCAD 2004/2005/2006",
    "AC1021": "AutoCAD 2007/2008/2009",
    "AC1024": "AutoCAD 2010/2011/2012",
    "AC1027": "AutoCAD 2013/2014/2015/2016/2017",
    "AC1032": "AutoCAD 2018-2027",
}

_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{5,512}")
_UTF16LE_RUN_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,512}")

_WORKSTATION_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\[^\x00\r\n\"'<>|]{3,220}|\\\\[A-Za-z0-9._-]+\\[^\x00\r\n\"'<>|]{3,220}"
    r"|/(?:Users|home|Volumes|mnt)/[^\x00\r\n\"'<>|]{3,220}"
    r"|(?:BIM 360|Autodesk Docs|ACC)://[^\x00\r\n\"'<>|]{3,220})",
    re.IGNORECASE,
)

_DWG_META_KV_RE = re.compile(
    r"\b(LastSavedBy|Author|HyperlinkBase|Title|Subject|Comments|ProjectName)\s*[:=]\s*([^\r\n;|]{2,120})",
    re.IGNORECASE,
)

_RVT_BASIC_KV_RE = re.compile(
    r"\b(Username|Central Model Path|Central Model|Format|Build|Worksharing|Last Save Path|Local Saved to Central)\s*:\s*([^\r\n]{1,220})",
    re.IGNORECASE,
)


def _mask_preview(val: str) -> str:
    s = val.strip()
    if len(s) <= 6:
        return "***"
    return f"{s[:4]}***{s[-4:]}"


def _extract_binary_strings(raw_bytes: bytes, *, max_bytes: int = 8 * 1024 * 1024) -> list[str]:
    """Extract deduplicated printable ASCII and UTF-16LE strings from a binary CAD/BIM payload."""
    # For very large RVT/DWG files, scan first 4 MB + last 4 MB where headers, BasicFileInfo,
    # TransmissionData, and SummaryInfo blocks reside.
    if len(raw_bytes) > max_bytes:
        half = max_bytes // 2
        view = raw_bytes[:half] + b"\x00\x00\x00\x00" + raw_bytes[-half:]
    else:
        view = raw_bytes

    seen: set[str] = set()
    strings: list[str] = []

    for m in _UTF16LE_RUN_RE.finditer(view):
        try:
            s = m.group(0).decode("utf-16-le", errors="ignore").strip()
        except Exception:
            continue
        if len(s) >= 5 and s not in seen:
            seen.add(s)
            strings.append(s)
            if len(strings) >= 4000:
                return strings

    for m in _ASCII_RUN_RE.finditer(view):
        s = m.group(0).decode("ascii", errors="ignore").strip()
        if len(s) >= 5 and s not in seen:
            seen.add(s)
            strings.append(s)
            if len(strings) >= 6000:
                break

    return strings


def inspect_dwg_binary(raw_bytes: bytes, *, policy: ScrubPolicy | None = None) -> dict[str, Any]:
    """Forensically inspect an AutoCAD binary `.DWG` buffer for version, paths, DWGPROPS & PII leaks."""
    pol = policy or ScrubPolicy()
    rules = pol.compile_text_rules()

    ver_code = raw_bytes[:6].decode("ascii", errors="ignore") if len(raw_bytes) >= 6 else ""
    valid_dwg = ver_code in DWG_VERSION_MAP
    release_label = DWG_VERSION_MAP.get(ver_code, "Unknown / Non-DWG Header")

    strings = _extract_binary_strings(raw_bytes)
    findings: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    exposed_paths: list[str] = []
    exposed_meta: dict[str, str] = {}

    def _add(rule: str, severity: str, msg: str, preview: str) -> None:
        key = (rule, preview)
        if key in seen_keys or len(findings) >= 100:
            return
        seen_keys.add(key)
        findings.append({"rule": rule, "severity": severity, "message": msg, "preview": preview})

    if not valid_dwg:
        _add("dwg_invalid_header", "error", "Binary header does not match AutoCAD AC10xx DWG signature.", ver_code or "EMPTY")

    for s in strings:
        for pm in _WORKSTATION_PATH_RE.finditer(s):
            p_raw = pm.group(0).strip()
            p_mask = _mask_preview(p_raw)
            if p_mask not in exposed_paths and len(exposed_paths) < 25:
                exposed_paths.append(p_mask)
            _add("dwg_workstation_or_xref_path", "error", "Embedded local workstation, UNC, or XREF path in binary DWG.", p_mask)

        for km in _DWG_META_KV_RE.finditer(s):
            k_lbl = km.group(1)
            k_val = km.group(2).strip()
            if k_val:
                exposed_meta[k_lbl] = _mask_preview(k_val)
                _add("dwg_summaryinfo_metadata", "error", f"Exposed DWG SummaryInfo/DWGPROPS field '{k_lbl}'.", f"{k_lbl}={_mask_preview(k_val)}")

        for rname, pat, repl in rules:
            if rname in {"iso_date", "us_slash_date"}:
                continue
            m = pat.search(s)
            if m and m.group(0) != repl:
                _add(
                    f"dwg_binary_{rname}",
                    "error" if rname in {"email", "gps_wgs84", "phone_intl", "survey_grid_coord"} else "warning",
                    f"Exposed {rname} string inside binary DWG stream.",
                    _mask_preview(m.group(0)),
                )

    return {
        "brand": "SitePulse by INLUX",
        "asset_type": "dwg",
        "valid_dwg": valid_dwg,
        "dwg_version_code": ver_code,
        "autocad_release": release_label,
        "size_bytes": len(raw_bytes),
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "strings_scanned": len(strings),
        "exposed_paths_count": len(exposed_paths),
        "exposed_metadata_fields": exposed_meta,
        "finding_count": len(findings),
        "clean": valid_dwg and len(findings) == 0,
        "findings": findings,
        "remediation": [
            "1. In AutoCAD / Civil 3D, run DWGPROPS (clear Author/Title/HyperlinkBase) and ETRANSMIT or Save As ASCII .DXF.",
            "2. Scrub the exported .DXF with 0-upload SitePulse DXF Scrubber (`sitepulse-scrub scrub-dxf` or https://starter.sitepulsefoundry.com/#dxf-scrubber) to strip $PROJECTNAME, $LASTSAVEDBY, XREF paths & title-block ATTRIBs with 100% vector geometry intact.",
            "3. For PDF submittal sheets, plot to PDF and run `sitepulse-scrub redact-cad` or https://starter.sitepulsefoundry.com/#cad-redactor for 0-text-layer rebuild.",
        ],
    }


def inspect_rvt_binary(raw_bytes: bytes, *, policy: ScrubPolicy | None = None) -> dict[str, Any]:
    """Forensically inspect an Autodesk Revit `.RVT`/`.RFA` OLE2 binary for BasicFileInfo, Central Path & PII."""
    pol = policy or ScrubPolicy()
    rules = pol.compile_text_rules()

    is_ole2 = raw_bytes.startswith(OLE2_MAGIC)
    strings = _extract_binary_strings(raw_bytes)
    joined_lower = "\n".join(strings[:1500]).lower()
    has_revit_markers = any(
        tok in joined_lower for tok in ("basicfileinfo", "autodesk revit", "revitpreview", "transmissiondata", "central model path", "worksharing")
    )

    findings: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    basic_info: dict[str, str] = {}
    exposed_paths: list[str] = []

    def _add(rule: str, severity: str, msg: str, preview: str) -> None:
        key = (rule, preview)
        if key in seen_keys or len(findings) >= 100:
            return
        seen_keys.add(key)
        findings.append({"rule": rule, "severity": severity, "message": msg, "preview": preview})

    if not is_ole2:
        _add("rvt_invalid_ole2_header", "error", "File does not begin with OLE2 CFBF signature (D0 CF 11 E0 A1 B1 1A E1).", raw_bytes[:8].hex())

    for s in strings:
        for km in _RVT_BASIC_KV_RE.finditer(s):
            k_lbl = km.group(1).strip()
            k_val = km.group(2).strip()
            kl = k_lbl.lower()
            if not k_val:
                continue
            if kl in {"format", "build", "worksharing"}:
                basic_info[k_lbl] = k_val[:80]
            else:
                basic_info[k_lbl] = _mask_preview(k_val)
                if kl == "username":
                    _add("rvt_basicfileinfo_username", "error", "Revit BasicFileInfo exposes engineer Username.", _mask_preview(k_val))
                elif "central" in kl or "save path" in kl:
                    _add("rvt_central_model_path", "error", f"Revit BasicFileInfo exposes '{k_lbl}' network/cloud path.", _mask_preview(k_val))

        for pm in _WORKSTATION_PATH_RE.finditer(s):
            p_raw = pm.group(0).strip()
            p_mask = _mask_preview(p_raw)
            if p_mask not in exposed_paths and len(exposed_paths) < 30:
                exposed_paths.append(p_mask)
            _add("rvt_linked_or_local_path", "error", "Exposed local/UNC/BIM360/ACC path in Revit binary stream.", p_mask)

        for rname, pat, repl in rules:
            if rname in {"iso_date", "us_slash_date"}:
                continue
            m = pat.search(s)
            if m and m.group(0) != repl:
                _add(
                    f"rvt_binary_{rname}",
                    "error" if rname in {"email", "gps_wgs84", "phone_intl", "survey_grid_coord"} else "warning",
                    f"Exposed {rname} inside Revit binary metadata stream.",
                    _mask_preview(m.group(0)),
                )

    return {
        "brand": "SitePulse by INLUX",
        "asset_type": "rvt",
        "valid_ole2_rvt": is_ole2,
        "revit_markers_detected": has_revit_markers,
        "basic_file_info": basic_info,
        "size_bytes": len(raw_bytes),
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "strings_scanned": len(strings),
        "exposed_paths_count": len(exposed_paths),
        "finding_count": len(findings),
        "clean": is_ole2 and len(findings) == 0,
        "findings": findings,
        "remediation": [
            "1. Export your Revit model to ISO-10303-21 IFC4 (`File -> Export -> IFC`) for vendor or AI/VLM delivery.",
            "2. Run 0-upload SitePulse IFC/BIM Scrubber (`sitepulse-scrub scrub-ifc` or https://starter.sitepulsefoundry.com/#ifc-scrubber) to strip FILE_NAME paths, IFCPERSON, IFCORGANIZATION, addresses & IFCSITE DMS GPS while keeping 3D geometry 100% intact.",
            "3. If native `.rvt` handoff is contractually required, detach from Central, Purge Unused, clear Manage -> Project Information, and use Revit eTransmit before re-auditing.",
        ],
    }


def inspect_cad_binary_bytes(raw_bytes: bytes, *, filename: str = "", policy: ScrubPolicy | None = None) -> dict[str, Any]:
    """Auto-dispatch binary forensic inspection for `.dwg` or `.rvt`/`.rfa` payloads."""
    low = filename.lower()
    if low.endswith(".dwg") or raw_bytes[:6].decode("ascii", errors="ignore") in DWG_VERSION_MAP:
        return inspect_dwg_binary(raw_bytes, policy=policy)
    if low.endswith((".rvt", ".rfa", ".rte")) or raw_bytes.startswith(OLE2_MAGIC):
        return inspect_rvt_binary(raw_bytes, policy=policy)
    return inspect_dwg_binary(raw_bytes, policy=policy)


def audit_cad_binary_file(path: str | Path, *, policy: ScrubPolicy | None = None) -> dict[str, Any]:
    """Read a local `.dwg`, `.rvt`, or `.rfa` binary and run deterministic forensic metadata audit."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"CAD/BIM binary file not found: {p}")
    res = inspect_cad_binary_bytes(p.read_bytes(), filename=p.name, policy=policy)
    res["path"] = str(p)
    res["filename"] = p.name
    return res
