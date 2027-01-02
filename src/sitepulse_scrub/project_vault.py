"""Persistent Project Vault (`sitepulse-project-vault/2.0`) — Cross-Session & Cross-File Continuity.

Solves the real multi-month AEC project workflow:
  - Keeps ONE deterministic token dictionary across all weeks and all 17 formats so
    `Apex Civil Contracting LLC` is ALWAYS `[ORG_01]` in Week 1 RFIs, Week 6 DXFs,
    and Week 18 CityGML/GeoPackage submittals (AI chat context never drifts).
  - Locks ONE shared project coordinate anchor `(origin_x, origin_y)` per project so
    adjacent GIS, LandXML, GeoPackage, OpenDRIVE, and CityGML deliverables align on
    the exact same local `(0,0)` coordinate frame while still restoring bit-exactly.
  - Maintains a strictly local-only (`local_only_do_not_upload: true`) audit ledger.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .bcf_scrubber import is_bcf_zip_bytes, scrub_bcf_zip_bytes
from .citygml_scrubber import is_citygml_text, scrub_citygml_text
from .e57_scrubber import is_e57_bytes, scrub_e57_bytes
from .geotiff_scrubber import is_tiff_bytes, scrub_geotiff_bytes
from .gpkg_scrubber import is_gpkg_bytes, scrub_gpkg_bytes
from .landxml_scrubber import is_landxml_text
from .lidar_scrubber import is_las_bytes, scrub_las_bytes
from .restore_vault import (
    RESTORE_MAP_SCHEMA,
    ReversibleTokenTable,
    restore_file,
    restore_text,
    scrub_dxf_reversible,
    scrub_gis_reversible,
    scrub_ifc_reversible,
    scrub_landxml_reversible,
    scrub_text_reversible,
)
from .rules import ScrubPolicy
from .shapefile_scrubber import is_shapefile_zip_bytes, scrub_shapefile_zip_bytes
from .xodr_scrubber import is_xodr_text, scrub_xodr_text

PROJECT_VAULT_SCHEMA = "sitepulse-project-vault/2.0"
_TOK_PARSE_RE = re.compile(r"^\[([A-Z][A-Z0-9_]*)_(\d{2,4})\]$")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _slug_id(name: str) -> str:
    raw = re.sub(r"[^A-Za-z0-9]+", "-", (name or "project").strip().upper()).strip("-")
    h = hashlib.sha256((name or "project").encode("utf-8")).hexdigest()[:6].upper()
    return f"SPV-{(raw[:18] or 'PROJ')}-{h}"


def init_project_vault(
    vault_path: str | Path,
    *,
    project_name: str,
    custom_entities: list[str] | None = None,
    custom_sites: list[str] | None = None,
    custom_projects: list[str] | None = None,
    origin_x: float | None = None,
    origin_y: float | None = None,
    crs_label: str = "",
    preset: str = "iso-19650",
) -> dict[str, Any]:
    """Create and persist a new local-only Project Vault JSON."""
    vp = Path(vault_path)
    now = _utc_now()
    vault: dict[str, Any] = {
        "schema": PROJECT_VAULT_SCHEMA,
        "brand": "SitePulse by INLUX",
        "engine_version": __version__,
        "local_only_do_not_upload": True,
        "vault_id": _slug_id(project_name),
        "project_name": project_name.strip() or "Unnamed AEC Project",
        "preset": preset,
        "created_at_utc": now,
        "updated_at_utc": now,
        "dictionary": {
            "custom_entities": sorted({x.strip() for x in (custom_entities or []) if x and x.strip()}),
            "custom_sites": sorted({x.strip() for x in (custom_sites or []) if x and x.strip()}),
            "custom_projects": sorted({x.strip() for x in (custom_projects or []) if x and x.strip()}),
        },
        "shared_origin": (
            {
                "locked": True,
                "origin_x": float(origin_x),
                "origin_y": float(origin_y),
                "crs": crs_label,
            }
            if (origin_x is not None and origin_y is not None)
            else {"locked": False, "origin_x": None, "origin_y": None, "crs": crs_label}
        ),
        "tokens": {},
        "counters": {},
        "files": {},
        "history": [],
    }
    save_project_vault(vault, vp)
    return vault


def load_project_vault(vault_path: str | Path) -> dict[str, Any]:
    vp = Path(vault_path)
    if not vp.is_file():
        raise FileNotFoundError(f"Project vault not found: {vp}")
    data = json.loads(vp.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "tokens" not in data:
        raise ValueError(f"Invalid SitePulse project vault file: {vp}")
    data.setdefault("dictionary", {"custom_entities": [], "custom_sites": [], "custom_projects": []})
    data.setdefault("shared_origin", {"locked": False, "origin_x": None, "origin_y": None, "crs": ""})
    data.setdefault("counters", {})
    data.setdefault("files", {})
    data.setdefault("history", [])
    return data


def save_project_vault(vault: dict[str, Any], vault_path: str | Path) -> None:
    vp = Path(vault_path)
    vp.parent.mkdir(parents=True, exist_ok=True)
    vault["updated_at_utc"] = _utc_now()
    vault["local_only_do_not_upload"] = True
    vp.write_bytes((json.dumps(vault, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


def add_vault_terms(
    vault_path: str | Path,
    *,
    entities: list[str] | None = None,
    sites: list[str] | None = None,
    projects: list[str] | None = None,
) -> dict[str, Any]:
    vault = load_project_vault(vault_path)
    dct = vault["dictionary"]
    if entities:
        dct["custom_entities"] = sorted(set(dct.get("custom_entities", [])) | {x.strip() for x in entities if x.strip()})
    if sites:
        dct["custom_sites"] = sorted(set(dct.get("custom_sites", [])) | {x.strip() for x in sites if x.strip()})
    if projects:
        dct["custom_projects"] = sorted(set(dct.get("custom_projects", [])) | {x.strip() for x in projects if x.strip()})
    save_project_vault(vault, vault_path)
    return vault


def apply_vault_to_policy(vault: dict[str, Any], policy: ScrubPolicy | None = None) -> ScrubPolicy:
    """Return a merged ScrubPolicy seeded with the project vault's custom dictionary."""
    base = policy or ScrubPolicy(preset=str(vault.get("preset") or "iso-19650"))
    dct = vault.get("dictionary") or {}
    return ScrubPolicy(
        name=f"{base.name}+{vault.get('vault_id', 'vault')}",
        preset=base.preset,
        site_token=base.site_token,
        org_token=base.org_token,
        project_token=base.project_token,
        scrub_dates=base.scrub_dates,
        scrub_coordinates=base.scrub_coordinates,
        scrub_contacts=base.scrub_contacts,
        scrub_orgs=base.scrub_orgs,
        scrub_addresses=base.scrub_addresses,
        custom_entities=sorted(set(base.custom_entities) | set(dct.get("custom_entities") or [])),
        custom_sites=sorted(set(base.custom_sites) | set(dct.get("custom_sites") or [])),
        custom_projects=sorted(set(base.custom_projects) | set(dct.get("custom_projects") or [])),
        custom_regexes=list(base.custom_regexes),
        cad_keywords=list(base.cad_keywords),
        cad_redact_seals=base.cad_redact_seals,
        cad_redact_plot_stamps=base.cad_redact_plot_stamps,
        cad_target_width=base.cad_target_width,
        cad_banner_text=base.cad_banner_text,
        cad_custom_zones=dict(getattr(base, "cad_custom_zones", {}) or {}),
    )


def seed_token_table_from_vault(vault: dict[str, Any]) -> ReversibleTokenTable:
    """Initialize a ReversibleTokenTable preloaded with all existing project tokens."""
    tbl = ReversibleTokenTable(initial_tokens=dict(vault.get("tokens") or {}))
    for pfx, cnt in (vault.get("counters") or {}).items():
        tbl._counters[pfx] = max(tbl._counters.get(pfx, 0), int(cnt))
    return tbl


def _merge_tokens_into_vault(vault: dict[str, Any], tok_map: dict[str, str], tbl: ReversibleTokenTable | None = None) -> None:
    v_tokens: dict[str, str] = vault.setdefault("tokens", {})
    v_counters: dict[str, int] = vault.setdefault("counters", {})
    for tok, orig in (tok_map or {}).items():
        if tok not in v_tokens:
            v_tokens[tok] = orig
        m = _TOK_PARSE_RE.match(tok)
        if m:
            v_counters[m.group(1)] = max(v_counters.get(m.group(1), 0), int(m.group(2)))
    if tbl is not None:
        for tok, orig in tbl.token_to_orig.items():
            v_tokens[tok] = orig
        for pfx, cnt in tbl._counters.items():
            v_counters[pfx] = max(v_counters.get(pfx, 0), cnt)


def _record_shared_origin(vault: dict[str, Any], rmap: dict[str, Any]) -> None:
    so = vault.setdefault("shared_origin", {"locked": False, "origin_x": None, "origin_y": None, "crs": ""})
    if so.get("locked") and so.get("origin_x") is not None:
        return
    cs = rmap.get("coordinate_shift") or {}
    ox = cs.get("origin_x")
    oy = cs.get("origin_y")
    if ox is not None and oy is not None and (abs(float(ox)) > 1e-6 or abs(float(oy)) > 1e-6):
        so["locked"] = True
        so["origin_x"] = float(ox)
        so["origin_y"] = float(oy)
        if not so.get("crs"):
            crs_r = rmap.get("crs_restore") or {}
            so["crs"] = str(crs_r.get("srs_name") or crs_r.get("geo_reference") or crs_r.get("geojson_crs") or "")


def _realign_scrubbed_text_tokens(
    scrubbed_text: str,
    local_tokens: dict[str, str],
    vault: dict[str, Any],
) -> tuple[str, dict[str, str]]:
    """Remap per-file tokens to the vault's permanent cross-session token IDs."""
    if not local_tokens:
        return scrubbed_text, {}
    tbl = seed_token_table_from_vault(vault)
    rename_map: dict[str, str] = {}
    canonical_tokens: dict[str, str] = {}
    for tok, orig in local_tokens.items():
        m = _TOK_PARSE_RE.match(tok)
        pfx = m.group(1) if m else "REDACTED"
        canon = tbl.allocate(pfx, orig)
        canonical_tokens[canon] = orig
        if canon != tok:
            rename_map[tok] = canon

    out = scrubbed_text
    if rename_map:
        temp_map: dict[str, str] = {}
        for idx, (old_t, new_t) in enumerate(sorted(rename_map.items(), key=lambda kv: -len(kv[0]))):
            sentinel = f"\x00SPV_TOK_{idx}\x00"
            out = out.replace(old_t, sentinel)
            temp_map[sentinel] = new_t
        for sentinel, new_t in temp_map.items():
            out = out.replace(sentinel, new_t)

    _merge_tokens_into_vault(vault, canonical_tokens, tbl)
    return out, canonical_tokens


def scrub_file_with_vault(
    vault_path: str | Path,
    src_path: str | Path,
    dst_path: str | Path,
    *,
    policy: ScrubPolicy | None = None,
) -> dict[str, Any]:
    """Scrub ANY of the 17 formats under a Persistent Project Vault with consistent token continuity."""
    vault = load_project_vault(vault_path)
    pol = apply_vault_to_policy(vault, policy)
    src = Path(src_path)
    dst = Path(dst_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    raw_bytes = src.read_bytes()
    ext = src.suffix.lower()

    tbl = seed_token_table_from_vault(vault)
    rmap: dict[str, Any] = {}
    scrubbed_bytes: bytes
    fmt = ext.lstrip(".") or "text"
    redactions = 0

    if ext in {".txt", ".md", ".csv", ".tsv", ".log", ".rfi", ".yaml", ".yml"}:
        txt = raw_bytes.decode("utf-8", errors="replace")
        res = scrub_text_reversible(txt, policy=pol, filename=src.name, table=tbl)
        scrubbed_bytes = res["scrubbed_text"].encode("utf-8")
        rmap = res["restore_map"]
        redactions = int(res.get("total_redactions", 0))
        fmt = "text"
    elif ext == ".ifc":
        txt = raw_bytes.decode("utf-8", errors="replace")
        res = scrub_ifc_reversible(txt, policy=pol, filename=src.name, table=tbl)
        scrubbed_bytes = res["scrubbed_ifc"].encode("utf-8")
        rmap = res["restore_map"]
        redactions = int(res.get("total_redactions", 0))
        fmt = "ifc"
    elif ext == ".dxf":
        txt = raw_bytes.decode("utf-8", errors="replace")
        res = scrub_dxf_reversible(txt, policy=pol, filename=src.name, table=tbl)
        scrubbed_bytes = res["scrubbed_dxf"].encode("utf-8")
        rmap = res["restore_map"]
        redactions = int(res.get("total_redactions", 0))
        fmt = "dxf"
    elif ext in {".geojson", ".json", ".kml", ".kmz"}:
        res = scrub_gis_reversible(raw_bytes, filename=src.name, policy=pol, table=tbl)
        if res.get("format") == "kmz":
            scrubbed_bytes = res["scrubbed_kmz_bytes"]
        else:
            scrubbed_bytes = res["scrubbed_gis"].encode("utf-8")
        rmap = res["restore_map"]
        redactions = int(res.get("total_redactions", 0))
        fmt = str(res.get("format") or ext.lstrip("."))
    elif ext == ".xml":
        txt = raw_bytes.decode("utf-8", errors="replace")
        if is_xodr_text(txt):
            res = scrub_xodr_text(txt, filename=src.name, custom_entities=list(pol.custom_entities), reversible=True)
            stxt, ctoks = _realign_scrubbed_text_tokens(res["scrubbed_xodr"], (res.get("restore_map") or {}).get("tokens") or {}, vault)
            scrubbed_bytes = stxt.encode("utf-8")
            rmap = dict(res.get("restore_map") or {})
            rmap["tokens"] = ctoks
            redactions = int(res.get("total_redactions", 0))
            fmt = "xodr"
        elif is_citygml_text(txt):
            res = scrub_citygml_text(txt, filename=src.name, custom_entities=list(pol.custom_entities), reversible=True)
            stxt, ctoks = _realign_scrubbed_text_tokens(res["scrubbed_citygml"], (res.get("restore_map") or {}).get("tokens") or {}, vault)
            scrubbed_bytes = stxt.encode("utf-8")
            rmap = dict(res.get("restore_map") or {})
            rmap["tokens"] = ctoks
            redactions = int(res.get("total_redactions", 0))
            fmt = "citygml"
        elif is_landxml_text(txt):
            res = scrub_landxml_reversible(txt, policy=pol, filename=src.name, table=tbl)
            scrubbed_bytes = res["scrubbed_landxml"].encode("utf-8")
            rmap = res["restore_map"]
            redactions = int(res.get("total_redactions", 0))
            fmt = "landxml"
        else:
            res = scrub_text_reversible(txt, policy=pol, filename=src.name, table=tbl)
            scrubbed_bytes = res["scrubbed_text"].encode("utf-8")
            rmap = res["restore_map"]
            redactions = int(res.get("total_redactions", 0))
            fmt = "xml"
    elif ext == ".xodr":
        txt = raw_bytes.decode("utf-8", errors="replace")
        res = scrub_xodr_text(txt, filename=src.name, custom_entities=list(pol.custom_entities), reversible=True)
        stxt, ctoks = _realign_scrubbed_text_tokens(res["scrubbed_xodr"], (res.get("restore_map") or {}).get("tokens") or {}, vault)
        scrubbed_bytes = stxt.encode("utf-8")
        rmap = dict(res.get("restore_map") or {})
        rmap["tokens"] = ctoks
        redactions = int(res.get("total_redactions", 0))
        fmt = "xodr"
    elif ext in {".gml", ".citygml"}:
        txt = raw_bytes.decode("utf-8", errors="replace")
        res = scrub_citygml_text(txt, filename=src.name, custom_entities=list(pol.custom_entities), reversible=True)
        stxt, ctoks = _realign_scrubbed_text_tokens(res["scrubbed_citygml"], (res.get("restore_map") or {}).get("tokens") or {}, vault)
        scrubbed_bytes = stxt.encode("utf-8")
        rmap = dict(res.get("restore_map") or {})
        rmap["tokens"] = ctoks
        redactions = int(res.get("total_redactions", 0))
        fmt = "citygml"
    elif ext == ".gpkg" and is_gpkg_bytes(raw_bytes):
        res = scrub_gpkg_bytes(raw_bytes, filename=src.name, custom_entities=list(pol.custom_entities), reversible=True)
        scrubbed_bytes = res["scrubbed_bytes"]
        rmap = dict(res.get("restore_map") or {})
        redactions = int(res.get("total_redactions", 0))
        fmt = "gpkg"
    elif ext == ".e57" and is_e57_bytes(raw_bytes):
        res = scrub_e57_bytes(raw_bytes, filename=src.name, reversible=True)
        scrubbed_bytes = res["scrubbed_bytes"]
        rmap = dict(res.get("restore_map") or {})
        redactions = int(res.get("total_redactions", 0))
        fmt = "e57"
    elif ext in {".las", ".laz"} and is_las_bytes(raw_bytes):
        res = scrub_las_bytes(raw_bytes, filename=src.name, reversible=True)
        scrubbed_bytes = res["scrubbed_bytes"]
        rmap = dict(res.get("restore_map") or {})
        redactions = int(res.get("total_redactions", 0))
        fmt = ext.lstrip(".")
    elif ext in {".tif", ".tiff"} and is_tiff_bytes(raw_bytes):
        res = scrub_geotiff_bytes(raw_bytes, filename=src.name, reversible=True)
        scrubbed_bytes = res["scrubbed_bytes"]
        rmap = dict(res.get("restore_map") or {})
        redactions = int(res.get("total_redactions", 0))
        fmt = "geotiff"
    elif ext in {".bcf", ".bcfzip"} and is_bcf_zip_bytes(raw_bytes):
        res = scrub_bcf_zip_bytes(raw_bytes, policy=pol, filename=src.name, reversible=True)
        scrubbed_bytes = res["scrubbed_bytes"]
        rmap = dict(res.get("restore_map") or {})
        redactions = int(res.get("total_redactions", 0))
        fmt = "bcf"
    elif ext in {".docx", ".xlsx", ".pptx"}:
        from .office_scrubber import scrub_docx_bytes, scrub_pptx_bytes, scrub_xlsx_bytes
        if ext == ".docx":
            res = scrub_docx_bytes(raw_bytes, filename=src.name, policy=pol, reversible=True, token_table=tbl)
            fmt = "docx"
        elif ext == ".pptx":
            res = scrub_pptx_bytes(raw_bytes, filename=src.name, policy=pol, reversible=True, token_table=tbl)
            fmt = "pptx"
        else:
            res = scrub_xlsx_bytes(raw_bytes, filename=src.name, policy=pol, reversible=True, token_table=tbl)
            fmt = "xlsx"
        scrubbed_bytes = res["scrubbed_bytes"]
        rmap = dict(res.get("restore_map") or {})
        redactions = int(res.get("total_redactions", 0))
    elif ext == ".zip" and is_shapefile_zip_bytes(raw_bytes):
        res = scrub_shapefile_zip_bytes(raw_bytes, policy=pol, filename=src.name, reversible=True)
        scrubbed_bytes = res["scrubbed_bytes"]
        rmap = dict(res.get("restore_map") or {})
        redactions = int(res.get("total_redactions", 0))
        fmt = "shapefile"
    else:
        txt = raw_bytes.decode("utf-8", errors="replace")
        res = scrub_text_reversible(txt, policy=pol, filename=src.name, table=tbl)
        scrubbed_bytes = res["scrubbed_text"].encode("utf-8")
        rmap = res["restore_map"]
        redactions = int(res.get("total_redactions", 0))

    dst.write_bytes(scrubbed_bytes)
    _merge_tokens_into_vault(vault, (rmap.get("tokens") or {}), tbl)
    _record_shared_origin(vault, rmap)

    in_sha = hashlib.sha256(raw_bytes).hexdigest()
    out_sha = hashlib.sha256(scrubbed_bytes).hexdigest()
    rmap["scrubbed_sha256"] = out_sha
    rmap["input_sha256"] = in_sha
    vault["files"][dst.name] = rmap
    vault["files"][src.name] = rmap
    vault["history"].append(
        {
            "ts_utc": _utc_now(),
            "action": "scrub",
            "src": src.name,
            "dst": dst.name,
            "format": fmt,
            "redactions": redactions,
            "input_sha256": in_sha,
            "scrubbed_sha256": out_sha,
        }
    )
    save_project_vault(vault, vault_path)

    return {
        "ok": True,
        "vault_id": vault["vault_id"],
        "project_name": vault["project_name"],
        "format": fmt,
        "src": str(src),
        "dst": str(dst),
        "redactions": redactions,
        "vault_token_count": len(vault["tokens"]),
        "shared_origin": vault["shared_origin"],
        "input_sha256": in_sha,
        "output_sha256": out_sha,
    }


def vault_to_restore_map(vault: dict[str, Any]) -> dict[str, Any]:
    """Export a standard `sitepulse-local-restore-vault/1.0` bundle compatible with `restore_file`."""
    return {
        "schema": RESTORE_MAP_SCHEMA,
        "brand": "SitePulse by INLUX",
        "local_only_do_not_upload": True,
        "vault_id": vault.get("vault_id", ""),
        "project_name": vault.get("project_name", ""),
        "tokens": dict(vault.get("tokens") or {}),
        "coordinate_shift": vault.get("shared_origin") or {},
        "files": dict(vault.get("files") or {}),
    }


def restore_file_with_vault(
    vault_path: str | Path,
    src_path: str | Path,
    dst_path: str | Path,
) -> dict[str, Any]:
    """Restore an AI-modified or scrubbed asset using a Persistent Project Vault."""
    vault = load_project_vault(vault_path)
    rmap = vault_to_restore_map(vault)
    res = restore_file(src_path, rmap, dst_path)
    vault["history"].append(
        {
            "ts_utc": _utc_now(),
            "action": "restore",
            "src": Path(src_path).name,
            "dst": Path(dst_path).name,
            "tokens_restored": int(res.get("tokens_restored", 0)),
            "coordinates_restored": int(res.get("coordinates_restored", 0)),
        }
    )
    save_project_vault(vault, vault_path)
    res["vault_id"] = vault["vault_id"]
    return res


def restore_text_with_vault(vault_path: str | Path, text: str) -> dict[str, Any]:
    vault = load_project_vault(vault_path)
    res = restore_text(text, vault_to_restore_map(vault))
    res["vault_id"] = vault["vault_id"]
    return res
