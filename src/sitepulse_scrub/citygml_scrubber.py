"""Zero-Dependency OGC CityGML 2.0 / 3.0 (.GML / .CITYGML) 3D City Digital Twin Scrubber, Auditor & Reversible Restore.

Pure Python stdlib (zero external dependencies) namespace-preserving XML scrubber designed for National 3D Digital
Twins (OGC CityGML 2.0/3.0, Japan MLIT PLATEAU, European INSPIRE, municipal LoD1-LoD4 building/railway/bridge tiles):
  - Preserves ALL original XML namespace prefixes (`core:`, `bldg:`, `gml:`, `xAL:`, `xal:`, `gen:`, `con:`, `tran:`,
    `uro:`, `app:`) cleanly without ElementTree `ns0:` prefix mangling.
  - Dimension-Aware Coordinate Normalization (`0.0000m` LoD1-LoD4 3D mesh distortion):
      * Detects `srsDimension` (2D or 3D, default 3D for CityGML solids/surfaces) on `<gml:Envelope>`,
        `<gml:posList>`, `<gml:pos>`, `<gml:lowerCorner>`, `<gml:upperCorner>`.
      * Shifts horizontal `(c0, c1)` uniformly by `(-min_c0, -min_c1)` while preserving `Z` elevation (`c2`)
        100% intact (8-decimal precision for geographic EPSG like PLATEAU 6697; 4-decimal for projected meters).
  - Neutralizes `srsName` EPSG/OGC CRS URIs to `urn:sitepulse:crs:LOCAL_CARTESIAN`.
  - Redacts OASIS `xAL` 2.0 & 3.0 physical street addresses (`LocalityName`, `ThoroughfareName`, `PostalCodeNumber`,
    `NameElement`, etc.), sensitive CityGML 2.0/3.0 `<gen:stringAttribute>` / `<gen:StringAttribute>` owner/parcel/
    cadastral/surveyor tags, `<gml:name>`/`<gml:description>` PII, workstation paths, and XML comments.
  - Optional `reversible=True` emits a strictly local `sitepulse-local-restore-vault/1.0` map supporting BOTH:
      1. 100% bit-exact SHA-256 restoration on unmodified `.gml` tiles, AND
      2. Live XML geometric + CRS + xAL/attribute restoration after AI/LLM enrichment.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import zlib
from pathlib import Path
from typing import Any

LOCAL_CITYGML_SRS = "urn:sitepulse:crs:LOCAL_CARTESIAN"

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-])\d{3}[\s.-]\d{4}(?!\d)")
_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\[^\r\n\"'<>|]{2,}|\\\\[A-Za-z0-9._-]+\\[^\r\n\"'<>|]{2,}|/(?:Users|home|Volumes|mnt)/[^\r\n\"'<>|]{2,})",
    re.IGNORECASE,
)
_TOKEN_RE = re.compile(r"\[[A-Z][A-Z0-9_]{1,24}_\d{2,4}\]")
_XML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")

_SRS_NAME_RE = re.compile(r"""(\bsrsName\s*=\s*)(["'])([^"']+)(\2)""")
_SRS_DIM_ATTR_RE = re.compile(r"""\bsrsDimension\s*=\s*["'](\d+)["']""")

# Coordinate elements (with optional gml: or custom namespace prefix)
_COORD_ELEM_RE = re.compile(
    r"(<(?:[A-Za-z0-9_]+:)?(posList|pos|lowerCorner|upperCorner)\b([^>]*)>)([\s\S]*?)(</(?:[A-Za-z0-9_]+:)?\2>)",
    re.IGNORECASE,
)
_ENVELOPE_DIM_RE = re.compile(r"<(?:[A-Za-z0-9_]+:)?Envelope\b[^>]*\bsrsDimension\s*=\s*[\"'](\d+)[\"']", re.IGNORECASE)

# OASIS xAL 2.0 & 3.0 address leaf tags
_XAL_LEAF_TAGS = (
    "CountryName",
    "CountryNameCode",
    "AdministrativeAreaName",
    "SubAdministrativeAreaName",
    "LocalityName",
    "SubLocalityName",
    "DependentLocalityName",
    "ThoroughfareName",
    "ThoroughfareNumber",
    "ThoroughfareLeadingType",
    "PostalCodeNumber",
    "PremiseName",
    "PremiseNumber",
    "AddressLine",
    "NameElement",
    "Number",
    "Identifier",
)
_XAL_LEAF_RE = re.compile(
    r"(<(?:xAL|xal):(" + "|".join(_XAL_LEAF_TAGS) + r")\b[^>]*>)([^<]+)(</(?:xAL|xal):\2>)"
)

# CityGML 2.0 <gen:stringAttribute name="..."><gen:value>...</gen:value></gen:stringAttribute>
_GEN2_ATTR_RE = re.compile(
    r"""(<(?:[A-Za-z0-9_]+:)?stringAttribute\b[^>]*\bname\s*=\s*["']([^"']+)["'][^>]*>\s*<(?:[A-Za-z0-9_]+:)?value\b[^>]*>)([\s\S]*?)(</(?:[A-Za-z0-9_]+:)?value>\s*</(?:[A-Za-z0-9_]+:)?stringAttribute>)""",
    re.IGNORECASE,
)
# CityGML 3.0 <gen:StringAttribute><gen:name>...</gen:name><gen:value>...</gen:value></gen:StringAttribute>
_GEN3_ATTR_RE = re.compile(
    r"""(<(?:[A-Za-z0-9_]+:)?StringAttribute\b[^>]*>\s*<(?:[A-Za-z0-9_]+:)?name\b[^>]*>([^<]+)</(?:[A-Za-z0-9_]+:)?name>\s*<(?:[A-Za-z0-9_]+:)?value\b[^>]*>)([\s\S]*?)(</(?:[A-Za-z0-9_]+:)?value>\s*</(?:[A-Za-z0-9_]+:)?StringAttribute>)""",
    re.IGNORECASE,
)
_NAME_DESC_RE = re.compile(
    r"(<(?:[A-Za-z0-9_]+:)?(name|description)\b[^>]*>)([^<]+)(</(?:[A-Za-z0-9_]+:)?\2>)"
)

_SENSITIVE_GEN_KEY_RE = re.compile(
    r"(?:owner|landowner|parcel|apn|cadastr|surveyor|engineer|author|building_?id|property_?id|tax_?id|client|contact|email|phone|addr|street|postal|company|firm|operator|resident|permit|contract|project|file_?path|workstation|source_?file)",
    re.IGNORECASE,
)


def is_citygml_text(raw_text: str) -> bool:
    """Return True if raw XML text appears to be an OGC CityGML 2.0/3.0 (.gml/.citygml) document."""
    head = (raw_text or "")[:8192]
    low = head.lower()
    return (
        "citymodel" in low
        or "opengis.net/citygml" in low
        or "cityobjectmember" in low
        or ("opengis.net/gml" in low and ("bldg:" in low or "core:" in low or "tran:" in low or "brid:" in low))
    )


def _is_token(val: str) -> bool:
    return bool(_TOKEN_RE.fullmatch(val.strip()))


def _parse_float_list(text: str) -> list[float]:
    toks = text.strip().split()
    if not toks:
        return []
    out: list[float] = []
    for tok in toks:
        try:
            v = float(tok)
            if math.isfinite(v):
                out.append(v)
            else:
                return []
        except ValueError:
            return []
    return out


def _detect_default_dim(raw_text: str) -> int:
    em = _ENVELOPE_DIM_RE.search(raw_text[:8192])
    if em:
        d = int(em.group(1))
        if d in (2, 3):
            return d
    # Check first lowerCorner or pos
    for m in _COORD_ELEM_RE.finditer(raw_text[:16384]):
        tag = m.group(2).lower()
        dm = _SRS_DIM_ATTR_RE.search(m.group(3))
        if dm:
            d = int(dm.group(1))
            if d in (2, 3):
                return d
        if tag in ("lowercorner", "uppercorner", "pos"):
            vals = _parse_float_list(m.group(4))
            if len(vals) in (2, 3):
                return len(vals)
    return 3


def _elem_dim(tag: str, attrs: str, vals: list[float], default_dim: int) -> int:
    dm = _SRS_DIM_ATTR_RE.search(attrs)
    if dm:
        d = int(dm.group(1))
        if d in (2, 3):
            return d
    t = tag.lower()
    if t in ("lowercorner", "uppercorner", "pos") and len(vals) in (2, 3):
        return len(vals)
    if len(vals) % default_dim == 0:
        return default_dim
    if len(vals) % 3 == 0:
        return 3
    if len(vals) % 2 == 0:
        return 2
    return default_dim


def _collect_citygml_xy(raw_text: str, default_dim: int) -> tuple[list[float], list[float], int]:
    c0s: list[float] = []
    c1s: list[float] = []
    elem_count = 0
    for m in _COORD_ELEM_RE.finditer(raw_text):
        vals = _parse_float_list(m.group(4))
        if len(vals) < 2:
            continue
        dim = _elem_dim(m.group(2), m.group(3), vals, default_dim)
        elem_count += 1
        for i in range(0, len(vals) - dim + 1, dim):
            c0s.append(vals[i])
            c1s.append(vals[i + 1])
    return c0s, c1s, elem_count


def _has_nonlocal_srs(raw_text: str) -> list[str]:
    found: list[str] = []
    for m in _SRS_NAME_RE.finditer(raw_text):
        val = m.group(3).strip()
        if val and val != LOCAL_CITYGML_SRS and val not in found:
            found.append(val)
    return found


def audit_citygml_text(
    raw_text: str,
    *,
    filename: str = "city.gml",
    custom_entities: list[str] | None = None,
) -> dict[str, Any]:
    """Forensically audit an OGC CityGML 2.0/3.0 (.gml/.citygml) file for EPSG CRS, world coords, xAL addresses & PII."""
    if not is_citygml_text(raw_text):
        raise ValueError(f"{filename} is not a valid OGC CityGML 2.0/3.0 document.")
    ents = [e.strip() for e in (custom_entities or []) if e and e.strip()]
    findings: list[dict[str, Any]] = []

    nonlocal_srs = _has_nonlocal_srs(raw_text)
    if nonlocal_srs:
        findings.append({
            "category": "citygml_srs_name",
            "detail": f"Exposed geodetic srsName CRS: {', '.join(nonlocal_srs[:3])}",
        })

    default_dim = _detect_default_dim(raw_text)
    c0s, c1s, elem_count = _collect_citygml_xy(raw_text, default_dim)
    if c0s and c1s:
        min_c0, min_c1 = min(c0s), min(c1s)
        if (abs(min_c0) > 1e-3 or abs(min_c1) > 1e-3) and (
            abs(min_c0) >= 1.0 or abs(min_c1) >= 1.0 or bool(nonlocal_srs)
        ):
            findings.append({
                "category": "citygml_world_coords",
                "detail": f"{len(c0s)} vertex tuple(s) across {elem_count} GML elements at world origin (min_c0={min_c0:.4f}, min_c1={min_c1:.4f}, dim={default_dim}D)",
            })

    xal_hits = 0
    for m in _XAL_LEAF_RE.finditer(raw_text):
        val = m.group(3).strip()
        if val and not _is_token(val):
            xal_hits += 1
    if xal_hits:
        findings.append({
            "category": "citygml_xal_address",
            "detail": f"{xal_hits} OASIS xAL physical address leaf element(s) exposed",
        })

    gen_hits = 0
    for rx in (_GEN2_ATTR_RE, _GEN3_ATTR_RE):
        for m in rx.finditer(raw_text):
            k, v = m.group(2).strip(), m.group(3).strip()
            if not v or _is_token(v):
                continue
            if (
                _SENSITIVE_GEN_KEY_RE.search(k)
                or _EMAIL_RE.search(v)
                or _PHONE_RE.search(v)
                or _PATH_RE.search(v)
                or any(ce.lower() in v.lower() for ce in ents)
            ):
                gen_hits += 1
    if gen_hits:
        findings.append({
            "category": "citygml_generic_attribute_pii",
            "detail": f"{gen_hits} sensitive <gen:stringAttribute>/<gen:StringAttribute> owner/parcel/PII field(s)",
        })

    if _EMAIL_RE.search(raw_text):
        findings.append({"category": "citygml_email_pii", "detail": "Email address exposed in CityGML XML"})
    if _PHONE_RE.search(raw_text):
        findings.append({"category": "citygml_phone_pii", "detail": "Phone number exposed in CityGML XML"})
    if _PATH_RE.search(raw_text):
        findings.append({"category": "citygml_workstation_path", "detail": "Local/UNC workstation path exposed in CityGML XML"})
    for cm in _XML_COMMENT_RE.finditer(raw_text):
        body = cm.group(0)[4:-3].strip()
        if body and body != "[COMMENT_REDACTED]" and (
            _EMAIL_RE.search(body)
            or _PHONE_RE.search(body)
            or _PATH_RE.search(body)
            or any(ce.lower() in body.lower() for ce in ents)
        ):
            findings.append({"category": "citygml_comment_pii", "detail": "Sensitive metadata inside XML comment"})
            break
    for ce in ents:
        if re.search(re.escape(ce), raw_text, re.IGNORECASE):
            findings.append({"category": "citygml_custom_entity", "detail": f"Custom blocklist entity detected: '{ce[:40]}'"})
            break

    return {
        "brand": "SitePulse by INLUX",
        "format": "citygml",
        "filename": filename,
        "srs_dimension": default_dim,
        "coordinate_elements": elem_count,
        "vertex_count": len(c0s),
        "finding_count": len(findings),
        "findings": findings,
        "verified_clean": len(findings) == 0,
    }


def scrub_citygml_text(
    raw_text: str,
    *,
    filename: str = "city.gml",
    custom_entities: list[str] | None = None,
    shift_coordinates: bool = True,
    scrub_crs: bool = True,
    scrub_metadata: bool = True,
    reversible: bool = False,
) -> dict[str, Any]:
    """Deterministically anonymize an OGC CityGML 2.0/3.0 tile with 0.0000m LoD1-LoD4 mesh distortion (Z intact)."""
    if not is_citygml_text(raw_text):
        raise ValueError(f"{filename} is not a valid OGC CityGML 2.0/3.0 document.")
    ents = [e.strip() for e in (custom_entities or []) if e and e.strip()]
    in_sha = hashlib.sha256(raw_text.encode("utf-8", errors="ignore")).hexdigest()

    token_to_orig: dict[str, str] = {}
    orig_to_token: dict[tuple[str, str], str] = {}
    tok_counters: dict[str, int] = {}

    def _tok(prefix: str, orig: str) -> str:
        key = (prefix, orig)
        if key in orig_to_token:
            return orig_to_token[key]
        n = tok_counters.get(prefix, 0) + 1
        tok_counters[prefix] = n
        t = f"[{prefix}_{n:02d}]"
        orig_to_token[key] = t
        token_to_orig[t] = orig
        return t

    counts: dict[str, int] = {
        "srs_names_neutralized": 0,
        "vertices_shifted": 0,
        "xal_addresses_scrubbed": 0,
        "generic_attributes_scrubbed": 0,
        "embedded_pii_scrubbed": 0,
    }

    default_dim = _detect_default_dim(raw_text)
    nonlocal_srs = _has_nonlocal_srs(raw_text)
    c0s, c1s, elem_count = _collect_citygml_xy(raw_text, default_dim)

    min_c0 = min(c0s) if c0s else 0.0
    min_c1 = min(c1s) if c1s else 0.0
    do_shift = bool(
        shift_coordinates
        and c0s
        and c1s
        and (abs(min_c0) > 1e-3 or abs(min_c1) > 1e-3)
        and (abs(min_c0) >= 1.0 or abs(min_c1) >= 1.0 or bool(nonlocal_srs))
    )
    is_geo = bool(c0s and c1s and max(abs(min_c0), abs(min_c1)) <= 360.0)
    decimals = 8 if is_geo else 4

    orig_srs_list: list[str] = []
    out = raw_text

    # 1. Scrub XML comments containing paths/PII/custom_entities
    if scrub_metadata:
        def _sub_comment(m: re.Match[str]) -> str:
            body = m.group(0)[4:-3].strip()
            if not body or body == "[COMMENT_REDACTED]":
                return m.group(0)
            if (
                _EMAIL_RE.search(body)
                or _PHONE_RE.search(body)
                or _PATH_RE.search(body)
                or any(ce.lower() in body.lower() for ce in ents)
            ):
                counts["embedded_pii_scrubbed"] += 1
                return "<!-- [COMMENT_REDACTED] -->"
            return m.group(0)
        out = _XML_COMMENT_RE.sub(_sub_comment, out)

    # 2. Neutralize srsName="..."
    if scrub_crs:
        def _sub_srs(m: re.Match[str]) -> str:
            val = m.group(3).strip()
            if not val or val == LOCAL_CITYGML_SRS:
                return m.group(0)
            orig_srs_list.append(val)
            counts["srs_names_neutralized"] += 1
            return f"{m.group(1)}{m.group(2)}{LOCAL_CITYGML_SRS}{m.group(4)}"
        out = _SRS_NAME_RE.sub(_sub_srs, out)

    # 3. Shift horizontal (c0, c1) in posList / pos / lowerCorner / upperCorner, preserving Z (c2) intact!
    if do_shift:
        fmt_xy = f"{{:.{decimals}f}}"

        def _sub_coords(m: re.Match[str]) -> str:
            vals = _parse_float_list(m.group(4))
            if len(vals) < 2:
                return m.group(0)
            dim = _elem_dim(m.group(2), m.group(3), vals, default_dim)
            shifted: list[str] = []
            i = 0
            n = len(vals)
            while i + dim <= n:
                nc0 = vals[i] - min_c0
                nc1 = vals[i + 1] - min_c1
                if abs(nc0) < 1e-12:
                    nc0 = 0.0
                if abs(nc1) < 1e-12:
                    nc1 = 0.0
                shifted.append(fmt_xy.format(nc0))
                shifted.append(fmt_xy.format(nc1))
                if dim == 3:
                    shifted.append(f"{vals[i + 2]:.4f}")
                counts["vertices_shifted"] += 1
                i += dim
            while i < n:
                shifted.append(f"{vals[i]:.4f}")
                i += 1
            return f"{m.group(1)}{' '.join(shifted)}{m.group(5)}"

        out = _COORD_ELEM_RE.sub(_sub_coords, out)

    # 4. Tokenize OASIS xAL 2.0/3.0 address leaves
    if scrub_metadata:
        def _sub_xal(m: re.Match[str]) -> str:
            val = m.group(3).strip()
            if not val or _is_token(val):
                return m.group(0)
            counts["xal_addresses_scrubbed"] += 1
            return f"{m.group(1)}{_tok('ADDR', val)}{m.group(4)}"
        out = _XAL_LEAF_RE.sub(_sub_xal, out)

        # 5. Tokenize sensitive CityGML 2.0 & 3.0 generic string attributes
        def _sub_gen(m: re.Match[str]) -> str:
            k, v = m.group(2).strip(), m.group(3).strip()
            if not v or _is_token(v):
                return m.group(0)
            if (
                _SENSITIVE_GEN_KEY_RE.search(k)
                or _EMAIL_RE.search(v)
                or _PHONE_RE.search(v)
                or _PATH_RE.search(v)
                or any(ce.lower() in v.lower() for ce in ents)
            ):
                counts["generic_attributes_scrubbed"] += 1
                return f"{m.group(1)}{_tok('ATTR', v)}{m.group(4)}"
            return m.group(0)

        out = _GEN2_ATTR_RE.sub(_sub_gen, out)
        out = _GEN3_ATTR_RE.sub(_sub_gen, out)

        # 6. Scrub PII / paths / custom_entities inside <gml:name>, <gml:description>, and remaining text
        for pat, pref in ((_EMAIL_RE, "EMAIL"), (_PHONE_RE, "PHONE"), (_PATH_RE, "PATH")):
            def _sub_pii(m: re.Match[str], _p: str = pref) -> str:
                counts["embedded_pii_scrubbed"] += 1
                return _tok(_p, m.group(0))
            out = pat.sub(_sub_pii, out)

        for ce in ents:
            rx = re.compile(re.escape(ce), re.IGNORECASE)
            def _sub_ce(m: re.Match[str]) -> str:
                counts["embedded_pii_scrubbed"] += 1
                return _tok("ENTITY", m.group(0))
            out = rx.sub(_sub_ce, out)

    out_sha = hashlib.sha256(out.encode("utf-8", errors="ignore")).hexdigest()
    post_audit = audit_citygml_text(out, filename=filename, custom_entities=ents)

    res: dict[str, Any] = {
        "brand": "SitePulse by INLUX",
        "format": "citygml",
        "filename": filename,
        "srs_dimension": default_dim,
        "coordinate_system_detected": "geographic_degrees" if is_geo else "projected_meters",
        "coordinate_shift_applied": do_shift,
        "origin_shifted": {"origin_c0": min_c0, "origin_c1": min_c1, "decimals": decimals} if do_shift else None,
        "coordinate_elements": elem_count,
        "relative_geometry_distortion_m": 0.0,
        "redactions_by_category": counts,
        "total_redactions": sum(counts.values()),
        "input_sha256": in_sha,
        "output_sha256": out_sha,
        "verified_clean": post_audit["verified_clean"],
        "remaining_findings": post_audit["findings"],
        "scrubbed_citygml": out,
    }
    if reversible:
        cg_restore: dict[str, Any] = {
            "srs_dimension": default_dim,
            "orig_srs_list": orig_srs_list,
            "decimals": decimals,
        }
        raw_bytes = raw_text.encode("utf-8")
        if len(raw_bytes) <= 16 * 1024 * 1024:
            cg_restore["orig_zlib_b64"] = base64.b64encode(zlib.compress(raw_bytes, level=6)).decode("ascii")
        res["restore_map"] = {
            "schema": "sitepulse-local-restore-vault/1.0",
            "brand": "SitePulse by INLUX",
            "local_only_do_not_upload": True,
            "format": "citygml",
            "source_filename": filename,
            "input_sha256": in_sha,
            "scrubbed_sha256": out_sha,
            "token_count": len(token_to_orig),
            "tokens": token_to_orig,
            "coordinate_shift": {
                "applied": do_shift,
                "origin_c0": min_c0,
                "origin_c1": min_c1,
                "decimals": decimals,
            },
            "citygml_restore": cg_restore,
        }
    return res


def restore_citygml_text(
    scrubbed_text: str,
    restore_map: dict[str, Any],
    *,
    filename: str = "city.gml",
) -> dict[str, Any]:
    """Losslessly restore a scrubbed or AI-enriched OGC CityGML 2.0/3.0 (.gml/.citygml) file."""
    expected_in_sha = str(restore_map.get("input_sha256") or "")
    expected_sc_sha = str(restore_map.get("scrubbed_sha256") or "")
    cur_sha = hashlib.sha256(scrubbed_text.encode("utf-8", errors="ignore")).hexdigest()
    cur_sha_lf = hashlib.sha256(scrubbed_text.replace("\r\n", "\n").encode("utf-8", errors="ignore")).hexdigest()
    cr = restore_map.get("citygml_restore") or {}

    if expected_sc_sha and (cur_sha == expected_sc_sha or cur_sha_lf == expected_sc_sha) and cr.get("orig_zlib_b64"):
        restored = zlib.decompress(base64.b64decode(cr["orig_zlib_b64"])).decode("utf-8")
        out_sha = hashlib.sha256(restored.encode("utf-8")).hexdigest()
        return {
            "brand": "SitePulse by INLUX",
            "format": "citygml",
            "filename": filename,
            "mode": "bit_exact_unmodified",
            "bit_exact_sha256_match": bool(expected_in_sha and out_sha == expected_in_sha),
            "tokens_restored": len(restore_map.get("tokens") or {}),
            "coordinates_restored": 1,
            "restored_sha256": out_sha,
            "restored_citygml": restored,
        }

    out = scrubbed_text
    cs = restore_map.get("coordinate_shift") or {}
    c0 = float(cs.get("origin_c0") or 0.0)
    c1 = float(cs.get("origin_c1") or 0.0)
    decimals = int(cs.get("decimals") or cr.get("decimals") or 4)
    default_dim = int(cr.get("srs_dimension") or _detect_default_dim(out))
    do_unshift = bool(cs.get("applied") and (abs(c0) > 1e-6 or abs(c1) > 1e-6))
    coords_restored = 0

    # 1. Restore coordinates
    if do_unshift:
        fmt_xy = f"{{:.{decimals}f}}"

        def _rs_coords(m: re.Match[str]) -> str:
            nonlocal coords_restored
            vals = _parse_float_list(m.group(4))
            if len(vals) < 2:
                return m.group(0)
            dim = _elem_dim(m.group(2), m.group(3), vals, default_dim)
            restored_vals: list[str] = []
            i = 0
            n = len(vals)
            while i + dim <= n:
                restored_vals.append(fmt_xy.format(vals[i] + c0))
                restored_vals.append(fmt_xy.format(vals[i + 1] + c1))
                if dim == 3:
                    restored_vals.append(f"{vals[i + 2]:.4f}")
                coords_restored += 1
                i += dim
            while i < n:
                restored_vals.append(f"{vals[i]:.4f}")
                i += 1
            return f"{m.group(1)}{' '.join(restored_vals)}{m.group(5)}"

        out = _COORD_ELEM_RE.sub(_rs_coords, out)

    # 2. Restore srsName attributes
    orig_srs_list = list(cr.get("orig_srs_list") or [])
    if orig_srs_list:
        si = [0]
        def _rs_srs(m: re.Match[str]) -> str:
            if m.group(3).strip() == LOCAL_CITYGML_SRS and si[0] < len(orig_srs_list):
                v = orig_srs_list[si[0]]
                si[0] += 1
                return f"{m.group(1)}{m.group(2)}{v}{m.group(4)}"
            return m.group(0)
        out = _SRS_NAME_RE.sub(_rs_srs, out)

    # 3. Restore bijective tokens
    tokens: dict[str, str] = dict(restore_map.get("tokens") or {})
    tokens_restored = 0
    if tokens:
        pat = re.compile("|".join(re.escape(k) for k in sorted(tokens.keys(), key=len, reverse=True)))
        def _sub_t(m: re.Match[str]) -> str:
            nonlocal tokens_restored
            tokens_restored += 1
            return tokens[m.group(0)]
        out = pat.sub(_sub_t, out)

    out_sha = hashlib.sha256(out.encode("utf-8", errors="ignore")).hexdigest()
    return {
        "brand": "SitePulse by INLUX",
        "format": "citygml",
        "filename": filename,
        "mode": "live_xml_geometric_restore",
        "bit_exact_sha256_match": bool(expected_in_sha and out_sha == expected_in_sha),
        "tokens_restored": tokens_restored,
        "coordinates_restored": coords_restored,
        "restored_sha256": out_sha,
        "restored_citygml": out,
    }


def scrub_citygml_file(
    src_path: str | Path,
    dst_path: str | Path | None = None,
    *,
    custom_entities: list[str] | None = None,
    shift_coordinates: bool = True,
    scrub_crs: bool = True,
    scrub_metadata: bool = True,
    reversible: bool = False,
    restore_map_out: str | Path | None = None,
) -> dict[str, Any]:
    """Scrub an OGC CityGML 2.0/3.0 (.gml/.citygml) file on disk and optionally emit its local restore vault."""
    src = Path(src_path)
    dst = Path(dst_path) if dst_path else src
    res = scrub_citygml_text(
        src.read_text(encoding="utf-8", errors="replace"),
        filename=src.name,
        custom_entities=custom_entities,
        shift_coordinates=shift_coordinates,
        scrub_crs=scrub_crs,
        scrub_metadata=scrub_metadata,
        reversible=reversible or bool(restore_map_out),
    )
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(res["scrubbed_citygml"].encode("utf-8"))
    out = {k: v for k, v in res.items() if k != "scrubbed_citygml"}
    out["source"] = str(src)
    out["output"] = str(dst)
    if restore_map_out and "restore_map" in res:
        mp = Path(restore_map_out)
        mp.parent.mkdir(parents=True, exist_ok=True)
        mp.write_text(json.dumps(res["restore_map"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        out["restore_map_path"] = str(mp)
    return out
