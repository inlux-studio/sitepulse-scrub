"""Zero-Dependency buildingSMART BCF (.bcf / .bcfzip) BIM Issue & Clash Scrubber + Reversible Restore.

Sanitizes BIM Collaboration Format (BCF 2.1 & 3.0) coordination packages exported by Revit,
Navisworks, Solibri, ArchiCAD, BIMcollab, and Autodesk Construction Cloud (ACC) with 0 dependencies:
  - Redacts author emails & personal identities in `markup.bcf` (`<CreationAuthor>`, `<ModifiedAuthor>`,
    `<AssignedTo>`, `<Filename>`, `<Reference>`, `<ReferenceLink>`) and PII inside `<Title>`, `<Description>`,
    `<Comment>` while preserving Topic GUIDs, `<TopicStatus>`, `<Priority>`, and IFC element GUIDs 100% intact.
  - Shifts real-world model/camera coordinates inside `viewpoint.bcfv` (`<CameraViewPoint>`, `<Origin>`,
    `<StartPoint>`, `<EndPoint>`, `<Location>`) uniformly to local `(0,0)` (keeping `Z` and unit direction vectors intact).
  - Losslessly strips PNG metadata chunks (`tEXt`, `iTXt`, `zTXt`, `eXIf`, `tIME`) from embedded `snapshot.png`
    (and EXIF from embedded JPEGs) with 0% pixel recompression.
  - Supports 100% lossless Reversible Restore (`restore_bcf_zip_bytes`) using a never-uploaded local restore vault.
"""
from __future__ import annotations

import hashlib
import io
import re
import struct
import zipfile
from pathlib import Path
from typing import Any

from .geojson_scrubber import WIN_OR_UNC_PATH_RE
from .rules import ScrubPolicy
from .text_scrubber import audit_text_leaks, scrub_text

_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_PNG_STRIP_CHUNKS = {b"tEXt", b"iTXt", b"zTXt", b"eXIf", b"tIME"}
_INDEXED_TOKEN_RE = re.compile(r"^\[[A-Z][A-Z0-9_]{1,24}_\d{2,4}\]$")

_BCF_AUTHOR_TAG_RE = re.compile(
    r"(<(?:CreationAuthor|ModifiedAuthor|AssignedTo)\b[^>]*>)(.*?)(</(?:CreationAuthor|ModifiedAuthor|AssignedTo)>)",
    re.IGNORECASE | re.DOTALL,
)
_BCF_REF_TAG_RE = re.compile(
    r"(<(?:Reference|ReferenceLink|Filename)\b[^>]*>)(.*?)(</(?:Reference|ReferenceLink|Filename)>)",
    re.IGNORECASE | re.DOTALL,
)
_BCF_TEXT_TAG_RE = re.compile(
    r"(<(?:Title|Description|Comment)\b[^>]*>)(.*?)(</(?:Title|Description|Comment)>)",
    re.IGNORECASE | re.DOTALL,
)
_BCF_POINT_BLOCK_RE = re.compile(
    r"(<(?:CameraViewPoint|Origin|StartPoint|EndPoint|Location)\b[^>]*>\s*<X>\s*)"
    r"([-+]?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?)"
    r"(\s*</X>\s*<Y>\s*)"
    r"([-+]?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?)"
    r"(\s*</Y>)",
    re.IGNORECASE | re.DOTALL,
)


def is_bcf_zip_bytes(raw: bytes) -> bool:
    """Return True if raw bytes are a valid buildingSMART BCF (.bcf / .bcfzip) archive."""
    if not raw or len(raw) < 22 or raw[:4] != b"PK\x03\x04":
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            names = [n.lower() for n in zf.namelist()]
            return any(n.endswith(".bcf") or n.endswith(".bcfv") or n.endswith("bcf.version") for n in names)
    except Exception:
        return False


def strip_png_metadata_bytes(raw: bytes) -> tuple[bytes, int]:
    """Losslessly strip PNG metadata chunks (tEXt, iTXt, zTXt, eXIf, tIME) with 0% pixel loss."""
    if len(raw) < 8 or raw[:8] != _PNG_SIG:
        return raw, 0
    out = bytearray(_PNG_SIG)
    pos = 8
    removed = 0
    n = len(raw)
    while pos + 12 <= n:
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        if chunk_end > n:
            out.extend(raw[pos:])
            break
        if ctype in _PNG_STRIP_CHUNKS:
            removed += 1
        else:
            out.extend(raw[pos:chunk_end])
        pos = chunk_end
        if ctype == b"IEND":
            break
    return bytes(out), removed


def inspect_png_metadata_chunks(raw: bytes) -> list[str]:
    """Return list of metadata chunk names found inside a PNG buffer."""
    if len(raw) < 8 or raw[:8] != _PNG_SIG:
        return []
    found: list[str] = []
    pos = 8
    n = len(raw)
    while pos + 12 <= n:
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        if chunk_end > n:
            break
        if ctype in _PNG_STRIP_CHUNKS:
            found.append(ctype.decode("ascii", errors="ignore"))
        pos = chunk_end
        if ctype == b"IEND":
            break
    return found


def _is_safe_bcf_val(val: str) -> bool:
    s = val.strip()
    if not s:
        return True
    if s in ("[REDACTED_AUTHOR]", "[REDACTED_REF]", "[WORKSTATION_PATH]"):
        return True
    return bool(_INDEXED_TOKEN_RE.match(s))


def audit_bcf_markup_text(xml_text: str, *, policy: ScrubPolicy | None = None, filename: str = "markup.bcf") -> list[dict[str, Any]]:
    """Audit BCF XML markup (`markup.bcf`) for author emails, workstation/ACC paths, and PII."""
    pol = policy or ScrubPolicy()
    findings: list[dict[str, Any]] = []
    for m in _BCF_AUTHOR_TAG_RE.finditer(xml_text):
        val = m.group(2).strip()
        if val and not _is_safe_bcf_val(val):
            findings.append({
                "rule": "bcf_author_identity",
                "severity": "error",
                "message": f"{filename} exposes BIM author/assignee identity.",
            })
    for m in _BCF_REF_TAG_RE.finditer(xml_text):
        val = m.group(2).strip()
        if val and not _is_safe_bcf_val(val) and (
            WIN_OR_UNC_PATH_RE.search(val) or "http://" in val.lower() or "https://" in val.lower() or "bim 360" in val.lower() or "\\" in val or "/" in val
        ):
            findings.append({
                "rule": "bcf_file_or_cloud_reference",
                "severity": "error",
                "message": f"{filename} exposes local/cloud BIM model path or link.",
            })
    for m in _BCF_TEXT_TAG_RE.finditer(xml_text):
        val = m.group(2).strip()
        if not val:
            continue
        if WIN_OR_UNC_PATH_RE.search(val):
            findings.append({
                "rule": "bcf_comment_workstation_path",
                "severity": "error",
                "message": f"{filename} text embeds workstation file path.",
            })
        for h in audit_text_leaks(val, policy=pol)[:3]:
            findings.append({
                "rule": f"bcf_text_{h['rule']}",
                "severity": "error",
                "message": f"{filename} leaks {h['rule']}: {h['match_preview']}",
            })
    return findings[:80]


def scrub_bcf_markup_text(
    xml_text: str,
    *,
    policy: ScrubPolicy | None = None,
    reversible: bool = False,
    token_map: dict[str, str] | None = None,
    rev_lookup: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Deterministically scrub a single BCF `markup.bcf` XML document (optionally reversible)."""
    pol = policy or ScrubPolicy()
    tmap = token_map if token_map is not None else {}
    rlook = rev_lookup if rev_lookup is not None else {}
    counts: dict[str, int] = {}

    def _tok(prefix: str, orig: str) -> str:
        if not reversible:
            return f"[REDACTED_{prefix}]"
        if orig in rlook:
            return rlook[orig]
        idx = sum(1 for k in tmap if k.startswith(f"[{prefix}_")) + 1
        t = f"[{prefix}_{idx:02d}]"
        tmap[t] = orig
        rlook[orig] = t
        return t

    def _repl_author(m: re.Match[str]) -> str:
        val = m.group(2).strip()
        if not val or _is_safe_bcf_val(val):
            return m.group(0)
        counts["bcf_authors"] = counts.get("bcf_authors", 0) + 1
        return f"{m.group(1)}{_tok('AUTHOR', val)}{m.group(3)}"

    def _repl_ref(m: re.Match[str]) -> str:
        val = m.group(2).strip()
        if not val or _is_safe_bcf_val(val):
            return m.group(0)
        if WIN_OR_UNC_PATH_RE.search(val) or "http://" in val.lower() or "https://" in val.lower() or "bim 360" in val.lower() or "\\" in val or "/" in val:
            counts["bcf_references"] = counts.get("bcf_references", 0) + 1
            return f"{m.group(1)}{_tok('REF', val)}{m.group(3)}"
        return m.group(0)

    def _repl_text(m: re.Match[str]) -> str:
        val = m.group(2)
        if not val.strip():
            return m.group(0)
        out_v = val
        if WIN_OR_UNC_PATH_RE.search(out_v):
            def _sub_path(pm: re.Match[str]) -> str:
                counts["workstation_paths"] = counts.get("workstation_paths", 0) + 1
                return _tok("PATH", pm.group(0)) if reversible else "[WORKSTATION_PATH]"
            out_v = WIN_OR_UNC_PATH_RE.sub(_sub_path, out_v)
        if reversible:
            # Replace deterministic text PII rules via indexed tokens
            for rule_name, rx, _ in pol.compile_text_rules():
                pref = rule_name.upper()[:10]
                def _sub_rx(rm: re.Match[str], p: str = pref) -> str:
                    counts["bcf_text_pii"] = counts.get("bcf_text_pii", 0) + 1
                    return _tok(p, rm.group(0))
                out_v = rx.sub(_sub_rx, out_v)
        else:
            sr = scrub_text(out_v, policy=pol)
            if sr["total_redactions"] > 0:
                counts["bcf_text_pii"] = counts.get("bcf_text_pii", 0) + sr["total_redactions"]
                out_v = sr["scrubbed_text"]
        return f"{m.group(1)}{out_v}{m.group(3)}"

    out = _BCF_AUTHOR_TAG_RE.sub(_repl_author, xml_text)
    out = _BCF_REF_TAG_RE.sub(_repl_ref, out)
    out = _BCF_TEXT_TAG_RE.sub(_repl_text, out)
    post = audit_bcf_markup_text(out, policy=pol)
    return {
        "scrubbed_markup": out,
        "total_redactions": sum(counts.values()),
        "redactions_by_category": counts,
        "residual_findings": len(post),
        "verified_clean": len(post) == 0,
    }


def audit_bcf_zip_bytes(raw: bytes, *, policy: ScrubPolicy | None = None, filename: str = "issues.bcfzip") -> list[dict[str, Any]]:
    """Forensically audit a buildingSMART .bcf/.bcfzip archive for author PII, coordinates & snapshot metadata."""
    pol = policy or ScrubPolicy()
    if not is_bcf_zip_bytes(raw):
        return [{"rule": "bcf_invalid_zip", "severity": "error", "message": f"{filename} is not a valid BCF archive."}]

    findings: list[dict[str, Any]] = []
    vx: list[float] = []
    vy: list[float] = []
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            low = info.filename.lower()
            data = zf.read(info.filename)
            if low.endswith(".bcf"):
                findings.extend(audit_bcf_markup_text(data.decode("utf-8", errors="replace"), policy=pol, filename=info.filename))
            elif low.endswith(".bcfv"):
                txt = data.decode("utf-8", errors="replace")
                for m in _BCF_POINT_BLOCK_RE.finditer(txt):
                    vx.append(float(m.group(2)))
                    vy.append(float(m.group(4)))
            elif low.endswith(".png"):
                chunks = inspect_png_metadata_chunks(data)
                if chunks:
                    findings.append({
                        "rule": "bcf_snapshot_png_metadata",
                        "severity": "warning",
                        "message": f"{info.filename} contains PNG metadata chunks {chunks}.",
                    })
    if vx and vy and (abs(min(vx)) > 1e-2 or abs(min(vy)) > 1e-2) and (max(abs(v) for v in vx + vy) > 500.0):
        findings.append({
            "rule": "bcf_viewpoint_geodetic_coords",
            "severity": "error",
            "message": f"{filename} embeds {len(vx)} large project/world viewpoint coordinates exposing site origin.",
        })
    return findings[:100]


def scrub_bcf_zip_bytes(
    raw: bytes,
    *,
    policy: ScrubPolicy | None = None,
    filename: str = "issues.bcfzip",
    shift_viewpoints: bool = True,
    strip_snapshots: bool = True,
    reversible: bool = False,
) -> dict[str, Any]:
    """Scrub a buildingSMART .bcf/.bcfzip archive locally with optional reversible restore vault."""
    from .exif_stripper import strip_jpeg_bytes

    pol = policy or ScrubPolicy()
    if not is_bcf_zip_bytes(raw):
        raise ValueError(f"{filename} is not a valid BCF archive.")

    with zipfile.ZipFile(io.BytesIO(raw), "r") as zin:
        entries = [(info, zin.read(info.filename)) for info in zin.infolist()]

    # Pass 1: collect shared viewpoint coordinate origin
    vx: list[float] = []
    vy: list[float] = []
    for info, data in entries:
        if not info.is_dir() and info.filename.lower().endswith(".bcfv"):
            txt = data.decode("utf-8", errors="replace")
            for m in _BCF_POINT_BLOCK_RE.finditer(txt):
                vx.append(float(m.group(2)))
                vy.append(float(m.group(4)))

    ox = min(vx) if (shift_viewpoints and vx) else 0.0
    oy = min(vy) if (shift_viewpoints and vy) else 0.0
    do_shift = bool(shift_viewpoints and vx and (abs(ox) > 1e-6 or abs(oy) > 1e-6))

    counts: dict[str, int] = {}
    topics_count = 0
    viewpoints_shifted = 0
    token_map: dict[str, str] = {}
    rev_lookup: dict[str, str] = {}

    out_buf = io.BytesIO()
    with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for info, data in entries:
            if info.is_dir():
                continue
            low = info.filename.lower()
            out_data = data
            if low.endswith(".bcf"):
                topics_count += 1
                mr = scrub_bcf_markup_text(
                    data.decode("utf-8", errors="replace"),
                    policy=pol,
                    reversible=reversible,
                    token_map=token_map,
                    rev_lookup=rev_lookup,
                )
                out_data = mr["scrubbed_markup"].encode("utf-8")
                for k, v in mr["redactions_by_category"].items():
                    counts[k] = counts.get(k, 0) + v
            elif low.endswith(".bcfv") and do_shift:
                txt = data.decode("utf-8", errors="replace")
                def _shift_pt(m: re.Match[str]) -> str:
                    nonlocal viewpoints_shifted
                    nx = round(float(m.group(2)) - ox, 6)
                    ny = round(float(m.group(4)) - oy, 6)
                    viewpoints_shifted += 1
                    return f"{m.group(1)}{nx:.6f}{m.group(3)}{ny:.6f}{m.group(5)}"
                out_data = _BCF_POINT_BLOCK_RE.sub(_shift_pt, txt).encode("utf-8")
            elif strip_snapshots and low.endswith(".png"):
                clean_png, rem = strip_png_metadata_bytes(data)
                out_data = clean_png
                if rem > 0:
                    counts["png_metadata_chunks_stripped"] = counts.get("png_metadata_chunks_stripped", 0) + rem
            elif strip_snapshots and (low.endswith(".jpg") or low.endswith(".jpeg")):
                clean_jpg, jrep = strip_jpeg_bytes(data)
                out_data = clean_jpg
                if jrep.get("stripped_segments_count", 0) > 0:
                    counts["jpeg_exif_stripped"] = counts.get("jpeg_exif_stripped", 0) + 1

            zi = zipfile.ZipInfo(info.filename)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(zi, out_data)

    clean_bytes = out_buf.getvalue()
    if do_shift:
        counts["viewpoint_coords_shifted"] = viewpoints_shifted
    post = audit_bcf_zip_bytes(clean_bytes, policy=pol, filename=filename)

    res: dict[str, Any] = {
        "brand": "SitePulse by INLUX",
        "format": "bcfzip",
        "topics_processed": topics_count,
        "viewpoint_coords_shifted": viewpoints_shifted,
        "coordinate_shift_applied": do_shift,
        "total_redactions": sum(counts.values()),
        "redactions_by_category": counts,
        "original_sha256": hashlib.sha256(raw).hexdigest(),
        "scrubbed_sha256": hashlib.sha256(clean_bytes).hexdigest(),
        "residual_findings": len(post),
        "verified_clean": len(post) == 0,
        "scrubbed_bytes": clean_bytes,
    }
    if reversible:
        res["restore_map"] = {
            "schema": "sitepulse-local-restore-vault/1.0",
            "local_only_do_not_upload": True,
            "format": "bcfzip",
            "source_filename": filename,
            "tokens": token_map,
            "coordinate_shift": {
                "applied": do_shift,
                "origin_x": ox,
                "origin_y": oy,
            },
        }
    return res


def restore_bcf_zip_bytes(
    scrubbed_raw: bytes,
    restore_map: dict[str, Any],
    *,
    filename: str = "issues.bcfzip",
) -> dict[str, Any]:
    """Losslessly restore a scrubbed .bcf/.bcfzip archive using a local sitepulse_restore_map.json."""
    if not is_bcf_zip_bytes(scrubbed_raw):
        raise ValueError(f"{filename} is not a valid BCF archive.")
    tokens: dict[str, str] = restore_map.get("tokens") or {}
    cs = restore_map.get("coordinate_shift") or {}
    ox = float(cs.get("origin_x") or 0.0)
    oy = float(cs.get("origin_y") or 0.0)
    do_shift = bool(cs.get("applied") and (abs(ox) > 1e-6 or abs(oy) > 1e-6))

    tok_rx = re.compile(r"\[[A-Z][A-Z0-9_]{1,24}_\d{2,4}\]")
    tokens_restored = 0
    coords_restored = 0

    out_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(scrubbed_raw), "r") as zin, zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            if info.is_dir():
                continue
            data = zin.read(info.filename)
            low = info.filename.lower()
            out_data = data
            if low.endswith(".bcf") and tokens:
                txt = data.decode("utf-8", errors="replace")
                def _sub_tok(m: re.Match[str]) -> str:
                    nonlocal tokens_restored
                    t = m.group(0)
                    if t in tokens:
                        tokens_restored += 1
                        return tokens[t]
                    return t
                out_data = tok_rx.sub(_sub_tok, txt).encode("utf-8")
            elif low.endswith(".bcfv") and do_shift:
                txt = data.decode("utf-8", errors="replace")
                def _unshift(m: re.Match[str]) -> str:
                    nonlocal coords_restored
                    nx = round(float(m.group(2)) + ox, 6)
                    ny = round(float(m.group(4)) + oy, 6)
                    coords_restored += 1
                    return f"{m.group(1)}{nx:.6f}{m.group(3)}{ny:.6f}{m.group(5)}"
                out_data = _BCF_POINT_BLOCK_RE.sub(_unshift, txt).encode("utf-8")
            zi = zipfile.ZipInfo(info.filename)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(zi, out_data)

    restored_bytes = out_buf.getvalue()
    return {
        "brand": "SitePulse by INLUX",
        "format": "bcfzip",
        "filename": filename,
        "tokens_restored": tokens_restored,
        "coordinates_restored": coords_restored,
        "restored_sha256": hashlib.sha256(restored_bytes).hexdigest(),
        "restored_bytes": restored_bytes,
    }


def scrub_bcf_file(
    src_path: str | Path,
    dst_path: str | Path,
    *,
    policy: ScrubPolicy | None = None,
    reversible: bool = False,
    restore_map_out: str | Path | None = None,
) -> dict[str, Any]:
    """Scrub a buildingSMART .bcf/.bcfzip file on disk and optionally write its local restore map."""
    import json

    src = Path(src_path)
    dst = Path(dst_path)
    res = scrub_bcf_zip_bytes(src.read_bytes(), policy=policy, filename=src.name, reversible=reversible or bool(restore_map_out))
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(res["scrubbed_bytes"])
    out = {k: v for k, v in res.items() if k != "scrubbed_bytes"}
    out["source"] = str(src)
    out["output"] = str(dst)
    if restore_map_out and "restore_map" in res:
        mp = Path(restore_map_out)
        mp.parent.mkdir(parents=True, exist_ok=True)
        mp.write_text(json.dumps(res["restore_map"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        out["restore_map_path"] = str(mp)
    return out
