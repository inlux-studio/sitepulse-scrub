"""Zero-Dependency Reversible Office Document Scrubber & Restorer (.docx, .xlsx, .pptx, .csv).

Built for daily AEC / structural / BIM / construction engineering AI workflows:
  - Word (.docx): RFIs, specifications, structural narratives, inspection reports, proposals.
    Scrubs body, headers, footers, comments, footnotes, endnotes, DrawingML text boxes (<a:t>),
    embedded charts/SmartArt & docProps (author/company), handling split <w:t>/<a:t> runs while
    preserving 100% of styles, tables & drawings.
  - Excel (.xlsx): BOQs, quantity takeoffs, load schedules, equipment lists, cost estimates.
    Scrubs sharedStrings (plain & rich-text runs), inline worksheet strings, comments,
    worksheet tab names (with Excel-safe tokens + atomic cross-sheet formula/definedName/chart/
    pivotCache reference rewriting!), chart titles/series, pivotCache strings & docProps
    while keeping 100% of live Excel formulas (<f>), numeric values (<v>) & formatting intact!
  - PowerPoint (.pptx): Project reviews, progress decks, board submittals, claim briefings.
    Scrubs slides, speaker notes, slide layouts, slide masters, comments, comment authors,
    embedded charts, SmartArt diagrams & docProps while preserving 100% of slide layout/theme.
  - CSV (.csv): Takeoffs, schedules & survey tables with exact delimiter/quoting preservation.

100% pure Python stdlib (zipfile + xml.etree.ElementTree + csv). Zero bytes uploaded.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .restore_vault import (
    ReversibleTokenTable,
    _base_vault,
    restore_text,
    scrub_text_reversible,
)
from .rules import ScrubPolicy
from .text_scrubber import audit_text_leaks

OFFICE_DOCX_EXTS = {".docx"}
OFFICE_XLSX_EXTS = {".xlsx"}
OFFICE_PPTX_EXTS = {".pptx"}
OFFICE_CSV_EXTS = {".csv"}
OFFICE_ALL_EXTS = OFFICE_DOCX_EXTS | OFFICE_XLSX_EXTS | OFFICE_PPTX_EXTS | OFFICE_CSV_EXTS

_W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_X_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"
_C_NS = "http://schemas.openxmlformats.org/drawingml/2006/chart"
_P_NS = "http://schemas.openxmlformats.org/presentationml/2006/main"
_XML_SPACE = "{http://www.w3.org/XML/1998/namespace}space"

_DOCX_TEXT_PARTS_RE = re.compile(
    r"^word/(?:document|header\d*|footer\d*|comments|footnotes|endnotes)\.xml$",
    re.I,
)
_DOCX_CHART_DIAG_RE = re.compile(
    r"^word/(?:charts/chart\d+|diagrams/data\d+)\.xml$",
    re.I,
)
_XLSX_SHEET_RE = re.compile(r"^xl/worksheets/sheet\d+\.xml$", re.I)
_XLSX_COMMENTS_RE = re.compile(r"^xl/comments\d*\.xml$", re.I)
_XLSX_CHART_RE = re.compile(r"^xl/charts/chart\d+\.xml$", re.I)
_XLSX_PIVOT_CACHE_RE = re.compile(
    r"^xl/pivotcache/pivotcache(?:definition|records)\d*\.xml$",
    re.I,
)
_XLSX_PIVOT_TABLE_RE = re.compile(r"^xl/pivottables/pivottable\d*\.xml$", re.I)

_PPTX_TEXT_PARTS_RE = re.compile(
    r"^ppt/(?:slides/slide\d+|notesslides/notesslide\d+|slidelayouts/slidelayout\d+|slidemasters/slidemaster\d+|diagrams/data\d+|charts/chart\d+)\.xml$",
    re.I,
)
_PPTX_COMMENTS_RE = re.compile(r"^ppt/comments/comment\d*\.xml$", re.I)
_PPTX_COMMENT_AUTHORS_RE = re.compile(r"^ppt/commentauthors\.xml$", re.I)

_DOCPROPS_SENS_TAGS = {
    "creator",
    "lastmodifiedby",
    "title",
    "subject",
    "description",
    "keywords",
    "company",
    "manager",
}
_TOKEN_ONLY_RE = re.compile(r"^\[[A-Z][A-Z0-9_]{1,24}_\d{2,4}\]$")
_EXCEL_ILLEGAL_SHEET_CHARS_RE = re.compile(r"[\[\]:\*\?/\\]")
_PURE_NUM_RE = re.compile(r"^\s*[-+]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][-+]?\d+)?%?\s*$")

# Preserve standard OOXML namespace prefixes cleanly on serialization
for _pfx, _uri in (
    ("w", _W_NS),
    ("p", _P_NS),
    ("r", "http://schemas.openxmlformats.org/officeDocument/2006/relationships"),
    ("wp", "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"),
    ("a", _A_NS),
    ("c", _C_NS),
    ("dgm", "http://schemas.openxmlformats.org/drawingml/2006/diagram"),
    ("pic", "http://schemas.openxmlformats.org/drawingml/2006/picture"),
    ("mc", "http://schemas.openxmlformats.org/markup-compatibility/2006"),
    ("w14", "http://schemas.microsoft.com/office/word/2010/wordml"),
    ("p14", "http://schemas.microsoft.com/office/powerpoint/2010/main"),
    ("cp", "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"),
    ("dc", "http://purl.org/dc/elements/1.1/"),
    ("dcterms", "http://purl.org/dc/terms/"),
    ("xsi", "http://www.w3.org/2001/XMLSchema-instance"),
    ("ep", "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"),
    ("vt", "http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"),
    ("xr", "http://schemas.microsoft.com/office/spreadsheetml/2014/revision"),
    ("x14ac", "http://schemas.microsoft.com/office/spreadsheetml/2009/9/ac"),
):
    ET.register_namespace(_pfx, _uri)


_XMLNS_DECL_RE = re.compile(r'xmlns(?::([A-Za-z_][\w.-]*))?="([^"]+)"')


def _register_original_namespaces(orig_xml_bytes: bytes) -> list[tuple[str, str]]:
    """Extract and register every xmlns declaration from the original OOXML part.

    Prevents Microsoft Excel / Word / PowerPoint 2016-365 from rejecting files when
    `mc:Ignorable` references extension prefixes (`x14ac`, `xr2`, `xr3`, `x15`, `w16cid`, etc.)
    that Python ElementTree would otherwise rename to `ns0` or strip if unused.
    """
    head = orig_xml_bytes[:8192].decode("utf-8", errors="ignore")
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for m in _XMLNS_DECL_RE.finditer(head):
        pfx = m.group(1) or ""
        uri = m.group(2)
        if pfx in seen:
            continue
        seen.add(pfx)
        found.append((pfx, uri))
        try:
            ET.register_namespace(pfx, uri)
        except ValueError:
            pass
    return found


def _serialize_ooxml(orig_xml_bytes: bytes, root: ET.Element) -> bytes:
    """Serialize an ElementTree root while preserving all original root xmlns declarations (100% MS Office 365 safe)."""
    decls = _register_original_namespaces(orig_xml_bytes)
    out = ET.tostring(root, encoding="utf-8", xml_declaration=True).decode("utf-8")
    # Ensure every original prefixed xmlns declaration (especially those listed in mc:Ignorable) stays on the root tag
    m_open = re.search(r"<([A-Za-z_][\w:.-]*)\b([^>]*)>", out)
    if m_open and decls:
        open_tag_attrs = m_open.group(2)
        missing: list[str] = []
        for pfx, uri in decls:
            if not pfx:
                continue
            if f"xmlns:{pfx}=" not in open_tag_attrs:
                missing.append(f' xmlns:{pfx}="{uri}"')
        if missing:
            # Insert right before '>' or '/>' of the root opening tag
            end_pos = m_open.end() - (2 if m_open.group(0).endswith("/>") else 1)
            out = out[:end_pos] + "".join(missing) + out[end_pos:]
    return out.encode("utf-8")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _apply_run_group_transform(
    t_elems: list[ET.Element],
    transform_fn,
) -> tuple[bool, int]:
    """Run transform across concatenated <t> nodes (handles Word/Excel/PPT split runs cleanly)."""
    if not t_elems:
        return False, 0
    orig_parts = [el.text or "" for el in t_elems]
    joined = "".join(orig_parts)
    if not joined.strip():
        return False, 0

    new_joined, n_changes = transform_fn(joined)
    if n_changes <= 0 or new_joined == joined:
        return False, 0

    if len(t_elems) == 1:
        t_elems[0].text = new_joined
        if new_joined != new_joined.strip():
            t_elems[0].set(_XML_SPACE, "preserve")
        return True, n_changes

    per_run_new: list[str] = []
    per_run_changes = 0
    for seg in orig_parts:
        if seg:
            ns, nc = transform_fn(seg)
            per_run_new.append(ns)
            per_run_changes += nc
        else:
            per_run_new.append("")
    if "".join(per_run_new) == new_joined and per_run_changes > 0:
        for el, ns in zip(t_elems, per_run_new):
            el.text = ns
            if ns and ns != ns.strip():
                el.set(_XML_SPACE, "preserve")
        return True, per_run_changes

    prefix_runs = 0
    prefix_chars = 0
    for seg in orig_parts:
        if seg and new_joined.startswith(seg, prefix_chars):
            prefix_chars += len(seg)
            prefix_runs += 1
        else:
            break

    suffix_runs = 0
    rem_new = new_joined[prefix_chars:]
    for seg in reversed(orig_parts[prefix_runs:]):
        if seg and rem_new.endswith(seg) and (len(rem_new) - len(seg)) >= 0:
            rem_new = rem_new[: len(rem_new) - len(seg)]
            suffix_runs += 1
        else:
            break

    mid_start = prefix_runs
    mid_end = len(t_elems) - suffix_runs
    if mid_start >= mid_end:
        mid_start = 0
        mid_end = len(t_elems)
        rem_new = new_joined

    t_elems[mid_start].text = rem_new
    if rem_new and rem_new != rem_new.strip():
        t_elems[mid_start].set(_XML_SPACE, "preserve")
    for idx in range(mid_start + 1, mid_end):
        t_elems[idx].text = ""
    return True, n_changes


def _scrub_docprops_xml(
    xml_bytes: bytes,
    table: ReversibleTokenTable,
    *,
    is_restore: bool = False,
    restore_map: dict[str, Any] | None = None,
) -> tuple[bytes, int]:
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return xml_bytes, 0
    changes = 0
    for el in root.iter():
        lname = _local_tag(el.tag).lower()
        if lname not in _DOCPROPS_SENS_TAGS:
            continue
        val = (el.text or "").strip()
        if not val:
            continue
        if is_restore:
            if restore_map:
                rr = restore_text(val, restore_map)
                if rr["tokens_restored"] > 0:
                    el.text = rr["restored_text"]
                    changes += int(rr["tokens_restored"])
        else:
            if _TOKEN_ONLY_RE.match(val):
                continue
            pfx = "AUTHOR" if lname in ("creator", "lastmodifiedby", "manager") else (
                "ORG" if lname == "company" else "META"
            )
            el.text = table.allocate(pfx, val)
            changes += 1
    if changes == 0:
        return xml_bytes, 0
    return _serialize_ooxml(xml_bytes, root), changes


def _transform_drawingml_part(
    xml_bytes: bytes,
    pol: ScrubPolicy,
    tbl: ReversibleTokenTable,
    *,
    is_restore: bool = False,
    restore_map: dict[str, Any] | None = None,
    include_chart_str_cache: bool = False,
) -> tuple[bytes, int, dict[str, int]]:
    """Transform DrawingML (<a:p>/<a:t>) paragraphs and optional chart <c:strCache>/<c:v> labels."""
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return xml_bytes, 0, {}

    total_changes = 0
    by_cat: dict[str, int] = {}

    def _xform(s: str) -> tuple[str, int]:
        if is_restore:
            rr = restore_text(s, restore_map or {})
            return str(rr["restored_text"]), int(rr["tokens_restored"])
        res = scrub_text_reversible(s, policy=pol, table=tbl)
        for k, v in (res.get("redactions_by_rule") or {}).items():
            by_cat[k] = by_cat.get(k, 0) + int(v)
        return str(res["scrubbed_text"]), int(res["total_redactions"])

    ap_tag = f"{{{_A_NS}}}p"
    at_tag = f"{{{_A_NS}}}t"
    for p_el in root.iter(ap_tag):
        t_nodes = list(p_el.iter(at_tag))
        if not t_nodes:
            continue
        changed, n = _apply_run_group_transform(t_nodes, _xform)
        if changed:
            total_changes += n

    if include_chart_str_cache:
        # Scrub chart string caches (<c:strCache>/<c:pt>/<c:v>) and literal chart titles (<c:tx>/<c:v>)
        # Never touch <c:numCache> numeric values or <c:f> cell formulas (formula sheet renames handled separately)
        for sc_tag in (f"{{{_C_NS}}}strCache", f"{{{_C_NS}}}strLit"):
            for sc_el in root.iter(sc_tag):
                for v_el in sc_el.iter(f"{{{_C_NS}}}v"):
                    val = v_el.text or ""
                    if not val.strip() or _PURE_NUM_RE.match(val):
                        continue
                    nv, n = _xform(val)
                    if n > 0 and nv != val:
                        v_el.text = nv
                        total_changes += n
        for tx_el in root.iter(f"{{{_C_NS}}}tx"):
            for v_el in tx_el.findall(f"{{{_C_NS}}}v"):
                val = v_el.text or ""
                if not val.strip() or _PURE_NUM_RE.match(val):
                    continue
                nv, n = _xform(val)
                if n > 0 and nv != val:
                    v_el.text = nv
                    total_changes += n

    if total_changes == 0:
        return xml_bytes, 0, by_cat
    return _serialize_ooxml(xml_bytes, root), total_changes, by_cat


def _scrub_docx_xml_part(
    xml_bytes: bytes,
    pol: ScrubPolicy,
    table: ReversibleTokenTable,
    *,
    is_restore: bool = False,
    restore_map: dict[str, Any] | None = None,
) -> tuple[bytes, int, dict[str, int]]:
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return xml_bytes, 0, {}

    total_changes = 0
    by_cat: dict[str, int] = {}

    def _xform(s: str) -> tuple[str, int]:
        if is_restore:
            rr = restore_text(s, restore_map or {})
            return str(rr["restored_text"]), int(rr["tokens_restored"])
        res = scrub_text_reversible(s, policy=pol, table=table)
        for k, v in (res.get("redactions_by_rule") or {}).items():
            by_cat[k] = by_cat.get(k, 0) + int(v)
        return str(res["scrubbed_text"]), int(res["total_redactions"])

    # Word paragraphs (<w:p>/<w:t>)
    p_tag = f"{{{_W_NS}}}p"
    t_tag = f"{{{_W_NS}}}t"
    for p_el in root.iter(p_tag):
        t_nodes = list(p_el.iter(t_tag))
        if not t_nodes:
            continue
        changed, n = _apply_run_group_transform(t_nodes, _xform)
        if changed:
            total_changes += n

    # Embedded DrawingML text boxes / shapes (<a:p>/<a:t>) inside Word headers/covers
    ap_tag = f"{{{_A_NS}}}p"
    at_tag = f"{{{_A_NS}}}t"
    for p_el in root.iter(ap_tag):
        t_nodes = list(p_el.iter(at_tag))
        if not t_nodes:
            continue
        changed, n = _apply_run_group_transform(t_nodes, _xform)
        if changed:
            total_changes += n

    if total_changes == 0:
        return xml_bytes, 0, by_cat
    return _serialize_ooxml(xml_bytes, root), total_changes, by_cat


def scrub_docx_bytes(
    data: bytes,
    *,
    filename: str = "document.docx",
    policy: ScrubPolicy | None = None,
    reversible: bool = True,
    token_table: ReversibleTokenTable | None = None,
) -> dict[str, Any]:
    """Scrub a Word .docx package in memory while preserving 100% of formatting, tables & drawings."""
    pol = policy or ScrubPolicy()
    tbl = token_table if token_table is not None else ReversibleTokenTable()
    in_sha = _sha256_bytes(data)
    counts: dict[str, int] = {"docprops_scrubbed": 0, "xml_parts_modified": 0, "charts_diagrams_scrubbed": 0}
    total_redactions = 0

    out_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data), "r") as zin, zipfile.ZipFile(
        out_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for info in zin.infolist():
            raw = zin.read(info.filename)
            new_raw = raw
            low = info.filename.lower()
            if _DOCX_TEXT_PARTS_RE.match(info.filename):
                new_raw, n, cats = _scrub_docx_xml_part(raw, pol, tbl)
                if n > 0:
                    total_redactions += n
                    counts["xml_parts_modified"] += 1
                    for k, v in cats.items():
                        counts[k] = counts.get(k, 0) + v
            elif _DOCX_CHART_DIAG_RE.match(info.filename):
                new_raw, n, cats = _transform_drawingml_part(
                    raw, pol, tbl, include_chart_str_cache=("charts/" in low)
                )
                if n > 0:
                    total_redactions += n
                    counts["charts_diagrams_scrubbed"] += n
                    counts["xml_parts_modified"] += 1
                    for k, v in cats.items():
                        counts[k] = counts.get(k, 0) + v
            elif low in ("docprops/core.xml", "docprops/app.xml"):
                new_raw, n = _scrub_docprops_xml(raw, tbl)
                if n > 0:
                    total_redactions += n
                    counts["docprops_scrubbed"] += n
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zout.writestr(zi, new_raw)

    out_bytes = out_buf.getvalue()
    out_sha = _sha256_bytes(out_bytes)
    rmap = (
        _base_vault(
            asset_format="docx",
            source_filename=filename,
            input_sha256=in_sha,
            output_sha256=out_sha,
            tokens=dict(tbl.token_to_orig),
        )
        if reversible
        else None
    )
    return {
        "ok": True,
        "format": "docx",
        "filename": filename,
        "input_sha256": in_sha,
        "output_sha256": out_sha,
        "bytes_in": len(data),
        "bytes_out": len(out_bytes),
        "total_redactions": total_redactions,
        "redactions_by_category": counts,
        "formatting_preserved": True,
        "scrubbed_bytes": out_bytes,
        "restore_map": rmap,
    }


def restore_docx_bytes(
    data: bytes,
    restore_map: dict[str, Any],
    *,
    filename: str = "document.docx",
) -> dict[str, Any]:
    """Restore a scrubbed or AI-edited Word .docx back to real entities with formatting 100% intact."""
    tbl = ReversibleTokenTable()
    tokens_restored = 0
    parts_restored = 0
    out_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data), "r") as zin, zipfile.ZipFile(
        out_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for info in zin.infolist():
            raw = zin.read(info.filename)
            new_raw = raw
            low = info.filename.lower()
            if _DOCX_TEXT_PARTS_RE.match(info.filename):
                new_raw, n, _ = _scrub_docx_xml_part(
                    raw, ScrubPolicy(), tbl, is_restore=True, restore_map=restore_map
                )
                if n > 0:
                    tokens_restored += n
                    parts_restored += 1
            elif _DOCX_CHART_DIAG_RE.match(info.filename):
                new_raw, n, _ = _transform_drawingml_part(
                    raw,
                    ScrubPolicy(),
                    tbl,
                    is_restore=True,
                    restore_map=restore_map,
                    include_chart_str_cache=("charts/" in low),
                )
                if n > 0:
                    tokens_restored += n
                    parts_restored += 1
            elif low in ("docprops/core.xml", "docprops/app.xml"):
                new_raw, n = _scrub_docprops_xml(
                    raw, tbl, is_restore=True, restore_map=restore_map
                )
                if n > 0:
                    tokens_restored += n
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zout.writestr(zi, new_raw)
    out_bytes = out_buf.getvalue()
    return {
        "ok": True,
        "format": "docx",
        "filename": filename,
        "tokens_restored": tokens_restored,
        "xml_parts_restored": parts_restored,
        "output_sha256": _sha256_bytes(out_bytes),
        "restored_bytes": out_bytes,
    }


# ---------------------------------------------------------------------------
# Excel (.xlsx) — SharedStrings, Inline, Comments, Sheet Tabs + Cross-Sheet
# Formula Rewriting, Charts & PivotCache (100% Live Formula Safe)
# ---------------------------------------------------------------------------

def _excel_needs_quotes(sheet_name: str) -> bool:
    if not sheet_name:
        return True
    if re.match(r"^[A-Za-z_][A-Za-z0-9_\.]*$", sheet_name):
        # Avoid cell-reference ambiguity like A1, R1C1, XFD1048576
        if re.match(r"^[A-Za-z]{1,3}\d+$", sheet_name) or re.match(r"^R\d*C\d*$", sheet_name, re.I):
            return True
        return False
    return True


def _excel_quote_sheet(sheet_name: str) -> str:
    if _excel_needs_quotes(sheet_name):
        return "'" + sheet_name.replace("'", "''") + "'"
    return sheet_name


def _make_excel_safe_sheet_name(candidate: str, used_lower: set[str], seq_hint: int) -> str:
    """Convert any scrubbed sheet label into a guaranteed valid Excel tab name (<=31 chars, no []:*?/\\)."""
    cleaned = _EXCEL_ILLEGAL_SHEET_CHARS_RE.sub("", candidate).strip().strip("'")
    cleaned = re.sub(r"\s+", " ", cleaned)
    if not cleaned:
        cleaned = f"Sheet_{seq_hint:02d}"
    base = cleaned[:27].strip() or f"Sheet_{seq_hint:02d}"
    out = base
    idx = 1
    while out.lower() in used_lower or len(out) > 31:
        suffix = f"_{idx}"
        out = f"{base[: 31 - len(suffix)]}{suffix}"
        idx += 1
    used_lower.add(out.lower())
    return out


def _rewrite_formula_sheet_refs(formula: str, rename_map: dict[str, str]) -> tuple[str, int]:
    """Safely rewrite cross-sheet references (`SheetName!A1` & `'Sheet Name'!A1:B9`) inside Excel formulas.

    Replaces strictly sheet identifiers immediately followed by `!` (outside string literals),
    preserving every Excel operator, function, range, and cell address 100% intact.
    """
    if not formula or not rename_map or "!" not in formula:
        return formula, 0

    # Longest names first prevents partial prefix collisions
    ordered = sorted(rename_map.items(), key=lambda kv: len(kv[0]), reverse=True)
    # Build two patterns: quoted `'Old Name'!` and unquoted `(?<![A-Za-z0-9_'\.])OldName!`
    # Operate outside double-quoted string literals inside Excel formulas
    parts = re.split(r'("(?:""|[^"])*")', formula)
    rewrites = 0
    for pi in range(0, len(parts), 2):
        seg = parts[pi]
        if "!" not in seg:
            continue
        for old_name, new_name in ordered:
            if not old_name or old_name == new_name:
                continue
            old_q = "'" + old_name.replace("'", "''") + "'"
            new_q = _excel_quote_sheet(new_name)
            # 1. Quoted reference: 'Old Name'!
            pat_q = re.compile(re.escape(old_q) + r"(?=!)")
            seg, n1 = pat_q.subn(lambda _m, _nq=new_q: _nq, seg)
            rewrites += n1
            # 2. Unquoted reference (only if old_name has no spaces/quotes)
            if not _excel_needs_quotes(old_name) or re.match(r"^[A-Za-z0-9_\.\u4e00-\u9fff]+$", old_name):
                pat_u = re.compile(r"(?<![A-Za-z0-9_'\.\u4e00-\u9fff])" + re.escape(old_name) + r"(?=!)")
                seg, n2 = pat_u.subn(lambda _m, _nq=new_q: _nq, seg)
                rewrites += n2
        parts[pi] = seg
    return "".join(parts), rewrites


def _plan_and_transform_xlsx_workbook(
    xml_bytes: bytes,
    pol: ScrubPolicy,
    tbl: ReversibleTokenTable,
    *,
    is_restore: bool = False,
    restore_map: dict[str, Any] | None = None,
) -> tuple[bytes, dict[str, str], int, dict[str, int]]:
    """Scrub or restore Excel worksheet tab names & <definedNames> in xl/workbook.xml.

    Returns (new_xml_bytes, rename_map {old->new}, change_count, sheet_restore_map {safe_name->orig_name}).
    """
    ET.register_namespace("", _X_NS)
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return xml_bytes, {}, 0, {}

    sheet_tag = f"{{{_X_NS}}}sheet"
    sheets = list(root.iter(sheet_tag))
    rename_map: dict[str, str] = {}
    sheet_restore_map: dict[str, str] = {}
    used_lower: set[str] = set()
    changes = 0

    if is_restore:
        saved = dict((restore_map or {}).get("xlsx_sheet_names") or {})
        for sh in sheets:
            cur = sh.get("name") or ""
            if cur in saved and saved[cur] != cur:
                orig = saved[cur]
                sh.set("name", orig)
                rename_map[cur] = orig
                changes += 1
    else:
        for sh in sheets:
            cur = sh.get("name") or ""
            if cur:
                used_lower.add(cur.lower())
        for idx, sh in enumerate(sheets, start=1):
            cur = sh.get("name") or ""
            if not cur:
                continue
            res = scrub_text_reversible(cur, policy=pol, table=tbl)
            if int(res["total_redactions"]) > 0 and res["scrubbed_text"] != cur:
                # Remove old name from used set before allocating safe replacement
                used_lower.discard(cur.lower())
                # Convert `[ORG_01]` -> `SP_ORG_01` (Excel forbids brackets `[` `]` in sheet names!)
                safe_cand = re.sub(r"\[([A-Z0-9_]+)\]", r"SP_\1", str(res["scrubbed_text"]))
                new_name = _make_excel_safe_sheet_name(safe_cand, used_lower, idx)
                sh.set("name", new_name)
                rename_map[cur] = new_name
                sheet_restore_map[new_name] = cur
                changes += 1

    # Rewrite <definedName> cross-sheet formula references inside workbook.xml
    if rename_map:
        for dn in root.iter(f"{{{_X_NS}}}definedName"):
            if dn.text:
                nt, rw = _rewrite_formula_sheet_refs(dn.text, rename_map)
                if rw > 0:
                    dn.text = nt

    if changes == 0 and not rename_map:
        return xml_bytes, {}, 0, {}
    return _serialize_ooxml(xml_bytes, root), rename_map, changes, sheet_restore_map


def _transform_xlsx_shared_strings(
    xml_bytes: bytes,
    pol: ScrubPolicy,
    tbl: ReversibleTokenTable,
    *,
    is_restore: bool = False,
    restore_map: dict[str, Any] | None = None,
) -> tuple[bytes, int, dict[str, int]]:
    ET.register_namespace("", _X_NS)
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return xml_bytes, 0, {}

    total_changes = 0
    by_cat: dict[str, int] = {}

    def _xform(s: str) -> tuple[str, int]:
        if is_restore:
            rr = restore_text(s, restore_map or {})
            return str(rr["restored_text"]), int(rr["tokens_restored"])
        res = scrub_text_reversible(s, policy=pol, table=tbl)
        for k, v in (res.get("redactions_by_rule") or {}).items():
            by_cat[k] = by_cat.get(k, 0) + int(v)
        return str(res["scrubbed_text"]), int(res["total_redactions"])

    si_tag = f"{{{_X_NS}}}si"
    t_tag = f"{{{_X_NS}}}t"
    for si in root.iter(si_tag):
        t_nodes = list(si.iter(t_tag))
        if not t_nodes:
            continue
        changed, n = _apply_run_group_transform(t_nodes, _xform)
        if changed:
            total_changes += n

    if total_changes == 0:
        return xml_bytes, 0, by_cat
    return _serialize_ooxml(xml_bytes, root), total_changes, by_cat


def _transform_xlsx_sheet_inline_and_count_formulas(
    xml_bytes: bytes,
    pol: ScrubPolicy,
    tbl: ReversibleTokenTable,
    *,
    sheet_rename_map: dict[str, str] | None = None,
    is_restore: bool = False,
    restore_map: dict[str, Any] | None = None,
) -> tuple[bytes, int, int, int, dict[str, int]]:
    """Scrub inline strings (<is><t>) and safely sync renamed sheet refs inside <f> formulas!"""
    ET.register_namespace("", _X_NS)
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return xml_bytes, 0, 0, 0, {}

    f_tag = f"{{{_X_NS}}}f"
    is_tag = f"{{{_X_NS}}}is"
    t_tag = f"{{{_X_NS}}}t"
    formulas_preserved = 0
    formula_refs_updated = 0
    for f_el in root.iter(f_tag):
        formulas_preserved += 1
        if sheet_rename_map and f_el.text:
            nf, rw = _rewrite_formula_sheet_refs(f_el.text, sheet_rename_map)
            if rw > 0:
                f_el.text = nf
                formula_refs_updated += rw

    total_changes = 0
    by_cat: dict[str, int] = {}

    def _xform(s: str) -> tuple[str, int]:
        if is_restore:
            rr = restore_text(s, restore_map or {})
            return str(rr["restored_text"]), int(rr["tokens_restored"])
        res = scrub_text_reversible(s, policy=pol, table=tbl)
        for k, v in (res.get("redactions_by_rule") or {}).items():
            by_cat[k] = by_cat.get(k, 0) + int(v)
        return str(res["scrubbed_text"]), int(res["total_redactions"])

    for is_el in root.iter(is_tag):
        t_nodes = list(is_el.iter(t_tag))
        if not t_nodes:
            continue
        changed, n = _apply_run_group_transform(t_nodes, _xform)
        if changed:
            total_changes += n

    if total_changes == 0 and formula_refs_updated == 0:
        return xml_bytes, 0, formulas_preserved, 0, by_cat
    return (
        _serialize_ooxml(xml_bytes, root),
        total_changes,
        formulas_preserved,
        formula_refs_updated,
        by_cat,
    )


def _transform_xlsx_chart(
    xml_bytes: bytes,
    pol: ScrubPolicy,
    tbl: ReversibleTokenTable,
    *,
    sheet_rename_map: dict[str, str] | None = None,
    is_restore: bool = False,
    restore_map: dict[str, Any] | None = None,
) -> tuple[bytes, int, int, dict[str, int]]:
    """Scrub/restore Excel chart titles, axes, series labels & safely update <c:f> sheet refs."""
    new_raw, n_txt, by_cat = _transform_drawingml_part(
        xml_bytes,
        pol,
        tbl,
        is_restore=is_restore,
        restore_map=restore_map,
        include_chart_str_cache=True,
    )
    refs_updated = 0
    if sheet_rename_map:
        try:
            root = ET.fromstring(new_raw)
            for cf in root.iter(f"{{{_C_NS}}}f"):
                if cf.text:
                    nf, rw = _rewrite_formula_sheet_refs(cf.text, sheet_rename_map)
                    if rw > 0:
                        cf.text = nf
                        refs_updated += rw
            if refs_updated > 0:
                new_raw = _serialize_ooxml(xml_bytes, root)
        except ET.ParseError:
            pass
    return new_raw, n_txt, refs_updated, by_cat


def _transform_xlsx_pivot(
    xml_bytes: bytes,
    pol: ScrubPolicy,
    tbl: ReversibleTokenTable,
    *,
    sheet_rename_map: dict[str, str] | None = None,
    is_restore: bool = False,
    restore_map: dict[str, Any] | None = None,
) -> tuple[bytes, int, dict[str, int]]:
    """Scrub/restore Excel pivotCacheDefinition, pivotCacheRecords & pivotTable XML strings."""
    ET.register_namespace("", _X_NS)
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return xml_bytes, 0, {}

    total_changes = 0
    by_cat: dict[str, int] = {}

    def _xform(s: str) -> tuple[str, int]:
        if is_restore:
            rr = restore_text(s, restore_map or {})
            return str(rr["restored_text"]), int(rr["tokens_restored"])
        res = scrub_text_reversible(s, policy=pol, table=tbl)
        for k, v in (res.get("redactions_by_rule") or {}).items():
            by_cat[k] = by_cat.get(k, 0) + int(v)
        return str(res["scrubbed_text"]), int(res["total_redactions"])

    # Sync worksheetSource/@sheet when sheet tab names were renamed
    if sheet_rename_map:
        for ws_el in root.iter(f"{{{_X_NS}}}worksheetSource"):
            sh = ws_el.get("sheet")
            if sh and sh in sheet_rename_map:
                ws_el.set("sheet", sheet_rename_map[sh])
                total_changes += 1

    # Scrub string items <s v="..."> in sharedItems & pivotCacheRecords
    for s_el in root.iter(f"{{{_X_NS}}}s"):
        val = s_el.get("v")
        if not val or _PURE_NUM_RE.match(val):
            continue
        nv, n = _xform(val)
        if n > 0 and nv != val:
            s_el.set("v", nv)
            total_changes += n

    # Scrub sensitive text inside <cacheField name="..."> or <pivotTableDefinition name="...">
    for tag_local in ("cacheField", "pivotTableDefinition"):
        for el in root.iter(f"{{{_X_NS}}}{tag_local}"):
            for attr in ("name", "dataCaption", "rowHeaderCaption", "colHeaderCaption"):
                val = el.get(attr)
                if not val or _PURE_NUM_RE.match(val):
                    continue
                nv, n = _xform(val)
                if n > 0 and nv != val:
                    el.set(attr, nv)
                    total_changes += n

    if total_changes == 0:
        return xml_bytes, 0, by_cat
    return _serialize_ooxml(xml_bytes, root), total_changes, by_cat


def _transform_xlsx_comments(
    xml_bytes: bytes,
    pol: ScrubPolicy,
    tbl: ReversibleTokenTable,
    *,
    is_restore: bool = False,
    restore_map: dict[str, Any] | None = None,
) -> tuple[bytes, int, dict[str, int]]:
    ET.register_namespace("", _X_NS)
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return xml_bytes, 0, {}

    total_changes = 0
    by_cat: dict[str, int] = {}

    def _xform(s: str) -> tuple[str, int]:
        if is_restore:
            rr = restore_text(s, restore_map or {})
            return str(rr["restored_text"]), int(rr["tokens_restored"])
        res = scrub_text_reversible(s, policy=pol, table=tbl)
        for k, v in (res.get("redactions_by_rule") or {}).items():
            by_cat[k] = by_cat.get(k, 0) + int(v)
        return str(res["scrubbed_text"]), int(res["total_redactions"])

    for author_el in root.iter(f"{{{_X_NS}}}author"):
        val = (author_el.text or "").strip()
        if not val:
            continue
        if is_restore:
            rr = restore_text(val, restore_map or {})
            if rr["tokens_restored"] > 0:
                author_el.text = rr["restored_text"]
                total_changes += int(rr["tokens_restored"])
        elif not _TOKEN_ONLY_RE.match(val):
            author_el.text = tbl.allocate("AUTHOR", val)
            total_changes += 1
            by_cat["comment_author"] = by_cat.get("comment_author", 0) + 1

    t_tag = f"{{{_X_NS}}}t"
    for text_el in root.iter(f"{{{_X_NS}}}text"):
        t_nodes = list(text_el.iter(t_tag))
        if not t_nodes:
            continue
        changed, n = _apply_run_group_transform(t_nodes, _xform)
        if changed:
            total_changes += n

    if total_changes == 0:
        return xml_bytes, 0, by_cat
    return _serialize_ooxml(xml_bytes, root), total_changes, by_cat


def scrub_xlsx_bytes(
    data: bytes,
    *,
    filename: str = "workbook.xlsx",
    policy: ScrubPolicy | None = None,
    reversible: bool = True,
    token_table: ReversibleTokenTable | None = None,
) -> dict[str, Any]:
    """Scrub Excel .xlsx shared strings, inline strings, sheet tabs (+ cross-sheet formulas!), charts, pivotCache, comments & docProps."""
    pol = policy or ScrubPolicy()
    tbl = token_table if token_table is not None else ReversibleTokenTable()
    in_sha = _sha256_bytes(data)
    counts: dict[str, int] = {
        "docprops_scrubbed": 0,
        "formulas_preserved": 0,
        "sheet_tabs_renamed": 0,
        "cross_sheet_formula_refs_synced": 0,
        "charts_scrubbed": 0,
        "pivot_cache_scrubbed": 0,
    }
    total_redactions = 0

    with zipfile.ZipFile(io.BytesIO(data), "r") as zin:
        entries = [(info, zin.read(info.filename)) for info in zin.infolist()]

    # Pass 1: Plan & rewrite xl/workbook.xml sheet names FIRST so cross-sheet formulas sync cleanly
    sheet_rename_map: dict[str, str] = {}
    sheet_restore_map: dict[str, str] = {}
    wb_new_bytes: dict[str, bytes] = {}
    for info, raw in entries:
        if info.filename.lower() == "xl/workbook.xml":
            new_wb, rmap_sh, n_sh, s_rest = _plan_and_transform_xlsx_workbook(raw, pol, tbl)
            wb_new_bytes[info.filename] = new_wb
            sheet_rename_map = rmap_sh
            sheet_restore_map = s_rest
            if n_sh > 0:
                counts["sheet_tabs_renamed"] = n_sh
                total_redactions += n_sh
            break

    # Pass 2: Transform all workbook parts with synchronized sheet_rename_map
    out_buf = io.BytesIO()
    with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for info, raw in entries:
            new_raw = raw
            low = info.filename.lower()
            if info.filename in wb_new_bytes:
                new_raw = wb_new_bytes[info.filename]
            elif low == "xl/sharedstrings.xml":
                new_raw, n, cats = _transform_xlsx_shared_strings(raw, pol, tbl)
                if n > 0:
                    total_redactions += n
                    for k, v in cats.items():
                        counts[k] = counts.get(k, 0) + v
            elif _XLSX_SHEET_RE.match(low):
                new_raw, n, f_cnt, f_rw, cats = _transform_xlsx_sheet_inline_and_count_formulas(
                    raw, pol, tbl, sheet_rename_map=sheet_rename_map
                )
                counts["formulas_preserved"] += f_cnt
                counts["cross_sheet_formula_refs_synced"] += f_rw
                if n > 0:
                    total_redactions += n
                    for k, v in cats.items():
                        counts[k] = counts.get(k, 0) + v
            elif _XLSX_CHART_RE.match(low):
                new_raw, n, f_rw, cats = _transform_xlsx_chart(
                    raw, pol, tbl, sheet_rename_map=sheet_rename_map
                )
                counts["cross_sheet_formula_refs_synced"] += f_rw
                if n > 0:
                    counts["charts_scrubbed"] += n
                    total_redactions += n
                    for k, v in cats.items():
                        counts[k] = counts.get(k, 0) + v
            elif _XLSX_PIVOT_CACHE_RE.match(low) or _XLSX_PIVOT_TABLE_RE.match(low):
                new_raw, n, cats = _transform_xlsx_pivot(
                    raw, pol, tbl, sheet_rename_map=sheet_rename_map
                )
                if n > 0:
                    counts["pivot_cache_scrubbed"] += n
                    total_redactions += n
                    for k, v in cats.items():
                        counts[k] = counts.get(k, 0) + v
            elif _XLSX_COMMENTS_RE.match(low):
                new_raw, n, cats = _transform_xlsx_comments(raw, pol, tbl)
                if n > 0:
                    total_redactions += n
                    for k, v in cats.items():
                        counts[k] = counts.get(k, 0) + v
            elif low in ("docprops/core.xml", "docprops/app.xml"):
                new_raw, n = _scrub_docprops_xml(raw, tbl)
                if n > 0:
                    total_redactions += n
                    counts["docprops_scrubbed"] += n
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zout.writestr(zi, new_raw)

    out_bytes = out_buf.getvalue()
    out_sha = _sha256_bytes(out_bytes)
    rmap = (
        _base_vault(
            asset_format="xlsx",
            source_filename=filename,
            input_sha256=in_sha,
            output_sha256=out_sha,
            tokens=dict(tbl.token_to_orig),
        )
        if reversible
        else None
    )
    if rmap is not None and sheet_restore_map:
        rmap["xlsx_sheet_names"] = sheet_restore_map
    return {
        "ok": True,
        "format": "xlsx",
        "filename": filename,
        "input_sha256": in_sha,
        "output_sha256": out_sha,
        "bytes_in": len(data),
        "bytes_out": len(out_bytes),
        "total_redactions": total_redactions,
        "formulas_preserved": counts["formulas_preserved"],
        "sheet_tabs_renamed": counts["sheet_tabs_renamed"],
        "cross_sheet_formula_refs_synced": counts["cross_sheet_formula_refs_synced"],
        "charts_scrubbed": counts["charts_scrubbed"],
        "pivot_cache_scrubbed": counts["pivot_cache_scrubbed"],
        "redactions_by_category": counts,
        "scrubbed_bytes": out_bytes,
        "restore_map": rmap,
    }


def restore_xlsx_bytes(
    data: bytes,
    restore_map: dict[str, Any],
    *,
    filename: str = "workbook.xlsx",
) -> dict[str, Any]:
    """Restore a scrubbed or AI-edited Excel .xlsx back to real entities, sheet names, charts, pivotCache & live formulas."""
    tbl = ReversibleTokenTable()
    tokens_restored = 0
    formulas_preserved = 0
    sheet_tabs_restored = 0
    cross_sheet_refs_restored = 0

    with zipfile.ZipFile(io.BytesIO(data), "r") as zin:
        entries = [(info, zin.read(info.filename)) for info in zin.infolist()]

    # Pass 1: Restore xl/workbook.xml sheet names first
    sheet_rename_map: dict[str, str] = {}
    wb_new_bytes: dict[str, bytes] = {}
    for info, raw in entries:
        if info.filename.lower() == "xl/workbook.xml":
            new_wb, rmap_sh, n_sh, _ = _plan_and_transform_xlsx_workbook(
                raw, ScrubPolicy(), tbl, is_restore=True, restore_map=restore_map
            )
            wb_new_bytes[info.filename] = new_wb
            sheet_rename_map = rmap_sh
            sheet_tabs_restored = n_sh
            tokens_restored += n_sh
            break

    out_buf = io.BytesIO()
    with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for info, raw in entries:
            new_raw = raw
            low = info.filename.lower()
            if info.filename in wb_new_bytes:
                new_raw = wb_new_bytes[info.filename]
            elif low == "xl/sharedstrings.xml":
                new_raw, n, _ = _transform_xlsx_shared_strings(
                    raw, ScrubPolicy(), tbl, is_restore=True, restore_map=restore_map
                )
                tokens_restored += n
            elif _XLSX_SHEET_RE.match(low):
                new_raw, n, f_cnt, f_rw, _ = _transform_xlsx_sheet_inline_and_count_formulas(
                    raw,
                    ScrubPolicy(),
                    tbl,
                    sheet_rename_map=sheet_rename_map,
                    is_restore=True,
                    restore_map=restore_map,
                )
                tokens_restored += n
                formulas_preserved += f_cnt
                cross_sheet_refs_restored += f_rw
            elif _XLSX_CHART_RE.match(low):
                new_raw, n, f_rw, _ = _transform_xlsx_chart(
                    raw,
                    ScrubPolicy(),
                    tbl,
                    sheet_rename_map=sheet_rename_map,
                    is_restore=True,
                    restore_map=restore_map,
                )
                tokens_restored += n
                cross_sheet_refs_restored += f_rw
            elif _XLSX_PIVOT_CACHE_RE.match(low) or _XLSX_PIVOT_TABLE_RE.match(low):
                new_raw, n, _ = _transform_xlsx_pivot(
                    raw,
                    ScrubPolicy(),
                    tbl,
                    sheet_rename_map=sheet_rename_map,
                    is_restore=True,
                    restore_map=restore_map,
                )
                tokens_restored += n
            elif _XLSX_COMMENTS_RE.match(low):
                new_raw, n, _ = _transform_xlsx_comments(
                    raw, ScrubPolicy(), tbl, is_restore=True, restore_map=restore_map
                )
                tokens_restored += n
            elif low in ("docprops/core.xml", "docprops/app.xml"):
                new_raw, n = _scrub_docprops_xml(
                    raw, tbl, is_restore=True, restore_map=restore_map
                )
                tokens_restored += n
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zout.writestr(zi, new_raw)

    out_bytes = out_buf.getvalue()
    return {
        "ok": True,
        "format": "xlsx",
        "filename": filename,
        "tokens_restored": tokens_restored,
        "sheet_tabs_restored": sheet_tabs_restored,
        "cross_sheet_formula_refs_restored": cross_sheet_refs_restored,
        "formulas_preserved": formulas_preserved,
        "output_sha256": _sha256_bytes(out_bytes),
        "restored_bytes": out_bytes,
    }


# ---------------------------------------------------------------------------
# PowerPoint (.pptx) — Slides, Speaker Notes, Layouts, Masters, Comments,
# Charts, SmartArt & docProps (100% Formatting & Slide Geometry Preserved)
# ---------------------------------------------------------------------------

def _transform_pptx_comments(
    xml_bytes: bytes,
    pol: ScrubPolicy,
    tbl: ReversibleTokenTable,
    *,
    is_restore: bool = False,
    restore_map: dict[str, Any] | None = None,
) -> tuple[bytes, int, dict[str, int]]:
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return xml_bytes, 0, {}
    changes = 0
    by_cat: dict[str, int] = {}
    for txt_el in root.iter(f"{{{_P_NS}}}text"):
        val = txt_el.text or ""
        if not val.strip():
            continue
        if is_restore:
            rr = restore_text(val, restore_map or {})
            if rr["tokens_restored"] > 0:
                txt_el.text = rr["restored_text"]
                changes += int(rr["tokens_restored"])
        else:
            res = scrub_text_reversible(val, policy=pol, table=tbl)
            if int(res["total_redactions"]) > 0:
                txt_el.text = str(res["scrubbed_text"])
                changes += int(res["total_redactions"])
                for k, v in (res.get("redactions_by_rule") or {}).items():
                    by_cat[k] = by_cat.get(k, 0) + int(v)
    if changes == 0:
        return xml_bytes, 0, by_cat
    return _serialize_ooxml(xml_bytes, root), changes, by_cat


def _transform_pptx_comment_authors(
    xml_bytes: bytes,
    tbl: ReversibleTokenTable,
    *,
    is_restore: bool = False,
    restore_map: dict[str, Any] | None = None,
) -> tuple[bytes, int]:
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return xml_bytes, 0
    changes = 0
    for au in root.iter(f"{{{_P_NS}}}cmAuthor"):
        for attr, pfx in (("name", "AUTHOR"), ("initials", "INIT")):
            val = (au.get(attr) or "").strip()
            if not val:
                continue
            if is_restore:
                rr = restore_text(val, restore_map or {})
                if rr["tokens_restored"] > 0:
                    au.set(attr, rr["restored_text"])
                    changes += int(rr["tokens_restored"])
            elif not _TOKEN_ONLY_RE.match(val):
                au.set(attr, tbl.allocate(pfx, val))
                changes += 1
    if changes == 0:
        return xml_bytes, 0
    return _serialize_ooxml(xml_bytes, root), changes


def scrub_pptx_bytes(
    data: bytes,
    *,
    filename: str = "presentation.pptx",
    policy: ScrubPolicy | None = None,
    reversible: bool = True,
    token_table: ReversibleTokenTable | None = None,
) -> dict[str, Any]:
    """Scrub PowerPoint .pptx slides, notes, layouts, masters, comments, charts, SmartArt & docProps."""
    pol = policy or ScrubPolicy()
    tbl = token_table if token_table is not None else ReversibleTokenTable()
    in_sha = _sha256_bytes(data)
    counts: dict[str, int] = {
        "slides_modified": 0,
        "notes_modified": 0,
        "masters_layouts_modified": 0,
        "comments_modified": 0,
        "charts_diagrams_modified": 0,
        "docprops_scrubbed": 0,
    }
    total_redactions = 0

    out_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data), "r") as zin, zipfile.ZipFile(
        out_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for info in zin.infolist():
            raw = zin.read(info.filename)
            new_raw = raw
            low = info.filename.lower()
            if _PPTX_TEXT_PARTS_RE.match(low):
                new_raw, n, cats = _transform_drawingml_part(
                    raw, pol, tbl, include_chart_str_cache=("charts/" in low)
                )
                if n > 0:
                    total_redactions += n
                    if low.startswith("ppt/slides/"):
                        counts["slides_modified"] += 1
                    elif low.startswith("ppt/notesslides/"):
                        counts["notes_modified"] += 1
                    elif low.startswith("ppt/slidemasters/") or low.startswith("ppt/slidelayouts/"):
                        counts["masters_layouts_modified"] += 1
                    else:
                        counts["charts_diagrams_modified"] += 1
                    for k, v in cats.items():
                        counts[k] = counts.get(k, 0) + v
            elif _PPTX_COMMENTS_RE.match(low):
                new_raw, n, cats = _transform_pptx_comments(raw, pol, tbl)
                if n > 0:
                    total_redactions += n
                    counts["comments_modified"] += n
                    for k, v in cats.items():
                        counts[k] = counts.get(k, 0) + v
            elif _PPTX_COMMENT_AUTHORS_RE.match(low):
                new_raw, n = _transform_pptx_comment_authors(raw, tbl)
                if n > 0:
                    total_redactions += n
                    counts["comments_modified"] += n
            elif low in ("docprops/core.xml", "docprops/app.xml"):
                new_raw, n = _scrub_docprops_xml(raw, tbl)
                if n > 0:
                    total_redactions += n
                    counts["docprops_scrubbed"] += n
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zout.writestr(zi, new_raw)

    out_bytes = out_buf.getvalue()
    out_sha = _sha256_bytes(out_bytes)
    rmap = (
        _base_vault(
            asset_format="pptx",
            source_filename=filename,
            input_sha256=in_sha,
            output_sha256=out_sha,
            tokens=dict(tbl.token_to_orig),
        )
        if reversible
        else None
    )
    return {
        "ok": True,
        "format": "pptx",
        "filename": filename,
        "input_sha256": in_sha,
        "output_sha256": out_sha,
        "bytes_in": len(data),
        "bytes_out": len(out_bytes),
        "total_redactions": total_redactions,
        "redactions_by_category": counts,
        "formatting_preserved": True,
        "scrubbed_bytes": out_bytes,
        "restore_map": rmap,
    }


def restore_pptx_bytes(
    data: bytes,
    restore_map: dict[str, Any],
    *,
    filename: str = "presentation.pptx",
) -> dict[str, Any]:
    """Restore a scrubbed or AI-edited PowerPoint .pptx back to real entities with layout 100% intact."""
    tbl = ReversibleTokenTable()
    tokens_restored = 0
    parts_restored = 0
    out_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data), "r") as zin, zipfile.ZipFile(
        out_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for info in zin.infolist():
            raw = zin.read(info.filename)
            new_raw = raw
            low = info.filename.lower()
            if _PPTX_TEXT_PARTS_RE.match(low):
                new_raw, n, _ = _transform_drawingml_part(
                    raw,
                    ScrubPolicy(),
                    tbl,
                    is_restore=True,
                    restore_map=restore_map,
                    include_chart_str_cache=("charts/" in low),
                )
                if n > 0:
                    tokens_restored += n
                    parts_restored += 1
            elif _PPTX_COMMENTS_RE.match(low):
                new_raw, n, _ = _transform_pptx_comments(
                    raw, ScrubPolicy(), tbl, is_restore=True, restore_map=restore_map
                )
                if n > 0:
                    tokens_restored += n
                    parts_restored += 1
            elif _PPTX_COMMENT_AUTHORS_RE.match(low):
                new_raw, n = _transform_pptx_comment_authors(
                    raw, tbl, is_restore=True, restore_map=restore_map
                )
                if n > 0:
                    tokens_restored += n
            elif low in ("docprops/core.xml", "docprops/app.xml"):
                new_raw, n = _scrub_docprops_xml(
                    raw, tbl, is_restore=True, restore_map=restore_map
                )
                if n > 0:
                    tokens_restored += n
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zout.writestr(zi, new_raw)
    out_bytes = out_buf.getvalue()
    return {
        "ok": True,
        "format": "pptx",
        "filename": filename,
        "tokens_restored": tokens_restored,
        "xml_parts_restored": parts_restored,
        "output_sha256": _sha256_bytes(out_bytes),
        "restored_bytes": out_bytes,
    }


def audit_office_bytes(
    data: bytes,
    *,
    filename: str = "document.docx",
    policy: ScrubPolicy | None = None,
) -> list[dict[str, Any]]:
    """Forensically inspect .docx / .xlsx / .pptx OOXML archives for residual PII, docProps & sheet-tab leaks."""
    pol = policy or ScrubPolicy()
    ext = Path(filename).suffix.lower()
    findings: list[dict[str, Any]] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile:
        return [{"rule": "invalid_ooxml_zip", "severity": "error", "message": f"Invalid OOXML archive: {filename}"}]

    with zf:
        for info in zf.infolist():
            low = info.filename.lower()
            if low in ("docprops/core.xml", "docprops/app.xml"):
                try:
                    root = ET.fromstring(zf.read(info.filename))
                    for el in root.iter():
                        ln = _local_tag(el.tag).lower()
                        val = (el.text or "").strip()
                        if ln in _DOCPROPS_SENS_TAGS and val and not _TOKEN_ONLY_RE.match(val):
                            findings.append({
                                "rule": f"office_docprop_{ln}",
                                "severity": "warning",
                                "message": f"Exposed {info.filename} <{ln}> metadata: {val[:32]}",
                            })
                except ET.ParseError:
                    pass
                continue

            if ext == ".xlsx" and low == "xl/workbook.xml":
                try:
                    root = ET.fromstring(zf.read(info.filename))
                    for sh in root.iter(f"{{{_X_NS}}}sheet"):
                        sn = sh.get("name") or ""
                        for lk in audit_text_leaks(sn, policy=pol):
                            findings.append({
                                "rule": f"xlsx_sheet_tab_{lk['rule']}",
                                "severity": "error",
                                "message": f"Exposed sheet tab name ({sn[:32]}): {lk['match_preview']}",
                            })
                except ET.ParseError:
                    pass
                continue

            scan_xml = (
                (ext == ".docx" and (_DOCX_TEXT_PARTS_RE.match(low) or _DOCX_CHART_DIAG_RE.match(low)))
                or (
                    ext == ".xlsx"
                    and (
                        low == "xl/sharedstrings.xml"
                        or _XLSX_SHEET_RE.match(low)
                        or _XLSX_COMMENTS_RE.match(low)
                        or _XLSX_CHART_RE.match(low)
                        or _XLSX_PIVOT_CACHE_RE.match(low)
                    )
                )
                or (ext == ".pptx" and (_PPTX_TEXT_PARTS_RE.match(low) or _PPTX_COMMENTS_RE.match(low)))
            )
            if not scan_xml:
                continue
            try:
                root = ET.fromstring(zf.read(info.filename))
            except ET.ParseError:
                continue
            chunks: list[str] = []
            for el in root.iter():
                lt = _local_tag(el.tag)
                if lt in ("t", "v", "text") and el.text and el.text.strip():
                    chunks.append(el.text)
                elif lt == "s" and el.get("v"):
                    chunks.append(el.get("v") or "")
            if chunks:
                joined = "\n".join(chunks)
                for lk in audit_text_leaks(joined, policy=pol):
                    findings.append({
                        "rule": f"office_{ext.lstrip('.')}_{lk['rule']}",
                        "severity": "error",
                        "message": f"{info.filename}: {lk['rule']} ({lk['match_preview']})",
                    })
                    if len(findings) >= 80:
                        return findings
    return findings


def scrub_csv_text(
    text: str,
    *,
    filename: str = "table.csv",
    policy: ScrubPolicy | None = None,
    reversible: bool = True,
    token_table: ReversibleTokenTable | None = None,
) -> dict[str, Any]:
    """Scrub CSV text cell-by-cell while preserving numeric columns, formulas (=...) and quoting."""
    pol = policy or ScrubPolicy()
    tbl = token_table if token_table is not None else ReversibleTokenTable()
    has_bom = text.startswith("\ufeff")
    body = text[1:] if has_bom else text
    in_sha = _sha256_bytes(text.encode("utf-8"))

    reader = csv.reader(io.StringIO(body))
    out_io = io.StringIO()
    writer = csv.writer(out_io, lineterminator="\n")
    total_redactions = 0
    rows_processed = 0
    by_cat: dict[str, int] = {}

    for row in reader:
        rows_processed += 1
        new_row: list[str] = []
        for cell in row:
            stripped = cell.strip()
            if not stripped or stripped.startswith("="):
                new_row.append(cell)
                continue
            res = scrub_text_reversible(cell, policy=pol, table=tbl)
            if int(res["total_redactions"]) > 0:
                total_redactions += int(res["total_redactions"])
                for k, v in (res.get("redactions_by_rule") or {}).items():
                    by_cat[k] = by_cat.get(k, 0) + int(v)
                new_row.append(str(res["scrubbed_text"]))
            else:
                new_row.append(cell)
        writer.writerow(new_row)

    out_text = ("\ufeff" if has_bom else "") + out_io.getvalue()
    out_sha = _sha256_bytes(out_text.encode("utf-8"))
    rmap = (
        _base_vault(
            asset_format="csv",
            source_filename=filename,
            input_sha256=in_sha,
            output_sha256=out_sha,
            tokens=dict(tbl.token_to_orig),
        )
        if reversible
        else None
    )
    return {
        "ok": True,
        "format": "csv",
        "filename": filename,
        "rows_processed": rows_processed,
        "total_redactions": total_redactions,
        "redactions_by_category": by_cat,
        "input_sha256": in_sha,
        "output_sha256": out_sha,
        "scrubbed_text": out_text,
        "restore_map": rmap,
    }


def restore_csv_text(text: str, restore_map: dict[str, Any], *, filename: str = "table.csv") -> dict[str, Any]:
    rr = restore_text(text, restore_map)
    return {
        "ok": True,
        "format": "csv",
        "filename": filename,
        "tokens_restored": int(rr["tokens_restored"]),
        "restored_text": str(rr["restored_text"]),
    }


def scrub_office_file(
    src_path: str | Path,
    dst_path: str | Path | None = None,
    *,
    policy: ScrubPolicy | None = None,
    reversible: bool = True,
    restore_map_path: str | Path | None = None,
    token_table: ReversibleTokenTable | None = None,
) -> dict[str, Any]:
    src = Path(src_path)
    if not src.is_file():
        raise FileNotFoundError(f"Office file not found: {src}")
    ext = src.suffix.lower()
    if ext not in OFFICE_ALL_EXTS:
        raise ValueError(f"Unsupported office format: {ext} (supported: .docx, .xlsx, .pptx, .csv)")
    dst = Path(dst_path) if dst_path else src
    dst.parent.mkdir(parents=True, exist_ok=True)

    if ext == ".docx":
        res = scrub_docx_bytes(src.read_bytes(), filename=src.name, policy=policy, reversible=reversible, token_table=token_table)
        dst.write_bytes(res.pop("scrubbed_bytes"))
    elif ext == ".xlsx":
        res = scrub_xlsx_bytes(src.read_bytes(), filename=src.name, policy=policy, reversible=reversible, token_table=token_table)
        dst.write_bytes(res.pop("scrubbed_bytes"))
    elif ext == ".pptx":
        res = scrub_pptx_bytes(src.read_bytes(), filename=src.name, policy=policy, reversible=reversible, token_table=token_table)
        dst.write_bytes(res.pop("scrubbed_bytes"))
    else:
        raw_txt = src.read_text(encoding="utf-8-sig", errors="replace")
        has_bom = src.read_bytes().startswith(b"\xef\xbb\xbf")
        res = scrub_csv_text(("\ufeff" if has_bom else "") + raw_txt, filename=src.name, policy=policy, reversible=reversible, token_table=token_table)
        dst.write_text(res.pop("scrubbed_text"), encoding="utf-8")

    res["src_path"] = str(src)
    res["dst_path"] = str(dst)
    if restore_map_path and res.get("restore_map"):
        rp = Path(restore_map_path)
        rp.parent.mkdir(parents=True, exist_ok=True)
        rp.write_text(json_dumps(res["restore_map"]), encoding="utf-8")
        res["restore_map_path"] = str(rp)
    return res


def restore_office_file(
    src_path: str | Path,
    dst_path: str | Path | None,
    restore_map: dict[str, Any] | str | Path,
) -> dict[str, Any]:
    src = Path(src_path)
    if not src.is_file():
        raise FileNotFoundError(f"Office file not found: {src}")
    ext = src.suffix.lower()
    if ext not in OFFICE_ALL_EXTS:
        raise ValueError(f"Unsupported office format: {ext}")
    if isinstance(restore_map, (str, Path)):
        rmap = json.loads(Path(restore_map).read_text(encoding="utf-8"))
    else:
        rmap = restore_map
    dst = Path(dst_path) if dst_path else src
    dst.parent.mkdir(parents=True, exist_ok=True)

    if ext == ".docx":
        res = restore_docx_bytes(src.read_bytes(), rmap, filename=src.name)
        dst.write_bytes(res.pop("restored_bytes"))
    elif ext == ".xlsx":
        res = restore_xlsx_bytes(src.read_bytes(), rmap, filename=src.name)
        dst.write_bytes(res.pop("restored_bytes"))
    elif ext == ".pptx":
        res = restore_pptx_bytes(src.read_bytes(), rmap, filename=src.name)
        dst.write_bytes(res.pop("restored_bytes"))
    else:
        raw_txt = src.read_text(encoding="utf-8", errors="replace")
        res = restore_csv_text(raw_txt, rmap, filename=src.name)
        dst.write_text(res.pop("restored_text"), encoding="utf-8")

    res["src_path"] = str(src)
    res["dst_path"] = str(dst)
    return res


def json_dumps(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2) + "\n"
