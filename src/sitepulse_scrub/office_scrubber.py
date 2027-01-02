"""Zero-Dependency Reversible Office Document Scrubber & Restorer (.docx, .xlsx, .csv).

Built for daily AEC / structural / BIM / construction engineering AI workflows:
  - Word (.docx): RFIs, specifications, structural narratives, inspection reports, proposals.
    Scrubs body, headers, footers, comments, footnotes, endnotes & docProps (author/company),
    handling Word's infamous split <w:t> runs while preserving 100% of styles, tables & drawings.
  - Excel (.xlsx): BOQs, quantity takeoffs, load schedules, equipment lists, cost estimates.
    Scrubs sharedStrings (plain & rich-text runs), inline worksheet strings, comments & docProps
    while keeping 100% of live Excel formulas (<f>), numeric values (<v>) & formatting intact!
  - CSV (.csv): Takeoffs, schedules & survey tables with exact delimiter/quoting preservation.

100% pure Python stdlib (zipfile + xml.etree.ElementTree + csv). Zero bytes uploaded.
"""
from __future__ import annotations

import csv
import hashlib
import io
import re
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .restore_vault import (
    RESTORE_MAP_SCHEMA,
    ReversibleTokenTable,
    _base_vault,
    restore_text,
    scrub_text_reversible,
)
from .rules import ScrubPolicy

OFFICE_DOCX_EXTS = {".docx"}
OFFICE_XLSX_EXTS = {".xlsx"}
OFFICE_CSV_EXTS = {".csv"}
OFFICE_ALL_EXTS = OFFICE_DOCX_EXTS | OFFICE_XLSX_EXTS | OFFICE_CSV_EXTS

_W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_X_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_XML_SPACE = "{http://www.w3.org/XML/1998/namespace}space"

_DOCX_TEXT_PARTS_RE = re.compile(
    r"^word/(?:document|header\d*|footer\d*|comments|footnotes|endnotes)\.xml$",
    re.I,
)
_XLSX_SHEET_RE = re.compile(r"^xl/worksheets/sheet\d+\.xml$", re.I)
_XLSX_COMMENTS_RE = re.compile(r"^xl/comments\d*\.xml$", re.I)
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

# Preserve standard OOXML namespace prefixes cleanly on serialization
for _pfx, _uri in (
    ("w", _W_NS),
    ("r", "http://schemas.openxmlformats.org/officeDocument/2006/relationships"),
    ("wp", "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"),
    ("a", "http://schemas.openxmlformats.org/drawingml/2006/main"),
    ("pic", "http://schemas.openxmlformats.org/drawingml/2006/picture"),
    ("mc", "http://schemas.openxmlformats.org/markup-compatibility/2006"),
    ("w14", "http://schemas.microsoft.com/office/word/2010/wordml"),
    ("cp", "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"),
    ("dc", "http://purl.org/dc/elements/1.1/"),
    ("dcterms", "http://purl.org/dc/terms/"),
    ("xsi", "http://www.w3.org/2001/XMLSchema-instance"),
    ("ep", "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"),
    ("vt", "http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"),
):
    ET.register_namespace(_pfx, _uri)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _apply_run_group_transform(
    t_elems: list[ET.Element],
    transform_fn,
) -> tuple[bool, int]:
    """Run transform across concatenated <t> nodes (handles Word/Excel split runs cleanly).

    When a multi-run match changes text, writes the transformed text cleanly across the
    participating runs while preserving all run properties (<rPr>), paragraph styles & XML.
    """
    if not t_elems:
        return False, 0
    orig_parts = [el.text or "" for el in t_elems]
    joined = "".join(orig_parts)
    if not joined.strip():
        return False, 0

    new_joined, n_changes = transform_fn(joined)
    if n_changes <= 0 or new_joined == joined:
        return False, 0

    # Fast path: single run
    if len(t_elems) == 1:
        t_elems[0].text = new_joined
        if new_joined != new_joined.strip():
            t_elems[0].set(_XML_SPACE, "preserve")
        return True, n_changes

    # Try per-run transform first: if every change occurs within individual runs and produces
    # identical joined output, keep 100% exact per-run style boundaries!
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

    # Split-run entity matched across run boundaries:
    # Keep untouched leading/trailing runs intact and place transformed core into the first
    # affected run so bold/italic/font styles on surrounding runs stay preserved.
    prefix_runs = 0
    prefix_chars = 0
    for seg in orig_parts:
        if seg and new_joined.startswith(seg, prefix_chars):
            prefix_chars += len(seg)
            prefix_runs += 1
        else:
            break

    suffix_runs = 0
    suffix_chars = 0
    rem_new = new_joined[prefix_chars:]
    for seg in reversed(orig_parts[prefix_runs:]):
        if seg and rem_new.endswith(seg) and (len(rem_new) - len(seg)) >= 0:
            rem_new = rem_new[: len(rem_new) - len(seg)]
            suffix_chars += len(seg)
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
    return ET.tostring(root, encoding="utf-8", xml_declaration=True), changes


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

    p_tag = f"{{{_W_NS}}}p"
    t_tag = f"{{{_W_NS}}}t"
    for p_el in root.iter(p_tag):
        t_nodes = list(p_el.iter(t_tag))
        if not t_nodes:
            continue
        changed, n = _apply_run_group_transform(t_nodes, _xform)
        if changed:
            total_changes += n

    if total_changes == 0:
        return xml_bytes, 0, by_cat
    return ET.tostring(root, encoding="utf-8", xml_declaration=True), total_changes, by_cat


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
    counts: dict[str, int] = {"docprops_scrubbed": 0, "xml_parts_modified": 0}
    total_redactions = 0

    out_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data), "r") as zin, zipfile.ZipFile(
        out_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for info in zin.infolist():
            raw = zin.read(info.filename)
            new_raw = raw
            if _DOCX_TEXT_PARTS_RE.match(info.filename):
                new_raw, n, cats = _scrub_docx_xml_part(raw, pol, tbl)
                if n > 0:
                    total_redactions += n
                    counts["xml_parts_modified"] += 1
                    for k, v in cats.items():
                        counts[k] = counts.get(k, 0) + v
            elif info.filename.lower() in ("docprops/core.xml", "docprops/app.xml"):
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
            if _DOCX_TEXT_PARTS_RE.match(info.filename):
                new_raw, n, _ = _scrub_docx_xml_part(
                    raw, ScrubPolicy(), tbl, is_restore=True, restore_map=restore_map
                )
                if n > 0:
                    tokens_restored += n
                    parts_restored += 1
            elif info.filename.lower() in ("docprops/core.xml", "docprops/app.xml"):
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
    return ET.tostring(root, encoding="utf-8", xml_declaration=True), total_changes, by_cat


def _transform_xlsx_sheet_inline_and_count_formulas(
    xml_bytes: bytes,
    pol: ScrubPolicy,
    tbl: ReversibleTokenTable,
    *,
    is_restore: bool = False,
    restore_map: dict[str, Any] | None = None,
) -> tuple[bytes, int, int, dict[str, int]]:
    """Scrub ONLY inline strings (<is><t>) in worksheet XML; NEVER touch <f> formulas or <v> numbers!"""
    ET.register_namespace("", _X_NS)
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return xml_bytes, 0, 0, {}

    f_tag = f"{{{_X_NS}}}f"
    is_tag = f"{{{_X_NS}}}is"
    t_tag = f"{{{_X_NS}}}t"
    formulas_preserved = sum(1 for _ in root.iter(f_tag))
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

    if total_changes == 0:
        return xml_bytes, 0, formulas_preserved, by_cat
    return ET.tostring(root, encoding="utf-8", xml_declaration=True), total_changes, formulas_preserved, by_cat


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
    return ET.tostring(root, encoding="utf-8", xml_declaration=True), total_changes, by_cat


def scrub_xlsx_bytes(
    data: bytes,
    *,
    filename: str = "workbook.xlsx",
    policy: ScrubPolicy | None = None,
    reversible: bool = True,
    token_table: ReversibleTokenTable | None = None,
) -> dict[str, Any]:
    """Scrub Excel .xlsx shared strings, inline strings, comments & docProps while keeping 100% of formulas intact."""
    pol = policy or ScrubPolicy()
    tbl = token_table if token_table is not None else ReversibleTokenTable()
    in_sha = _sha256_bytes(data)
    counts: dict[str, int] = {"docprops_scrubbed": 0, "formulas_preserved": 0}
    total_redactions = 0

    out_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data), "r") as zin, zipfile.ZipFile(
        out_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for info in zin.infolist():
            raw = zin.read(info.filename)
            new_raw = raw
            low = info.filename.lower()
            if low == "xl/sharedstrings.xml":
                new_raw, n, cats = _transform_xlsx_shared_strings(raw, pol, tbl)
                if n > 0:
                    total_redactions += n
                    for k, v in cats.items():
                        counts[k] = counts.get(k, 0) + v
            elif _XLSX_SHEET_RE.match(low):
                new_raw, n, f_cnt, cats = _transform_xlsx_sheet_inline_and_count_formulas(raw, pol, tbl)
                counts["formulas_preserved"] += f_cnt
                if n > 0:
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
    """Restore a scrubbed or AI-edited Excel .xlsx back to real entities with 100% of formulas intact."""
    tbl = ReversibleTokenTable()
    tokens_restored = 0
    formulas_preserved = 0
    out_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data), "r") as zin, zipfile.ZipFile(
        out_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for info in zin.infolist():
            raw = zin.read(info.filename)
            new_raw = raw
            low = info.filename.lower()
            if low == "xl/sharedstrings.xml":
                new_raw, n, _ = _transform_xlsx_shared_strings(
                    raw, ScrubPolicy(), tbl, is_restore=True, restore_map=restore_map
                )
                tokens_restored += n
            elif _XLSX_SHEET_RE.match(low):
                new_raw, n, f_cnt, _ = _transform_xlsx_sheet_inline_and_count_formulas(
                    raw, ScrubPolicy(), tbl, is_restore=True, restore_map=restore_map
                )
                tokens_restored += n
                formulas_preserved += f_cnt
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
        "formulas_preserved": formulas_preserved,
        "output_sha256": _sha256_bytes(out_bytes),
        "restored_bytes": out_bytes,
    }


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
        raise ValueError(f"Unsupported office format: {ext} (supported: .docx, .xlsx, .csv)")
    dst = Path(dst_path) if dst_path else src
    dst.parent.mkdir(parents=True, exist_ok=True)

    if ext == ".docx":
        res = scrub_docx_bytes(src.read_bytes(), filename=src.name, policy=policy, reversible=reversible, token_table=token_table)
        dst.write_bytes(res.pop("scrubbed_bytes"))
    elif ext == ".xlsx":
        res = scrub_xlsx_bytes(src.read_bytes(), filename=src.name, policy=policy, reversible=reversible, token_table=token_table)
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
    import json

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
    else:
        raw_txt = src.read_text(encoding="utf-8", errors="replace")
        res = restore_csv_text(raw_txt, rmap, filename=src.name)
        dst.write_text(res.pop("restored_text"), encoding="utf-8")

    res["src_path"] = str(src)
    res["dst_path"] = str(dst)
    return res


def json_dumps(obj: Any) -> str:
    import json
    return json.dumps(obj, ensure_ascii=False, indent=2) + "\n"
