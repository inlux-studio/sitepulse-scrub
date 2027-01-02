"""Pro CAD PDF Deep Redactor (`pip install sitepulse-scrub[cad]`).

v0.17.0 Dual-Mode Architecture:
  - `mode="hybrid"` (Vector-Preserving Hybrid CAD Redaction):
    Physically burns ONLY detected sensitive zones (title blocks, color/monochrome PE seals,
    90-deg plot stamps, perimeter company logo images, cover-sheet orgs, vector PII & scanned OCR)
    via PyMuPDF `add_redact_annot` + `apply_redactions(images=PDF_REDACT_IMAGE_PIXELS,
    graphics=PDF_REDACT_LINE_ART_REMOVE_IF_COVERED, text=PDF_REDACT_TEXT_REMOVE)`.
    Keeps 100% of remaining CAD vector linework, dimensions & rebar callouts infinitely sharp at
    5x-10x smaller file size while stripping all `/Info`, XMP, embedded files, annotations & mailto links,
    then forensically verifying 0 residual PII or custom blocklist leaks.
  - `mode="raster"` (Extreme 0-Text-Layer Air-Gapped DOT/CMMC Mode):
    Rebuilds a 100% zero-metadata, zero-text-layer raster PDF verified by `inspect_pdf_binary`.
"""
from __future__ import annotations

import io
import re
from pathlib import Path
from typing import Any

from .binary_audit import inspect_pdf_binary
from .licensing import require_entitlement, verify_license
from .rules import ScrubPolicy, load_cad_template
from .text_scrubber import audit_text_leaks

_SEAL_ANCHOR_RE = re.compile(
    r"\b(?:EXPIRES|PROFESSIONAL\s+(?:ENGINEER|LAND\s+SURVEYOR)|REGISTERED\s+PROFESSIONAL|ENGINEER\s+OF\s+RECORD)\b",
    re.IGNORECASE,
)
_OCR_ROLE_HEADER_RE = re.compile(
    r"(?:\b(?:DRAWN|CHECKED|DESIGNED|APPROVED|PREPARED|REVIEWED|SEALED|SIGNED|SUBMITTED|PLOTTED)\s+BY\b|"
    r"\b(?:CLIENT|OWNER|CONTRACTOR|CONSULTANT|ARCHITECT|ENGINEER\s+OF\s+RECORD|PROJECT\s+ENGINEER|SURVEYOR)\b|"
    r"\b(?:BEARBEITET|GEZEICHNET|GEPR\u00dcFT|AUFTRAGGEBER|BAUHERR)\b|"
    r"(?:\u4f5c\u6210\u8005|\u7167\u67fb|\u767a\u6ce8\u8005|\u8a2d\u8a08\u8005|\u8a2d\u8a08\u4eba|\u76e3\u9020|\u627f\u652c\u5ee0\u5546|\u59d4\u8a17\u55ae\u4f4d|\u7e6a\u5716|\u8907\u6838|\u6838\u5b9a))",
    re.IGNORECASE,
)
_OCR_TECH_CALLOUT_RE = re.compile(
    r"^(?:SCALE\b|SHEET\s+\d|SECTION\s+[A-Z0-9]|DETAIL\s+[A-Z0-9]|PLAN\b|ELEVATION\b|NOTES?\b|TYP\.?$|REV\.?\s*[A-Z0-9]?$|"
    r"\d+(?:\.\d+)?\s*(?:mm|cm|m|in|ft|kN|MPa|psi|kgf)\b|[#D\u00d8\u03a6]\d+\s*@\s*\d+)",
    re.IGNORECASE,
)
_OCR_ALPHA_OR_CJK_RE = re.compile(r"[A-Za-z\u00c0-\u024f\u3040-\u30ff\u4e00-\u9fff]{2,}")
_PLOT_STAMP_TEXT_RE = re.compile(
    r"(?:\b(?:DRAWN|CHECKED|DESIGNED|APPROVED|PREPARED|REVIEWED|SEALED|SIGNED|SUBMITTED|PLOTTED)\s+BY\b|"
    r"\b(?:PLOT\s*(?:DATE|TIME|STAMP|BY)|FILE\s*(?:NAME|PATH)|DRAWING\s*FILE|DWG\s*NAME|SAVED\s*BY|USER\s*NAME)\b|"
    r"(?:[A-Za-z]:\\|\\\\[A-Za-z0-9._-]+\\|/(?:Users|home|Volumes)/)[^\s]{3,}|"
    r"\b\d{1,2}:\d{2}(?::\d{2})?\s*(?:AM|PM)\b|"
    r"\b(?:0?[1-9]|1[0-2])/(?:0?[1-9]|[12]\d|3[01])/(?:19|20)?\d{2}\b)",
    re.IGNORECASE,
)
_COVER_SHEET_MARKER_RE = re.compile(
    r"\b(?:COVER\s+SHEET|TITLE\s+SHEET|INDEX\s+OF\s+(?:DRAWINGS|SHEETS)|PROJECT\s+TITLE|"
    r"CONSTRUCTION\s+PLANS|CONTRACT\s+PLANS|BID\s+SET|ISSUED\s+FOR\s+(?:BID|CONSTRUCTION|PERMIT)|"
    r"PREPARED\s+FOR|SUBMITTED\s+TO|OWNER|CLIENT)\b|"
    r"(?:\u5DE5\u7A0B\u540D\u7A31|\u4E3B\u8FA6\u6A5F\u95DC|\u8A2D\u8A08\u55AE\u4F4D|\u76E3\u9020\u55AE\u4F4D|\u627F\u652C\u5EE0\u5546|\u5C01\u9762|\u5716\u76EE\u9304|\u5DE5\u7A0B\u5716\u8AAA)",
    re.IGNORECASE,
)
_COVER_ORG_OR_OWNER_RE = re.compile(
    r"\b(?:CITY\s+OF|COUNTY\s+OF|STATE\s+OF|DEPARTMENT\s+OF|AUTHORITY|COMMISSION|"
    r"WATER\s+DISTRICT|TRANSIT|PORT\s+OF|MUNICIPAL|CORPORATION|ASSOCIATES|PARTNERS|"
    r"CONSULTANTS?|ENGINEERS?|ARCHITECTS?|CONSTRUCTORS?|BUILDERS?|CONTRACTORS?|LLC|INC\.?|LTD\.?|GMBH|P\.C\.|LLP)\b|"
    r"(?:\u5E02\u653F\u5E9C|\u7E23\u653F\u5E9C|\u6C34\u5229\u8655|\u6C34\u5229\u5C40|\u5DE5\u52D9\u5C40|\u516C\u5712\u8655|"
    r"\u5DE5\u7A0B\u9867\u554F|\u71DF\u9020|\u5EFA\u7BC9\u5E2B|\u6280\u5E2B\u4E8B\u52D9\u6240|\u80A1\u4EFD|\u5DE5\u7A0B\u540D\u7A31|\u696D\u4E3B|\u59D4\u8A17\u55AE\u4F4D)",
    re.IGNORECASE,
)
_SENSITIVE_URI_RE = re.compile(r"^(?:mailto:|file:|\\\\)|(?:@|c:\\|/users/|/volumes/)", re.IGNORECASE)


def _clamp(x1: float, y1: float, x2: float, y2: float, w: int, h: int) -> list[int]:
    ix1 = max(0, min(w - 1, int(round(x1))))
    iy1 = max(0, min(h - 1, int(round(y1))))
    ix2 = max(ix1 + 1, min(w, int(round(x2))))
    iy2 = max(iy1 + 1, min(h, int(round(y2))))
    return [ix1, iy1, ix2, iy2]


def _merge_boxes_px(boxes: list[list[int]], pad: int = 2) -> list[list[int]]:
    """Merge overlapping pixel boxes into clean minimal rectangles."""
    merged: list[list[int]] = []
    for b in sorted(boxes, key=lambda r: (r[0], r[1])):
        did = False
        for m in merged:
            if not (b[2] + pad < m[0] or b[0] - pad > m[2] or b[3] + pad < m[1] or b[1] - pad > m[3]):
                m[0] = min(m[0], b[0])
                m[1] = min(m[1], b[1])
                m[2] = max(m[2], b[2])
                m[3] = max(m[3], b[3])
                did = True
                break
        if not did:
            merged.append(list(b))
    return merged


def _detect_corner_logo_images(page: Any, zoom: float, w: int, h: int) -> list[list[int]]:
    """Detect embedded raster company logos / signature stamps in sheet perimeter zones.

    Catches pure-image firm logos placed in top corners, bottom strips, or non-standard title
    blocks (which have 0 text layer) while ignoring full-page scanned sheet backgrounds (>40% area).
    """
    rect = page.rect
    pw, ph = float(max(rect.width, 1.0)), float(max(rect.height, 1.0))
    page_area = pw * ph
    boxes: list[list[int]] = []
    try:
        imgs = page.get_image_info(xrefs=True) or []
    except Exception:
        return []

    for info in imgs:
        bbox = info.get("bbox")
        if not bbox or len(bbox) < 4:
            continue
        x0, y0, x1, y1 = [float(v) for v in bbox[:4]]
        iw, ih = max(0.0, x1 - x0), max(0.0, y1 - y0)
        area_frac = (iw * ih) / page_area
        if area_frac < 0.0004 or area_frac > 0.22:
            # Skip tiny 1px artifacts and large site photos / full-page scans
            continue
        nx0, ny0, nx1, ny1 = x0 / pw, y0 / ph, x1 / pw, y1 / ph
        in_top_banner = ny1 <= 0.16 and (nx0 <= 0.35 or nx1 >= 0.65)
        in_bottom_strip = ny0 >= 0.78
        in_right_strip = nx0 >= 0.78
        in_bottom_left_corner = nx1 <= 0.30 and ny0 >= 0.76
        if in_top_banner or in_bottom_strip or in_right_strip or in_bottom_left_corner:
            boxes.append(_clamp(x0 * zoom - 6, y0 * zoom - 6, x1 * zoom + 6, y1 * zoom + 6, w, h))
    return boxes


def _detect_protruding_seals(bgr: Any, cv2: Any, np: Any) -> list[list[int]]:
    """Detect red/blue circular or rectangular PE/approval stamps in perimeter title zones."""
    h, w = bgr.shape[:2]
    hsv = cv2.cvtColor(bgr, cv2.COLOR_BGR2HSV)
    m_red1 = cv2.inRange(hsv, np.array([0, 70, 50]), np.array([12, 255, 255]))
    m_red2 = cv2.inRange(hsv, np.array([165, 70, 50]), np.array([180, 255, 255]))
    m_blue = cv2.inRange(hsv, np.array([95, 70, 50]), np.array([135, 255, 255]))
    mask = cv2.bitwise_or(cv2.bitwise_or(m_red1, m_red2), m_blue)

    roi_mask = np.zeros_like(mask)
    roi_mask[int(h * 0.68) :, :] = mask[int(h * 0.68) :, :]
    roi_mask[:, int(w * 0.78) :] = mask[:, int(w * 0.78) :]

    kernel = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (15, 15))
    closed = cv2.morphologyEx(roi_mask, cv2.MORPH_CLOSE, kernel)
    cnts, _ = cv2.findContours(closed, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)

    boxes: list[list[int]] = []
    for c in cnts:
        x, y, cw, ch = cv2.boundingRect(c)
        if cw >= 35 and ch >= 35 and cw <= w * 0.30 and ch <= h * 0.25:
            ar = cw / float(ch)
            patch_fill = float((roi_mask[y : y + ch, x : x + cw] > 0).mean())
            if 0.45 <= ar <= 2.4 and patch_fill >= 0.08 and ((y + ch) > h * 0.74 or (x + cw) > w * 0.84):
                boxes.append(_clamp(x - 16, y - 16, x + cw + 16, y + ch + 16, w, h))

    merged: list[list[int]] = []
    pad = max(14, int(min(w, h) * 0.012))
    for b in sorted(boxes, key=lambda r: (r[0], r[1])):
        did_merge = False
        for m in merged:
            if not (b[2] + pad < m[0] or b[0] - pad > m[2] or b[3] + pad < m[1] or b[1] - pad > m[3]):
                m[0] = min(m[0], b[0])
                m[1] = min(m[1], b[1])
                m[2] = max(m[2], b[2])
                m[3] = max(m[3], b[3])
                did_merge = True
                break
        if not did_merge:
            merged.append(list(b))
    return merged[:12]


def _detect_monochrome_perimeter_seals(bgr: Any, cv2: Any, np: Any) -> list[list[int]]:
    """Detect monochrome B&W circular/framed PE/PLS seals above the title block (even with 0 OCR)."""
    h, w = bgr.shape[:2]
    if w < 300 or h < 300:
        return []
    rx0, rx1 = int(w * 0.70), int(w * 0.996)
    ry0, ry1 = int(h * 0.46), int(h * 0.86)
    roi = bgr[ry0:ry1, rx0:rx1]
    if roi.size == 0:
        return []
    gray = cv2.cvtColor(roi, cv2.COLOR_BGR2GRAY)
    dark = (gray < 175).astype(np.uint8)
    k = max(5, int(round(w / 240.0)))
    kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (k, k))
    closed = cv2.morphologyEx(dark * 255, cv2.MORPH_CLOSE, kernel)
    cnts, _ = cv2.findContours(closed, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)

    boxes: list[list[int]] = []
    for c in cnts:
        lx, ly, cw, ch = cv2.boundingRect(c)
        nx1, ny1 = (rx0 + lx) / float(w), (ry0 + ly) / float(h)
        nx2, ny2 = (rx0 + lx + cw) / float(w), (ry0 + ly + ch) / float(h)
        bw_n, bh_n = nx2 - nx1, ny2 - ny1
        ar = cw / float(max(1, ch))
        if nx1 < 0.745 or ny1 < 0.475 or nx2 < 0.85:
            continue
        if not (0.055 <= bw_n <= 0.24 and 0.075 <= bh_n <= 0.26 and 0.50 <= ar <= 2.15):
            continue
        patch = dark[ly : ly + ch, lx : lx + cw]
        dark_ratio = float(patch.mean())
        row_cov = float((patch.sum(axis=1) > 0).mean())
        col_cov = float((patch.sum(axis=0) > 0).mean())
        my, mx = max(1, ch // 2), max(1, cw // 2)
        min_quad = min(
            float(patch[:my, :mx].mean()),
            float(patch[:my, mx:].mean()),
            float(patch[my:, :mx].mean()),
            float(patch[my:, mx:].mean()),
        )
        if 0.095 <= dark_ratio <= 0.65 and row_cov >= 0.82 and col_cov >= 0.80 and min_quad >= 0.035:
            pad_x = int(round(w * 0.007))
            pad_y = int(round(h * 0.009))
            boxes.append(_clamp(rx0 + lx - pad_x, ry0 + ly - pad_y, rx0 + lx + cw + pad_x, ry0 + ly + ch + pad_y, w, h))
    return boxes


def _detect_margin_plot_stamps_visual(bgr: Any, cv2: Any, np: Any) -> list[list[int]]:
    """Detect outer-margin rotated plot stamps (DRAWN BY / Plot Date / File Paths) on raster sheets."""
    h, w = bgr.shape[:2]
    if w < 200 or h < 200:
        return []
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    dark = (gray < 175).astype(np.uint8)

    scan_x0 = max(2, int(w * 0.003))
    scan_x1 = max(scan_x0 + 8, int(w * 0.036))
    y_top, y_bot = int(h * 0.02), int(h * 0.98)
    col_dens = dark[y_top:y_bot, scan_x0:scan_x1].mean(axis=0)
    frame_cols = np.where(col_dens > 0.45)[0]
    if len(frame_cols) > 0:
        eff_x1 = max(scan_x0 + 2, scan_x0 + int(frame_cols[0]) - 2)
    else:
        eff_x1 = int(w * 0.033)

    if eff_x1 <= scan_x0 + 3:
        return []

    strip = dark[y_top:y_bot, scan_x0:eff_x1]
    if len(frame_cols) == 0:
        gutter_x0 = eff_x1
        gutter_x1 = min(w, eff_x1 + max(4, int(w * 0.008)))
        if dark[y_top:y_bot, gutter_x0:gutter_x1].mean() > 0.08:
            return []

    k_h = max(18, int(h * 0.022))
    k_w = max(5, int(w * 0.005))
    kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (k_w, k_h))
    closed = cv2.morphologyEx(strip * 255, cv2.MORPH_CLOSE, kernel)
    cnts, _ = cv2.findContours(closed, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)

    boxes: list[list[int]] = []
    for c in cnts:
        cx, cy, cw, ch = cv2.boundingRect(c)
        if ch >= int(h * 0.042) and cw >= 4 and cw <= int(w * 0.026):
            pad_x = max(8, int(w * 0.005))
            pad_y = max(10, int(h * 0.008))
            bx1 = scan_x0 + cx - pad_x
            by1 = y_top + cy - pad_y
            bx2 = min(eff_x1 + 2, scan_x0 + cx + cw + pad_x)
            by2 = y_top + cy + ch + pad_y
            boxes.append(_clamp(bx1, by1, bx2, by2, w, h))
    return boxes


def _verify_hybrid_pdf_redaction(pdf_path: Path, pol: ScrubPolicy) -> dict[str, Any]:
    """Forensic post-redaction audit for Vector-Preserving Hybrid CAD PDFs."""
    try:
        import pymupdf as fitz  # type: ignore
    except ImportError:
        import fitz  # type: ignore

    doc = fitz.open(str(pdf_path))
    kw_lower = [k.lower() for k in pol.cad_keywords if k]
    text_leaks: list[dict[str, Any]] = []
    vector_drawings = 0
    total_preserved_chars = 0
    sens_meta: list[str] = []
    sens_links = 0
    try:
        _SENS_META_KEYS = {"author", "creator", "title", "subject", "keywords", "creationDate", "modDate"}
        for k, v in (doc.metadata or {}).items():
            if v and (k in _SENS_META_KEYS or (k == "producer" and not str(v).lower().startswith("mupdf"))):
                sens_meta.append(f"{k}={str(v)[:48]}")
        for pg_idx, pg in enumerate(doc):
            vector_drawings += len(pg.get_drawings())
            ptxt = pg.get_text("text") or ""
            total_preserved_chars += len(ptxt.strip())
            for lk in audit_text_leaks(ptxt, policy=pol):
                text_leaks.append({"page": pg_idx + 1, "rule": lk["rule"], "preview": lk["match_preview"]})
            for lnk in (pg.get_links() or []):
                uri = str(lnk.get("uri") or "")
                if uri and _SENSITIVE_URI_RE.search(uri):
                    sens_links += 1
        embedded_files = int(doc.embfile_count()) if hasattr(doc, "embfile_count") else 0
    finally:
        doc.close()

    clean = len(text_leaks) == 0 and len(sens_meta) == 0 and sens_links == 0 and embedded_files == 0
    return {
        "valid_pdf": True,
        "mode": "hybrid_vector_preserving",
        "vector_drawings_preserved": vector_drawings,
        "preserved_technical_chars": total_preserved_chars,
        "residual_pii_leaks": text_leaks[:20],
        "residual_pii_count": len(text_leaks),
        "metadata_fields": sens_meta,
        "sensitive_links": sens_links,
        "embedded_files": embedded_files,
        "clean": clean,
    }


def redact_cad_pdf(
    src_pdf: str | Path,
    dst_pdf: str | Path,
    *,
    policy: ScrubPolicy | None = None,
    template_path: str | Path | None = None,
    license_key: str | None = None,
    allow_network: bool = True,
    jpeg_quality: int = 88,
    output_format: str = "png",
    use_ocr: bool | None = None,
    ocr_mode: str = "auto",
    allow_free_page1: bool = False,
    max_mb: float | None = 25.0,
    mode: str = "raster",
    redact_corner_logos: bool = True,
) -> dict[str, Any]:
    """Deep-redact a CAD PDF in either Vector-Preserving Hybrid (`mode='hybrid'`) or 0-Text Raster (`mode='raster'`).

    - `mode="hybrid"`: Physically removes text/pixels/line-art ONLY inside detected sensitive boxes via
      PyMuPDF `apply_redactions(images=PDF_REDACT_IMAGE_PIXELS, graphics=PDF_REDACT_LINE_ART_REMOVE_IF_COVERED)`.
      Preserves 100% razor-sharp vector linework & dimensions at 5x-10x smaller size, strips `/Info`, XMP,
      annotations, embedded files & sensitive URIs, and forensically audits 0 residual PII leaks.
    - `mode="raster"`: Rebuilds a 0-metadata, 0-text-layer raster PDF for extreme air-gapped CMMC/DOT mandates.
    - Licensed Pro/Team keys unlock unlimited multi-page CAD PDFs.
    - When `allow_free_page1=True`, unlicensed Free users get Page 1 redacted cleanly with 0 watermarks.
    """
    eff_mode = str(mode or "raster").strip().lower()
    if eff_mode not in {"hybrid", "raster"}:
        eff_mode = "raster"

    if allow_free_page1:
        lic = verify_license(license_key, allow_network=allow_network)
        is_pro = lic.allows("redact_cad")
    else:
        lic = require_entitlement("redact_cad", license_key, allow_network=allow_network)
        is_pro = True
    try:
        import cv2  # type: ignore
        try:
            import pymupdf as fitz  # type: ignore
        except ImportError:
            import fitz  # type: ignore
        import numpy as np  # type: ignore
        from PIL import Image  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "CAD PDF redaction requires the `[cad]` extra. Run:\n"
            '  pip install "sitepulse-scrub[cad]" && sitepulse-scrub doctor'
        ) from exc

    pol = policy or ScrubPolicy()
    if template_path:
        tpl = load_cad_template(template_path)
        if tpl.get("zones"):
            pol.cad_custom_zones = tpl["zones"]
    text_rules = pol.compile_text_rules()
    kw_lower = [k.lower() for k in pol.cad_keywords if k]
    src = Path(src_pdf)
    dst = Path(dst_pdf)
    if not src.is_file():
        raise FileNotFoundError(f"CAD PDF not found: {src}")
    src_size_bytes = src.stat().st_size

    eff_ocr_mode = (
        "always"
        if use_ocr is True
        else ("off" if use_ocr is False else str(ocr_mode or "auto").strip().lower())
    )
    if eff_ocr_mode not in {"auto", "always", "off"}:
        eff_ocr_mode = "auto"

    ocr_engine = None
    ocr_init_attempted = False

    def _get_ocr_engine() -> Any:
        nonlocal ocr_engine, ocr_init_attempted
        if ocr_init_attempted:
            return ocr_engine
        ocr_init_attempted = True
        try:
            from rapidocr_onnxruntime import RapidOCR  # type: ignore

            ocr_engine = RapidOCR(det_box_thresh=0.35, det_unclip_ratio=1.8)
        except ImportError:
            ocr_engine = None
        return ocr_engine

    if eff_ocr_mode == "always":
        _get_ocr_engine()

    in_doc = fitz.open(str(src))
    total_source_pages = len(in_doc)
    pages_to_process = total_source_pages if is_pro else min(1, total_source_pages)
    pages_locked_free = max(0, total_source_pages - pages_to_process)
    out_doc = fitz.open()
    page_stats: list[dict[str, Any]] = []
    scanned_pages_detected: list[int] = []
    rendered_pages_cache: list[tuple[Any, float, float]] = []

    try:
        if eff_mode == "hybrid":
            # Copy only the permitted pages into a fresh PDF so original vector streams stay 100% lossless!
            out_doc.insert_pdf(in_doc, from_page=0, to_page=pages_to_process - 1)

        for page_idx in range(pages_to_process):
            page = in_doc[page_idx]
            rect = page.rect
            zoom = pol.cad_target_width / float(max(rect.width, rect.height, 1.0))
            zoom = max(2.0, min(4.2, zoom))

            vector_boxes: list[list[float]] = []
            stamp_vector_boxes: list[list[float]] = []
            mono_seal_boxes: list[list[float]] = []
            raw_vector_words = 0
            try:
                words = page.get_text("words") or []
                raw_vector_words = len(words)
                if raw_vector_words < 40:
                    scanned_pages_detected.append(page_idx + 1)
                for wx0, wy0, wx1, wy1, wtxt, *_ in words:
                    wt = str(wtxt or "").strip()
                    if not wt:
                        continue
                    wlow = wt.lower()
                    hit_kw = any(k in wlow for k in kw_lower)
                    hit_rx = any(rx.search(wt) for _, rx, _ in text_rules)
                    if hit_kw or hit_rx:
                        vector_boxes.append([wx0 * zoom, wy0 * zoom, wx1 * zoom, wy1 * zoom])

                pdict = page.get_text("dict") or {}
                left_narrow_spans: list[tuple[float, float, float, float]] = []
                right_narrow_spans: list[tuple[float, float, float, float]] = []
                for blk in pdict.get("blocks", []):
                    if blk.get("type") != 0:
                        continue
                    for ln in blk.get("lines", []):
                        spans = ln.get("spans", [])
                        line_txt = " ".join(str(sp.get("text", "")).strip() for sp in spans if str(sp.get("text", "")).strip())
                        if not line_txt or not ln.get("bbox"):
                            continue
                        lx0, ly0, lx1, ly1 = ln["bbox"]
                        nx0, ny0, nx1, ny1 = lx0 / max(1.0, rect.width), ly0 / max(1.0, rect.height), lx1 / max(1.0, rect.width), ly1 / max(1.0, rect.height)
                        dir_v = ln.get("dir", (1.0, 0.0))
                        is_rotated = abs(float(dir_v[1])) > 0.5
                        in_outer_margin = nx1 < 0.045 or nx0 > 0.958 or ny1 < 0.035 or ny0 > 0.965

                        if pol.cad_redact_plot_stamps:
                            if nx1 < 0.036 and (nx1 - nx0) < 0.028 and ny0 > 0.015 and ny1 < 0.96:
                                left_narrow_spans.append((lx0, ly0, lx1, ly1))
                            elif nx0 > 0.964 and (nx1 - nx0) < 0.028 and ny0 > 0.015 and ny1 < 0.96:
                                right_narrow_spans.append((lx0, ly0, lx1, ly1))

                            if (is_rotated and (nx1 < 0.048 or nx0 > 0.955)) or (in_outer_margin and _PLOT_STAMP_TEXT_RE.search(line_txt)):
                                stamp_vector_boxes.append([lx0 * zoom, ly0 * zoom, lx1 * zoom, ly1 * zoom])

                        if pol.cad_redact_seals and _SEAL_ANCHOR_RE.search(line_txt) and nx0 > 0.72 and ny0 > 0.48:
                            ax1 = max(0.0, nx0 - 0.012) * rect.width * zoom
                            ay1 = max(0.0, ny0 - 0.165) * rect.height * zoom
                            ax2 = min(0.995, max(nx1 + 0.115, nx0 + 0.145)) * rect.width * zoom
                            ay2 = min(0.995, ny1 + 0.018) * rect.height * zoom
                            mono_seal_boxes.append([ax1, ay1, ax2, ay2])

                        llow = line_txt.lower()
                        matched_snippets: list[str] = []
                        for _, rx, _ in text_rules:
                            for m in rx.finditer(line_txt):
                                matched_snippets.append(m.group(0))
                        line_hit_kw = any(k in llow for k in kw_lower)
                        if matched_snippets or line_hit_kw:
                            found_tight = False
                            for snip in matched_snippets:
                                try:
                                    for r in page.search_for(snip, clip=fitz.Rect(ln["bbox"])):
                                        vector_boxes.append([r.x0 * zoom, r.y0 * zoom, r.x1 * zoom, r.y1 * zoom])
                                        found_tight = True
                                except Exception:
                                    pass
                            if not found_tight:
                                vector_boxes.append([lx0 * zoom, ly0 * zoom, lx1 * zoom, ly1 * zoom])

                for col_spans in (left_narrow_spans, right_narrow_spans):
                    if len(col_spans) < 4:
                        continue
                    col_spans.sort(key=lambda b: b[1])
                    clusters: list[list[tuple[float, float, float, float]]] = [[col_spans[0]]]
                    for sp in col_spans[1:]:
                        prev = clusters[-1][-1]
                        if (sp[1] - prev[3]) <= rect.height * 0.048 and abs(sp[0] - prev[0]) <= rect.width * 0.018:
                            clusters[-1].append(sp)
                        else:
                            clusters.append([sp])
                    for cl in clusters:
                        if len(cl) >= 4:
                            cx0 = min(b[0] for b in cl)
                            cy0 = min(b[1] for b in cl)
                            cx1 = max(b[2] for b in cl)
                            cy1 = max(b[3] for b in cl)
                            if (cy1 - cy0) >= rect.height * 0.035:
                                stamp_vector_boxes.append([cx0 * zoom, cy0 * zoom, cx1 * zoom, cy1 * zoom])
            except Exception:
                pass

            pix = page.get_pixmap(matrix=fitz.Matrix(zoom, zoom), alpha=False)
            rgb = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, 3)
            bgr = cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
            h, w = bgr.shape[:2]
            is_landscape = w >= h

            # 1. Title-block & custom template preset blackout
            title_boxes = [
                _clamp(z[0] * w, z[1] * h, z[2] * w, z[3] * h, w, h)
                for z in pol.cad_title_zones(is_landscape)
            ]

            # 2. Protruding PE/agency seal detection
            seal_boxes = _detect_protruding_seals(bgr, cv2, np) if pol.cad_redact_seals else []
            if pol.cad_redact_seals:
                for ms in mono_seal_boxes:
                    seal_boxes.append(_clamp(ms[0], ms[1], ms[2], ms[3], w, h))
                for vs in _detect_monochrome_perimeter_seals(bgr, cv2, np):
                    seal_boxes.append(vs)

            # 2b. Outer-margin rotated plot-stamp detection
            plot_stamp_boxes: list[list[int]] = []
            if pol.cad_redact_plot_stamps:
                for sb in stamp_vector_boxes:
                    plot_stamp_boxes.append(_clamp(sb[0] - 12, sb[1] - 12, sb[2] + 12, sb[3] + 12, w, h))
                for vb in _detect_margin_plot_stamps_visual(bgr, cv2, np):
                    plot_stamp_boxes.append(vb)

            # 2c. v0.17 Perimeter embedded logo/signature image detection
            logo_boxes = _detect_corner_logo_images(page, zoom, w, h) if redact_corner_logos else []

            # 3. Vector PII & Cover-sheet & optional OCR canvas PII boxes
            pad_vec_x = 4 if eff_mode == "hybrid" else 12
            pad_vec_y = 3 if eff_mode == "hybrid" else 8
            canvas_pii_boxes = [
                _clamp(vx1 - pad_vec_x, vy1 - pad_vec_y, vx2 + pad_vec_x, vy2 + pad_vec_y, w, h)
                for vx1, vy1, vx2, vy2 in vector_boxes
            ]

            page_text_sample = ""
            try:
                page_text_sample = page.get_text("text") or ""
            except Exception:
                page_text_sample = ""
            n_drawings_pg = 0
            try:
                n_drawings_pg = len(page.get_drawings())
            except Exception:
                n_drawings_pg = 0
            is_cover_sheet = bool(
                (page_idx == 0 and total_source_pages >= 2 and (n_drawings_pg < 220 or _COVER_SHEET_MARKER_RE.search(page_text_sample)))
                or _COVER_SHEET_MARKER_RE.search(page_text_sample)
            )
            if is_cover_sheet and page_text_sample.strip():
                try:
                    pdict_cov = page.get_text("dict") or {}
                    for blk in pdict_cov.get("blocks", []):
                        if blk.get("type") != 0:
                            continue
                        for ln in blk.get("lines", []):
                            spans = ln.get("spans", [])
                            ltxt = " ".join(str(sp.get("text", "")).strip() for sp in spans if str(sp.get("text", "")).strip())
                            if not ltxt or not ln.get("bbox"):
                                continue
                            lx0, ly0, lx1, ly1 = ln["bbox"]
                            if _COVER_ORG_OR_OWNER_RE.search(ltxt) or _COVER_SHEET_MARKER_RE.search(ltxt):
                                canvas_pii_boxes.append(_clamp(lx0 * zoom - 8, ly0 * zoom - 5, lx1 * zoom + 8, ly1 * zoom + 5, w, h))
                except Exception:
                    pass

            should_run_ocr = (
                eff_ocr_mode == "always"
                or (eff_ocr_mode == "auto" and (raw_vector_words < 40 or (is_cover_sheet and raw_vector_words < 80)))
            )
            page_ocr_engine = _get_ocr_engine() if should_run_ocr else None
            page_ocr_boxes = 0
            if page_ocr_engine is not None:
                ocr_scale = min(1.0, 2200.0 / float(max(w, h)))
                inp = (
                    cv2.resize(bgr, (int(w * ocr_scale), int(h * ocr_scale)), interpolation=cv2.INTER_AREA)
                    if ocr_scale < 1.0
                    else bgr
                )
                ocr_res, _ = page_ocr_engine(inp)
                if ocr_res:
                    parsed_ocr: list[tuple[str, float, float, float, float]] = []
                    for poly, txt, conf in ocr_res:
                        if conf < 0.35:
                            continue
                        t = str(txt or "").strip()
                        if not t:
                            continue
                        xs = [pt[0] / ocr_scale for pt in poly]
                        ys = [pt[1] / ocr_scale for pt in poly]
                        parsed_ocr.append((t, min(xs), min(ys), max(xs), max(ys)))

                    if not is_cover_sheet and any(_COVER_SHEET_MARKER_RE.search(t) for t, *_ in parsed_ocr):
                        is_cover_sheet = True
                    hit_indices: set[int] = set()
                    role_hdr_indices: list[int] = []
                    for oi, (t, _x1, _y1, _x2, _y2) in enumerate(parsed_ocr):
                        if _OCR_ROLE_HEADER_RE.search(t):
                            role_hdr_indices.append(oi)
                            hit_indices.add(oi)
                        elif is_cover_sheet and (_COVER_ORG_OR_OWNER_RE.search(t) or _COVER_SHEET_MARKER_RE.search(t)):
                            role_hdr_indices.append(oi)
                            hit_indices.add(oi)
                        elif any(k in t.lower() for k in kw_lower) or any(rx.search(t) for _, rx, _ in text_rules):
                            hit_indices.add(oi)

                    for hi in role_hdr_indices:
                        _, hx1, hy1, hx2, hy2 = parsed_ocr[hi]
                        hh = max(12.0, hy2 - hy1)
                        hw = max(24.0, hx2 - hx1)
                        hmid_y = (hy1 + hy2) * 0.5
                        for cj, (ct, cx1, cy1, cx2, cy2) in enumerate(parsed_ocr):
                            if cj == hi or cj in hit_indices:
                                continue
                            if len(ct) < 2 or len(ct) > 72 or _OCR_TECH_CALLOUT_RE.search(ct):
                                continue
                            if not _OCR_ALPHA_OR_CJK_RE.search(ct):
                                continue
                            dy_below = cy1 - hy2
                            below_ok = (
                                -hh * 0.25 <= dy_below <= max(hh * 2.8, h * 0.052)
                                and (
                                    (min(hx2, cx2) - max(hx1, cx1)) > -max(hw * 0.35, w * 0.04)
                                    or abs(cx1 - hx1) <= max(hw * 1.4, w * 0.16)
                                )
                            )
                            cmid_y = (cy1 + cy2) * 0.5
                            right_ok = abs(cmid_y - hmid_y) <= max(hh * 0.8, 14.0) and (hx2 - hh * 0.5) <= cx1 <= (hx2 + w * 0.22)
                            if below_ok or right_ok:
                                hit_indices.add(cj)

                    for oi in sorted(hit_indices):
                        _, bx1, by1, bx2, by2 = parsed_ocr[oi]
                        px = max(10, int((bx2 - bx1) * 0.14))
                        py = max(8, int((by2 - by1) * 0.32))
                        canvas_pii_boxes.append(_clamp(bx1 - px, by1 - py, bx2 + px, by2 + py, w, h))
                        page_ocr_boxes += 1

            all_boxes_px = title_boxes + seal_boxes + plot_stamp_boxes + logo_boxes + canvas_pii_boxes

            if eff_mode == "hybrid":
                # Vector-Preserving Hybrid CAD Redaction: physically burn ONLY redaction rects!
                out_pg = out_doc[page_idx]
                merged_px = _merge_boxes_px(all_boxes_px, pad=2)
                for idx_b, (bx1, by1, bx2, by2) in enumerate(merged_px):
                    pt_rect = fitz.Rect(bx1 / zoom, by1 / zoom, bx2 / zoom, by2 / zoom)
                    pt_rect = pt_rect & out_pg.rect
                    if pt_rect.is_empty or pt_rect.width < 1.0 or pt_rect.height < 1.0:
                        continue
                    is_title = bool(title_boxes) and any(
                        abs(bx1 - tb[0]) <= 6 and abs(by1 - tb[1]) <= 6 for tb in title_boxes
                    )
                    banner = "[TITLE BLOCK REDACTED | VECTOR PRESERVED]" if (is_title and pt_rect.width >= 140 and pt_rect.height >= 26) else ""
                    out_pg.add_redact_annot(
                        pt_rect,
                        text=banner,
                        fontsize=7,
                        fill=(0.067, 0.071, 0.086),
                        text_color=(0.92, 0.93, 0.95),
                    )
                out_pg.apply_redactions(
                    images=fitz.PDF_REDACT_IMAGE_PIXELS,
                    graphics=fitz.PDF_REDACT_LINE_ART_REMOVE_IF_COVERED,
                    text=fitz.PDF_REDACT_TEXT_REMOVE,
                )
                # Strip residual comments/annotations & sensitive links (mailto/local paths)
                try:
                    for annot in list(out_pg.annots() or []):
                        out_pg.delete_annot(annot)
                except Exception:
                    pass
                try:
                    for lnk in list(out_pg.get_links() or []):
                        uri = str(lnk.get("uri") or "")
                        if uri and _SENSITIVE_URI_RE.search(uri):
                            out_pg.delete_link(lnk)
                except Exception:
                    pass
                # Draw subtle 0.6pt architectural hairline borders around burned title blocks
                for tb in title_boxes:
                    tr = fitz.Rect(tb[0] / zoom, tb[1] / zoom, tb[2] / zoom, tb[3] / zoom) & out_pg.rect
                    if not tr.is_empty:
                        out_pg.draw_rect(tr, color=(0.43, 0.46, 0.51), width=0.6)
            else:
                # Extreme 0-Text Raster Mode
                work = bgr.copy()

                def _paint_architectural_redaction(img: Any, x1: int, y1: int, x2: int, y2: int) -> None:
                    cv2.rectangle(img, (x1, y1), (x2, y2), (22, 18, 17), thickness=-1)
                    bw, bh = x2 - x1, y2 - y1
                    if bw >= 28 and bh >= 20:
                        step = max(14, min(28, int(min(bw, bh) / 10)))
                        for offset in range(-bh, bw, step):
                            px1, py1 = x1 + offset, y1
                            px2, py2 = x1 + offset + bh, y2
                            if px1 < x1:
                                py1 += (x1 - px1)
                                px1 = x1
                            if px2 > x2:
                                py2 -= (px2 - x2)
                                px2 = x2
                            if px1 < x2 and px2 > x1 and py1 < y2 and py2 > y1:
                                cv2.line(img, (int(px1), int(py1)), (int(px2), int(py2)), (36, 33, 31), 1, cv2.LINE_AA)
                    cv2.rectangle(img, (x1, y1), (x2, y2), (130, 117, 110), thickness=1)

                for bx1, by1, bx2, by2 in all_boxes_px:
                    _paint_architectural_redaction(work, bx1, by1, bx2, by2)

                if title_boxes:
                    tb = title_boxes[0]
                    if (tb[2] - tb[0]) >= 220 and (tb[3] - tb[1]) >= 40:
                        banner_txt = pol.cad_banner_text
                        if "Free" in banner_txt or "SitePulse Guard" in banner_txt:
                            banner_txt = "[TITLE BLOCK REDACTED | ZERO-TEXT RASTER]"
                        cv2.putText(
                            work,
                            banner_txt,
                            (tb[0] + 18, min(tb[3] - 18, tb[1] + 40)),
                            cv2.FONT_HERSHEY_SIMPLEX,
                            max(0.50, min(0.78, (tb[2] - tb[0]) / 1350.0)),
                            (242, 238, 236),
                            1,
                            cv2.LINE_AA,
                        )

                out_rgb = cv2.cvtColor(work, cv2.COLOR_BGR2RGB)
                buf = io.BytesIO()
                fmt_clean = str(output_format or "png").strip().lower()
                if fmt_clean == "jpeg":
                    Image.fromarray(out_rgb).save(buf, format="JPEG", quality=jpeg_quality, optimize=True)
                else:
                    Image.fromarray(out_rgb).save(buf, format="PNG", compress_level=4)
                pw, ph = float(rect.width), float(rect.height)
                pg = out_doc.new_page(width=pw, height=ph)
                pg.insert_image(fitz.Rect(0, 0, pw, ph), stream=buf.getvalue())
                if max_mb is not None and float(max_mb) > 0:
                    rendered_pages_cache.append((out_rgb, pw, ph))

            page_stats.append({
                "page": page_idx + 1,
                "width": w,
                "height": h,
                "mode": eff_mode,
                "title_zones_masked": len(title_boxes),
                "seals_redacted": len(seal_boxes),
                "plot_stamps_redacted": len(plot_stamp_boxes),
                "corner_logos_redacted": len(logo_boxes),
                "canvas_pii_redacted": len(canvas_pii_boxes),
                "ocr_boxes_redacted": page_ocr_boxes,
                "cover_sheet_detected": is_cover_sheet,
                "vector_drawings_in_source": n_drawings_pg,
            })

        dst.parent.mkdir(parents=True, exist_ok=True)
        # Strip all PDF metadata, XMP, embedded files, and sensitive bookmarks/TOC
        try:
            out_doc.del_xml_metadata()
        except Exception:
            pass
        out_doc.set_metadata({})
        if eff_mode == "hybrid":
            try:
                if hasattr(out_doc, "embfile_names"):
                    for ef in list(out_doc.embfile_names()):
                        out_doc.embfile_del(ef)
            except Exception:
                pass
            try:
                toc = out_doc.get_toc() or []
                if toc:
                    cleaned_toc = [
                        [lvl, f"Sheet {pg_num}" if audit_text_leaks(title, policy=pol) else title, pg_num]
                        for lvl, title, pg_num in toc
                    ]
                    out_doc.set_toc(cleaned_toc)
            except Exception:
                pass
        out_doc.save(str(dst), garbage=4, deflate=True, clean=True)
    finally:
        in_doc.close()
        out_doc.close()

    eff_output_format = "hybrid-vector-pdf" if eff_mode == "hybrid" else ("jpeg" if str(output_format or "png").strip().lower() == "jpeg" else "png")
    size_guard_applied = False
    max_bytes = int(float(max_mb) * 1024 * 1024) if (max_mb is not None and float(max_mb) > 0) else 0
    if eff_mode == "raster" and max_bytes > 0 and dst.stat().st_size > max_bytes and rendered_pages_cache:
        for q_try, max_dim_try, gray_try, label_fmt in (
            (84, 0, True, "grayscale-jpeg-q84"),
            (72, 2200, True, "grayscale-jpeg-q72-2200px"),
            (60, 1600, True, "grayscale-jpeg-q60-1600px"),
        ):
            opt_doc = fitz.open()
            try:
                for rgb_arr, pw, ph in rendered_pages_cache:
                    pil_img = Image.fromarray(rgb_arr)
                    if gray_try:
                        pil_img = pil_img.convert("L")
                    if max_dim_try and max(pil_img.width, pil_img.height) > max_dim_try:
                        sc = max_dim_try / float(max(pil_img.width, pil_img.height))
                        pil_img = pil_img.resize(
                            (max(1, int(round(pil_img.width * sc))), max(1, int(round(pil_img.height * sc)))),
                            Image.LANCZOS,
                        )
                    obuf = io.BytesIO()
                    pil_img.save(obuf, format="JPEG", quality=q_try, optimize=True)
                    opg = opt_doc.new_page(width=pw, height=ph)
                    opg.insert_image(fitz.Rect(0, 0, pw, ph), stream=obuf.getvalue())
                try:
                    opt_doc.del_xml_metadata()
                except Exception:
                    pass
                opt_doc.set_metadata({})
                opt_doc.save(str(dst), garbage=4, deflate=True, clean=True)
            finally:
                opt_doc.close()
            size_guard_applied = True
            eff_output_format = label_fmt
            if dst.stat().st_size <= max_bytes:
                break

    out_bytes = dst.stat().st_size
    if eff_mode == "hybrid":
        post_check = _verify_hybrid_pdf_redaction(dst, pol)
        verified_clean = bool(post_check["clean"])
    else:
        post_check = inspect_pdf_binary(dst.read_bytes())
        verified_clean = bool(post_check["clean"])

    ocr_warning = (
        f"Detected {len(scanned_pages_detected)} scanned/low-text page(s) ({scanned_pages_detected}) but RapidOCR is not installed. "
        'Install lightweight offline OCR via `pip install "sitepulse-scrub[ocr]"` (zero PyTorch) or use Browser Studio Local Scan OCR.'
        if (scanned_pages_detected and ocr_engine is None)
        else ""
    )
    free_notice = (
        f"Free mode redacted Page 1 cleanly (unwatermarked); {pages_locked_free} additional page(s) require Guard Pro ($29/mo) or Team ($99/mo): https://starter.sitepulsefoundry.com/#licensing"
        if pages_locked_free > 0
        else ""
    )
    return {
        "source": str(src),
        "output": str(dst),
        "mode": eff_mode,
        "vector_preserved": eff_mode == "hybrid",
        "license_tier": lic.tier,
        "free_page1_mode": not is_pro,
        "pages_in_source": total_source_pages,
        "pages_processed": len(page_stats),
        "pages_locked_free_tier": pages_locked_free,
        "free_tier_notice": free_notice,
        "preset": pol.preset,
        "output_format": eff_output_format,
        "source_size_bytes": src_size_bytes,
        "output_size_bytes": out_bytes,
        "output_size_mb": round(out_bytes / (1024 * 1024), 3),
        "max_mb_target": max_mb,
        "size_guard_applied": size_guard_applied,
        "custom_template_applied": bool(pol.cad_custom_zones),
        "scanned_pages_detected": scanned_pages_detected,
        "ocr_mode": eff_ocr_mode,
        "ocr_used": ocr_engine is not None,
        "ocr_recommendation": ocr_warning,
        "page_stats": page_stats,
        "verified_zero_pii_and_metadata": verified_clean,
        "verified_zero_text_and_metadata": bool(post_check["clean"]) if eff_mode == "raster" else verified_clean,
        "post_audit": post_check,
    }
