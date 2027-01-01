"""Pro CAD PDF Deep Redactor (`pip install sitepulse-scrub[cad]`).

Removes engineering drawing title blocks (ISO-19650, ANSI-US, APAC-Metric presets),
detects protruding red/blue PE and agency seals via HSV geometry, redacts pre-raster
vector PII/coordinates, optionally scans rasterized canvas text via RapidOCR, and
rebuilds a zero-metadata, zero-text-layer raster PDF verified by binary_audit.
"""
from __future__ import annotations

import io
from pathlib import Path
from typing import Any

from .binary_audit import inspect_pdf_binary
from .licensing import require_entitlement
from .rules import ScrubPolicy


def _clamp(x1: float, y1: float, x2: float, y2: float, w: int, h: int) -> list[int]:
    ix1 = max(0, min(w - 1, int(round(x1))))
    iy1 = max(0, min(h - 1, int(round(y1))))
    ix2 = max(ix1 + 1, min(w, int(round(x2))))
    iy2 = max(iy1 + 1, min(h, int(round(y2))))
    return [ix1, iy1, ix2, iy2]


def _detect_protruding_seals(bgr: Any, cv2: Any, np: Any) -> list[list[int]]:
    """Detect red/blue circular or rectangular PE/approval stamps in perimeter title zones."""
    h, w = bgr.shape[:2]
    hsv = cv2.cvtColor(bgr, cv2.COLOR_BGR2HSV)
    m_red1 = cv2.inRange(hsv, np.array([0, 70, 50]), np.array([12, 255, 255]))
    m_red2 = cv2.inRange(hsv, np.array([165, 70, 50]), np.array([180, 255, 255]))
    m_blue = cv2.inRange(hsv, np.array([95, 70, 50]), np.array([135, 255, 255]))
    mask = cv2.bitwise_or(cv2.bitwise_or(m_red1, m_red2), m_blue)

    # Restrict search to perimeter stamp zones so main-canvas revision clouds are preserved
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
            if 0.45 <= ar <= 2.4 and ((y + ch) > h * 0.74 or (x + cw) > w * 0.84):
                boxes.append(_clamp(x - 16, y - 16, x + cw + 16, y + ch + 16, w, h))
    return boxes


def redact_cad_pdf(
    src_pdf: str | Path,
    dst_pdf: str | Path,
    *,
    policy: ScrubPolicy | None = None,
    license_key: str | None = None,
    allow_network: bool = True,
    jpeg_quality: int = 88,
    use_ocr: bool = False,
) -> dict[str, Any]:
    """Deep-redact a CAD PDF into a zero-metadata, zero-text-layer raster PDF (Pro feature)."""
    lic = require_entitlement("redact_cad", license_key, allow_network=allow_network)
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
            "CAD PDF redaction requires the `[cad]` extra: `pip install sitepulse-scrub[cad]`"
        ) from exc

    pol = policy or ScrubPolicy()
    text_rules = pol.compile_text_rules()
    kw_lower = [k.lower() for k in pol.cad_keywords if k]
    src = Path(src_pdf)
    dst = Path(dst_pdf)
    if not src.is_file():
        raise FileNotFoundError(f"CAD PDF not found: {src}")

    ocr_engine = None
    if use_ocr:
        try:
            from rapidocr_onnxruntime import RapidOCR  # type: ignore

            ocr_engine = RapidOCR(det_box_thresh=0.35, det_unclip_ratio=1.8)
        except ImportError:
            ocr_engine = None

    in_doc = fitz.open(str(src))
    out_doc = fitz.open()
    page_stats: list[dict[str, Any]] = []

    try:
        for page_idx in range(len(in_doc)):
            page = in_doc[page_idx]
            rect = page.rect
            zoom = pol.cad_target_width / float(max(rect.width, rect.height, 1.0))
            zoom = max(2.0, min(4.2, zoom))

            # Pre-raster exact vector text PII capture (both word-level AND full-line multi-word phrases/GPS/addresses)
            vector_boxes: list[list[float]] = []
            try:
                words = page.get_text("words") or []
                for wx0, wy0, wx1, wy1, wtxt, *_ in words:
                    wt = str(wtxt or "").strip()
                    if not wt:
                        continue
                    wlow = wt.lower()
                    hit_kw = any(k in wlow for k in kw_lower)
                    hit_rx = any(rx.search(wt) for _, rx, _ in text_rules)
                    if hit_kw or hit_rx:
                        vector_boxes.append([wx0 * zoom, wy0 * zoom, wx1 * zoom, wy1 * zoom])

                # Line-level scan catches multi-token entities, street addresses, and space-separated GPS lat/lon pairs
                pdict = page.get_text("dict") or {}
                for blk in pdict.get("blocks", []):
                    if blk.get("type") != 0:
                        continue
                    for ln in blk.get("lines", []):
                        spans = ln.get("spans", [])
                        line_txt = " ".join(str(sp.get("text", "")).strip() for sp in spans if str(sp.get("text", "")).strip())
                        if not line_txt:
                            continue
                        llow = line_txt.lower()
                        matched_snippets: list[str] = []
                        for _, rx, _ in text_rules:
                            for m in rx.finditer(line_txt):
                                matched_snippets.append(m.group(0))
                        line_hit_kw = any(k in llow for k in kw_lower)
                        if matched_snippets or line_hit_kw:
                            # Prefer tight bbox for matched substring when available, fallback to full line bbox
                            found_tight = False
                            for snip in matched_snippets:
                                try:
                                    for r in page.search_for(snip, clip=fitz.Rect(ln["bbox"])):
                                        vector_boxes.append([r.x0 * zoom, r.y0 * zoom, r.x1 * zoom, r.y1 * zoom])
                                        found_tight = True
                                except Exception:
                                    pass
                            if not found_tight and ln.get("bbox"):
                                lx0, ly0, lx1, ly1 = ln["bbox"]
                                vector_boxes.append([lx0 * zoom, ly0 * zoom, lx1 * zoom, ly1 * zoom])
            except Exception:
                pass

            pix = page.get_pixmap(matrix=fitz.Matrix(zoom, zoom), alpha=False)
            rgb = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, 3)
            bgr = cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
            h, w = bgr.shape[:2]
            work = bgr.copy()
            is_landscape = w >= h

            # 1. Title-block & approval-column preset blackout
            title_boxes = [
                _clamp(z[0] * w, z[1] * h, z[2] * w, z[3] * h, w, h)
                for z in pol.cad_title_zones(is_landscape)
            ]

            # 2. Protruding PE/agency seal detection
            seal_boxes = _detect_protruding_seals(bgr, cv2, np) if pol.cad_redact_seals else []

            # 3. Vector PII & optional OCR canvas PII boxes
            canvas_pii_boxes = [
                _clamp(vx1 - 12, vy1 - 8, vx2 + 12, vy2 + 8, w, h)
                for vx1, vy1, vx2, vy2 in vector_boxes
            ]

            if ocr_engine is not None:
                ocr_scale = min(1.0, 2200.0 / float(max(w, h)))
                inp = (
                    cv2.resize(bgr, (int(w * ocr_scale), int(h * ocr_scale)), interpolation=cv2.INTER_AREA)
                    if ocr_scale < 1.0
                    else bgr
                )
                ocr_res, _ = ocr_engine(inp)
                if ocr_res:
                    for poly, txt, conf in ocr_res:
                        if conf < 0.40:
                            continue
                        t = str(txt or "").strip()
                        if any(k in t.lower() for k in kw_lower) or any(rx.search(t) for _, rx, _ in text_rules):
                            xs = [pt[0] / ocr_scale for pt in poly]
                            ys = [pt[1] / ocr_scale for pt in poly]
                            bx1, by1, bx2, by2 = min(xs), min(ys), max(xs), max(ys)
                            px = max(12, int((bx2 - bx1) * 0.15))
                            py = max(8, int((by2 - by1) * 0.35))
                            canvas_pii_boxes.append(_clamp(bx1 - px, by1 - py, bx2 + px, by2 + py, w, h))

            for bx1, by1, bx2, by2 in title_boxes + seal_boxes + canvas_pii_boxes:
                cv2.rectangle(work, (bx1, by1), (bx2, by2), (24, 24, 28), thickness=-1)

            if title_boxes:
                tb = title_boxes[0]
                if (tb[2] - tb[0]) >= 220 and (tb[3] - tb[1]) >= 40:
                    cv2.putText(
                        work,
                        pol.cad_banner_text,
                        (tb[0] + 16, min(tb[3] - 16, tb[1] + 44)),
                        cv2.FONT_HERSHEY_SIMPLEX,
                        max(0.55, (tb[2] - tb[0]) / 1400.0),
                        (215, 215, 220),
                        2,
                        cv2.LINE_AA,
                    )

            out_rgb = cv2.cvtColor(work, cv2.COLOR_BGR2RGB)
            buf = io.BytesIO()
            Image.fromarray(out_rgb).save(buf, format="JPEG", quality=jpeg_quality, optimize=True)
            # Preserve EXACT original physical page dimensions (points) so engineering print scale stays 100% true!
            pw, ph = float(rect.width), float(rect.height)
            pg = out_doc.new_page(width=pw, height=ph)
            pg.insert_image(fitz.Rect(0, 0, pw, ph), stream=buf.getvalue())

            page_stats.append({
                "page": page_idx + 1,
                "width": w,
                "height": h,
                "title_zones_masked": len(title_boxes),
                "seals_redacted": len(seal_boxes),
                "canvas_pii_redacted": len(canvas_pii_boxes),
            })

        dst.parent.mkdir(parents=True, exist_ok=True)
        try:
            out_doc.del_xml_metadata()
        except Exception:
            pass
        out_doc.set_metadata({})
        out_doc.save(str(dst), garbage=4, deflate=True, clean=True)
    finally:
        in_doc.close()
        out_doc.close()

    post_check = inspect_pdf_binary(dst.read_bytes())
    return {
        "source": str(src),
        "output": str(dst),
        "license_tier": lic.tier,
        "preset": pol.preset,
        "pages_processed": len(page_stats),
        "page_stats": page_stats,
        "verified_zero_text_and_metadata": bool(post_check["clean"]),
        "post_audit": post_check,
    }
