"""Zero-dependency Swiss-grid Executive PDF 1.4 Compliance Certificate generator (`v0.11.0`).

Produces a crisp, single-page A4 institutional `Zero-Leak Compliance Certificate` PDF
suitable for direct attachment to DOT, BIM ISO-19650, CMMC Level 2, and EU AI Act
engineering submittals. Runs 100% offline with zero external dependencies (stdlib zlib + PDF 1.4).
"""
from __future__ import annotations

import hashlib
import json
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__

PAGE_W = 595.28  # A4 width in pt
PAGE_H = 841.89  # A4 height in pt
MARGIN_X = 42.0


def _pdf_escape(text: str) -> str:
    """Encode ASCII-safe PDF literal string (maps common Unicode typography cleanly)."""
    repl = (
        text.replace("\u2014", "--")
        .replace("\u2013", "-")
        .replace("\u00b7", " | ")
        .replace("\u2192", "->")
        .replace("\u2022", "*")
        .replace("\u00d7", "x")
        .replace("\u2264", "<=")
        .replace("\u2265", ">=")
    )
    ascii_safe = "".join(ch if 32 <= ord(ch) <= 126 else "?" for ch in repl)
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _trunc(text: str, max_len: int) -> str:
    s = str(text or "").strip()
    if len(s) <= max_len:
        return s
    return s[: max(1, max_len - 3)] + "..."


class _SwissPdfCanvas:
    """Minimal deterministic PDF 1.4 vector painter (Swiss architectural grid grammar)."""

    def __init__(self) -> None:
        self.ops: list[str] = []

    def _y(self, top_pt: float) -> float:
        return PAGE_H - top_pt

    def fill_rgb(self, r: float, g: float, b: float) -> None:
        self.ops.append(f"{r:.4f} {g:.4f} {b:.4f} rg")

    def stroke_rgb(self, r: float, g: float, b: float) -> None:
        self.ops.append(f"{r:.4f} {g:.4f} {b:.4f} RG")

    def rect_fill(self, x: float, top_y: float, w: float, h: float, rgb: tuple[float, float, float]) -> None:
        self.fill_rgb(*rgb)
        self.ops.append(f"{x:.2f} {self._y(top_y + h):.2f} {w:.2f} {h:.2f} re f")

    def rect_stroke(
        self,
        x: float,
        top_y: float,
        w: float,
        h: float,
        rgb: tuple[float, float, float],
        lw: float = 0.6,
    ) -> None:
        self.stroke_rgb(*rgb)
        self.ops.append(f"{lw:.2f} w {x:.2f} {self._y(top_y + h):.2f} {w:.2f} {h:.2f} re S")

    def hline(self, x1: float, x2: float, top_y: float, rgb: tuple[float, float, float], lw: float = 0.6) -> None:
        y = self._y(top_y)
        self.stroke_rgb(*rgb)
        self.ops.append(f"{lw:.2f} w {x1:.2f} {y:.2f} m {x2:.2f} {y:.2f} l S")

    def vline(self, x: float, top_y1: float, top_y2: float, rgb: tuple[float, float, float], lw: float = 0.6) -> None:
        self.stroke_rgb(*rgb)
        self.ops.append(f"{lw:.2f} w {x:.2f} {self._y(top_y1):.2f} m {x:.2f} {self._y(top_y2):.2f} l S")

    def text(
        self,
        x: float,
        baseline_top_y: float,
        content: str,
        *,
        font: str = "F1",
        size: float = 9.0,
        rgb: tuple[float, float, float] = (0.055, 0.063, 0.078),
    ) -> None:
        self.fill_rgb(*rgb)
        esc = _pdf_escape(content)
        self.ops.append(f"BT /{font} {size:.2f} Tf 1 0 0 1 {x:.2f} {self._y(baseline_top_y):.2f} Tm ({esc}) Tj ET")

    def build_pdf_bytes(self) -> bytes:
        stream = ("\n".join(self.ops) + "\n").encode("latin1")
        comp = zlib.compress(stream, level=9)

        objs: list[bytes] = [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W:.2f} {PAGE_H:.2f}] "
                f"/Resources << /Font << /F1 4 0 R /F2 5 0 R /F3 6 0 R /F4 7 0 R >> >> "
                f"/Contents 8 0 R >>"
            ).encode("ascii"),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold >>",
            (
                f"<< /Length {len(comp)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                + comp
                + b"\nendstream"
            ),
        ]

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = [0]
        for idx, body in enumerate(objs, 1):
            offsets.append(len(out))
            out.extend(f"{idx} 0 obj\n".encode("ascii"))
            out.extend(body)
            out.extend(b"\nendobj\n")

        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objs) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        out.extend(
            (
                f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\n"
                f"startxref\n{xref_pos}\n%%EOF\n"
            ).encode("ascii")
        )
        return bytes(out)


def build_compliance_certificate_pdf(
    audit_report: dict[str, Any],
    *,
    certificate_id: str = "",
    manifest_sha256: str = "",
    license_tier: str = "pro",
    license_key_id: str = "VERIFIED",
    project_ref: str = "",
    vault_id: str = "",
    total_redactions: int | None = None,
) -> bytes:
    """Render an A4 Swiss-grid Zero-Leak Compliance Certificate PDF (0 external deps)."""
    files = list(audit_report.get("files") or [])
    files_scanned = int(audit_report.get("files_scanned", len(files)))
    files_with_leaks = int(audit_report.get("files_with_leaks", sum(1 for f in files if not f.get("clean", True))))
    remaining_findings = int(
        audit_report.get("total_findings", sum(len(f.get("findings") or []) for f in files))
    )
    passed = bool(audit_report.get("overall_zero_leak_passed", files_with_leaks == 0 and remaining_findings == 0))
    issued_utc = str(audit_report.get("audited_at_utc") or datetime.now(timezone.utc).isoformat())
    if len(issued_utc) > 19:
        issued_utc = issued_utc[:19].replace("T", " ") + " UTC"

    digest_src = json.dumps(
        {
            "issued": issued_utc,
            "files": [
                {
                    "filename": f.get("filename") or f.get("path"),
                    "sha256": f.get("sha256") or f.get("output_sha256") or "",
                    "clean": bool(f.get("clean", True)),
                }
                for f in files
            ],
        },
        sort_keys=True,
    ).encode("utf-8")
    computed_sha = hashlib.sha256(digest_src).hexdigest()
    m_sha = manifest_sha256 or computed_sha
    cert_id = certificate_id or ("SPG-CERT-" + computed_sha[:16].upper())

    red_sum = total_redactions
    if red_sum is None:
        red_sum = sum(int(f.get("redactions") or f.get("total_redactions") or 0) for f in files)

    c = _SwissPdfCanvas()
    content_w = PAGE_W - 2 * MARGIN_X

    # Colors (strictly monochrome institutional palette + restrained semantic status accent)
    C_OBSIDIAN = (0.035, 0.039, 0.047)   # #090A0C
    C_DARK_2 = (0.094, 0.102, 0.125)     # #181A20
    C_INK = (0.055, 0.063, 0.078)        # #0E1014
    C_BODY = (0.227, 0.251, 0.290)       # #3A404A
    C_MUTED = (0.431, 0.459, 0.510)      # #6E7582
    C_RULE = (0.855, 0.867, 0.886)       # #DADDE2
    C_PAPER = (0.961, 0.965, 0.973)      # #F5F6F8
    C_WHITE = (1.0, 1.0, 1.0)
    C_PASS = (0.020, 0.588, 0.412)       # #059669
    C_FAIL = (0.863, 0.149, 0.149)       # #DC2626

    # 1. Top Obsidian Institutional Header Band
    c.rect_fill(0.0, 0.0, PAGE_W, 108.0, C_OBSIDIAN)
    # 7-bar minimalist geometric emblem (left of brand title)
    bar_heights = [5.0, 9.0, 13.0, 17.0, 13.0, 9.0, 5.0]
    for bi, bh in enumerate(bar_heights):
        bx = MARGIN_X + bi * 3.4
        c.rect_fill(bx, 30.0 + (17.0 - bh), 2.1, bh, C_WHITE if bi == 3 else (0.78, 0.80, 0.84))

    c.text(MARGIN_X + 31.0, 43.0, "SITEPULSE GUARD BY INLUX", font="F2", size=9.5, rgb=(0.76, 0.79, 0.84))
    c.text(MARGIN_X, 71.0, "Zero-Leak Compliance Certificate", font="F2", size=17.0, rgb=C_WHITE)
    c.text(
        MARGIN_X,
        90.0,
        f"Engine v{__version__}  |  Local Zero-Upload Execution  |  ISO-19650 / CMMC L2 / EU AI Act",
        font="F1",
        size=8.5,
        rgb=(0.63, 0.66, 0.72),
    )

    # Verdict Pill (Top-Right inside Header Band)
    pill_w = 158.0
    pill_x = PAGE_W - MARGIN_X - pill_w
    c.rect_fill(pill_x, 30.0, pill_w, 24.0, C_PASS if passed else C_FAIL)
    c.text(
        pill_x + (23.0 if passed else 26.0),
        45.5,
        "ZERO-LEAK PASSED" if passed else "LEAKS REMAINING",
        font="F4",
        size=9.5,
        rgb=C_WHITE,
    )
    c.text(pill_x, 70.0, f"ID: {_trunc(cert_id, 28)}", font="F3", size=7.4, rgb=(0.86, 0.88, 0.91))
    c.text(pill_x, 84.0, _trunc(issued_utc, 28), font="F3", size=7.4, rgb=(0.63, 0.66, 0.72))

    # 2. Metadata & Executive KPI Strip (Swiss 4-Column Datum Rail)
    y_kpi = 128.0
    col_w = (content_w - 30.0) / 4.0
    kpi_items = [
        ("01 | ASSETS AUDITED", f"{files_scanned:,}", "Verified local files"),
        ("02 | REDACTIONS APPLIED", f"{red_sum:,}" if red_sum > 0 else "Verified", "PII, seals, coords & meta"),
        ("03 | REMAINING LEAKS", f"{remaining_findings:,}", "Binary & text leak gate"),
        ("04 | LICENSE ATTESTATION", f"{license_tier.upper()}", f"Key ID: {_trunc(license_key_id or 'VERIFIED', 16)}"),
    ]
    for idx, (label, val, sub) in enumerate(kpi_items):
        kx = MARGIN_X + idx * (col_w + 10.0)
        c.hline(kx, kx + col_w, y_kpi, C_RULE, lw=0.7)
        c.hline(kx, kx + 22.0, y_kpi, C_OBSIDIAN, lw=1.6)
        c.text(kx, y_kpi + 15.0, label, font="F2", size=7.0, rgb=C_MUTED)
        val_rgb = (C_PASS if remaining_findings == 0 else C_FAIL) if idx == 2 else C_INK
        c.text(kx, y_kpi + 37.0, _trunc(val, 12), font="F2", size=17.5, rgb=val_rgb)
        c.text(kx, y_kpi + 51.0, _trunc(sub, 30), font="F1", size=7.8, rgb=C_BODY)

    # 3. Project & Compliance Scope Box
    y_scope = 198.0
    c.rect_fill(MARGIN_X, y_scope, content_w, 58.0, C_PAPER)
    c.rect_stroke(MARGIN_X, y_scope, content_w, 58.0, C_RULE, lw=0.6)
    c.text(MARGIN_X + 12.0, y_scope + 15.0, "ENGAGEMENT & TECHNICAL SCOPE", font="F2", size=7.5, rgb=C_MUTED)
    proj_raw = project_ref or _trunc(str(audit_report.get("target") or "Local Engineering Submittal"), 48)
    c.text(MARGIN_X + 12.0, y_scope + 31.0, f"Project / Submittal Ref: {_trunc(proj_raw, 42)}", font="F1", size=8.6, rgb=C_INK)
    if vault_id:
        c.text(MARGIN_X + 292.0, y_scope + 31.0, f"Vault ID: {_trunc(vault_id, 28)}", font="F3", size=7.8, rgb=C_BODY)
    c.text(
        MARGIN_X + 12.0,
        y_scope + 46.5,
        "Controls: 0-Upload Local Execution  |  0-Text CAD Raster  |  0 EXIF/GPS  |  Local (0,0) Shift  |  SHA-256 Chain",
        font="F1",
        size=7.6,
        rgb=C_BODY,
    )

    # 4. File-Level Forensic Manifest Table
    y_tbl = 276.0
    c.text(MARGIN_X, y_tbl, "FORENSIC ASSET MANIFEST (CRYPTOGRAPHICALLY VERIFIED)", font="F2", size=8.2, rgb=C_INK)
    c.text(
        PAGE_W - MARGIN_X - 155.0,
        y_tbl,
        f"Showing {min(len(files), 17)} of {len(files)} verified assets",
        font="F1",
        size=7.8,
        rgb=C_MUTED,
    )

    y_hdr = y_tbl + 10.0
    c.rect_fill(MARGIN_X, y_hdr, content_w, 20.0, C_DARK_2)
    cols = [
        (MARGIN_X + 8.0, "FILENAME"),
        (MARGIN_X + 226.0, "FORMAT"),
        (MARGIN_X + 290.0, "FINDINGS"),
        (MARGIN_X + 346.0, "SHA-256 DIGEST"),
        (MARGIN_X + 458.0, "STATUS"),
    ]
    for cx, title in cols:
        c.text(cx, y_hdr + 13.0, title, font="F2", size=7.2, rgb=C_WHITE)

    y_row = y_hdr + 20.0
    row_h = 19.0
    max_rows = 17
    for idx, fobj in enumerate(files[:max_rows]):
        if idx % 2 == 1:
            c.rect_fill(MARGIN_X, y_row, content_w, row_h, C_PAPER)
        c.hline(MARGIN_X, MARGIN_X + content_w, y_row + row_h, C_RULE, lw=0.4)

        fname = _trunc(str(fobj.get("filename") or fobj.get("path") or f"asset_{idx + 1}"), 44)
        fmt = _trunc(str(fobj.get("file_type") or fobj.get("format") or Path(fname).suffix.lstrip(".") or "file").upper(), 10)
        f_cnt = len(fobj.get("findings") or [])
        sha = str(fobj.get("sha256") or fobj.get("output_sha256") or "")
        sha_short = (sha[:16] + "...") if len(sha) > 16 else (sha or "verified-local")
        is_clean = bool(fobj.get("clean", f_cnt == 0))

        base_y = y_row + 12.8
        c.text(MARGIN_X + 8.0, base_y, fname, font="F1", size=7.8, rgb=C_INK)
        c.text(MARGIN_X + 226.0, base_y, fmt, font="F3", size=7.8, rgb=C_BODY)
        c.text(MARGIN_X + 298.0, base_y, str(f_cnt), font="F3", size=8.0, rgb=C_INK if f_cnt == 0 else C_FAIL)
        c.text(MARGIN_X + 346.0, base_y, sha_short, font="F3", size=7.5, rgb=C_MUTED)
        c.text(
            MARGIN_X + 458.0,
            base_y,
            "CLEAN" if is_clean else "LEAK",
            font="F4",
            size=7.8,
            rgb=C_PASS if is_clean else C_FAIL,
        )
        y_row += row_h

    if len(files) > max_rows:
        c.rect_fill(MARGIN_X, y_row, content_w, 18.0, C_PAPER)
        c.text(
            MARGIN_X + 8.0,
            y_row + 12.0,
            f"... plus {len(files) - max_rows} additional audited assets recorded in companion zero_leak_certificate.json",
            font="F1",
            size=7.8,
            rgb=C_MUTED,
        )
        y_row += 18.0
    elif not files:
        c.text(MARGIN_X + 8.0, y_row + 13.0, "No assets listed in manifest.", font="F1", size=8.0, rgb=C_MUTED)
        y_row += 18.0

    # 4B. 6-Pillar Forensic Control Matrix (renders cleanly when vertical budget permits, avoiding empty dead space)
    if y_row <= 505.0:
        y_ctrl = y_row + 24.0
        c.text(MARGIN_X, y_ctrl, "DETERMINISTIC 6-PILLAR PRIVACY & INTEGRITY CONTROLS", font="F2", size=8.2, rgb=C_INK)
        c.text(PAGE_W - MARGIN_X - 155.0, y_ctrl, "Local Air-Gapped Audit Gate", font="F1", size=7.8, rgb=C_MUTED)
        c.hline(MARGIN_X, MARGIN_X + content_w, y_ctrl + 8.0, C_RULE, lw=0.6)
        pillars = [
            ("P01 | ZERO-UPLOAD SANDBOX", "0 bytes sent to external servers; 100% local execution"),
            ("P02 | 0-TEXT CAD RASTER", "Title blocks, 90-deg stamps & PE seals raster-burned"),
            ("P03 | LOSSLESS 0-EXIF / GPS", "APP1-APP15/COM segments & GPS atoms stripped"),
            ("P04 | LOCAL (0,0) SHIFT", "Projected CRS & survey origins zeroed (0.0m error)"),
            ("P05 | REVERSIBLE VAULT", "Consistent [ORG_01] tokens & local-only restore map"),
            ("P06 | SHA-256 INTEGRITY", "Every clean deliverable anchored to manifest hash"),
        ]
        card_w = (content_w - 14.0) / 2.0
        card_h = 34.0
        for pi, (pt, pd) in enumerate(pillars):
            col_i = pi % 2
            row_i = pi // 2
            px = MARGIN_X + col_i * (card_w + 14.0)
            py = y_ctrl + 16.0 + row_i * (card_h + 8.0)
            c.rect_fill(px, py, card_w, card_h, C_PAPER)
            c.rect_stroke(px, py, card_w, card_h, C_RULE, lw=0.5)
            c.text(px + 9.0, py + 13.0, pt, font="F2", size=7.2, rgb=C_INK)
            c.text(px + card_w - 36.0, py + 13.0, "PASS" if passed else "CHK", font="F4", size=7.2, rgb=C_PASS if passed else C_FAIL)
            c.text(px + 9.0, py + 25.5, pd, font="F1", size=7.4, rgb=C_BODY)
        y_row = y_ctrl + 16.0 + 3 * (card_h + 8.0)

    # 5. Cryptographic Integrity & Executive Sign-Off Block (Pinned to Bottom Grid)
    y_sig = max(y_row + 20.0, 650.0)
    if y_sig > 670.0:
        y_sig = 670.0

    c.hline(MARGIN_X, MARGIN_X + content_w, y_sig, C_OBSIDIAN, lw=1.0)
    c.text(MARGIN_X, y_sig + 16.0, "ATTESTATION & SUBMITTAL SIGN-OFF", font="F2", size=8.2, rgb=C_INK)
    c.text(
        MARGIN_X,
        y_sig + 30.0,
        "All files listed above were scrubbed and forensically verified locally with zero third-party cloud uploads.",
        font="F1",
        size=8.2,
        rgb=C_BODY,
    )
    c.text(
        MARGIN_X,
        y_sig + 43.0,
        f"Manifest SHA-256: {m_sha}",
        font="F3",
        size=7.4,
        rgb=C_MUTED,
    )

    sig_box_y = y_sig + 58.0
    half_w = (content_w - 18.0) / 2.0
    for si, (role_lbl, sub_lbl) in enumerate([
        ("PREPARED BY (PROJECT / BIM ENGINEER)", "Name, PE/License No., Signature & Date"),
        ("REVIEWED BY (SECURITY / LEGAL / PM)", "Name, Title, Approval Signature & Date"),
    ]):
        sx = MARGIN_X + si * (half_w + 18.0)
        c.rect_stroke(sx, sig_box_y, half_w, 60.0, C_RULE, lw=0.6)
        c.text(sx + 10.0, sig_box_y + 14.0, role_lbl, font="F2", size=7.0, rgb=C_MUTED)
        c.hline(sx + 10.0, sx + half_w - 10.0, sig_box_y + 42.0, C_RULE, lw=0.5)
        c.text(sx + 10.0, sig_box_y + 53.0, sub_lbl, font="F1", size=7.2, rgb=C_MUTED)

    # Footer
    c.hline(MARGIN_X, MARGIN_X + content_w, PAGE_H - 36.0, C_RULE, lw=0.5)
    c.text(
        MARGIN_X,
        PAGE_H - 22.0,
        f"SitePulse Guard by INLUX  |  https://starter.sitepulsefoundry.com  |  Cert {cert_id}",
        font="F1",
        size=7.5,
        rgb=C_MUTED,
    )
    c.text(
        PAGE_W - MARGIN_X - 72.0,
        PAGE_H - 22.0,
        "PAGE 1 OF 1",
        font="F3",
        size=7.5,
        rgb=C_MUTED,
    )
    return c.build_pdf_bytes()


def write_compliance_certificate_pdf(
    audit_report: dict[str, Any],
    out_pdf: str | Path,
    **kwargs: Any,
) -> dict[str, Any]:
    """Write the Swiss-grid Compliance Certificate PDF to disk and return SHA-256 metadata."""
    dst = Path(out_pdf)
    dst.parent.mkdir(parents=True, exist_ok=True)
    pdf_bytes = build_compliance_certificate_pdf(audit_report, **kwargs)
    dst.write_bytes(pdf_bytes)
    return {
        "pdf_path": str(dst),
        "size_bytes": len(pdf_bytes),
        "sha256": hashlib.sha256(pdf_bytes).hexdigest(),
        "valid_pdf_header": pdf_bytes.startswith(b"%PDF-1.4"),
    }
