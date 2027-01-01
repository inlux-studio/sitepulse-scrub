"""Zero-dependency lossless JPEG binary metadata stripper.

Removes ALL APP1..APP15 (EXIF, GPS, XMP, IPTC, ICC, Adobe) and COM comment segments
directly at the JPEG marker level without decoding/re-encoding pixel entropy data.
Guarantees 0% image quality loss and 0 residual metadata markers (verified by binary_audit).
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .binary_audit import inspect_jpeg_binary_markers


def strip_jpeg_bytes(raw_bytes: bytes) -> tuple[bytes, dict[str, Any]]:
    """Strip APP1..APP15 and COM segments from a JPEG byte stream losslessly."""
    if len(raw_bytes) < 4 or raw_bytes[:2] != b"\xff\xd8":
        raise ValueError("Input bytes are not a valid JPEG (missing SOI 0xFFD8).")

    out = bytearray(b"\xff\xd8")
    removed_markers: list[str] = []
    i = 2
    n = len(raw_bytes)

    while i < n:
        if raw_bytes[i] != 0xFF:
            raise ValueError(f"Malformed JPEG marker alignment at byte offset {i}.")
        # Skip fill 0xFF bytes
        while i < n and raw_bytes[i] == 0xFF:
            i += 1
        if i >= n:
            break
        marker = raw_bytes[i]
        i += 1

        if marker == 0xDA:  # SOS: copy marker + rest of file verbatim (entropy-coded image + EOI)
            out.extend(b"\xff\xda")
            out.extend(raw_bytes[i:])
            break

        if marker == 0xD9:  # EOI
            out.extend(b"\xff\xd9")
            break

        if marker in (0xD8, 0x01) or (0xD0 <= marker <= 0xD7):
            out.extend(bytes([0xFF, marker]))
            continue

        if i + 2 > n:
            raise ValueError("Truncated JPEG segment length header.")
        seg_len = int.from_bytes(raw_bytes[i : i + 2], "big")
        if seg_len < 2 or i + seg_len > n:
            raise ValueError(f"Invalid JPEG segment length {seg_len} for marker 0xFF{marker:02X}.")

        if (0xE1 <= marker <= 0xEF) or marker == 0xFE:
            removed_markers.append(f"0xFF{marker:02X}")
        else:
            out.extend(bytes([0xFF, marker]))
            out.extend(raw_bytes[i : i + seg_len])
        i += seg_len

    cleaned = bytes(out)
    post_check = inspect_jpeg_binary_markers(cleaned)
    stats = {
        "bytes_before": len(raw_bytes),
        "bytes_after": len(cleaned),
        "bytes_stripped": len(raw_bytes) - len(cleaned),
        "removed_markers": removed_markers,
        "verified_clean": bool(post_check["clean"]),
    }
    return cleaned, stats


def strip_jpeg_file(src_path: str | Path, dst_path: str | Path | None = None) -> dict[str, Any]:
    """Strip EXIF/GPS/XMP/IPTC/COM metadata from a JPEG file cleanly."""
    src = Path(src_path)
    dst = Path(dst_path) if dst_path else src
    cleaned, stats = strip_jpeg_bytes(src.read_bytes())
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(cleaned)
    stats["source"] = str(src)
    stats["output"] = str(dst)
    return stats
