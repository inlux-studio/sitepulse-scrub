# `sitepulse-scrub` — SitePulse Guard & Eval by INLUX (`v0.3.0` / Platform `v3.6`)

> **100% Zero-Upload In-Browser Multi-PDF Batch CAD Redactor + AutoCAD `.DXF` Scrubber + Revit/ArchiCAD `.IFC` BIM Scrubber + Zero-Dependency AEC/Civil AI Privacy CLI, Binary Forensic Leak Gate, Local/Remote MCP Server & Deterministic Civil VLM Eval Harness.**

Stop leaking GPS coordinates, project owner titles, protruding red/blue PE seals, AutoCAD `XREF` paths & title-block `ATTRIB` tags, Revit `FILE_NAME` workstation paths, `IFCSITE` DMS coordinates, worker faces, or contract IDs when feeding construction photos, CAD PDFs, `.dxf` drawings, BIM `.ifc` models, and field RFI logs into ChatGPT, Claude, Gemini, or custom VLMs.

- **Try in 3 Seconds — Zero-Upload Browser Multi-PDF CAD Redactor & Batch ZIP (0 bytes uploaded)**: [https://starter.sitepulsefoundry.com/#cad-redactor](https://starter.sitepulsefoundry.com/#cad-redactor)
- **NEW in v0.3.0 / v3.6 — Zero-Upload AutoCAD `.DXF` Redactor & XREF Path Scrubber (100% vector geometry intact)**: [https://starter.sitepulsefoundry.com/#dxf-scrubber](https://starter.sitepulsefoundry.com/#dxf-scrubber) ([Guide](https://starter.sitepulsefoundry.com/vs/dxf-cad-redaction/))
- **Zero-Upload Revit / ArchiCAD / Tekla `.IFC` BIM Scrubber (3D geometry 100% intact)**: [https://starter.sitepulsefoundry.com/#ifc-scrubber](https://starter.sitepulsefoundry.com/#ifc-scrubber) ([Guide](https://starter.sitepulsefoundry.com/vs/bim-ifc-redaction/))
- **Compliance Playbooks**: [CMMC & DOT Air-Gapped Redaction](https://starter.sitepulsefoundry.com/vs/cmmc-dot-cad-redaction/) · [EU AI Act & GDPR AEC Gate](https://starter.sitepulsefoundry.com/vs/eu-ai-act-aec-compliance/)
- **Remote Streamable HTTP MCP Endpoint (Official Global MCP Registry ACTIVE · 8 Tools)**: `https://starter.sitepulsefoundry.com/mcp`
- **Local Air-Gapped Stdio MCP Server (10 Tools incl. `scrub_dxf_cad` & `scrub_ifc_bim`)**: `python -m sitepulse_scrub mcp`
- **LLM / Agent Discovery**: [`/llms.txt`](https://starter.sitepulsefoundry.com/llms.txt) · [`/.well-known/ai-catalog.json`](https://starter.sitepulsefoundry.com/.well-known/ai-catalog.json) · [`/mcp/server-card.json`](https://starter.sitepulsefoundry.com/mcp/server-card.json) · [`/.well-known/agent-card.json`](https://starter.sitepulsefoundry.com/.well-known/agent-card.json) · [`/openapi.json`](https://starter.sitepulsefoundry.com/openapi.json)

---

## Quickstart (Zero Core Dependencies — PyPI or Direct Wheel)

```bash
pip install sitepulse-scrub
# Or direct zero-dependency wheel mirror:
# pip install https://starter.sitepulsefoundry.com/releases/sitepulse_scrub-0.3.0-py3-none-any.whl

sitepulse-scrub --version
python -m sitepulse_scrub eval --demo
```

Optional extras for local Pro CAD & visual site-photo redaction:

```bash
pip install pymupdf opencv-python-headless pillow   # Local CAD PDF title-block & HSV PE-seal blackout (0-text rebuild)
```

---

## Connect to Claude Code, Cursor, Windsurf & Codex (MCP)

### Option A: Remote Streamable HTTP MCP (Instant Zero-Install Text Audit, Scrub & Eval)

```json
{
  "mcpServers": {
    "sitepulse-guard-remote": {
      "type": "http",
      "url": "https://starter.sitepulsefoundry.com/mcp"
    }
  }
}
```

### Option B: Local Air-Gapped Stdio MCP (Confidential Files Never Leave Your Machine)

```json
{
  "mcpServers": {
    "sitepulse-guard": {
      "command": "python",
      "args": ["-m", "sitepulse_scrub", "mcp"],
      "env": {
        "SITEPULSE_LICENSE_KEY": ""
      }
    }
  }
}
```

---

## CLI Commands

```bash
# 1. Forensic leak audit (JPEG EXIF/GPS, PDF text layer/meta, MP4 audio/GPS, text PII)
#    Exit code 0 = zero leaks, Exit code 2 = leaks found (CI/GitHub Actions ready)
sitepulse-scrub audit ./field_submission_folder --sarif-out audit.sarif.json

# 2. Lossless binary JPEG EXIF/GPS/XMP/IPTC stripping (0% pixel recompression)
sitepulse-scrub strip-exif raw_photo.jpg -o clean_photo.jpg

# 3. Deterministic AEC text / RFI / JSONL scrubbing with custom project blocklists
sitepulse-scrub init-policy --preset iso-19650 -o sitepulse_policy.json
sitepulse-scrub scrub-text field_log.jsonl -o field_log_clean.jsonl --policy sitepulse_policy.json

# 4. Zero-dependency ISO-10303-21 IFC / Revit / Tekla BIM STEP scrubber (0 geometry loss)
sitepulse-scrub scrub-ifc Pier7_Struct_raw.ifc -o Pier7_Struct_clean.ifc

# 5. [NEW v0.3.0] Zero-dependency AutoCAD / Civil 3D ASCII .DXF scrubber (XREF paths, $PROJECTNAME, ATTRIBs, PII)
sitepulse-scrub scrub-dxf Pier7_Plan_raw.dxf -o Pier7_Plan_clean.dxf

# 6. Run the deterministic 12-task Civil & Physical AI VLM Evaluation Harness
sitepulse-scrub eval --demo
sitepulse-scrub eval --predictions my_vlm_outputs.jsonl --out scorecard.json

# 6. [Pro $29/mo] Deep-redact CAD PDF (title blocks + HSV PE seals + 0-text raster PDF rebuild)
sitepulse-scrub redact-cad drawing_rev1.pdf -o drawing_redacted.pdf --preset iso-19650

# 7. [Pro $29/mo] Visually redact site photo (faces, signboards, whiteboards + 0 EXIF)
sitepulse-scrub redact-photo site_raw.jpg -o site_redacted.jpg

# 8. [Pro/Team] Batch directory scrub (PDF + JPEG + IFC + text) + SARIF 2.1.0 + Zero-Leak Compliance Certificate
sitepulse-scrub batch-scrub ./raw_project -o ./clean_project --redact-cad --redact-photos
```

---

## Dual-Wheel Pricing (SitePulse by INLUX · Merchant of Record: Polar.sh)

| Product | Price | Included Capabilities |
| :--- | :--- | :--- |
| **SitePulse Guard Free (Browser + OSS)** | **$0** | **100% browser-local CAD PDF redactor (Page 1 free, 0 upload)**, lossless JPEG EXIF strip, binary leak audit (up to 100 files), AEC text/JSONL scrubbing, 12-task open Eval Harness, local stdio MCP + remote Edge MCP |
| **SitePulse Guard Pro** | **$29 / mo** | Multi-page unwatermarked browser CAD PDF export + air-gapped CLI CAD PDF title-block & PE-seal blackout (0-text raster rebuild), visual site-photo redaction, unlimited batch directory scrubbing, SARIF 2.1.0 + SHA-256 Zero-Leak Compliance Certificate, Polar + offline Ed25519 key |
| **SitePulse Guard Team** | **$99 / mo** | Everything in Pro + 5 CI/CD seats, air-gapped offline Ed25519 enterprise keys, multi-project policy inheritance |
| **Batch v3 Academic Eval Pack** | **$199 one-time** | 100 Gold Civil QA/QC Causal Pairs + CAD RFI Revision Pairs + deterministic harness (`98.06 MB`) |
| **Batch v3 Commercial Eval & SFT Seed** | **$790 one-time** | Full cleaned v3 bilingual corpus (`1,106` members, `595.82 MB`, pilot & instant transfer) |

- Support: `support@sitepulsefoundry.com`
- Enterprise / Private Held-Out Benchmarks (`$4.9k–$15k`): `licensing@sitepulsefoundry.com`
