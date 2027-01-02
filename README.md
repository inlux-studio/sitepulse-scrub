# `sitepulse-scrub` — SitePulse Guard & Eval by INLUX (`v0.17.0` / Platform `v7.0`)

<!-- mcp-name: com.sitepulsefoundry.starter/sitepulse-guard-eval -->

[![Glama MCP Server](https://glama.ai/mcp/servers/inlux-studio/sitepulse-scrub/badges/card.svg)](https://glama.ai/mcp/servers/inlux-studio/sitepulse-scrub)

> **100% Zero-Upload 21-Format AEC, CAD & Office Privacy Studio: Vector-Preserving Hybrid CAD PDF + Corner Logo Guard × Complete Word `.docx` / Live-Formula+Tab+Chart+PivotCache Excel `.xlsx` / PowerPoint `.pptx` × Zero-SmartScreen Chrome/Edge AI Gatekeeper MV3 Extension × Persistent Cross-Session Project Vault (`sitepulse-scrub vault`) × Swiss-Grid PDF Compliance Certificates × 26-Tool Local MCP Server & Civil VLM Eval Harness.**

Stop leaking GPS coordinates, State Plane / UTM survey origins, rotated 90° `DRAWN BY` / plot-date margin stamps, project owner titles, monochrome or red/blue PE seals, AutoCAD `XREF` paths & title-block `ATTRIB` tags, Revit `BasicFileInfo` usernames & Central Model paths, `IFCSITE` DMS coordinates, worker faces, or contract IDs when feeding construction photos, CAD PDFs, `.dxf`/`.dwg` drawings, BIM `.ifc`/`.rvt` models, LandXML terrain surveys, `.geojson`/`.kml`/`.kmz` layers, and field RFI logs into ChatGPT, Claude, Gemini, or custom VLMs — **and restore AI replies or AI-edited geometry back to real project names and national coordinates in 1 click using a never-uploaded local `sitepulse_restore_map.json`.**

## Try & Inspect on Glama MCP Directory

Browse all 26 local / 19 edge tools, inspect schemas, verify security/quality scores, and test SitePulse Guard before installing locally via our verified [Glama MCP Server Listing](https://glama.ai/mcp/servers/inlux-studio/sitepulse-scrub) and [Glama Remote MCP Connector](https://glama.ai/mcp/connectors/com.sitepulsefoundry.starter/sitepulse-guard-eval):

- Inspect all tool definitions and parameters (`restore_scrubbed_output`, `audit_aec_asset`, `scrub_gis_geojson_kml`, `scrub_ifc_bim`, `scrub_dxf_cad`, `scrub_landxml_survey`, `audit_cad_binary_metadata`, `strip_image_metadata`, `scrub_aec_text`, `eval_aec_benchmark`, and Pro CAD/photo redaction tools)
- Connect instantly to the hosted zero-install Streamable HTTP endpoint (`https://starter.sitepulsefoundry.com/mcp`) or run 100% air-gapped via local stdio (`pip install sitepulse-scrub`)

- **NEW in v0.6.0 / v4.1 — Local Reversible AI Restore Vault (`Un-Scrub / Restore`) + Mixed Submittal Folder Bundle ZIP + Native `.KMZ` + 90° Margin Plot Stamps & Monochrome PE Seals**: [https://starter.sitepulsefoundry.com/#restore-vault](https://starter.sitepulsefoundry.com/#restore-vault) · [https://starter.sitepulsefoundry.com/#bundle-scrubber](https://starter.sitepulsefoundry.com/#bundle-scrubber)
- **Try in 3 Seconds — Zero-Upload Browser Multi-PDF CAD Redactor & Batch ZIP (0 bytes uploaded)**: [https://starter.sitepulsefoundry.com/#cad-redactor](https://starter.sitepulsefoundry.com/#cad-redactor)
- **Zero-Upload Civil GIS GeoJSON, KML & Compressed `.KMZ` Coordinate Shifter & Landowner PII Scrubber**: [https://starter.sitepulsefoundry.com/#gis-scrubber](https://starter.sitepulsefoundry.com/#gis-scrubber) ([Guide](https://starter.sitepulsefoundry.com/vs/gis-geojson-kml-redaction/))
- **Zero-Upload LandXML Civil Survey & Terrain Coordinate Shifter (0.0m distortion)**: [https://starter.sitepulsefoundry.com/#landxml-scrubber](https://starter.sitepulsefoundry.com/#landxml-scrubber) ([Guide](https://starter.sitepulsefoundry.com/vs/landxml-survey-redaction/))
- **Zero-Upload Binary AutoCAD `.DWG` & Revit `.RVT`/`.RFA` Metadata Leak Auditor**: [https://starter.sitepulsefoundry.com/#dwg-rvt-auditor](https://starter.sitepulsefoundry.com/#dwg-rvt-auditor) ([Guide](https://starter.sitepulsefoundry.com/vs/dwg-rvt-metadata-audit/))
- **Zero-Upload AutoCAD `.DXF` Redactor & XREF Path Scrubber (100% vector geometry intact)**: [https://starter.sitepulsefoundry.com/#dxf-scrubber](https://starter.sitepulsefoundry.com/#dxf-scrubber) ([Guide](https://starter.sitepulsefoundry.com/vs/dxf-cad-redaction/))
- **Zero-Upload Revit / ArchiCAD / Tekla `.IFC` BIM Scrubber (3D geometry 100% intact)**: [https://starter.sitepulsefoundry.com/#ifc-scrubber](https://starter.sitepulsefoundry.com/#ifc-scrubber) ([Guide](https://starter.sitepulsefoundry.com/vs/bim-ifc-redaction/))
- **Compliance Playbooks**: [CMMC & DOT Air-Gapped Redaction](https://starter.sitepulsefoundry.com/vs/cmmc-dot-cad-redaction/) · [EU AI Act & GDPR AEC Gate](https://starter.sitepulsefoundry.com/vs/eu-ai-act-aec-compliance/)
- **NEW in v0.17.0 / v7.0 — Vector-Preserving Hybrid CAD PDF + Corner Logo Guard × PowerPoint `.pptx` & Excel Sheet-Tab/Formula/Chart/PivotCache Sync (21 Formats) × Zero-SmartScreen Chrome/Edge AI Gatekeeper MV3 Extension**: `sitepulse-scrub redact-cad --mode hybrid` (now CLI default) physically removes ONLY sensitive title blocks, PE seals, 90° plot stamps, cover-sheet orgs & perimeter pure-image firm logos via PyMuPDF `apply_redactions`, keeping **100% razor-sharp vector linework at 5–10× smaller PDF sizes** (with `--mode raster` preserved for extreme 0-text DOT/CMMC mandates). Office engine expands to **PowerPoint `.pptx`** (slides, speaker notes, masters, layouts, comments, charts), **Excel `.xlsx` sheet tab renaming with atomic cross-sheet formula / definedName / chart / pivotCache synchronization** (100% verified in real Microsoft Excel 16 COM with 0 repair prompts & 0 `#REF!`), and **Word `.docx` DrawingML text boxes & charts**. Ships with the zero-dependency, zero-SmartScreen **Chrome/Edge AI Gatekeeper MV3 Extension** (`SitePulse_AI_Gatekeeper_v7.0.zip`) that auto-scrubs ChatGPT, Claude & Gemini pastes and file uploads locally and restores AI replies in 1 click.
- **v0.16.0 / v6.0 — Zero-Dependency Reversible Word (`.docx`) & Live-Formula Excel (`.xlsx`) + CSV Engine (20 Formats) × Cover-Sheet Full-Page Guard × Smart Auto-Multilingual OCR × Single-Pass `<=25 MB` Size Guard × `winget` Zero-Python Team Kit**: Scrubs Word RFIs/specs across split `<w:t>` runs, headers, footers & `docProps` and Excel BOQs while preserving **100% of live `<f>` formulas (`SUM`, `IF`, `INDEX/MATCH`)** and styles — then restores AI-edited `.docx`/`.xlsx` files locally in 1 click (`sitepulse-scrub scrub-office` / `restore-office`, Watch Folder, Vault, Browser 0-Upload & 26 Local MCP tools). Auto-detects full-page Cover Sheets (owner/agency/consultant titles outside bottom-right title blocks), defaults OCR to smart `auto` (`eng+chi_tra` / `eng+jpn` / `eng+deu` / `eng`), eliminates multi-pass canvas re-renders in the AI `<=25 MB` size guard, and auto-installs Python 3.12 via `winget` in the Windows Team Kit `.bat`.
- **v0.15.0 / v5.2 — Multi-Page 1–N Scanned OCR × Bit-Exact SHA-256 Certs × JSON-Safe SSE Proxy × AI ≤25 MB Upload Guard**: Browser multi-page PDF exports & Batch/Bundle ZIPs automatically execute self-hosted EN/DE/JP/ZH-TW OCR on every low-text scanned page `1..N` (including standalone engineer/client names printed below `DRAWN BY:` / `設計人：` / `BEARBEITET:` / `作成者` headers), cache the exact final N-page Blob so Downloaded PDF + PDF/HTML/JSON Certificates share **bit-exact identical SHA-256 hashes**, enforce an **AI Upload Size Guard (`<= 25 MB` for Claude 32 MB / ChatGPT 50 MB)** with adaptive grayscale optimization & auto-split AI-safe volume ZIPs, upgrade `sitepulse-scrub proxy` to a **JSON-aware SSE streaming rehydrator** (zero JSON corruption on quotes/backslashes/newlines & char-by-char split tokens across OpenAI/Anthropic/Gemini), add lightweight `pip install "sitepulse-scrub[ocr]"` (~50 MB, zero PyTorch), and enable **Page 1 clean unwatermarked CAD PDF redaction free** inside `watch --redact-cad` and CLI `redact-cad`.
- **v0.14.0 / v5.1 — Multilingual Browser Scan OCR × Live Before/After Wipe × Zero-Code Team Kit**: Self-hosted zero-upload browser Scan OCR expands to **EN / Deutsch (DE) / 日本語 (JP) / 繁體中文 (TW/HK)** (`0 KB` initial load, `0` external CDNs), live single-page Before/After Wipe comparator + multi-page sheet thumbnails, Page 1 clean unwatermarked free export, and 1-Click Zero-Code Team Watch & LLM Proxy Starter Kit (`sitepulse-scrub generate-kit` + browser ZIP generator with Win `.bat` + macOS `+x .command` + pre-filled `sitepulse_policy.json`).
- **v0.13.0 / v5.0 — Zero-Refund × True-Renewal × Sharp CAD Blueprint Release**: Seamless monthly subscription key auto-refresh (`sitepulse-scrub license refresh` + Edge KV `kid:`/`sub:` index + browser silent key swap so active `$29/$99` subscribers NEVER lock on Day 36), Sharp Lossless CAD Blueprint export (`--format png` & browser `/FlateDecode` lossless with streaming 30-page A1/ARCH D support & 0 JPEG halos), Multilingual Zero-Garble PDF Compliance Certificates (WinAnsi `/WinAnsiEncoding` for EU diacritics + embedded TrueType CJK subsets / 3x HiDPI Canvas for Japanese & Traditional Chinese — zero `????`), All-17-Format Hero Dropzone auto-routing, and bundled MIT OpenCV Zoo YuNet DNN (`face_detection_yunet_2023mar.onnx`) for hard-hat/side-profile site photos.
- **v0.11.0 / v4.6**: Persistent Cross-Session Project Vault (`sitepulse-scrub vault init/scrub/restore`, keeping identical `[ORG_01]` tokens and shared site `(0,0)` origin across months & all 17 formats), Swiss-Grid Executive PDF Zero-Leak Compliance Certificate (`sitepulse-scrub cert-pdf` & browser export), Team `extends` Policy Inheritance, Multilingual EN/DE/JP/CJK AEC rules, and Reusable Company CAD Title-Block Templates (`.spg-template.json`).
- **v0.10.0 / v4.5 — Zero-Dependency ASAM OpenDRIVE (`.XODR` v1.4–1.8) HD Highway Map & OGC CityGML 2.0/3.0 (`.GML`) 3D City Digital Twin Scrubbers + Self-Hosted Browser WASM SQLite `.GPKG` Local Write & Restore (`<=100 MB`, 0 KB initial load)**: [OpenDRIVE .XODR Guide](https://starter.sitepulsefoundry.com/vs/opendrive-xodr-redaction/) · [CityGML 3D Guide](https://starter.sitepulsefoundry.com/vs/citygml-3d-city-redaction/) · [GeoPackage .GPKG WASM Guide](https://starter.sitepulsefoundry.com/vs/geopackage-gpkg-redaction/)
- **v0.9.0 / v4.4 — Zero-Dependency ASTM E57 (`.E57`) Terrestrial LiDAR & OGC GeoPackage (`.GPKG` SQLite 3 + Native R-Tree) Reversible Scrubbers (Bit-Exact SHA-256 & AI-Edited Live Restore)**: [ASTM E57 Guide](https://starter.sitepulsefoundry.com/vs/e57-pointcloud-redaction/) · [GeoPackage .GPKG Guide](https://starter.sitepulsefoundry.com/vs/geopackage-gpkg-redaction/)
- **v0.8.0 / v4.3 — O(1) ASPRS LiDAR (`.LAS`/`.LAZ`) Point Cloud & OGC GeoTIFF (`.TIF`/`.TIFF`) Drone Orthophoto Reversible Scrubbers (Bit-Exact SHA-256 Restore, 0% Pixel/Point Loss)**: [LiDAR Point Cloud Guide](https://starter.sitepulsefoundry.com/vs/lidar-las-pointcloud-redaction/) · [GeoTIFF Drone Guide](https://starter.sitepulsefoundry.com/vs/geotiff-drone-orthophoto-redaction/)
- **v0.7.0 / v4.2 — Binary ESRI Shapefile (`.shp`/`.dbf`/`.prj`) & buildingSMART `.BCF`/`.BCFZIP` Reversible Scrubbers + Transparent Local Reversible LLM Proxy (`sitepulse-scrub proxy`)**: [Shapefile Guide](https://starter.sitepulsefoundry.com/vs/shapefile-gis-redaction/) · [BCF BIM Guide](https://starter.sitepulsefoundry.com/vs/bcf-bim-issue-redaction/)
- **Remote Streamable HTTP MCP Endpoint (Official Global MCP Registry ACTIVE · 19 Tools)**: `https://starter.sitepulsefoundry.com/mcp`
- **Local Air-Gapped Stdio MCP Server (26 Tools incl. `scrub_office_document`, `restore_office_document`, `manage_project_vault`, `generate_compliance_certificate_pdf`, `scrub_opendrive_xodr`, `scrub_citygml_3d`, `scrub_e57_pointcloud`, `scrub_geopackage_gpkg`, `scrub_lidar_las`, `scrub_geotiff_raster`, `scrub_shapefile_gis`, `scrub_bcf_bim_issues`, `restore_scrubbed_output`, `scrub_gis_geojson_kml`, `scrub_landxml_survey`, `audit_cad_binary_metadata`, `scrub_dxf_cad`, `scrub_ifc_bim`)**: `python -m sitepulse_scrub mcp`
- **LLM / Agent Discovery**: [`/llms.txt`](https://starter.sitepulsefoundry.com/llms.txt) · [`/.well-known/ai-catalog.json`](https://starter.sitepulsefoundry.com/.well-known/ai-catalog.json) · [`/mcp/server-card.json`](https://starter.sitepulsefoundry.com/mcp/server-card.json) · [`/.well-known/agent-card.json`](https://starter.sitepulsefoundry.com/.well-known/agent-card.json) · [`/openapi.json`](https://starter.sitepulsefoundry.com/openapi.json)

---

## Quickstart (Zero Core Dependencies — PyPI or Direct Wheel)

```bash
pip install "sitepulse-scrub[ocr]"  # Full CAD PDF + Offline RapidOCR + Word .docx / Excel .xlsx + 20-format bundle (~50 MB, 0 PyTorch)
# Or zero-dependency 18-format core (incl. Word .docx & live-formula Excel .xlsx): pip install sitepulse-scrub
sitepulse-scrub doctor
# Reversible Word & live-formula Excel scrubbing:
sitepulse-scrub scrub-office BOQ_Takeoff.xlsx -o BOQ_clean.xlsx --restore-map map.json
sitepulse-scrub restore-office BOQ_AI_edited.xlsx --map map.json -o BOQ_final.xlsx
# Or direct zero-dependency wheel mirror:
# pip install https://starter.sitepulsefoundry.com/releases/sitepulse_scrub-0.17.0-py3-none-any.whl
# Generate double-click Windows (.bat) + macOS (.command) team drop-folder & proxy kit:
sitepulse-scrub generate-kit -o SitePulse_ZeroCode_Team_Kit.zip --preset iso-19650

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

# 5. Zero-dependency AutoCAD / Civil 3D ASCII .DXF scrubber (XREF paths, $PROJECTNAME, ATTRIBs, PII)
sitepulse-scrub scrub-dxf Pier7_Plan_raw.dxf -o Pier7_Plan_clean.dxf

# 6. [NEW v0.4.0] Zero-dependency LandXML civil survey scrubber (shifts Northing/Easting to local 0,0 with 0.0m distortion)
sitepulse-scrub scrub-landxml Highway_Survey_raw.xml -o Highway_Survey_clean.xml

# 7. [NEW v0.7.0] Binary ESRI Shapefile (.zip: .shp/.dbf/.prj) & buildingSMART .bcfzip Reversible Scrub + Restore
sitepulse-scrub scrub-shapefile utility_parcels.zip -o utility_clean.zip --restore-map ./vault.json
sitepulse-scrub scrub-bcf clash_issues.bcfzip -o clash_clean.bcfzip --restore-map ./bcf_vault.json
sitepulse-scrub restore utility_clean.zip --map ./vault.json -o utility_restored.zip

# 8. [NEW v0.7.0] Local 127.0.0.1 Transparent Reversible LLM Privacy Proxy (OpenAI / Anthropic / Claude Code / Cursor)
sitepulse-scrub proxy --upstream https://api.anthropic.com --port 8765 --vault ./local_vault.json
# Then run: ANTHROPIC_BASE_URL=http://127.0.0.1:8765 claude

# 9. Reversible Civil GIS (.geojson/.kml/.kmz) scrub + 1-click Local AI Restore Vault
sitepulse-scrub scrub-gis utility_corridor.kmz -o utility_clean.kmz --restore-map ./local_vault/restore_map.json
sitepulse-scrub restore claude_reply_or_edited.kmz -m ./local_vault/restore_map.json -o utility_restored.kmz

# 8. Forensic binary metadata leak audit for proprietary AutoCAD .DWG & Revit .RVT/.RFA
sitepulse-scrub audit-cad-binary Bridge_Model.rvt

# 9. Run the deterministic 12-task Civil & Physical AI VLM Evaluation Harness
sitepulse-scrub eval --demo
sitepulse-scrub eval --predictions my_vlm_outputs.jsonl --out scorecard.json

# 10. [Pro $29/mo] Deep-redact CAD PDF (title blocks + 90-deg plot stamps + color/monochrome PE seals + 0-text raster PDF rebuild)
sitepulse-scrub redact-cad drawing_rev1.pdf -o drawing_redacted.pdf --preset iso-19650

# 11. [Pro $29/mo] Visually redact site photo (faces, signboards, whiteboards + 0 EXIF)
sitepulse-scrub redact-photo site_raw.jpg -o site_redacted.jpg

# 12. [Pro/Team] Batch mixed directory scrub (PDF + JPEG + DXF + IFC + LandXML + GeoJSON/KML/KMZ + text) + Restore Map + SARIF 2.1.0 + Cert
sitepulse-scrub batch-scrub ./raw_project -o ./clean_project --redact-cad --redact-photos --restore-map-out ./local_vault/bundle_restore_map.json
```

---

## Dual-Wheel Pricing (SitePulse by INLUX · Merchant of Record: Polar.sh)

| Product | Price | Included Capabilities |
| :--- | :--- | :--- |
| **SitePulse Guard Free (Browser + OSS)** | **$0** | **100% browser-local 6-in-1 privacy engine** (CAD PDF Page 1, AutoCAD `.DXF`, Revit `.IFC`, LandXML `.xml`, Binary `.DWG`/`.RVT` Audit, JPEG EXIF), binary leak audit (up to 100 files), AEC text/JSONL scrubbing, 12-task open Eval Harness, 12-tool local stdio MCP + 10-tool remote Edge MCP |
| **SitePulse Guard Multi-Page Pass** | **$19 one-time** | **14-day Pro key (no subscription)**: unlocks unlimited multi-page CAD PDF redaction, Batch ZIP + Combined SHA-256 Audit Certificate & unwatermarked export |
| **SitePulse Guard Pro** | **$29 / mo** | Multi-page unwatermarked browser CAD PDF export + air-gapped CLI CAD PDF title-block & PE-seal blackout (0-text raster rebuild), visual site-photo redaction, unlimited batch directory scrubbing, SARIF 2.1.0 + SHA-256 Zero-Leak Compliance Certificate, Polar + offline Ed25519 key |
| **SitePulse Guard Team** | **$99 / mo** | Everything in Pro + 5 CI/CD seats, air-gapped offline Ed25519 enterprise keys, multi-project policy inheritance |
| **Batch v3 Academic Eval Pack** | **$199 one-time** | 100 Gold Civil QA/QC Causal Pairs + CAD RFI Revision Pairs + deterministic harness (`98.06 MB`) |
| **Batch v3 Commercial Eval & SFT Seed** | **$790 one-time** | Full cleaned v3 bilingual corpus (`1,106` members, `595.82 MB`, pilot & instant transfer) |

- Support: `support@sitepulsefoundry.com`
- Enterprise / Private Held-Out Benchmarks (`$4.9k–$15k`): `licensing@sitepulsefoundry.com`
