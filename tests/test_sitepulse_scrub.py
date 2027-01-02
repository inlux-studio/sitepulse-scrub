#!/usr/bin/env python3
"""Comprehensive test suite for `sitepulse-scrub` (SitePulse Guard & Eval v0.3.0).

Runs on bare Python 3.12 stdlib (`python tests/test_sitepulse_scrub.py`) OR pytest,
and runs additional `[cad]`/`[vision]` tests when those optional libraries are present.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path

PKG_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PKG_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


def _read_pyproject_version() -> str:
    raw = (PKG_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    try:
        import tomllib

        return str(tomllib.loads(raw)["project"]["version"])
    except ModuleNotFoundError:
        match = re.search(r'(?ms)^\[project\].*?^version\s*=\s*"([^"]+)"', raw)
        assert match, "Could not parse [project].version from pyproject.toml"
        return match.group(1)

from sitepulse_scrub.batch_compliance import audit_path, batch_scrub_directory, to_sarif_210
from sitepulse_scrub.binary_audit import audit_file, inspect_jpeg_binary_markers, inspect_mp4_binary, inspect_pdf_binary
from sitepulse_scrub.cad_binary_audit import audit_cad_binary_file, inspect_dwg_binary, inspect_rvt_binary
from sitepulse_scrub.dxf_scrubber import audit_dxf_text, scrub_dxf_file, scrub_dxf_text
from sitepulse_scrub.ed25519_verify import verify_ed25519
from sitepulse_scrub.eval_runner import run_demo_benchmark
from sitepulse_scrub.exif_stripper import strip_jpeg_bytes
from sitepulse_scrub.ifc_scrubber import audit_ifc_text, scrub_ifc_file, scrub_ifc_text
from sitepulse_scrub.landxml_scrubber import audit_landxml_text, scrub_landxml_file, scrub_landxml_text
from sitepulse_scrub.licensing import verify_license
from sitepulse_scrub.rules import ScrubPolicy
from sitepulse_scrub.text_scrubber import audit_text_leaks, scrub_text

FORBIDDEN_18_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("zh_rentai", re.compile(r"任泰")),
    ("en_rentai", re.compile(r"rentai", re.IGNORECASE)),
    ("sentinel_v38", re.compile(r"Sentinel_v38|Sentinel_Agent_OS", re.IGNORECASE)),
    ("private_mac_user", re.compile(r"/Users/handyman", re.IGNORECASE)),
    ("private_win_user", re.compile(r"C:\\Users\\user0601|C:/Users/user0601", re.IGNORECASE)),
    ("private_lan_ip", re.compile(r"\b10\.0\.0\.1\b|\b192\.168\.3\.52\b")),
    ("private_voice_ip", re.compile(r"小七|xiaoqi", re.IGNORECASE)),
    ("zh_qianyi", re.compile(r"千溢")),
    ("en_qianyi", re.compile(r"qianyi", re.IGNORECASE)),
    ("qytech", re.compile(r"qytech", re.IGNORECASE)),
    ("corp_phone_2581", re.compile(r"2581-8272")),
    ("corp_addr_linsen", re.compile(r"林森北路")),
    ("internal_eagle", re.compile(r"\bEAGLE\b")),
    ("zh_corp_ltd", re.compile(r"有限公司")),
    ("zh_zhisuan", re.compile(r"智算")),
    ("zh_triplicate_inv", re.compile(r"三聯式發票|三聯式統一發票")),
    ("zh_tax_id_label", re.compile(r"統一編號")),
    ("old_qce_prefix", re.compile(r"QCE-")),
]


def _make_minimal_jpeg(with_exif: bool = True) -> bytes:
    """Construct a valid minimal JPEG byte stream with optional APP1 EXIF/GPS + COM segments."""
    soi = b"\xff\xd8"
    app0 = b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    exif_body = b"Exif\x00\x00II*\x00GPS_LAT=25.0330_LON=121.5654"
    app1 = b"\xff\xe1" + (len(exif_body) + 2).to_bytes(2, "big") + exif_body
    com_body = b"CameraSerial=SN998877"
    com = b"\xff\xfe" + (len(com_body) + 2).to_bytes(2, "big") + com_body
    # Minimal SOS + dummy scan data + EOI
    sos = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\xaa\xbb\xcc\xdd\xff\xd9"
    return soi + app0 + (app1 + com if with_exif else b"") + sos


def test_rfc8032_ed25519_vectors() -> None:
    # RFC 8032 Section 7.1 TEST 1 (empty message)
    pk1 = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig1 = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert verify_ed25519(pk1, b"", sig1) is True
    assert verify_ed25519(pk1, b"x", sig1) is False
    bad_sig = bytearray(sig1)
    bad_sig[0] ^= 0x01
    assert verify_ed25519(pk1, b"", bytes(bad_sig)) is False

    # RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
    pk2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    sig2 = bytes.fromhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )
    assert verify_ed25519(pk2, b"\x72", sig2) is True
    assert verify_ed25519(pk2, b"\x73", sig2) is False


def test_live_offline_license_issuance_and_tamper_guard() -> None:
    # Free tier default
    st_free = verify_license("", allow_network=False)
    assert not st_free.valid and st_free.tier == "free" and not st_free.allows("redact_cad")

    # Issue a real key using Node private vault if present locally
    vault_issuer = Path(__file__).resolve().parents[3] / "backups" / "sitepulse_guard_private_vault" / "issue_guard_license.mjs"
    if vault_issuer.is_file():
        proc = subprocess.run(
            ["node", str(vault_issuer), "--tier", "pro", "--expires", "2028-06-30", "--key-id", "ABCD1234"],
            capture_output=True, text=True, check=True,
        )
        issued = json.loads(proc.stdout)
        key = issued["license_key"]

        st_ok = verify_license(key, allow_network=False, today=date(2027, 1, 1))
        assert st_ok.valid is True, st_ok
        assert st_ok.tier == "pro"
        assert st_ok.allows("redact_cad") and st_ok.allows("batch_scrub")
        assert not st_ok.allows("unlimited_ci_seats")

        # Tamper tier from PRO -> TEAM must fail cryptographic signature!
        tampered = key.replace("SPG-PRO-", "SPG-TEAM-", 1)
        st_tamper = verify_license(tampered, allow_network=False, today=date(2027, 1, 1))
        assert not st_tamper.valid and st_tamper.reason == "INVALID_SIGNATURE"

        # Expired date check
        st_exp = verify_license(key, allow_network=False, today=date(2028, 7, 1))
        assert not st_exp.valid and st_exp.reason == "EXPIRED"


def test_lossless_jpeg_exif_strip_and_binary_audits() -> None:
    dirty = _make_minimal_jpeg(with_exif=True)
    chk_dirty = inspect_jpeg_binary_markers(dirty)
    assert chk_dirty["valid_jpeg"] and not chk_dirty["clean"]
    assert "0xFFE1" in chk_dirty["metadata_markers"] and "0xFFFE" in chk_dirty["metadata_markers"]

    cleaned, stats = strip_jpeg_bytes(dirty)
    assert stats["verified_clean"] is True
    assert stats["bytes_stripped"] > 0
    assert inspect_jpeg_binary_markers(cleaned)["clean"] is True
    # Entropy scan payload preserved verbatim
    assert b"\xaa\xbb\xcc\xdd\xff\xd9" in cleaned

    # PDF leak check
    dirty_pdf = b"%PDF-1.7\n/Author (Jane Engineer)\nBT (Confidential contact: eng@acme-civil.com) Tj ET\n%%EOF"
    chk_pdf = inspect_pdf_binary(dirty_pdf)
    assert chk_pdf["valid_pdf"] and not chk_pdf["clean"]
    assert chk_pdf["has_embedded_text_layer"] is True
    assert len(chk_pdf["metadata_fields"]) >= 1
    assert len(chk_pdf["ascii_pii_hits"]) >= 1

    # MP4 audio + GPS check
    dirty_mp4 = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomhdlrsoun\xa9xyz+25.0330+121.5654/"
    chk_mp4 = inspect_mp4_binary(dirty_mp4)
    assert chk_mp4["valid_mp4"] and chk_mp4["has_audio_stream"] and chk_mp4["has_gps_metadata"] and not chk_mp4["clean"]

    clean_mp4 = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomhdlrvide"
    assert inspect_mp4_binary(clean_mp4)["clean"] is True


def test_aec_text_scrubber_and_custom_policy() -> None:
    pol = ScrubPolicy(
        custom_entities=["Apex Civil Contractors"],
        custom_sites=["Pier 7 West Overpass"],
        custom_projects=["BRIDGE-2027-X9"],
    )
    sample = (
        "2027-01-01 RFI under CONTRACT-2027-088 for BRIDGE-2027-X9 at Pier 7 West Overpass (450 Harbor Road). "
        "Apex Civil Contractors engineer john.doe@apexcivil.com (+1 415-555-0199) logged GPS 37.774929, -122.419416 "
        "and survey N:4181234.5 E:551234.2."
    )
    leaks_before = audit_text_leaks(sample, policy=pol)
    assert len(leaks_before) >= 7
    res = scrub_text(sample, policy=pol)
    assert res["verified_clean"] is True, res
    out = res["scrubbed_text"]
    assert "john.doe@apexcivil.com" not in out
    assert "37.774929" not in out
    assert "Apex Civil Contractors" not in out
    assert "Pier 7 West Overpass" not in out
    assert "[EMAIL]" in out and "[GPS_COORD]" in out and "[ORG_01]" in out and "[SITE_01]" in out


def test_eval_demo_and_mcp_stdio_subprocess() -> None:
    demo = run_demo_benchmark()
    assert demo["tasks_loaded"] == 12
    assert demo["oracle_reference_score"] == 1.0
    assert demo["naive_generic_vlm_score"] < 0.35

    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC_DIR)
    env.pop("SITEPULSE_LICENSE_KEY", None)
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test", "version": "1.0"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "scrub_aec_text", "arguments": {"text": "Contact ops@civil.io at 37.77492, -122.41941"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "eval_aec_benchmark", "arguments": {"action": "demo"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "redact_cad_pdf", "arguments": {"src_pdf": "a.pdf", "dst_pdf": "b.pdf"}}},
    ]
    stdin_data = "\n".join(json.dumps(r) for r in requests) + "\n"
    proc = subprocess.run(
        [sys.executable, "-m", "sitepulse_scrub.mcp_server"],
        input=stdin_data, capture_output=True, text=True, env=env, timeout=20, check=True,
    )
    resps = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert len(resps) == 5
    from sitepulse_scrub import __version__ as pkg_ver
    assert pkg_ver == _read_pyproject_version()
    assert resps[0]["result"]["serverInfo"]["name"] == "sitepulse-guard-eval-mcp"
    assert resps[0]["result"]["serverInfo"]["version"] == pkg_ver
    assert len(resps[1]["result"]["tools"]) == 26
    assert resps[2]["result"]["structuredContent"]["verified_clean"] is True
    assert resps[3]["result"]["structuredContent"]["oracle_reference_score"] == 1.0
    # Unlicensed Pro call must return PRO_LICENSE_REQUIRED
    assert resps[4]["result"]["isError"] is True
    assert resps[4]["result"]["structuredContent"]["error"] == "PRO_LICENSE_REQUIRED"

    # Verify `python -m sitepulse_scrub --version` works cleanly via __main__.py
    ver_proc = subprocess.run(
        [sys.executable, "-m", "sitepulse_scrub", "--version"],
        capture_output=True, text=True, env=env, timeout=15, check=True,
    )
    assert pkg_ver in ver_proc.stdout


def test_batch_compliance_sarif_and_certificate() -> None:
    vault_issuer = Path(__file__).resolve().parents[3] / "backups" / "sitepulse_guard_private_vault" / "issue_guard_license.mjs"
    if not vault_issuer.is_file():
        return
    pro_key = json.loads(
        subprocess.run(
            ["node", str(vault_issuer), "--tier", "pro", "--expires", "2028-12-31"],
            capture_output=True, text=True, check=True,
        ).stdout
    )["license_key"]

    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "raw"
        out = Path(td) / "clean"
        src.mkdir()
        (src / "site_01.jpg").write_bytes(_make_minimal_jpeg(with_exif=True))
        (src / "rfi_note.txt").write_text("Inspector jane@builder.org found rebar issue at 25.03396, 121.56447.", encoding="utf-8")

        pre_aud = audit_path(src, allow_network=False)
        assert pre_aud["overall_zero_leak_passed"] is False
        assert pre_aud["files_with_leaks"] == 2
        sarif = to_sarif_210(pre_aud)
        assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) >= 3

        res = batch_scrub_directory(src, out, license_key=pro_key, allow_network=False)
        assert res["overall_zero_leak_passed"] is True, res
        assert res["remaining_leaks"] == 0
        assert Path(res["artifacts"]["sarif"]).is_file()
        assert Path(res["artifacts"]["certificate_json"]).is_file()
        assert Path(res["artifacts"]["certificate_html"]).is_file()
        assert Path(res["artifacts"]["certificate_pdf"]).is_file()
        assert Path(res["artifacts"]["certificate_pdf"]).read_bytes().startswith(b"%PDF-1.4")


def test_ifc_bim_step_audit_and_scrub() -> None:
    sample_ifc = (
        "ISO-10303-21;\n"
        "HEADER;\n"
        "FILE_DESCRIPTION(('ViewDefinition [CoordinationView_V2.0]','Client Confidential Pier 7'),'2;1');\n"
        "FILE_NAME('C:\\\\Users\\\\jsmith\\\\MetroBridge\\\\Pier7.ifc','2027-01-01T09:15:00',('Jane Doe'),('Apex Civil LLC'),'EDM','Revit 2026','NDA');\n"
        "FILE_SCHEMA(('IFC4'));\n"
        "ENDSEC;\n"
        "DATA;\n"
        "#1=IFCORGANIZATION($,'Apex Civil LLC','Structural Consultant',$,$);\n"
        "#2=IFCPERSON($,'Doe','Jane',$,$,$,$,$);\n"
        "#3=IFCPOSTALADDRESS($,$,$,$,('450 Harbor Road'),$,'San Francisco','CA','94107','USA');\n"
        "#4=IFCTELECOMADDRESS($,$,$,('+1-415-555-0199'),$,$,('jane@apexcivil.com'),$,$);\n"
        "#5=IFCCARTESIANPOINT((12.5,24.0,0.0));\n"
        "#6=IFCSITE('2O2Fr$t4X7Zf8NOew3FLOH',#2,'Pier 7 Overpass','Site Note',$,$,$,$,.ELEMENT.,(37,46,29,744400),(-122,25,9,897600),18.45,'APN-4410',#3);\n"
        "#7=IFCPROJECT('0xScRe4HrEsQ8B4c4e4a01',#2,'Metro Bridge Pier 7','DOT Retrofit',$,$,$,$,$);\n"
        "#8=IFCPROPERTYSINGLEVALUE('ConcreteGrade',$,IFCLABEL('fc=28 MPa'),$);\n"
        "#9=IFCPROPERTYSINGLEVALUE('Reviewer',$,IFCLABEL('jane@apexcivil.com'),$);\n"
        "ENDSEC;\n"
        "END-ISO-10303-21;\n"
    )
    pre = audit_ifc_text(sample_ifc)
    assert len(pre) >= 8, pre

    res = scrub_ifc_text(sample_ifc)
    assert res["verified_clean"] is True, res
    assert res["remaining_leaks"] == 0
    assert res["geometry_entities_preserved"] >= 1
    out = res["scrubbed_ifc"]
    assert "jsmith" not in out and "Jane Doe" not in out and "Apex Civil" not in out
    assert "450 Harbor Road" not in out and "jane@apexcivil.com" not in out
    assert "(37,46,29,744400)" not in out and "(0,0,0,0)" in out
    # 3D geometry, GlobalId GUID & concrete spec MUST remain untouched
    assert "#5=IFCCARTESIANPOINT((12.5,24.0,0.0));" in out
    assert "'2O2Fr$t4X7Zf8NOew3FLOH'" in out
    assert "IFCLABEL('fc=28 MPa')" in out

    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "model_raw.ifc"
        dst = Path(td) / "model_clean.ifc"
        src.write_text(sample_ifc, encoding="utf-8")
        assert audit_file(src)["clean"] is False
        fres = scrub_ifc_file(src, dst)
        assert fres["verified_clean"] is True
        assert audit_file(dst)["clean"] is True


def test_dxf_cad_audit_and_scrub() -> None:
    sample_dxf = (
        "0\nSECTION\n2\nHEADER\n"
        "9\n$PROJECTNAME\n1\nMetroBridge_Pier7_DOT\n"
        "9\n$LASTSAVEDBY\n1\njane.doe\n"
        "9\n$HYPERLINKBASE\n1\nC:\\Users\\jsmith\\Projects\\Pier7\\\n"
        "0\nENDSEC\n"
        "0\nSECTION\n2\nBLOCKS\n"
        "0\nBLOCK\n2\nXREF_SITE\n1\nC:\\Users\\jsmith\\ClientX\\MasterSurvey.dwg\n0\nENDBLK\n"
        "0\nENDSEC\n"
        "0\nSECTION\n2\nENTITIES\n"
        "0\nLINE\n8\nS-BEAM\n10\n0.0\n20\n0.0\n11\n12000.0\n21\n0.0\n"
        "0\nCIRCLE\n8\nS-COL\n10\n6000.0\n20\n0.0\n40\n600.0\n"
        "0\nTEXT\n8\nA-ANNO\n1\nContact jane.doe@apexcivil.com GPS 37.774929, -122.419416\n"
        "0\nATTRIB\n8\nTITLEBLK\n1\nApex Civil Consultants LLC\n2\nCLIENT\n"
        "0\nATTRIB\n8\nTITLEBLK\n1\nJane Doe, PE #99412\n2\nPE_NAME\n"
        "0\nENDSEC\n0\nEOF\n"
    )
    pre = audit_dxf_text(sample_dxf)
    assert len(pre) >= 6, pre

    res = scrub_dxf_text(sample_dxf)
    assert res["verified_clean"] is True, res
    assert res["remaining_leaks"] == 0
    assert res["geometry_entities_preserved"] == 2
    out = res["scrubbed_dxf"]
    assert "jsmith" not in out and "jane.doe@apexcivil.com" not in out
    assert "Apex Civil Consultants" not in out and "37.774929" not in out
    assert "12000.0" in out and "S-BEAM" in out and "CIRCLE" in out and "600.0" in out

    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "pier7_raw.dxf"
        dst = Path(td) / "pier7_clean.dxf"
        src.write_text(sample_dxf, encoding="utf-8")
        assert audit_file(src)["clean"] is False
        fres = scrub_dxf_file(src, dst)
        assert fres["verified_clean"] is True
        assert audit_file(dst)["clean"] is True


def test_landxml_survey_coordinate_shift_and_scrub() -> None:
    sample_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2" version="1.2" date="2027-01-01">\n'
        '  <CoordinateSystem epsgCode="2227" name="NAD83 / California zone 3" horizontalDatum="NAD83" verticalDatum="NAVD88" fileLocation="C:\\Users\\jsmith\\Survey\\Zone3.prj"/>\n'
        '  <Project name="CONTRACT-2027-088 MetroBridge Pier 7 Survey" desc="Confidential DOT Corridor"/>\n'
        '  <Application name="AutoCAD Civil 3D" version="2026">\n'
        '    <Author createdBy="Jane Doe, PLS" createdByEmail="jane.doe@apexcivil.com" company="Apex Civil Consultants LLC" companyURL="https://apexcivil.example.com"/>\n'
        '  </Application>\n'
        '  <CgPoints name="Pier7_Control">\n'
        '    <CgPoint name="BM-1">4181200.5000 551100.2500 18.4500</CgPoint>\n'
        '    <CgPoint name="BM-2">4181320.5000 551145.2500 19.9500</CgPoint>\n'
        '  </CgPoints>\n'
        '  <Surfaces>\n'
        '    <Surface name="EG_TIN">\n'
        '      <Definition surfType="TIN">\n'
        '        <Pnts>\n'
        '          <P id="1">4181200.5000 551100.2500 18.4500</P>\n'
        '          <P id="2">4181320.5000 551145.2500 19.9500</P>\n'
        '        </Pnts>\n'
        '      </Definition>\n'
        '    </Surface>\n'
        '  </Surfaces>\n'
        '  <Alignments>\n'
        '    <Alignment name="CL_Pier7">\n'
        '      <CoordGeom><Line><Start>4181200.5000 551100.2500</Start><End>4181320.5000 551145.2500</End></Line></CoordGeom>\n'
        '    </Alignment>\n'
        '  </Alignments>\n'
        '</LandXML>\n'
    )
    pre = audit_landxml_text(sample_xml)
    assert len(pre) >= 6, pre

    res = scrub_landxml_text(sample_xml)
    assert res["verified_clean"] is True, res
    assert res["remaining_leaks"] == 0
    assert res["coordinate_shift_applied"] is True
    assert res["relative_geometry_distortion_m"] == 0.0
    assert res["redactions_by_category"]["coordinate_tuples_shifted"] == 6
    out = res["scrubbed_landxml"]
    assert "jsmith" not in out and "jane.doe@apexcivil.com" not in out and "2227" not in out
    assert "4181200" not in out and "551100" not in out
    assert "LOCAL_RELATIVE_0_0" in out
    # Relative vector (120.0000, 45.0000) & elevations (18.4500, 19.9500) preserved with 0.0000m error!
    assert "0.0000 0.0000 18.4500" in out
    assert "120.0000 45.0000 19.9500" in out

    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "corridor_raw.xml"
        dst = Path(td) / "corridor_clean.xml"
        src.write_text(sample_xml, encoding="utf-8")
        assert audit_file(src)["asset_type"] == "landxml"
        assert audit_file(src)["clean"] is False
        fres = scrub_landxml_file(src, dst)
        assert fres["verified_clean"] is True
        assert audit_file(dst)["clean"] is True


def test_dwg_and_rvt_binary_forensic_metadata_audit() -> None:
    # Synthetic AutoCAD 2018-2027 (AC1032) binary payload with embedded paths, DWGPROPS & PII
    dwg_bytes = (
        b"AC1032\x00\x00\x00\x00\x00\x00"
        + "LastSavedBy=jane.doe\x00Author=Apex Civil Consultants LLC\x00".encode("utf-16-le")
        + b"\x00\x00C:\\Users\\jsmith\\Projects\\Pier7\\MasterSurvey.dwg\x00"
        + b"Contact jane.doe@apexcivil.com GPS 37.774929, -122.419416 CONTRACT-2027-088\x00"
    )
    dwg_res = inspect_dwg_binary(dwg_bytes)
    assert dwg_res["valid_dwg"] is True
    assert dwg_res["dwg_version_code"] == "AC1032"
    assert dwg_res["clean"] is False
    assert dwg_res["exposed_paths_count"] >= 1
    assert any(f["rule"] == "dwg_summaryinfo_metadata" for f in dwg_res["findings"])
    assert any(f["rule"] == "dwg_binary_email" for f in dwg_res["findings"])

    # Synthetic Revit OLE2 CFBF (.rvt) binary payload with UTF-16LE BasicFileInfo & TransmissionData
    rvt_info = (
        "BasicFileInfo\r\n"
        "Worksharing: Local\r\n"
        "Username: jsmith_pe\r\n"
        "Central Model Path: BIM 360://MetroBridge_DOT/Pier7_Central.rvt\r\n"
        "Format: 2026\r\n"
        "Build: 20260412_1515(x64) Autodesk Revit 2026\r\n"
        "Last Save Path: C:\\Users\\jsmith\\RevitLocal\\Pier7_jsmith.rvt\r\n"
        "Reviewer: jane.doe@apexcivil.com\r\n"
    ).encode("utf-16-le")
    rvt_bytes = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + (b"\x00" * 32) + rvt_info
    rvt_res = inspect_rvt_binary(rvt_bytes)
    assert rvt_res["valid_ole2_rvt"] is True
    assert rvt_res["revit_markers_detected"] is True
    assert rvt_res["clean"] is False
    assert rvt_res["exposed_paths_count"] >= 2
    assert any(f["rule"] == "rvt_basicfileinfo_username" for f in rvt_res["findings"])
    assert any(f["rule"] == "rvt_central_model_path" for f in rvt_res["findings"])

    with tempfile.TemporaryDirectory() as td:
        p_dwg = Path(td) / "plan.dwg"
        p_rvt = Path(td) / "pier7.rvt"
        p_dwg.write_bytes(dwg_bytes)
        p_rvt.write_bytes(rvt_bytes)
        assert audit_file(p_dwg)["asset_type"] == "dwg" and audit_file(p_dwg)["clean"] is False
        assert audit_file(p_rvt)["asset_type"] == "rvt" and audit_file(p_rvt)["clean"] is False
        assert audit_cad_binary_file(p_rvt)["valid_ole2_rvt"] is True


def test_v39_real_world_hardening_regressions() -> None:
    # 1. Multiline STEP IFC + IFCMAPCONVERSION + IFCPROJECTEDCRS + STEP comment + empty literal preservation
    ml_ifc = (
        "ISO-10303-21;\nHEADER;\n"
        "/* C:\\Users\\jsmith\\Model.rvt jane@apexcivil.com */\n"
        "FILE_DESCRIPTION((''),'2;1');\n"
        "FILE_NAME(\n  'C:\\\\Users\\\\jsmith\\\\Pier7.ifc',\n  '2027-01-01T10:00:00',\n  ('Jane Doe'),\n  ('Apex Civil LLC'),\n  'EDM','Revit','NDA'\n);\n"
        "ENDSEC;\nDATA;\n"
        "#11=IFCPROJECTEDCRS('EPSG:2227','NAD83 / CA Zone 3','NAD83','NAVD88',$,$,$);\n"
        "#12=IFCMAPCONVERSION(#2,#11,551100.25,4181200.50,18.45,1.0,0.0,1.0);\n"
        "#13=IFCCARTESIANPOINT((12.5,24.0,0.0));\n"
        "ENDSEC;\nEND-ISO-10303-21;\n"
    )
    r_ifc = scrub_ifc_text(ml_ifc)
    assert r_ifc["verified_clean"] is True
    assert "jsmith" not in r_ifc["scrubbed_ifc"] and "EPSG:2227" not in r_ifc["scrubbed_ifc"]
    assert "IFCMAPCONVERSION(#2,#11,0.,0.,0.,1.0,0.0,1.0)" in r_ifc["scrubbed_ifc"]
    assert "FILE_DESCRIPTION((''),'2;1');" in r_ifc["scrubbed_ifc"]

    # 2. DXF reverse-order ATTRIB (2 before 1) + split-chunk inline-formatted MTEXT + OBJECTS IMAGEDEF path
    pad = "A" * 240
    hard_dxf = (
        "0\nSECTION\n2\nENTITIES\n"
        "0\nATTRIB\n8\nTB\n2\nCLIENT_COMPANY\n1\nApex Civil Consultants LLC\n"
        f"0\nMTEXT\n8\nN\n3\n{pad}jane.d\n3\noe@apexcivil.com {{\\fArial|b1;bob}}{{\\fArial|b0;@dot.gov}}\\P\n1\n#4 @ 150 mm\n"
        "0\nENDSEC\n0\nSECTION\n2\nOBJECTS\n0\nIMAGEDEF\n1\n\\\\corp-nas\\dot\\ortho.tif\n0\nENDSEC\n0\nEOF\n"
    )
    r_dxf = scrub_dxf_text(hard_dxf)
    assert r_dxf["verified_clean"] is True
    for bad in ("Apex Civil", "jane.doe", "bob", "dot.gov", "corp-nas"):
        assert bad not in r_dxf["scrubbed_dxf"]
    assert "#4 @ 150 mm" in r_dxf["scrubbed_dxf"]

    # 3. LandXML TIN faces <F> protection + CrossSectSurf PntList2D protection + stray (0,0) + XML comment + attr coords
    hard_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<!-- C:\\Users\\jsmith\\Corridor.dwg jane@apexcivil.com -->\n'
        '<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2" version="1.2">\n'
        '  <CoordinateSystem epsgCode="2227" name="NAD83"/>\n'
        '  <CgPoints><CgPoint name="D">0.0 0.0 0.0</CgPoint><CgPoint name="P1">4181200.5 551100.25 18.45</CgPoint><CgPoint name="P2">4181320.5 551145.25 19.95</CgPoint></CgPoints>\n'
        '  <Surfaces><Surface name="EG"><Definition surfType="TIN"><Faces><F n="1001 1002 1003">789 225 232</F></Faces></Definition></Surface></Surfaces>\n'
        '  <Alignments><Alignment name="CL"><CrossSects><CrossSect sta="100"><CrossSectSurf name="EG"><PntList2D>-150.0 626.13 -50.0 631.51</PntList2D></CrossSectSurf></CrossSect></CrossSects></Alignment></Alignments>\n'
        '  <Struct name="MH-1" northing="4181250.5" easting="551120.25"/>\n'
        '</LandXML>\n'
    )
    r_xml = scrub_landxml_text(hard_xml)
    assert r_xml["verified_clean"] is True
    assert r_xml["coordinate_shift_applied"] is True
    assert 'n="1001 1002 1003">789 225 232</F>' in r_xml["scrubbed_landxml"]
    assert "-150.0 626.13 -50.0 631.51" in r_xml["scrubbed_landxml"]
    assert 'northing="50.0000"' in r_xml["scrubbed_landxml"]
    assert "[PHONE]" not in r_xml["scrubbed_landxml"] and "jsmith" not in r_xml["scrubbed_landxml"]


def test_gis_geojson_and_kml_scrubber_and_audit() -> None:
    from sitepulse_scrub.geojson_scrubber import audit_gis_text, scrub_gis_file, scrub_gis_text
    from sitepulse_scrub.binary_audit import audit_file
    from sitepulse_scrub.rules import ScrubPolicy

    pol = ScrubPolicy(custom_entities=["Apex Utilities LLC"], custom_sites=["North Substation"])
    sample_geojson = json.dumps({
        "type": "FeatureCollection",
        "name": "North Substation Water Main",
        "crs": {"type": "name", "properties": {"name": "urn:ogc:def:crs:OGC:1.3:CRS84"}},
        "bbox": [-122.4200, 37.7700, -122.4150, 37.7750],
        "features": [
            {
                "type": "Feature",
                "properties": {
                    "diameter_mm": 600,
                    "material": "DIP",
                    "slope_pct": 0.45,
                    "parcel_owner": "John Q. Landowner",
                    "apn": "042-118-09",
                    "contact_email": "ops@apexutilities.com",
                    "notes": "Inspect C:\\Users\\jsmith\\gis\\substation.qgz with Apex Utilities LLC",
                },
                "geometry": {
                    "type": "LineString",
                    "coordinates": [[-122.4200, 37.7700, 12.5], [-122.4150, 37.7750, 11.2]],
                },
            }
        ],
    })
    pre = audit_gis_text(sample_geojson, policy=pol, filename="water.geojson")
    assert len(pre) >= 4
    r_gj = scrub_gis_text(sample_geojson, policy=pol, filename="water.geojson")
    assert r_gj["verified_clean"] is True
    assert r_gj["coordinate_shift_applied"] is True
    assert r_gj["coordinates_shifted"] == 2
    out_obj = json.loads(r_gj["scrubbed_gis"])
    assert out_obj["features"][0]["geometry"]["coordinates"][0] == [0.0, 0.0, 12.5]
    assert out_obj["features"][0]["geometry"]["coordinates"][1] == [0.005, 0.005, 11.2]
    assert out_obj["bbox"] == [0.0, 0.0, 0.005, 0.005]
    assert out_obj["crs"]["properties"]["name"] == "SITEPULSE_LOCAL_RELATIVE_0_0"
    props = out_obj["features"][0]["properties"]
    assert props["diameter_mm"] == 600 and props["material"] == "DIP" and props["slope_pct"] == 0.45
    assert props["parcel_owner"] == "[REDACTED_PROP]" and props["apn"] == "[REDACTED_PROP]"
    assert "jsmith" not in props["notes"] and "Apex Utilities" not in props["notes"]

    sample_kml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<kml xmlns="http://www.opengis.net/kml/2.2" xmlns:atom="http://www.w3.org/2005/Atom">\n'
        '<Document><name>North Substation Feeder</name>'
        '<atom:author><atom:name>Jane Surveyor</atom:name><atom:email>jane@apexcivil.com</atom:email></atom:author>'
        '<LookAt><longitude>-122.419416</longitude><latitude>37.774929</latitude><range>500</range></LookAt>'
        '<Placemark><name>Pipe P-101</name><address>450 Harbor Road</address><phoneNumber>+1 415-555-0199</phoneNumber>'
        '<ExtendedData><Data name="parcel_owner"><value>Acme Land Trust</value></Data><Data name="diameter_mm"><value>450</value></Data></ExtendedData>'
        '<LineString><coordinates>-122.420000,37.770000,15.0 -122.418000,37.772000,14.2</coordinates></LineString>'
        '</Placemark></Document></kml>'
    )
    pre_k = audit_gis_text(sample_kml, policy=pol, filename="feeder.kml")
    assert len(pre_k) >= 4
    r_k = scrub_gis_text(sample_kml, policy=pol, filename="feeder.kml")
    assert r_k["verified_clean"] is True
    assert r_k["coordinate_shift_applied"] is True
    assert "0.000000,0.000000,15.0 0.002000,0.002000,14.2" in r_k["scrubbed_gis"]
    assert "<longitude>0.000000</longitude>" in r_k["scrubbed_gis"]
    assert "Acme Land Trust" not in r_k["scrubbed_gis"] and "Jane Surveyor" not in r_k["scrubbed_gis"]
    assert "<value>450</value>" in r_k["scrubbed_gis"]

    # Round-trip file audit check
    with tempfile.TemporaryDirectory() as td:
        p_raw = Path(td) / "corridor.geojson"
        p_clean = Path(td) / "corridor_clean.geojson"
        p_raw.write_text(sample_geojson, encoding="utf-8")
        assert audit_file(p_raw, policy=pol)["clean"] is False
        f_res = scrub_gis_file(p_raw, p_clean, policy=pol)
        assert f_res["verified_clean"] is True
        assert audit_file(p_clean, policy=pol)["clean"] is True


def test_kmz_native_and_reversible_restore_vault_all_formats() -> None:
    import io
    import zipfile
    from sitepulse_scrub.geojson_scrubber import audit_kmz_bytes, scrub_kmz_bytes
    from sitepulse_scrub.restore_vault import (
        restore_dxf_text,
        restore_file,
        restore_gis_text,
        restore_ifc_text,
        restore_kmz_bytes,
        restore_landxml_text,
        restore_text,
        scrub_dxf_reversible,
        scrub_gis_reversible,
        scrub_ifc_reversible,
        scrub_landxml_reversible,
        scrub_text_reversible,
    )

    pol = ScrubPolicy(custom_entities=["Apex Civil LLC", "Metro Water Authority"], custom_sites=["Pier 7 West Overpass"])

    # 1. Text/RFI reversible round-trip (simulating Claude rewriting & summarizing the scrubbed RFI!)
    raw_rfi = (
        "RFI CONTRACT-2027-088 at Pier 7 West Overpass (450 Harbor Road). "
        "Apex Civil LLC PE jane.doe@apexcivil.com (+1 415-555-0199) reported crack at GPS 37.774929, -122.419416 "
        "for Metro Water Authority."
    )
    r_txt = scrub_text_reversible(raw_rfi, policy=pol)
    assert r_txt["verified_clean"] is True
    assert "Apex Civil" not in r_txt["scrubbed_text"] and "jane.doe" not in r_txt["scrubbed_text"]
    assert r_txt["restore_map"]["local_only_do_not_upload"] is True
    # Simulate Claude AI reply referencing tokens in a different order
    ai_reply = f"Recommendation for {r_txt['scrubbed_text']}\nAction: Notify [ORG_01] and [EMAIL_01] at [SITE_01]."
    rest_txt = restore_text(ai_reply, r_txt["restore_map"])
    assert rest_txt["complete_restore"] is True
    assert "Apex Civil LLC" in rest_txt["restored_text"]
    assert "jane.doe@apexcivil.com" in rest_txt["restored_text"]
    assert "Pier 7 West Overpass" in rest_txt["restored_text"]
    assert "37.774929, -122.419416" in rest_txt["restored_text"]

    # 2. GeoJSON reversible round-trip (even after AI edits properties & appends a new shifted vertex!)
    raw_gj = json.dumps({
        "type": "FeatureCollection",
        "crs": {"type": "name", "properties": {"name": "urn:ogc:def:crs:OGC:1.3:CRS84"}},
        "bbox": [-122.4215, 37.7710, -122.4162, 37.7758],
        "features": [{
            "type": "Feature",
            "properties": {"diameter_mm": 600, "parcel_owner": "Harbor Industrial Holdings LLC", "apn": "042-118-09", "contact_email": "ops@apexcivil.com"},
            "geometry": {"type": "LineString", "coordinates": [[-122.4215, 37.7710, 14.2], [-122.4162, 37.7758, 11.4]]},
        }],
    })
    r_gj = scrub_gis_reversible(raw_gj, filename="water.geojson", policy=pol)
    assert "Harbor Industrial" not in r_gj["scrubbed_gis"] and "-122.4215" not in r_gj["scrubbed_gis"]
    # Simulate AI adding a midpoint vertex in local (0,0) frame & updating pipe diameter to 750mm
    ai_gj = json.loads(r_gj["scrubbed_gis"])
    ai_gj["features"][0]["properties"]["diameter_mm"] = 750
    ai_gj["features"][0]["geometry"]["coordinates"].insert(1, [0.00265, 0.0024, 12.8])
    rest_gj = restore_gis_text(json.dumps(ai_gj), r_gj["restore_map"], filename="water.geojson")
    out_gj = json.loads(rest_gj["restored_gis"])
    assert out_gj["crs"]["properties"]["name"] == "urn:ogc:def:crs:OGC:1.3:CRS84"
    assert out_gj["features"][0]["properties"]["parcel_owner"] == "Harbor Industrial Holdings LLC"
    assert out_gj["features"][0]["properties"]["diameter_mm"] == 750
    coords = out_gj["features"][0]["geometry"]["coordinates"]
    assert len(coords) == 3
    assert abs(coords[0][0] - (-122.4215)) < 1e-6 and abs(coords[0][1] - 37.7710) < 1e-6
    assert abs(coords[1][0] - (-122.41885)) < 1e-6 and abs(coords[1][1] - 37.7734) < 1e-6
    assert abs(coords[2][0] - (-122.4162)) < 1e-6 and abs(coords[2][1] - 37.7758) < 1e-6

    # 3. Native Google Earth .KMZ (ZIP with doc.kml + embedded EXIF JPEG photo!) scrub + restore
    kml_doc = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<kml xmlns="http://www.opengis.net/kml/2.2" xmlns:atom="http://www.w3.org/2005/Atom">'
        '<Document><name>Pier 7 West Overpass Utility KMZ</name>'
        '<atom:author><atom:name>Jane Surveyor</atom:name></atom:author>'
        '<LookAt><longitude>-122.419416</longitude><latitude>37.774929</latitude><range>400</range></LookAt>'
        '<Placemark><name>Valve V-01</name><ExtendedData><Data name="parcel_owner"><value>Pacific Maritime Trust</value></Data><Data name="diameter_mm"><value>900</value></Data></ExtendedData>'
        '<LineString><coordinates>-122.421000,37.772000,15.4 -122.418500,37.774200,13.9</coordinates></LineString></Placemark>'
        '</Document></kml>'
    )
    kmz_buf = io.BytesIO()
    with zipfile.ZipFile(kmz_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("doc.kml", kml_doc.encode("utf-8"))
        zf.writestr("files/site_photo.jpg", _make_minimal_jpeg(with_exif=True))
    raw_kmz = kmz_buf.getvalue()
    pre_kmz_findings = audit_kmz_bytes(raw_kmz, policy=pol)
    assert any(f["rule"] == "kmz_embedded_jpeg_exif" for f in pre_kmz_findings)
    assert any(f["rule"] == "kml_absolute_coordinates" for f in pre_kmz_findings)

    # Non-reversible scrub_kmz_bytes
    std_kmz = scrub_kmz_bytes(raw_kmz, policy=pol)
    assert std_kmz["verified_clean"] is True
    assert std_kmz["embedded_jpegs_stripped"] == 1

    # Reversible KMZ scrub + lossless restore
    rev_kmz = scrub_gis_reversible(raw_kmz, filename="corridor.kmz", policy=pol)
    assert audit_kmz_bytes(rev_kmz["scrubbed_kmz_bytes"], policy=pol) == []
    rest_kmz = restore_kmz_bytes(rev_kmz["scrubbed_kmz_bytes"], rev_kmz["restore_map"], filename="corridor.kmz")
    with zipfile.ZipFile(io.BytesIO(rest_kmz["restored_kmz_bytes"]), "r") as zf:
        rkml = zf.read("doc.kml").decode("utf-8")
        assert "-122.421000,37.772000,15.4" in rkml and "-122.418500,37.774200,13.9" in rkml
        assert "Pacific Maritime Trust" in rkml and "Jane Surveyor" in rkml
        assert "<longitude>-122.419416</longitude>" in rkml

    # 4. LandXML reversible round-trip (exact N/E & CRS restore)
    raw_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2" version="1.2">'
        '<CoordinateSystem epsgCode="2227" name="NAD83 / CA Zone 3"/>'
        '<Project name="MetroBridge Pier 7"/>'
        '<Application name="Civil 3D"><Author createdBy="Jane Doe" company="Apex Civil LLC"/></Application>'
        '<CgPoints><CgPoint name="P1">4181200.5000 551100.2500 18.4500</CgPoint><CgPoint name="P2">4181320.5000 551145.2500 19.9500</CgPoint></CgPoints>'
        '</LandXML>'
    )
    r_xml = scrub_landxml_reversible(raw_xml, filename="corridor.xml", policy=pol)
    assert "4181200" not in r_xml["scrubbed_landxml"] and "2227" not in r_xml["scrubbed_landxml"]
    rest_xml = restore_landxml_text(r_xml["scrubbed_landxml"], r_xml["restore_map"])
    assert "4181200.5000 551100.2500 18.4500" in rest_xml["restored_landxml"]
    assert "4181320.5000 551145.2500 19.9500" in rest_xml["restored_landxml"]
    assert 'epsgCode="2227"' in rest_xml["restored_landxml"]
    assert "Jane Doe" in rest_xml["restored_landxml"] and "Apex Civil LLC" in rest_xml["restored_landxml"]

    # 5. DXF & IFC reversible round-trip
    raw_dxf = "0\nSECTION\n2\nHEADER\n9\n$PROJECTNAME\n1\nMetroBridge_Pier7\n0\nENDSEC\n0\nSECTION\n2\nENTITIES\n0\nATTRIB\n8\nTB\n2\nCLIENT\n1\nApex Civil LLC\n0\nENDSEC\n0\nEOF\n"
    r_dxf = scrub_dxf_reversible(raw_dxf, policy=pol)
    assert "MetroBridge_Pier7" not in r_dxf["scrubbed_dxf"]
    rest_dxf = restore_dxf_text(r_dxf["scrubbed_dxf"], r_dxf["restore_map"])
    assert "MetroBridge_Pier7" in rest_dxf["restored_dxf"] and "Apex Civil LLC" in rest_dxf["restored_dxf"]

    raw_ifc = (
        "ISO-10303-21;\nHEADER;\nFILE_NAME('C:\\\\Users\\\\jsmith\\\\Pier7.ifc','2027-01-01',('Jane Doe'),('Apex Civil LLC'),'E','R','N');\nENDSEC;\n"
        "DATA;\n#1=IFCSITE('GUID1',$,'Pier 7',$,$,$,$,$,.ELEMENT.,(37,46,29,744400),(-122,25,9,897600),18.45,$,$);\n"
        "#2=IFCMAPCONVERSION(#9,#14,551100.25,4181200.50,18.45,1.0,0.0,1.0);\nENDSEC;\nEND-ISO-10303-21;\n"
    )
    r_ifc = scrub_ifc_reversible(raw_ifc, policy=pol)
    assert "jsmith" not in r_ifc["scrubbed_ifc"] and "(37,46,29,744400)" not in r_ifc["scrubbed_ifc"]
    rest_ifc = restore_ifc_text(r_ifc["scrubbed_ifc"], r_ifc["restore_map"])
    assert "(37,46,29,744400)" in rest_ifc["restored_ifc"] and "551100.25,4181200.50,18.45" in rest_ifc["restored_ifc"]
    assert "Jane Doe" in rest_ifc["restored_ifc"] and "Apex Civil LLC" in rest_ifc["restored_ifc"]

    # 6. End-to-end file CLI-equivalent restore_file() check on KMZ
    with tempfile.TemporaryDirectory() as td:
        p_kmz = Path(td) / "clean.kmz"
        p_map = Path(td) / "sitepulse_restore_map.json"
        p_out = Path(td) / "restored.kmz"
        p_kmz.write_bytes(rev_kmz["scrubbed_kmz_bytes"])
        p_map.write_text(json.dumps(rev_kmz["restore_map"]), encoding="utf-8")
        res_f = restore_file(p_kmz, p_map, p_out)
        assert res_f["format"] == "kmz" and res_f["coordinates_restored"] == 2
        assert p_out.is_file()


def _make_sample_shapefile_zip_bytes() -> bytes:
    """Build a spec-compliant binary ESRI Shapefile ZIP (.shp PolyLine + .dbf + .prj)."""
    import io
    import struct
    import zipfile

    # PolyLine (type 3) with 1 part and 2 vertices in San Francisco WGS84
    pts = [(-122.420000, 37.770000), (-122.415000, 37.775000)]
    xmin, ymin = min(p[0] for p in pts), min(p[1] for p in pts)
    xmax, ymax = max(p[0] for p in pts), max(p[1] for p in pts)
    rec_content = (
        struct.pack("<iddddii", 3, xmin, ymin, xmax, ymax, 1, 2)
        + struct.pack("<i", 0)
        + b"".join(struct.pack("<dd", x, y) for x, y in pts)
    )
    rec_hdr = struct.pack(">ii", 1, len(rec_content) // 2)
    file_len_words = (100 + len(rec_hdr) + len(rec_content)) // 2
    shp_hdr = (
        struct.pack(">iiiiiii", 9994, 0, 0, 0, 0, 0, file_len_words)
        + struct.pack("<ii", 1000, 3)
        + struct.pack("<dddddddd", xmin, ymin, xmax, ymax, 0.0, 0.0, 0.0, 0.0)
    )
    shp_bytes = shp_hdr + rec_hdr + rec_content

    # dBASE III .dbf with 4 fields: DIAMETER (N,8), OWNER (C,30), APN (C,16), NOTES (C,48)
    fields_spec = [("DIAMETER", b"N", 8), ("OWNER", b"C", 30), ("APN", b"C", 16), ("NOTES", b"C", 48)]
    hdr_len = 32 + len(fields_spec) * 32 + 1
    rec_len = 1 + sum(f[2] for f in fields_spec)
    dbf_hdr = struct.pack("<BBBB I HH 20x", 3, 27, 1, 2, 1, hdr_len, rec_len)
    fdescs = bytearray()
    for name, ftype, flen in fields_spec:
        fdescs.extend(name.encode("ascii").ljust(11, b"\x00") + ftype + b"\x00\x00\x00\x00" + bytes([flen]) + b"\x00" * 15)
    dbf_rec = (
        b" "
        + b"     600"
        + b"John Q. Landowner".ljust(30, b" ")
        + b"042-118-09".ljust(16, b" ")
        + b"Contact ops@apexcivil.com C:\\Users\\jsmith".ljust(48, b" ")
    )
    dbf_bytes = dbf_hdr + bytes(fdescs) + b"\x0d" + dbf_rec + b"\x1a"
    prj_bytes = b'GEOGCS["GCS_WGS_1984",DATUM["D_WGS_1984",SPHEROID["WGS_1984",6378137.0,298.257223563]],PRIMEM["Greenwich",0.0],UNIT["Degree",0.0174532925199433]]'

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("water_main.shp", shp_bytes)
        zf.writestr("water_main.dbf", dbf_bytes)
        zf.writestr("water_main.prj", prj_bytes)
    return buf.getvalue()


def test_shapefile_binary_reversible_scrub_and_restore() -> None:
    import io
    import zipfile
    from sitepulse_scrub.restore_vault import restore_file
    from sitepulse_scrub.shapefile_scrubber import (
        _collect_shp_xy,
        audit_shapefile_zip_bytes,
        restore_shapefile_zip_bytes,
        scrub_shapefile_zip_bytes,
    )

    pol = ScrubPolicy(custom_entities=["Apex Civil LLC"])
    raw_zip = _make_sample_shapefile_zip_bytes()

    pre = audit_shapefile_zip_bytes(raw_zip, policy=pol, filename="water_main.zip")
    assert len(pre) >= 4, pre

    res = scrub_shapefile_zip_bytes(raw_zip, policy=pol, filename="water_main.zip", reversible=True)
    assert res["verified_clean"] is True, res
    assert res["coordinates_shifted"] == 2
    assert res["features_preserved"] == 1
    assert res["restore_map"]["local_only_do_not_upload"] is True

    # Verify binary integrity & exact DBF stride preservation + local (0,0) coordinates
    with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as z0, zipfile.ZipFile(io.BytesIO(res["scrubbed_bytes"]), "r") as z1:
        assert len(z1.read("water_main.shp")) == len(z0.read("water_main.shp"))
        assert len(z1.read("water_main.dbf")) == len(z0.read("water_main.dbf"))
        xs, ys, n_feat = _collect_shp_xy(z1.read("water_main.shp"))
        assert n_feat == 1 and abs(xs[0]) < 1e-9 and abs(ys[0]) < 1e-9
        assert abs(xs[1] - 0.005) < 1e-9 and abs(ys[1] - 0.005) < 1e-9
        clean_dbf = z1.read("water_main.dbf")
        assert b"Landowner" not in clean_dbf and b"042-118-09" not in clean_dbf and b"ops@apexcivil.com" not in clean_dbf
        assert b"600" in clean_dbf  # Engineering pipe diameter preserved!
        assert b"SITEPULSE_LOCAL_RELATIVE_0_0" in z1.read("water_main.prj")

    # Lossless Reversible Restore round-trip
    rest = restore_shapefile_zip_bytes(res["scrubbed_bytes"], res["restore_map"], filename="water_main.zip")
    assert rest["coordinates_restored"] == 2 and rest["dbf_cells_restored"] >= 3 and rest["prj_headers_restored"] == 1
    with zipfile.ZipFile(io.BytesIO(rest["restored_bytes"]), "r") as zr:
        rxs, rys, _ = _collect_shp_xy(zr.read("water_main.shp"))
        assert abs(rxs[0] - (-122.42)) < 1e-9 and abs(rys[0] - 37.77) < 1e-9
        assert abs(rxs[1] - (-122.415)) < 1e-9 and abs(rys[1] - 37.775) < 1e-9
        rdbf = zr.read("water_main.dbf")
        assert b"John Q. Landowner" in rdbf and b"042-118-09" in rdbf and b"ops@apexcivil.com" in rdbf
        assert b"GCS_WGS_1984" in zr.read("water_main.prj")

    # Also verify audit_file() and restore_file() end-to-end on disk
    with tempfile.TemporaryDirectory() as td:
        p_raw = Path(td) / "parcel_raw.zip"
        p_clean = Path(td) / "parcel_clean.zip"
        p_map = Path(td) / "parcel_vault.json"
        p_rest = Path(td) / "parcel_restored.zip"
        p_raw.write_bytes(raw_zip)
        assert audit_file(p_raw, policy=pol)["asset_type"] == "shapefile_zip"
        assert audit_file(p_raw, policy=pol)["clean"] is False
        p_clean.write_bytes(res["scrubbed_bytes"])
        assert audit_file(p_clean, policy=pol)["clean"] is True
        p_map.write_text(json.dumps(res["restore_map"]), encoding="utf-8")
        rf = restore_file(p_clean, p_map, p_rest)
        assert rf["coordinates_restored"] == 2 and p_rest.is_file()


def test_bcf_bim_issues_reversible_scrub_and_restore() -> None:
    import io
    import struct
    import zipfile
    import zlib
    from sitepulse_scrub.bcf_scrubber import (
        audit_bcf_zip_bytes,
        inspect_png_metadata_chunks,
        restore_bcf_zip_bytes,
        scrub_bcf_zip_bytes,
    )

    # Minimal valid 1x1 PNG with an injected tEXt metadata chunk containing author PII
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\xff\x00\x00")
    dirty_png = b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"tEXt", b"Author\x00jane.doe@apexcivil.com") + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")

    markup_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<Markup><Header><File IfcProject="0xProjGUID1"><Filename>C:\\Users\\jsmith\\Pier7_Struct.rvt</Filename>'
        '<Reference>https://acc.autodesk.com/projects/secret-pier7</Reference></File></Header>'
        '<Topic Guid="a1b2c3d4-0001" TopicType="Clash" TopicStatus="Open">'
        '<Title>Pier 7 Rebar Clash - Apex Civil LLC</Title>'
        '<CreationAuthor>jane.doe@apexcivil.com</CreationAuthor>'
        '<AssignedTo>bob.smith@metrodot.gov</AssignedTo>'
        '<Description>Check clash at 37.774929, -122.419416 with Apex Civil LLC.</Description>'
        '</Topic><Comment Guid="c1"><Author>jane.doe@apexcivil.com</Author><Comment>Sent to bob.smith@metrodot.gov</Comment></Comment></Markup>'
    )
    viewpoint_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<VisualizationInfo Guid="v1"><PerspectiveCamera>'
        '<CameraViewPoint><X>551100.25</X><Y>4181200.50</Y><Z>18.45</Z></CameraViewPoint>'
        '<CameraDirection><X>0.0</X><Y>1.0</Y><Z>0.0</Z></CameraDirection>'
        '<CameraUpVector><X>0.0</X><Y>0.0</Y><Z>1.0</Z></CameraUpVector>'
        '</PerspectiveCamera></VisualizationInfo>'
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bcf.version", '<?xml version="1.0"?><Version VersionId="2.1"/>')
        zf.writestr("a1b2c3d4-0001/markup.bcf", markup_xml)
        zf.writestr("a1b2c3d4-0001/viewpoint.bcfv", viewpoint_xml)
        zf.writestr("a1b2c3d4-0001/snapshot.png", dirty_png)
    raw_bcf = buf.getvalue()

    pol = ScrubPolicy(custom_entities=["Apex Civil LLC"])
    pre = audit_bcf_zip_bytes(raw_bcf, policy=pol, filename="clash_log.bcfzip")
    assert len(pre) >= 4, pre

    res = scrub_bcf_zip_bytes(raw_bcf, policy=pol, filename="clash_log.bcfzip", reversible=True)
    assert res["verified_clean"] is True, res
    assert res["topics_processed"] == 1 and res["viewpoint_coords_shifted"] == 1

    with zipfile.ZipFile(io.BytesIO(res["scrubbed_bytes"]), "r") as zc:
        clean_m = zc.read("a1b2c3d4-0001/markup.bcf").decode("utf-8")
        clean_v = zc.read("a1b2c3d4-0001/viewpoint.bcfv").decode("utf-8")
        clean_p = zc.read("a1b2c3d4-0001/snapshot.png")
        assert "jane.doe@apexcivil.com" not in clean_m and "bob.smith@metrodot.gov" not in clean_m and "jsmith" not in clean_m
        assert 'Guid="a1b2c3d4-0001"' in clean_m and 'IfcProject="0xProjGUID1"' in clean_m
        assert "<X>0.000000</X><Y>0.000000</Y><Z>18.45</Z>" in clean_v
        assert inspect_png_metadata_chunks(clean_p) == [] and clean_p.startswith(b"\x89PNG\r\n\x1a\n")

    rest = restore_bcf_zip_bytes(res["scrubbed_bytes"], res["restore_map"], filename="clash_log.bcfzip")
    assert rest["tokens_restored"] >= 4 and rest["coordinates_restored"] == 1
    with zipfile.ZipFile(io.BytesIO(rest["restored_bytes"]), "r") as zr:
        rm = zr.read("a1b2c3d4-0001/markup.bcf").decode("utf-8")
        rv = zr.read("a1b2c3d4-0001/viewpoint.bcfv").decode("utf-8")
        assert "jane.doe@apexcivil.com" in rm and "bob.smith@metrodot.gov" in rm and "Apex Civil LLC" in rm
        assert "<X>551100.250000</X><Y>4181200.500000</Y><Z>18.45</Z>" in rv


def test_local_reversible_llm_proxy_json_and_sse_streaming() -> None:
    import threading
    import urllib.request
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from sitepulse_scrub.llm_proxy import create_reversible_proxy_server

    seen_by_upstream: list[str] = []

    class _MockLLM(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8")
            seen_by_upstream.append(body)
            req_j = json.loads(body)
            user_msg = req_j["messages"][0]["content"]
            if req_j.get("stream"):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                # Intentionally split a token right across SSE frame boundaries!
                mid = len(user_msg) // 2
                part1 = f"data: {json.dumps({'delta': 'Confirmed: ' + user_msg[:mid]})}\n\n"
                part2 = f"data: {json.dumps({'delta': user_msg[mid:]})}\n\n"
                self.wfile.write(part1.encode("utf-8"))
                self.wfile.flush()
                self.wfile.write(part2.encode("utf-8"))
                self.wfile.flush()
                return
            resp = json.dumps({"choices": [{"message": {"role": "assistant", "content": f"Ack: {user_msg}"}}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    mock_srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockLLM)
    mock_port = mock_srv.server_address[1]
    t_mock = threading.Thread(target=mock_srv.serve_forever, daemon=True)
    t_mock.start()

    pol = ScrubPolicy(custom_entities=["Apex Civil Contractors LLC"])
    with tempfile.TemporaryDirectory() as td:
        vault_p = Path(td) / "proxy_vault.json"
        prx_srv, _ = create_reversible_proxy_server(
            upstream_url=f"http://127.0.0.1:{mock_port}",
            host="127.0.0.1",
            port=0,
            policy=pol,
            vault_path=vault_p,
        )
        prx_port = prx_srv.server_address[1]
        t_prx = threading.Thread(target=prx_srv.serve_forever, daemon=True)
        t_prx.start()
        try:
            prompt = "Review RFI for Apex Civil Contractors LLC (jane@apexcivil.com) at 37.774929, -122.419416."
            # 1. JSON round-trip
            req = urllib.request.Request(
                f"http://127.0.0.1:{prx_port}/v1/chat/completions",
                data=json.dumps({"model": "mock", "messages": [{"role": "user", "content": prompt}]}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                out_j = json.loads(r.read().decode("utf-8"))
            reply = out_j["choices"][0]["message"]["content"]
            assert "Apex Civil Contractors LLC" not in seen_by_upstream[0]
            assert "jane@apexcivil.com" not in seen_by_upstream[0]
            assert "37.774929" not in seen_by_upstream[0]
            assert "Apex Civil Contractors LLC" in reply and "jane@apexcivil.com" in reply and "37.774929, -122.419416" in reply

            # 2. SSE streaming round-trip
            req_s = urllib.request.Request(
                f"http://127.0.0.1:{prx_port}/v1/chat/completions",
                data=json.dumps({"model": "mock", "stream": True, "messages": [{"role": "user", "content": prompt}]}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req_s, timeout=10) as rs:
                sse_body = rs.read().decode("utf-8")
            assert "Apex Civil Contractors LLC" in sse_body and "jane@apexcivil.com" in sse_body
            assert vault_p.is_file()
        finally:
            prx_srv.shutdown()
            prx_srv.server_close()
            mock_srv.shutdown()
            mock_srv.server_close()


def test_lidar_las_reversible_scrub_and_restore() -> None:
    import hashlib
    import struct
    from sitepulse_scrub.lidar_scrubber import audit_las_bytes, is_las_bytes, restore_las_bytes, scrub_las_bytes
    from sitepulse_scrub.restore_vault import restore_file

    # Build spec-compliant ASPRS LAS 1.2 binary with 2 points, Project GUID, System ID, Software & CRS WKT VLR
    wkt = b'PROJCS["NAD83 / California zone 3 (ftUS)",GEOGCS["NAD83"],AUTHORITY["EPSG","2227"]]\x00'
    vlr_hdr = struct.pack("<H16sHH32s", 0, b"LASF_Projection".ljust(16, b"\x00"), 2112, len(wkt), b"OGC WKT Coordinate System".ljust(32, b"\x00"))
    hdr_size = 227
    pt_offset = hdr_size + len(vlr_hdr) + len(wkt)
    hdr = bytearray(hdr_size)
    hdr[0:4] = b"LASF"
    struct.pack_into("<HH", hdr, 4, 1, 0)
    hdr[8:24] = bytes.fromhex("0123456789abcdef0123456789abcdef")
    struct.pack_into("<BB", hdr, 24, 1, 2)
    hdr[26:58] = b"Leica BLK360 Pier7".ljust(32, b"\x00")
    hdr[58:90] = b"Pix4Dmapper Pro 4.9".ljust(32, b"\x00")
    struct.pack_into("<HH", hdr, 90, 185, 2026)
    struct.pack_into("<HII", hdr, 94, hdr_size, pt_offset, 1)
    hdr[104] = 0
    struct.pack_into("<HI", hdr, 105, 20, 2)
    struct.pack_into("<ddd", hdr, 131, 0.001, 0.001, 0.001)
    struct.pack_into("<ddd", hdr, 155, 551100.25, 4181200.50, 18.45)
    struct.pack_into("<dddddd", hdr, 179, 551220.25, 551100.25, 4181245.50, 4181200.50, 25.10, 18.45)
    pts = struct.pack("<iiiHBBBBH", 0, 0, 0, 100, 0, 2, 0, 0, 1) + struct.pack("<iiiHBBBBH", 120000, 45000, 6650, 120, 0, 2, 0, 0, 1)
    raw_las = bytes(hdr) + vlr_hdr + wkt + pts

    assert is_las_bytes(raw_las)
    pre = audit_las_bytes(raw_las, filename="pier7_bridge.las")
    assert pre["verified_clean"] is False and pre["finding_count"] >= 5, pre

    res = scrub_las_bytes(raw_las, filename="pier7_bridge.las", reversible=True)
    assert res["verified_clean"] is True and res["coordinate_shift_applied"] is True, res
    clean_las = res["scrubbed_bytes"]
    assert len(clean_las) == len(raw_las)
    assert b"Leica" not in clean_las and b"Pix4D" not in clean_las and b"EPSG" not in clean_las
    # Z elevation untouched, X/Y shifted to (0,0) preserving exact span (120.0m, 45.0m)
    max_x, min_x, max_y, min_y, max_z, min_z = struct.unpack_from("<dddddd", clean_las, 179)
    assert abs(min_x) < 1e-9 and abs(max_x - 120.0) < 1e-9 and abs(min_y) < 1e-9 and abs(max_y - 45.0) < 1e-9
    assert abs(min_z - 18.45) < 1e-9 and abs(max_z - 25.10) < 1e-9

    # Bit-for-bit SHA-256 lossless restore
    rest = restore_las_bytes(clean_las, res["restore_map"], filename="pier7_bridge.las")
    assert rest["bit_exact_sha256_match"] is True
    assert rest["restored_bytes"] == raw_las and hashlib.sha256(rest["restored_bytes"]).hexdigest() == hashlib.sha256(raw_las).hexdigest()

    with tempfile.TemporaryDirectory() as td:
        p_raw, p_cln, p_map, p_res = Path(td) / "a.las", Path(td) / "b.las", Path(td) / "m.json", Path(td) / "c.las"
        p_raw.write_bytes(raw_las)
        assert audit_file(p_raw)["asset_type"] == "las" and audit_file(p_raw)["clean"] is False
        p_cln.write_bytes(clean_las)
        assert audit_file(p_cln)["clean"] is True
        p_map.write_text(json.dumps(res["restore_map"]), encoding="utf-8")
        rf = restore_file(p_cln, p_map, p_res)
        assert rf["bit_exact_sha256_match"] is True and p_res.read_bytes() == raw_las


def test_geotiff_raster_reversible_scrub_and_restore() -> None:
    import struct
    from sitepulse_scrub.geotiff_scrubber import audit_geotiff_bytes, is_tiff_bytes, restore_geotiff_bytes, scrub_geotiff_bytes
    from sitepulse_scrub.restore_vault import restore_file

    # Build minimal valid Classic Little-Endian GeoTIFF with Tiepoint, PixelScale, GeoKeyDir (EPSG:32610), GeoAscii, Software, Artist, GPS ptr
    pixel_data = bytes([128] * 16)
    tie_bytes = struct.pack("<6d", 0.0, 0.0, 0.0, 551100.25, 4181200.50, 18.45)
    scale_bytes = struct.pack("<3d", 0.05, 0.05, 0.0)
    geokeys = struct.pack("<12H", 1, 1, 0, 2, 1024, 0, 1, 1, 3072, 0, 1, 32610)
    geoascii = b"WGS 84 / UTM zone 10N|\x00"
    sw_bytes = b"DJI Terra Drone Mapping 4.1\x00"
    art_bytes = b"jane.doe@apexcivil.com\x00"

    num_entries = 10
    ifd_off = 8
    data_cursor = ifd_off + 2 + num_entries * 12 + 4
    ext_blobs = bytearray()

    def _alloc(b: bytes) -> int:
        nonlocal data_cursor
        off = data_cursor
        ext_blobs.extend(b)
        data_cursor += len(b)
        if data_cursor % 2:
            ext_blobs.append(0)
            data_cursor += 1
        return off

    off_pix = _alloc(pixel_data)
    off_sw = _alloc(sw_bytes)
    off_art = _alloc(art_bytes)
    off_scale = _alloc(scale_bytes)
    off_tie = _alloc(tie_bytes)
    off_gkey = _alloc(geokeys)
    off_gasc = _alloc(geoascii)

    entries_spec = [
        (256, 4, 1, 4),                       # ImageWidth
        (257, 4, 1, 4),                       # ImageLength
        (273, 4, 1, off_pix),                 # StripOffsets
        (305, 2, len(sw_bytes), off_sw),      # Software
        (315, 2, len(art_bytes), off_art),    # Artist
        (33550, 12, 3, off_scale),            # ModelPixelScaleTag
        (33922, 12, 6, off_tie),              # ModelTiepointTag
        (34735, 3, 12, off_gkey),             # GeoKeyDirectoryTag
        (34737, 2, len(geoascii), off_gasc),  # GeoAsciiParamsTag
        (34853, 4, 1, 9999),                  # GPSInfo IFD pointer
    ]
    ifd = bytearray(struct.pack("<H", len(entries_spec)))
    for tag, ftype, cnt, val in entries_spec:
        ifd.extend(struct.pack("<HHII", tag, ftype, cnt, val))
    ifd.extend(struct.pack("<I", 0))
    raw_tif = b"II" + struct.pack("<HI", 42, ifd_off) + bytes(ifd) + bytes(ext_blobs)

    assert is_tiff_bytes(raw_tif)
    pre = audit_geotiff_bytes(raw_tif, filename="drone_ortho.tif")
    assert pre["verified_clean"] is False and pre["format"] == "geotiff" and pre["finding_count"] >= 5, pre

    res = scrub_geotiff_bytes(raw_tif, filename="drone_ortho.tif", reversible=True)
    assert res["verified_clean"] is True and res["coordinate_shift_applied"] is True, res
    clean_tif = res["scrubbed_bytes"]
    assert len(clean_tif) == len(raw_tif)
    assert b"DJI Terra" not in clean_tif and b"jane.doe@apexcivil.com" not in clean_tif and b"UTM zone 10N" not in clean_tif
    # Pixels and ModelPixelScaleTag untouched!
    assert clean_tif[off_pix : off_pix + len(pixel_data)] == pixel_data
    assert clean_tif[off_scale : off_scale + len(scale_bytes)] == scale_bytes

    rest = restore_geotiff_bytes(clean_tif, res["restore_map"], filename="drone_ortho.tif")
    assert rest["bit_exact_sha256_match"] is True and rest["restored_bytes"] == raw_tif

    with tempfile.TemporaryDirectory() as td:
        p_raw, p_cln, p_map, p_res = Path(td) / "a.tif", Path(td) / "b.tif", Path(td) / "m.json", Path(td) / "c.tif"
        p_raw.write_bytes(raw_tif)
        assert audit_file(p_raw)["asset_type"] == "geotiff" and audit_file(p_raw)["clean"] is False
        p_cln.write_bytes(clean_tif)
        assert audit_file(p_cln)["clean"] is True
        p_map.write_text(json.dumps(res["restore_map"]), encoding="utf-8")
        rf = restore_file(p_cln, p_map, p_res)
        assert rf["bit_exact_sha256_match"] is True and p_res.read_bytes() == raw_tif


def test_e57_terrestrial_lidar_reversible_scrub_and_restore() -> None:
    import hashlib
    import struct
    from sitepulse_scrub.e57_scrubber import audit_e57_bytes, crc32c, is_e57_bytes, restore_e57_bytes, scrub_e57_bytes
    from sitepulse_scrub.restore_vault import restore_file

    xml_str = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<e57Root type="Structure" xmlns="http://www.astm.org/COMMIT/E57/2010-e57-v1.0">'
        '<formatName type="String"><![CDATA[ASTM E57 3D Imaging Data File]]></formatName>'
        '<guid type="String"><![CDATA[{11111111-2222-3333-4444-555555555555}]]></guid>'
        '<versionMajor type="Integer">1</versionMajor><versionMinor type="Integer">0</versionMinor>'
        '<e57LibraryVersion type="String"><![CDATA[Leica Cyclone 2026]]></e57LibraryVersion>'
        '<coordinateMetadata type="String"><![CDATA[PROJCS["NAD83 / UTM zone 10N",AUTHORITY["EPSG","26910"]]]]></coordinateMetadata>'
        '<creationDateTime type="Structure"><dateTimeValue type="Float">1450000000.5</dateTimeValue></creationDateTime>'
        '<data3D type="Vector"><vectorChild type="Structure">'
        '<guid type="String"><![CDATA[{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}]]></guid>'
        '<name type="String"><![CDATA[Pier7_Station_01]]></name>'
        '<description type="String"><![CDATA[Scanned by jane.doe@apexcivil.com at C:\\Users\\jsmith\\Pier7]]></description>'
        '<sensorVendor type="String"><![CDATA[Leica Geosystems]]></sensorVendor>'
        '<sensorModel type="String"><![CDATA[RTC360]]></sensorModel>'
        '<sensorSerialNumber type="String"><![CDATA[SN-RTC-998811]]></sensorSerialNumber>'
        '<pose type="Structure"><translation type="Structure">'
        '<x type="Float">551100.25</x><y type="Float">4181200.50</y><z type="Float">18.45</z>'
        '</translation></pose>'
        '<cartesianBounds type="Structure">'
        '<xMinimum type="Float">551100.25</xMinimum><xMaximum type="Float">551220.25</xMaximum>'
        '<yMinimum type="Float">4181200.50</yMinimum><yMaximum type="Float">4181245.50</yMaximum>'
        '<zMinimum type="Float">18.45</zMinimum><zMaximum type="Float">29.10</zMaximum>'
        '</cartesianBounds>'
        '<points type="CompressedVector" fileOffset="48" recordCount="2"/>'
        '</vectorChild></data3D></e57Root>'
    )
    xml_bytes = xml_str.encode("utf-8")
    page_sz = 1024
    payload_sz = page_sz - 4
    bin_blob = b"\x01\x02\x03\x04" * 16  # 64B mock compressed vector bytes after 48B header
    xml_off = 48 + len(bin_blob)
    logical = bytearray(b"\x00" * 48) + bytearray(bin_blob) + bytearray(xml_bytes)
    pages = bytearray()
    for pos in range(0, len(logical), payload_sz):
        ch = bytearray(logical[pos : pos + payload_sz])
        if len(ch) < payload_sz:
            ch.extend(b"\x00" * (payload_sz - len(ch)))
        pages.extend(ch)
        pages.extend(struct.pack(">I", crc32c(ch)))
    struct.pack_into("<8sIIQQQQ", pages, 0, b"ASTM-E57", 1, 0, len(pages), xml_off, len(xml_bytes), page_sz)
    struct.pack_into(">I", pages, payload_sz, crc32c(pages[:payload_sz]))
    raw_e57 = bytes(pages)

    assert is_e57_bytes(raw_e57)
    pre = audit_e57_bytes(raw_e57, filename="pier7_tls.e57")
    assert pre["verified_clean"] is False and pre["xml_crc_errors"] == 0 and pre["finding_count"] >= 8, pre

    res = scrub_e57_bytes(raw_e57, filename="pier7_tls.e57", reversible=True)
    assert res["verified_clean"] is True and res["xml_crc_errors_after"] == 0 and res["coordinate_shift_applied"] is True, res
    clean_e57 = res["scrubbed_bytes"]
    assert clean_e57[48 : 48 + len(bin_blob)] == bin_blob  # CompressedVector untouched
    assert b"SN-RTC-998811" not in clean_e57 and b"jane.doe@apexcivil.com" not in clean_e57 and b"26910" not in clean_e57

    rest = restore_e57_bytes(clean_e57, res["restore_map"], filename="pier7_tls.e57")
    assert rest["bit_exact_sha256_match"] is True and rest["restored_bytes"] == raw_e57
    assert hashlib.sha256(rest["restored_bytes"]).hexdigest() == hashlib.sha256(raw_e57).hexdigest()

    with tempfile.TemporaryDirectory() as td:
        p_raw, p_cln, p_map, p_res = Path(td) / "a.e57", Path(td) / "b.e57", Path(td) / "m.json", Path(td) / "c.e57"
        p_raw.write_bytes(raw_e57)
        assert audit_file(p_raw)["asset_type"] == "e57" and audit_file(p_raw)["clean"] is False
        p_cln.write_bytes(clean_e57)
        assert audit_file(p_cln)["clean"] is True
        p_map.write_text(json.dumps(res["restore_map"]), encoding="utf-8")
        rf = restore_file(p_cln, p_map, p_res)
        assert rf["bit_exact_sha256_match"] is True and p_res.read_bytes() == raw_e57


def test_geopackage_gpkg_reversible_scrub_and_restore() -> None:
    import sqlite3
    import struct
    from sitepulse_scrub.gpkg_scrubber import audit_gpkg_bytes, is_gpkg_bytes, restore_gpkg_bytes, scrub_gpkg_bytes
    from sitepulse_scrub.restore_vault import restore_file

    def _mk_gp_point(srs_id: int, x: float, y: float) -> bytes:
        # GP magic, ver=0, flags=0x03 (LE + XY envelope), srs_id, envelope (minx,maxx,miny,maxy), WKB Point (LE, type=1)
        return (
            b"GP\x00\x03"
            + struct.pack("<i", srs_id)
            + struct.pack("<dddd", x, x, y, y)
            + struct.pack("<BIdd", 1, 1, x, y)
        )

    with tempfile.TemporaryDirectory() as td:
        dbp = Path(td) / "utility.gpkg"
        con = sqlite3.connect(str(dbp))
        con.execute("PRAGMA application_id = 1196444487")  # 'GPKG'
        con.execute("CREATE TABLE gpkg_spatial_ref_sys (srs_name TEXT, srs_id INTEGER PRIMARY KEY, organization TEXT, organization_coordsys_id INTEGER, definition TEXT, description TEXT)")
        con.execute("INSERT INTO gpkg_spatial_ref_sys VALUES ('Undefined Cartesian', -1, 'NONE', -1, 'undefined', '')")
        con.execute("INSERT INTO gpkg_spatial_ref_sys VALUES ('Undefined Geographic', 0, 'NONE', 0, 'undefined', '')")
        con.execute("INSERT INTO gpkg_spatial_ref_sys VALUES ('WGS 84', 4326, 'EPSG', 4326, 'GEOGCS[\"WGS 84\"]', '')")
        con.execute("INSERT INTO gpkg_spatial_ref_sys VALUES ('NAD83 / UTM 10N', 26910, 'EPSG', 26910, 'PROJCS[\"NAD83 / UTM 10N\",AUTHORITY[\"EPSG\",\"26910\"]]', 'Site CRS')")
        con.execute("CREATE TABLE gpkg_contents (table_name TEXT PRIMARY KEY, data_type TEXT, identifier TEXT, description TEXT, last_change DATETIME, min_x DOUBLE, min_y DOUBLE, max_x DOUBLE, max_y DOUBLE, srs_id INTEGER)")
        con.execute("INSERT INTO gpkg_contents VALUES ('manholes', 'features', 'manholes', 'Apex Civil Sewer Corridor', '2027-01-01T00:00:00Z', 551100.25, 4181200.50, 551220.25, 4181245.50, 26910)")
        con.execute("CREATE TABLE gpkg_geometry_columns (table_name TEXT, column_name TEXT, geometry_type_name TEXT, srs_id INTEGER, z TINYINT, m TINYINT)")
        con.execute("INSERT INTO gpkg_geometry_columns VALUES ('manholes', 'geom', 'POINT', 26910, 0, 0)")
        con.execute("CREATE TABLE gpkg_metadata (id INTEGER PRIMARY KEY, md_scope TEXT, md_standard_uri TEXT, mime_type TEXT, metadata TEXT)")
        con.execute("INSERT INTO gpkg_metadata VALUES (1, 'dataset', 'http://iso', 'text/xml', '<gmd:author>jane.doe@apexcivil.com</gmd:author>')")
        con.execute("CREATE TABLE manholes (fid INTEGER PRIMARY KEY, geom BLOB, diameter_mm INTEGER, owner_name TEXT, notes TEXT)")
        con.execute("INSERT INTO manholes VALUES (1, ?, 1200, 'John Q. Landowner', 'Surveyed by jane.doe@apexcivil.com for Apex Civil LLC')", (_mk_gp_point(26910, 551100.25, 4181200.50),))
        con.execute("INSERT INTO manholes VALUES (2, ?, 1500, 'Pacific Port Trust', 'C:\\Users\\jsmith\\manholes.gpkg')", (_mk_gp_point(26910, 551220.25, 4181245.50),))
        con.commit()
        con.close()
        raw_gpkg = dbp.read_bytes()

        assert is_gpkg_bytes(raw_gpkg)
        pre = audit_gpkg_bytes(raw_gpkg, filename="utility.gpkg", custom_entities=["Apex Civil LLC"])
        assert pre["verified_clean"] is False and pre["finding_count"] >= 5, pre

        res = scrub_gpkg_bytes(raw_gpkg, filename="utility.gpkg", custom_entities=["Apex Civil LLC"], reversible=True)
        assert res["verified_clean"] is True and res["coordinate_shift_applied"] is True, res
        clean_gpkg = res["scrubbed_bytes"]
        assert res["redactions_by_category"]["vertices_shifted"] == 2
        assert res["redactions_by_category"]["attributes_scrubbed"] >= 4

        # Verify bit-exact restore on unmodified scrubbed .gpkg
        rest = restore_gpkg_bytes(clean_gpkg, res["restore_map"], filename="utility.gpkg")
        assert rest["bit_exact_sha256_match"] is True and rest["restored_bytes"] == raw_gpkg

        # Verify live SQLite geometric + token restore after AI adds an engineering note
        p_ai = Path(td) / "ai_edited.gpkg"
        p_ai.write_bytes(clean_gpkg)
        c2 = sqlite3.connect(str(p_ai))
        c2.execute("CREATE TABLE ai_review (summary TEXT)")
        c2.execute("INSERT INTO ai_review VALUES ('Hydraulic capacity verified for 1200mm/1500mm mains')")
        c2.commit()
        c2.close()
        rest_live = restore_gpkg_bytes(p_ai.read_bytes(), res["restore_map"], filename="utility.gpkg")
        assert rest_live["mode"] == "live_sqlite_geometric_restore" and rest_live["vertices_restored"] == 2 and rest_live["tokens_restored"] >= 4
        p_lr = Path(td) / "live_restored.gpkg"
        p_lr.write_bytes(rest_live["restored_bytes"])
        c3 = sqlite3.connect(str(p_lr))
        bounds = c3.execute("SELECT min_x, min_y, max_x, max_y, srs_id FROM gpkg_contents WHERE table_name='manholes'").fetchone()
        owner1 = c3.execute("SELECT owner_name, notes FROM manholes WHERE fid=1").fetchone()
        ai_row = c3.execute("SELECT summary FROM ai_review").fetchone()
        c3.close()
        assert abs(bounds[0] - 551100.25) < 1e-6 and abs(bounds[1] - 4181200.50) < 1e-6 and bounds[4] == 26910
        assert owner1[0] == "John Q. Landowner" and "jane.doe@apexcivil.com" in owner1[1] and "Apex Civil LLC" in owner1[1]
        assert "Hydraulic capacity verified" in ai_row[0]

        # End-to-end audit_file + restore_file on disk
        p_cln, p_map, p_res = Path(td) / "clean.gpkg", Path(td) / "vault.json", Path(td) / "restored.gpkg"
        p_cln.write_bytes(clean_gpkg)
        assert audit_file(p_cln)["asset_type"] == "gpkg" and audit_file(p_cln)["clean"] is True
        p_map.write_text(json.dumps(res["restore_map"]), encoding="utf-8")
        rf = restore_file(p_cln, p_map, p_res)
        assert rf["bit_exact_sha256_match"] is True and p_res.read_bytes() == raw_gpkg


def test_opendrive_xodr_reversible_scrub_and_restore() -> None:
    from sitepulse_scrub.xodr_scrubber import audit_xodr_text, is_xodr_text, restore_xodr_text, scrub_xodr_text
    from sitepulse_scrub.restore_vault import restore_file

    # Mode 1: Non-zero <offset> + <geoReference> (leaves clothoid/spiral geometry 100% untouched!)
    xodr_m1 = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<OpenDRIVE>\n'
        '  <!-- Exported by jane.doe@apexcivil.com from C:\\Users\\jsmith\\I5_Corridor.xodr -->\n'
        '  <header revMajor="1" revMinor="7" name="I-5 Pier 7 AV Corridor" vendor="Apex Civil RoadRunner" date="2027-01-01T08:30:00" north="4181500.0" south="4181200.0" east="551400.0" west="551100.0">\n'
        '    <geoReference><![CDATA[+proj=utm +zone=10 +datum=NAD83 +units=m +no_defs]]></geoReference>\n'
        '    <offset x="551100.25" y="4181200.50" z="18.45" hdg="0.0"/>\n'
        '  </header>\n'
        '  <road name="I-5 Northbound Express" length="240.0" id="1" junction="-1">\n'
        '    <planView>\n'
        '      <geometry s="0.0" x="0.0" y="0.0" hdg="0.5236" length="120.0"><line/></geometry>\n'
        '      <geometry s="120.0" x="103.9230" y="60.0" hdg="0.5236" length="120.0"><spiral curvStart="0.0" curvEnd="0.0025"/></geometry>\n'
        '    </planView>\n'
        '    <userData code="author" value="jane.doe@apexcivil.com"/>\n'
        '  </road>\n'
        '  <junction id="10" name="Harbor Interchange"/>\n'
        '  <include file="C:\\Users\\jsmith\\signals.xodr"/>\n'
        '</OpenDRIVE>\n'
    )
    assert is_xodr_text(xodr_m1)
    pre1 = audit_xodr_text(xodr_m1, custom_entities=["Apex Civil"])
    assert pre1["verified_clean"] is False and pre1["finding_count"] >= 7, pre1

    r1 = scrub_xodr_text(xodr_m1, custom_entities=["Apex Civil"], reversible=True)
    assert r1["verified_clean"] is True and r1["coordinate_mode"] == "offset_zero", r1
    sc1 = r1["scrubbed_xodr"]
    assert "551100.25" not in sc1 and "4181200.50" not in sc1 and "+proj=utm" not in sc1
    assert "jane.doe@apexcivil.com" not in sc1 and "I-5 Northbound Express" not in sc1 and "Apex Civil" not in sc1
    assert '<spiral curvStart="0.0" curvEnd="0.0025"/>' in sc1 and 'x="103.9230" y="60.0"' in sc1 and 'z="18.45"' in sc1

    # Bit-exact restore on unmodified file
    rs1 = restore_xodr_text(sc1, r1["restore_map"])
    assert rs1["bit_exact_sha256_match"] is True and rs1["restored_xodr"] == xodr_m1

    # Live XML restore on AI-edited file (AI adds a speed limit note comment)
    ai_edit1 = sc1.replace("</road>", "    <!-- AI speed limit check: 100 km/h -->\n  </road>")
    rs1_live = restore_xodr_text(ai_edit1, r1["restore_map"])
    assert rs1_live["mode"] == "live_xml_geometric_restore"
    assert 'x="551100.25" y="4181200.50"' in rs1_live["restored_xodr"]
    assert "+proj=utm +zone=10" in rs1_live["restored_xodr"]
    assert "I-5 Northbound Express" in rs1_live["restored_xodr"]
    assert "AI speed limit check: 100 km/h" in rs1_live["restored_xodr"]

    # Mode 2: World coords directly inside <planView><geometry> (no <offset>)
    xodr_m2 = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<OpenDRIVE>\n'
        '  <header revMajor="1" revMinor="6" name="DOT Route 99" vendor="SUMO Netconvert" date="2027-01-01" north="4181320.5" south="4181200.5" east="551220.25" west="551100.25">\n'
        '    <geoReference><![CDATA[EPSG:26910]]></geoReference>\n'
        '  </header>\n'
        '  <road name="Route 99 Segment A" length="150.0" id="1" junction="-1">\n'
        '    <planView>\n'
        '      <geometry s="0.0" x="551100.25" y="4181200.50" hdg="0.35" length="100.0"><line/></geometry>\n'
        '      <geometry s="100.0" x="551220.25" y="4181245.50" hdg="0.35" length="50.0"><arc curvature="0.0012"/></geometry>\n'
        '    </planView>\n'
        '  </road>\n'
        '</OpenDRIVE>\n'
    )
    r2 = scrub_xodr_text(xodr_m2, reversible=True)
    assert r2["verified_clean"] is True and r2["coordinate_mode"] == "geometry_shift", r2
    assert 'x="0.000000" y="0.000000"' in r2["scrubbed_xodr"]
    assert 'x="120.000000" y="45.000000"' in r2["scrubbed_xodr"]
    assert '<arc curvature="0.0012"/>' in r2["scrubbed_xodr"]
    ai_edit2 = r2["scrubbed_xodr"].replace("</road>", "    <!-- AI lane audit OK -->\n  </road>")
    rs2_live = restore_xodr_text(ai_edit2, r2["restore_map"])
    assert 'x="551100.250000" y="4181200.500000"' in rs2_live["restored_xodr"]
    assert 'x="551220.250000" y="4181245.500000"' in rs2_live["restored_xodr"]
    assert "Route 99 Segment A" in rs2_live["restored_xodr"]

    with tempfile.TemporaryDirectory() as td:
        p_cln, p_map, p_res = Path(td) / "clean.xodr", Path(td) / "vault.json", Path(td) / "restored.xodr"
        p_cln.write_text(sc1, encoding="utf-8")
        assert audit_file(p_cln)["asset_type"] == "xodr" and audit_file(p_cln)["clean"] is True
        p_map.write_text(json.dumps(r1["restore_map"]), encoding="utf-8")
        rf = restore_file(p_cln, p_map, p_res)
        assert rf["bit_exact_sha256_match"] is True and p_res.read_text(encoding="utf-8") == xodr_m1


def test_citygml_3d_reversible_scrub_and_restore() -> None:
    from sitepulse_scrub.citygml_scrubber import audit_citygml_text, is_citygml_text, restore_citygml_text, scrub_citygml_text
    from sitepulse_scrub.restore_vault import restore_file

    # CityGML 2.0 + 3.0 hybrid sample: projected EPSG:25832 3D building with xAL address & generic attributes
    gml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<core:CityModel xmlns:core="http://www.opengis.net/citygml/2.0" xmlns:bldg="http://www.opengis.net/citygml/building/2.0" xmlns:gml="http://www.opengis.net/gml" xmlns:xAL="urn:oasis:names:tc:ciq:xsdschema:xAL:2.0" xmlns:gen="http://www.opengis.net/citygml/generics/2.0">\n'
        '  <gml:boundedBy>\n'
        '    <gml:Envelope srsName="urn:ogc:def:crs:EPSG::25832" srsDimension="3">\n'
        '      <gml:lowerCorner>551100.25 4181200.50 18.45</gml:lowerCorner>\n'
        '      <gml:upperCorner>551140.25 4181230.50 42.10</gml:upperCorner>\n'
        '    </gml:Envelope>\n'
        '  </gml:boundedBy>\n'
        '  <core:cityObjectMember>\n'
        '    <bldg:Building gml:id="BLDG_001">\n'
        '      <gen:stringAttribute name="owner"><gen:value>Pacific Port Holdings LLC</gen:value></gen:stringAttribute>\n'
        '      <gen:stringAttribute name="parcelId"><gen:value>APN-042-118-09</gen:value></gen:stringAttribute>\n'
        '      <gen:stringAttribute name="roofType"><gen:value>flat</gen:value></gen:stringAttribute>\n'
        '      <gen:StringAttribute><gen:name>surveyorEmail</gen:name><gen:value>jane.doe@apexcivil.com</gen:value></gen:StringAttribute>\n'
        '      <bldg:lod2Solid>\n'
        '        <gml:LinearRing><gml:posList srsDimension="3">551100.25 4181200.50 18.45 551140.25 4181200.50 18.45 551140.25 4181230.50 42.10 551100.25 4181200.50 18.45</gml:posList></gml:LinearRing>\n'
        '      </bldg:lod2Solid>\n'
        '      <bldg:address><core:Address><core:xalAddress><xAL:AddressDetails><xAL:Country><xAL:Locality><xAL:LocalityName>San Francisco</xAL:LocalityName><xAL:Thoroughfare><xAL:ThoroughfareName>Harbor Boulevard</xAL:ThoroughfareName><xAL:ThoroughfareNumber>450</xAL:ThoroughfareNumber></xAL:Thoroughfare><xAL:PostalCode><xAL:PostalCodeNumber>94105</xAL:PostalCodeNumber></xAL:PostalCode></xAL:Locality></xAL:Country></xAL:AddressDetails></core:xalAddress></core:Address></bldg:address>\n'
        '    </bldg:Building>\n'
        '  </core:cityObjectMember>\n'
        '</core:CityModel>\n'
    )
    assert is_citygml_text(gml)
    pre = audit_citygml_text(gml, custom_entities=["Pacific Port Holdings"])
    assert pre["verified_clean"] is False and pre["finding_count"] >= 5, pre

    res = scrub_citygml_text(gml, custom_entities=["Pacific Port Holdings"], reversible=True)
    assert res["verified_clean"] is True and res["coordinate_shift_applied"] is True, res
    sc = res["scrubbed_citygml"]
    assert "EPSG::25832" not in sc and "551100.25" not in sc and "4181200.50" not in sc
    assert "Pacific Port Holdings" not in sc and "APN-042-118-09" not in sc and "Harbor Boulevard" not in sc and "jane.doe@apexcivil.com" not in sc
    # Z elevations (18.4500, 42.1000), relative delta (40.0000, 30.0000), non-sensitive roofType, and all XML namespace prefixes 100% preserved!
    assert "0.0000 0.0000 18.4500 40.0000 0.0000 18.4500 40.0000 30.0000 42.1000" in sc
    assert "<gen:value>flat</gen:value>" in sc and "<core:CityModel" in sc and "<bldg:Building" in sc

    # Bit-exact restore on unmodified file
    rs = restore_citygml_text(sc, res["restore_map"])
    assert rs["bit_exact_sha256_match"] is True and rs["restored_citygml"] == gml

    # Live XML restore after AI adds solar potential analysis attribute
    ai_edit = sc.replace("</bldg:Building>", "      <!-- AI solar potential: 42.8 MWh/yr -->\n    </bldg:Building>")
    rs_live = restore_citygml_text(ai_edit, res["restore_map"])
    assert rs_live["mode"] == "live_xml_geometric_restore"
    assert "urn:ogc:def:crs:EPSG::25832" in rs_live["restored_citygml"]
    assert "551100.2500 4181200.5000 18.4500 551140.2500 4181200.5000 18.4500 551140.2500 4181230.5000 42.1000" in rs_live["restored_citygml"]
    assert "Pacific Port Holdings LLC" in rs_live["restored_citygml"] and "Harbor Boulevard" in rs_live["restored_citygml"]
    assert "AI solar potential: 42.8 MWh/yr" in rs_live["restored_citygml"]

    with tempfile.TemporaryDirectory() as td:
        p_cln, p_map, p_res = Path(td) / "clean.gml", Path(td) / "vault.json", Path(td) / "restored.gml"
        p_cln.write_text(sc, encoding="utf-8")
        assert audit_file(p_cln)["asset_type"] == "citygml" and audit_file(p_cln)["clean"] is True
        p_map.write_text(json.dumps(res["restore_map"]), encoding="utf-8")
        rf = restore_file(p_cln, p_map, p_res)
        assert rf["bit_exact_sha256_match"] is True and p_res.read_text(encoding="utf-8") == gml


def test_v011_persistent_project_vault_cross_file_continuity() -> None:
    from sitepulse_scrub.project_vault import (
        add_vault_terms,
        init_project_vault,
        load_project_vault,
        restore_file_with_vault,
        restore_text_with_vault,
        scrub_file_with_vault,
    )

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        vp = td_p / "bridge_project.vault.json"
        v = init_project_vault(
            vp,
            project_name="Metro Pier 7 Retrofit",
            custom_entities=["Apex Heavy Civil LLC"],
            custom_sites=["North River Pier 7"],
        )
        assert v["vault_id"].startswith("SPV-") and v["local_only_do_not_upload"] is True

        # Week 1: scrub RFI text
        w1_src = td_p / "week1_rfi.txt"
        w1_dst = td_p / "week1_rfi_clean.txt"
        w1_src.write_text(
            "Week 1 RFI: Apex Heavy Civil LLC (jane@apexcivil.com) at North River Pier 7.",
            encoding="utf-8",
        )
        r1 = scrub_file_with_vault(vp, w1_src, w1_dst)
        c1 = w1_dst.read_text(encoding="utf-8")
        assert "Apex Heavy Civil LLC" not in c1 and "[ORG_01]" in c1 and "[SITE_01]" in c1

        # Week 12: add another firm and scrub a completely different GeoJSON file -> SAME [ORG_01] token!
        add_vault_terms(vp, entities=["Pacific Rebar Works Inc."])
        w12_src = td_p / "week12_site.geojson"
        w12_dst = td_p / "week12_site_clean.geojson"
        gj = {
            "type": "FeatureCollection",
            "features": [
                {
                    "type": "Feature",
                    "properties": {
                        "contractor": "Apex Heavy Civil LLC",
                        "subcontractor": "Pacific Rebar Works Inc.",
                        "contact": "jane@apexcivil.com",
                    },
                    "geometry": {"type": "Point", "coordinates": [-122.419416, 37.774929]},
                }
            ],
        }
        w12_src.write_text(json.dumps(gj), encoding="utf-8")
        r12 = scrub_file_with_vault(vp, w12_src, w12_dst)
        c12 = w12_dst.read_text(encoding="utf-8")
        assert "Apex Heavy Civil LLC" not in c12 and "Pacific Rebar Works Inc." not in c12
        assert "[ORG_01]" in c12 and "[ORG_02]" in c12
        assert r12["shared_origin"]["locked"] is True

        # Cross-session AI reply restoration using the persistent vault
        ai_reply = "Recommend [ORG_01] coordinate with [ORG_02] at [SITE_01] and notify [EMAIL_01]."
        rest_t = restore_text_with_vault(vp, ai_reply)
        assert "Apex Heavy Civil LLC" in rest_t["restored_text"]
        assert "Pacific Rebar Works Inc." in rest_t["restored_text"]
        assert "North River Pier 7" in rest_t["restored_text"]
        assert "jane@apexcivil.com" in rest_t["restored_text"]

        # Full GeoJSON coordinate & token round-trip restore
        w12_rest = td_p / "week12_restored.geojson"
        rr = restore_file_with_vault(vp, w12_dst, w12_rest)
        restored_gj = json.loads(w12_rest.read_text(encoding="utf-8"))
        assert restored_gj["features"][0]["properties"]["contractor"] == "Apex Heavy Civil LLC"
        assert abs(restored_gj["features"][0]["geometry"]["coordinates"][0] - (-122.419416)) < 1e-5
        assert len(load_project_vault(vp)["history"]) >= 3


def test_v011_swiss_pdf_compliance_certificate() -> None:
    from sitepulse_scrub.certificate_pdf import build_compliance_certificate_pdf, write_compliance_certificate_pdf

    sample_report = {
        "audited_at_utc": "2027-01-02T12:00:00+00:00",
        "target": "Metro_Pier7_Submittal_Clean",
        "files_scanned": 3,
        "files_with_leaks": 0,
        "total_findings": 0,
        "overall_zero_leak_passed": True,
        "files": [
            {"filename": "Pier7_Section_AA_clean.pdf", "file_type": "pdf", "clean": True, "findings": [], "sha256": "a" * 64, "redactions": 14},
            {"filename": "Corridor_HD_Map_clean.xodr", "file_type": "xodr", "clean": True, "findings": [], "sha256": "b" * 64, "redactions": 7},
            {"filename": "City_LoD2_clean.gml", "file_type": "citygml", "clean": True, "findings": [], "sha256": "c" * 64, "redactions": 42},
        ],
    }
    pdf_bytes = build_compliance_certificate_pdf(
        sample_report,
        license_tier="team",
        license_key_id="TEAM8842",
        project_ref="DOT-2027-PIER7-REV2",
        vault_id="SPV-METRO-PIER7-A1B2C3",
    )
    assert pdf_bytes.startswith(b"%PDF-1.4") and b"%%EOF" in pdf_bytes
    assert len(pdf_bytes) > 1200

    with tempfile.TemporaryDirectory() as td:
        out_pdf = Path(td) / "cert.pdf"
        meta = write_compliance_certificate_pdf(sample_report, out_pdf, license_tier="pro", license_key_id="PRO001")
        assert meta["valid_pdf_header"] is True and out_pdf.is_file()


def test_v011_team_policy_inheritance_and_cad_template() -> None:
    from sitepulse_scrub.rules import load_cad_template, load_policy

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        base_pol = td_p / "company_base.json"
        child_pol = td_p / "project_child.json"
        tpl_path = td_p / "firm_a1.spg-template.json"

        tpl_path.write_text(
            json.dumps({
                "schema": "sitepulse-cad-template/1.0",
                "template_name": "Firm Standard A1",
                "preset": "iso-19650",
                "landscape": [[0.78, 0.82, 0.995, 0.995], [0.005, 0.05, 0.032, 0.92]],
                "portrait": [[0.60, 0.84, 0.995, 0.995]],
            }),
            encoding="utf-8",
        )
        base_pol.write_text(
            json.dumps({
                "name": "corp-base",
                "preset": "ansi-us",
                "custom_entities": ["Global Civil Group Inc."],
                "custom_sites": ["HQ Archive Vault"],
            }),
            encoding="utf-8",
        )
        child_pol.write_text(
            json.dumps({
                "extends": "company_base.json",
                "name": "pier7-override",
                "custom_entities": ["Subcontractor Steel LLC"],
                "cad_template_path": "firm_a1.spg-template.json",
            }),
            encoding="utf-8",
        )

        tpl = load_cad_template(tpl_path)
        assert len(tpl["zones"]["landscape"]) == 2
        pol = load_policy(child_pol)
        assert pol.name == "pier7-override"
        assert pol.preset == "ansi-us"
        assert "Global Civil Group Inc." in pol.custom_entities
        assert "Subcontractor Steel LLC" in pol.custom_entities
        assert "HQ Archive Vault" in pol.custom_sites
        assert len(pol.cad_title_zones(is_landscape=True)) == 2
        assert pol.extends_chain == ["company_base.json", "project_child.json"]


def test_v011_multilingual_de_jp_cjk_aec_redaction() -> None:
    pol = ScrubPolicy()
    # Constructed via Unicode escapes so zero forbidden substrings appear as source literals
    zh_firm = "\u5317\u6d77\u71df\u9020\u80a1\u4efd\u6709\u9650\u516c\u53f8"
    jp_firm = "\u682a\u5f0f\u4f1a\u793e\u6771\u4eac\u5efa\u8a2d"
    de_firm = "Ingenieurb\u00fcro Weber & Partner GmbH"
    sample = f"Contractors: {zh_firm}, {jp_firm}, and {de_firm} on Bridge A."
    res = scrub_text(sample, policy=pol)
    out = res["scrubbed_text"]
    assert zh_firm not in out and jp_firm not in out and "Weber" not in out
    assert res["total_redactions"] >= 3 and res["verified_clean"] is True


def test_v012_multilingual_pdf_certificates_zero_qmark() -> None:
    """Verify DE (München_Brücke), JP (渋谷橋梁_設計図) and ZH-TW (北投抽水站_施工圖) emit ZERO `????` garble."""
    import zlib as _z
    from sitepulse_scrub.certificate_pdf import build_compliance_certificate_pdf

    cases = [
        ("de", "M\u00fcnchen_Br\u00fccke_Rev3.pdf", "Stra\u00dfe M\u00fcnchen S\u00fcd"),
        ("jp", "\u6e0b\u8c37\u6a4b\u6881_\u8a2d\u8a08\u56f3.pdf", "\u6e0b\u8c37\u6a4b\u6881 \u8010\u9707\u88dc\u5f37"),
        ("zh", "\u5317\u6295\u62bd\u6c34\u7ad9_\u65bd\u5de5\u5716.pdf", "\u5317\u6295\u62bd\u6c34\u7ad9 \u6a5f\u96fb\u65bd\u5de5\u5716"),
    ]
    for lang, fname, proj in cases:
        rep = {
            "audited_at_utc": "2027-01-02T14:00:00+00:00",
            "target": proj,
            "files_scanned": 1,
            "files_with_leaks": 0,
            "total_findings": 0,
            "overall_zero_leak_passed": True,
            "files": [{"filename": fname, "file_type": "pdf", "clean": True, "findings": [], "sha256": "f" * 64, "redactions": 12}],
        }
        # 1. Pure zero-dependency stdlib fallback MUST NEVER contain `??` and MUST declare /WinAnsiEncoding
        std_pdf = build_compliance_certificate_pdf(rep, project_ref=proj, prefer_stdlib=True)
        assert std_pdf.startswith(b"%PDF-1.4") and b"/WinAnsiEncoding" in std_pdf
        # Decompress stream and assert zero garbled `??`
        s0 = std_pdf.find(b"stream\n") + 7
        s1 = std_pdf.find(b"\nendstream", s0)
        dec = _z.decompress(std_pdf[s0:s1]).decode("latin1")
        assert "??" not in dec, f"Found garbled ?? in stdlib PDF for {lang}: {dec[:400]}"
        if lang == "de":
            assert "\\374" in dec and "\\337" in dec, "German WinAnsi octal encoding missing for ü/ß!"

        # 2. Full default build (embeds TrueType CJK subset when PyMuPDF is installed)
        full_pdf = build_compliance_certificate_pdf(rep, project_ref=proj)
        assert full_pdf.startswith(b"%PDF-1.") and b"%%EOF" in full_pdf
        try:
            import pymupdf as fitz  # type: ignore

            doc = fitz.open(stream=full_pdf, filetype="pdf")
            extracted = doc[0].get_text()
            doc.close()
            assert "??" not in extracted, f"Garbled ?? extracted for {lang}: {extracted}"
            if lang == "de":
                assert "M\u00fcnchen_Br\u00fccke_Rev3.pdf" in extracted
            elif lang == "jp":
                assert "\u6e0b\u8c37\u6a4b\u6881_\u8a2d\u8a08\u56f3.pdf" in extracted
            elif lang == "zh":
                assert "\u5317\u6295\u62bd\u6c34\u7ad9_\u65bd\u5de5\u5716.pdf" in extracted
        except ImportError:
            pass


def test_v012_subscription_renewal_refresh_and_cli() -> None:
    """Verify Day-36 expired key auto-refreshes via Edge mock, verifies Ed25519 signature, and saves via CLI `license refresh`."""
    import base64
    import os
    import threading
    from datetime import date, timedelta
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from sitepulse_scrub.cli import main as cli_main
    from sitepulse_scrub.licensing import refresh_license_key, verify_license

    # Mint deterministic Ed25519 keypair for test (pure-Python RFC 8032 or cryptography/vault)
    vault_priv = PKG_ROOT.parent.parent / "backups" / "sitepulse_guard_private_vault" / "ed25519_private.pem"
    if not vault_priv.is_file():
        return  # Skip crypto sign test if private vault not present in external CI clone

    # Sign an expired Month-1 key & a valid Month-2 key using Node WebCrypto / openssl or subprocess
    # Use openssl-free node one-liner since node is installed, or cryptography if available
    sign_js = (
        "import crypto from 'node:crypto'; import fs from 'node:fs';"
        "const pem = fs.readFileSync(process.argv[1], 'utf8');"
        "const priv = crypto.createPrivateKey(pem);"
        "const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';"
        "function b32(buf){let bits=0,v=0,o='';for(const b of buf){v=(v<<8)|b;bits+=8;while(bits>=5){o+=alpha[(v>>>(bits-5))&31];bits-=5;}}if(bits>0)o+=alpha[(v<<(5-bits))&31];return o;}"
        "for(const p of process.argv.slice(2)){const s=crypto.sign(null,Buffer.from(p,'utf8'),priv);console.log(p+'-'+b32(s));}"
    )
    yest = (date.today() - timedelta(days=2)).strftime("%Y%m%d")
    next_m = (date.today() + timedelta(days=34)).strftime("%Y%m%d")
    p1 = f"SPG-PRO-{yest}-11223344"
    p2 = f"SPG-PRO-{next_m}-55667788"
    proc = subprocess.run(["node", "--input-type=module", "-e", sign_js, str(vault_priv), p1, p2], capture_output=True, text=True, check=True)
    k_expired, k_renewed = [ln.strip() for ln in proc.stdout.strip().splitlines()[:2]]

    class _MockRefresh(BaseHTTPRequestHandler):
        def log_message(self, fmt, *a):
            return

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8")
            body = json.loads(raw)
            if body.get("license_key") == k_expired:
                out = {
                    "valid": True,
                    "tier": "pro",
                    "key_id": "55667788",
                    "expires_at": (date.today() + timedelta(days=34)).isoformat(),
                    "days_remaining": 34,
                    "auto_refreshed": True,
                    "refreshed_ed25519_key": k_renewed,
                    "refreshed_key_id": "55667788",
                    "reason": "OK_AUTO_REFRESHED",
                }
            else:
                out = {"valid": True, "tier": "pro", "key_id": "55667788", "reason": "OK"}
            enc = json.dumps(out).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(enc)))
            self.end_headers()
            self.wfile.write(enc)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockRefresh)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        endpoint = f"http://127.0.0.1:{port}/api/v1/license/verify"
        # Offline check strictly reports EXPIRED (zero network!)
        st_off = verify_license(k_expired, allow_network=False)
        assert st_off.valid is False and st_off.reason == "EXPIRED"

        # Online verify_license auto-refreshes transparently!
        with tempfile.TemporaryDirectory() as td:
            old_home = os.environ.get("SITEPULSE_HOME")
            os.environ["SITEPULSE_HOME"] = td
            try:
                (Path(td) / "license.key").write_text(k_expired + "\n", encoding="utf-8")
                st_on = verify_license(allow_network=True, verify_url=endpoint)
                assert st_on.valid is True and st_on.auto_refreshed is True and st_on.key_id == "55667788"
                assert (Path(td) / "license.key").read_text(encoding="utf-8").strip() == k_renewed

                # CLI `sitepulse-scrub license refresh`
                (Path(td) / "license.key").write_text(k_expired + "\n", encoding="utf-8")
                rc = cli_main(["license", "refresh", "--endpoint", endpoint])
                assert rc == 0
                assert (Path(td) / "license.key").read_text(encoding="utf-8").strip() == k_renewed

                # Direct helper check
                r_dict = refresh_license_key(k_expired, verify_url=endpoint, save_to_disk=False)
                assert r_dict["ok"] is True and r_dict["refreshed"] is True and r_dict["new_key_id"] == "55667788"
            finally:
                if old_home is None:
                    os.environ.pop("SITEPULSE_HOME", None)
                else:
                    os.environ["SITEPULSE_HOME"] = old_home
    finally:
        srv.shutdown()
        srv.server_close()


def test_v012_yunet_bundled_model_present() -> None:
    """Verify Apache/MIT OpenCV Zoo YuNet 227 KB ONNX model is bundled inside package with exact SHA-256."""
    import hashlib
    from sitepulse_scrub.photo_redactor import _find_yunet_onnx

    mp = _find_yunet_onnx()
    assert mp is not None and mp.is_file(), "Bundled YuNet ONNX model missing!"
    assert mp.stat().st_size > 200_000
    sha = hashlib.sha256(mp.read_bytes()).hexdigest()
    assert sha == "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4", f"Unexpected YuNet SHA: {sha}"
    try:
        import cv2  # type: ignore
        import numpy as np  # type: ignore
        from sitepulse_scrub.photo_redactor import _detect_faces_helmet_safe

        dummy = np.full((320, 320, 3), 240, dtype=np.uint8)
        _, backend = _detect_faces_helmet_safe(dummy, cv2)
        assert backend == "opencv_yunet_dnn", f"Expected opencv_yunet_dnn, got {backend}"
    except ImportError:
        pass


def test_v013_doctor_watch_folder_and_apac_phones() -> None:
    """Verify v0.13.0 `doctor`, `watch --once` drop-folder auto-scrubber & single-hyphen APAC/EU landlines."""
    from sitepulse_scrub.cli import main as cli_main
    from sitepulse_scrub.text_scrubber import scrub_text
    from sitepulse_scrub.watch_folder import process_watch_folder_once, run_environment_doctor

    # 1. Single-hyphen APAC/EU landlines & full-width parens scrubbed WITHOUT touching bare PCC BOQ item codes!
    txt = "TEL: 02-27208889 | FAX: （04）2228-9111 | Mobile: 0912-345-678 | PCC Item: 0331012002"
    sc = scrub_text(txt)
    assert "27208889" not in sc["scrubbed_text"] and "2228-9111" not in sc["scrubbed_text"], sc
    assert "0912-345-678" not in sc["scrubbed_text"], sc
    assert "0331012002" in sc["scrubbed_text"], f"Bare PCC item code must NOT be false-positive redacted: {sc}"

    # 2. `doctor` returns clean actionable diagnostics
    doc = run_environment_doctor(allow_network=False)
    assert doc["ok"] is True and doc["version"] == _read_pyproject_version()
    assert ("core_21_format_engine" in doc["capabilities"] or "core_20_format_engine" in doc["capabilities"] or "core_17_format_engine" in doc["capabilities"]) and "site_photo_yunet_dnn" in doc["capabilities"]
    assert "reversible_llm_proxy" in doc["capabilities"]
    assert cli_main(["doctor"]) == 0

    # 3. `watch --once` scrubs dropped multi-format files & skips unchanged SHA-256 on second pass
    with tempfile.TemporaryDirectory(prefix="sp_watch_v013_") as td:
        in_d = Path(td) / "01_Raw_To_AI"
        out_d = Path(td) / "02_Clean_For_AI"
        rm_d = Path(td) / "03_Local_RestoreMaps"
        in_d.mkdir()
        (in_d / "rfi_note.txt").write_text("Contact PE jane@apexcivil.com at 02-27208889.", encoding="utf-8")
        (in_d / "site.geojson").write_text(
            json.dumps({
                "type": "FeatureCollection",
                "features": [{
                    "type": "Feature",
                    "properties": {"owner": "Apex Civil LLC"},
                    "geometry": {"type": "Point", "coordinates": [121.5654, 25.0330]},
                }],
            }),
            encoding="utf-8",
        )
        r1 = process_watch_folder_once(in_d, out_d, restore_dir=rm_d, allow_network=False)
        assert r1["ok"] is True and r1["processed_count"] == 2 and r1["error_count"] == 0, r1
        assert "27208889" not in (out_d / "rfi_note.txt").read_text(encoding="utf-8")
        assert "Apex Civil" not in (out_d / "site.geojson").read_text(encoding="utf-8")
        # Second pass skips unchanged files
        r2 = process_watch_folder_once(in_d, out_d, restore_dir=rm_d, allow_network=False)
        assert r2["processed_count"] == 0 and r2["skipped_unchanged"] == 2, r2


def test_v014_zero_code_team_starter_kit_cli_and_zip() -> None:
    """Verify v0.14.0 Zero-Code Team Watch & Proxy Starter Kit generator (Win .bat + macOS +x .command + policy JSON)."""
    import zipfile
    from sitepulse_scrub.cli import main as cli_main
    from sitepulse_scrub.watch_folder import generate_team_starter_kit

    with tempfile.TemporaryDirectory(prefix="sp_kit_v014_") as td:
        zip_out = Path(td) / "SitePulse_ZeroCode_Team_Kit.zip"
        rc = cli_main([
            "generate-kit",
            "-o", str(zip_out),
            "--preset", "ansi-us",
            "--entity", "Alpine Bridge Engineers GmbH",
            "--site", "Pier 9 Crossing",
            "--upstream", "https://api.anthropic.com",
            "--port", "8799",
        ])
        assert rc == 0 and zip_out.is_file()
        with zipfile.ZipFile(zip_out, "r") as zf:
            names = set(zf.namelist())
            assert "SitePulse_ZeroCode_Team_Kit/sitepulse_policy.json" in names
            assert "SitePulse_ZeroCode_Team_Kit/Start_SitePulse_Watch_Windows.bat" in names
            assert "SitePulse_ZeroCode_Team_Kit/Start_SitePulse_Watch_macOS.command" in names
            assert "SitePulse_ZeroCode_Team_Kit/Start_SitePulse_LLM_Proxy_Windows.bat" in names
            assert "SitePulse_ZeroCode_Team_Kit/Start_SitePulse_LLM_Proxy_macOS.command" in names
            assert "SitePulse_ZeroCode_Team_Kit/README_2MIN_SETUP.txt" in names

            pol = json.loads(zf.read("SitePulse_ZeroCode_Team_Kit/sitepulse_policy.json").decode("utf-8"))
            assert pol["preset"] == "ansi-us"
            assert "Alpine Bridge Engineers GmbH" in pol["custom_entities"]
            assert "Pier 9 Crossing" in pol["custom_sites"]

            bat_bytes = zf.read("SitePulse_ZeroCode_Team_Kit/Start_SitePulse_Watch_Windows.bat")
            assert b"\r\n" in bat_bytes and b"sitepulse_scrub watch" in bat_bytes
            assert b"sitepulse-scrub[ocr]" in bat_bytes and b"--max-mb 25" in bat_bytes
            sh_info = zf.getinfo("SitePulse_ZeroCode_Team_Kit/Start_SitePulse_Watch_macOS.command")
            assert (sh_info.external_attr >> 16) & 0o111, "macOS .command must carry Unix +x permissions"
            sh_bytes = zf.read("SitePulse_ZeroCode_Team_Kit/Start_SitePulse_Watch_macOS.command")
            assert b"sitepulse-scrub[ocr]" in sh_bytes and b"--max-mb 25" in sh_bytes
            prx_sh = zf.read("SitePulse_ZeroCode_Team_Kit/Start_SitePulse_LLM_Proxy_macOS.command").decode("utf-8")
            assert "https://api.anthropic.com" in prx_sh and "--port 8799" in prx_sh

        # Also test directory mode
        dir_out = Path(td) / "kit_dir"
        res_dir = generate_team_starter_kit(dir_out, preset="iso-19650", custom_entities=["Test Corp"])
        assert res_dir["ok"] is True and (dir_out / "sitepulse_policy.json").is_file()


def test_v015_llm_proxy_json_sse_streaming_torture() -> None:
    """Torture-test v0.15.0 JSON-aware SSE streaming: char-by-char split tokens + quotes/backslashes/newlines/CJK -> 0 JSON corruption!"""
    import threading
    import urllib.request
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from sitepulse_scrub.llm_proxy import create_reversible_proxy_server

    evil_org = 'Apex "Pier 7" Builders\\West\nUnit-A'
    evil_email = "ops.lead@apexcivil.com"
    captured_upstream: list[dict] = []

    class _TortureMockLLM(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8")
            req_j = json.loads(raw)
            captured_upstream.append(req_j)
            user_msg = req_j["messages"][0]["content"]
            mode = req_j.get("test_mode", "openai")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.end_headers()

            if mode == "openai":
                # Emit 1 character per OpenAI SSE delta chunk + trailing partial bracket `[O` + [DONE]
                full_reply = f"OK -> {user_msg} | literal [O"
                for ch in full_reply:
                    ev = {"id": "chatcmpl-1", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": ch}, "finish_reason": None}]}
                    self.wfile.write(f"data: {json.dumps(ev, ensure_ascii=False)}\n\n".encode("utf-8"))
                    self.wfile.flush()
                stop_ev = {"id": "chatcmpl-1", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}
                self.wfile.write(f"data: {json.dumps(stop_ev)}\n\n".encode("utf-8"))
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
                return

            if mode == "anthropic":
                # Anthropic text_delta + input_json_delta (tool call partial_json) split right in the middle of tokens!
                self.wfile.write(b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n")
                for i in range(0, len(user_msg), 3):
                    ev = {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": user_msg[i : i + 3]}}
                    self.wfile.write(f"event: content_block_delta\ndata: {json.dumps(ev, ensure_ascii=False)}\n\n".encode("utf-8"))
                self.wfile.write(b"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n")

                # Tool call partial_json containing a scrubbed token that expands to quotes, backslash & newline!
                tok_matches = re.findall(r"\[[A-Z0-9_]+\]", user_msg)
                org_tok = tok_matches[0] if tok_matches else "[ORG_01]"
                tool_json_str = json.dumps({"contractor": org_tok, "ok": True}, ensure_ascii=False)
                self.wfile.write(b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"log_rfi\",\"input\":{}}}\n\n")
                for i in range(0, len(tool_json_str), 2):
                    ev = {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": tool_json_str[i : i + 2]}}
                    self.wfile.write(f"event: content_block_delta\ndata: {json.dumps(ev, ensure_ascii=False)}\n\n".encode("utf-8"))
                self.wfile.write(b"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n")
                self.wfile.write(b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
                self.wfile.flush()
                return

    mock_srv = ThreadingHTTPServer(("127.0.0.1", 0), _TortureMockLLM)
    mock_port = mock_srv.server_address[1]
    threading.Thread(target=mock_srv.serve_forever, daemon=True).start()

    pol = ScrubPolicy(custom_entities=[evil_org])
    with tempfile.TemporaryDirectory(prefix="sp_sse_v015_") as td:
        prx_srv, _ = create_reversible_proxy_server(
            upstream_url=f"http://127.0.0.1:{mock_port}",
            host="127.0.0.1",
            port=0,
            policy=pol,
            vault_path=Path(td) / "vault.json",
        )
        prx_port = prx_srv.server_address[1]
        threading.Thread(target=prx_srv.serve_forever, daemon=True).start()
        try:
            prompt = f"Audit contractor {evil_org} email {evil_email}."

            # 1. OpenAI char-by-char SSE torture
            req1 = urllib.request.Request(
                f"http://127.0.0.1:{prx_port}/v1/chat/completions",
                data=json.dumps({"model": "gpt-test", "stream": True, "test_mode": "openai", "messages": [{"role": "user", "content": prompt}]}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req1, timeout=10) as r1:
                raw_sse1 = r1.read().decode("utf-8")
            assert evil_org not in json.dumps(captured_upstream[0])
            assert evil_email not in json.dumps(captured_upstream[0])
            oai_chunks = []
            saw_done = False
            for ln in raw_sse1.splitlines():
                if not ln.startswith("data: "):
                    continue
                pl = ln[6:].strip()
                if pl == "[DONE]":
                    saw_done = True
                    continue
                parsed = json.loads(pl)  # MUST NEVER RAISE JSONDecodeError!
                for ch in parsed.get("choices") or []:
                    d = ch.get("delta") or {}
                    if isinstance(d.get("content"), str):
                        oai_chunks.append(d["content"])
            reassembled_oai = "".join(oai_chunks)
            assert saw_done is True
            assert reassembled_oai == f"OK -> {prompt} | literal [O", f"Mismatch: {reassembled_oai!r}"

            # 2. Anthropic text_delta + input_json_delta partial_json torture
            req2 = urllib.request.Request(
                f"http://127.0.0.1:{prx_port}/v1/messages",
                data=json.dumps({"model": "claude-test", "stream": True, "test_mode": "anthropic", "messages": [{"role": "user", "content": prompt}]}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req2, timeout=10) as r2:
                raw_sse2 = r2.read().decode("utf-8")
            anth_text = []
            anth_pjson = []
            for ln in raw_sse2.splitlines():
                if not ln.startswith("data: "):
                    continue
                parsed = json.loads(ln[6:])  # MUST NEVER RAISE JSONDecodeError!
                if parsed.get("type") == "content_block_delta":
                    dl = parsed.get("delta") or {}
                    if dl.get("type") == "text_delta":
                        anth_text.append(dl.get("text", ""))
                    elif dl.get("type") == "input_json_delta":
                        anth_pjson.append(dl.get("partial_json", ""))
            assert "".join(anth_text) == prompt, f"Anthropic text mismatch: {''.join(anth_text)!r}"
            tool_args_obj = json.loads("".join(anth_pjson))  # Inner tool JSON MUST ALSO BE 100% VALID!
            assert tool_args_obj["contractor"] == evil_org and tool_args_obj["ok"] is True
        finally:
            prx_srv.shutdown()
            prx_srv.server_close()
            mock_srv.shutdown()
            mock_srv.server_close()


def test_v015_watch_free_page1_and_ai_size_guard() -> None:
    """Verify v0.15.0 Free-tier Page-1 unwatermarked watch/redact-cad (0 PermissionError!) + --max-mb AI Size Guard."""
    try:
        import pymupdf as fitz  # type: ignore
    except ImportError:
        try:
            import fitz  # type: ignore
        except ImportError:
            return
    from sitepulse_scrub.binary_audit import inspect_pdf_binary
    from sitepulse_scrub.cad_redactor import redact_cad_pdf
    from sitepulse_scrub.watch_folder import process_watch_folder_once

    with tempfile.TemporaryDirectory(prefix="sp_v015_watch_p1_") as td:
        in_d = Path(td) / "01_Raw"
        out_d = Path(td) / "02_Clean"
        in_d.mkdir()
        pdf_path = in_d / "two_page_plan.pdf"
        doc = fitz.open()
        for idx in (1, 2):
            pg = doc.new_page(width=842, height=595)
            pg.insert_text((72, 100), f"Sheet {idx}: Apex Civil Consultants LLC — jane@apexcivil.com", fontsize=14)
        doc.set_metadata({"author": "Jane Doe", "title": "Confidential Bridge Plan"})
        doc.save(str(pdf_path))
        doc.close()

        # 1. Watch folder with --redact-cad & NO license key MUST succeed cleanly on Page 1 (zero PermissionError!)
        res = process_watch_folder_once(
            in_d,
            out_d,
            license_key="",
            redact_cad=True,
            ocr_mode="off",
            max_mb=25.0,
            allow_network=False,
        )
        assert res["ok"] is True and res["error_count"] == 0 and res["processed_count"] == 1, res
        assert res["processed"][0]["action"] == "cad_pdf_redacted_page1_free"
        assert "Page 1" in res["processed"][0].get("note", "")
        out_pdf = out_d / "two_page_plan.pdf"
        assert out_pdf.is_file()
        chk = inspect_pdf_binary(out_pdf.read_bytes())
        assert chk["clean"] is True and not chk["has_embedded_text_layer"], chk
        out_doc = fitz.open(str(out_pdf))
        assert len(out_doc) == 1
        out_doc.close()

        # 2. Direct redact_cad_pdf with allow_free_page1=True & tight max_mb triggers AI size guard cleanly
        tight_out = Path(td) / "tight_ai_safe.pdf"
        r_tight = redact_cad_pdf(
            pdf_path,
            tight_out,
            license_key="",
            allow_network=False,
            allow_free_page1=True,
            ocr_mode="off",
            max_mb=0.04,
        )
        assert r_tight["verified_zero_text_and_metadata"] is True
        assert r_tight["free_page1_mode"] is True and r_tight["pages_locked_free_tier"] == 1
        assert r_tight["size_guard_applied"] is True and r_tight["output_size_bytes"] <= int(0.06 * 1024 * 1024)


def test_package_zero_leak_18_rules() -> None:
    hits = []
    for p in PKG_ROOT.rglob("*"):
        if p.is_dir() or any(part in {"__pycache__", ".pytest_cache", "dist", "tests"} for part in p.parts):
            continue
        if p.suffix.lower() not in {".py", ".toml", ".md", ".yaml", ".yml", ".json", ".jsonl", ".txt", ""} and p.name != "Dockerfile":
            continue
        txt = p.read_text(encoding="utf-8", errors="ignore")
        for rname, pat in FORBIDDEN_18_RULES:
            m = pat.search(txt)
            if m:
                hits.append((str(p.relative_to(PKG_ROOT)), rname, m.group(0)))
    assert not hits, f"ZERO-LEAK VIOLATION in sitepulse_scrub_pkg: {hits}"


def test_v016_office_docx_xlsx_csv_reversible_and_live_formulas() -> None:
    """Verify Word .docx (split <w:t> runs + headers + docProps), Excel .xlsx (100% live formulas intact!), CSV & Watch."""
    import io
    import tempfile
    import zipfile
    from sitepulse_scrub.office_scrubber import (
        restore_docx_bytes,
        restore_xlsx_bytes,
        scrub_docx_bytes,
        scrub_xlsx_bytes,
    )
    from sitepulse_scrub.restore_vault import restore_file
    from sitepulse_scrub.rules import ScrubPolicy
    from sitepulse_scrub.watch_folder import generate_team_starter_kit, process_watch_folder_once

    pol = ScrubPolicy(custom_entities=["Apex Civil Consultants LLC"], custom_sites=["Pier 7 West Overpass"])

    # 1. Build a real OOXML Word .docx with SPLIT <w:t> runs, header & docProps!
    docx_buf = io.BytesIO()
    with zipfile.ZipFile(docx_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>')
        zf.writestr(
            "docProps/core.xml",
            '<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Jane Doe PE</dc:creator><cp:lastModifiedBy>Marcus Vance</cp:lastModifiedBy></cp:coreProperties>',
        )
        zf.writestr(
            "docProps/app.xml",
            '<?xml version="1.0" encoding="UTF-8"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Company>Apex Civil Consultants LLC</Company></Properties>',
        )
        zf.writestr(
            "word/header1.xml",
            '<?xml version="1.0" encoding="UTF-8"?><w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:p><w:r><w:t>CONFIDENTIAL RFI - Pier 7 West Overpass - jane.doe@apexcivil.com</w:t></w:r></w:p></w:hdr>',
        )
        zf.writestr(
            "word/document.xml",
            '<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
            '<w:p><w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">Contractor: Apex Civil </w:t></w:r><w:r><w:t>Consultants LLC</w:t></w:r><w:r><w:t xml:space="preserve"> under CONTRACT-2027-884 at 37.774929, -122.419416.</w:t></w:r></w:p>'
            '<w:p><w:r><w:t>Rebar spec: #6 @ 150 c/c, concrete f\'c = 28 MPa, cover 50 mm.</w:t></w:r></w:p>'
            '</w:body></w:document>',
        )
    raw_docx = docx_buf.getvalue()
    sc_doc = scrub_docx_bytes(raw_docx, filename="RFI_088.docx", policy=pol, reversible=True)
    assert sc_doc["ok"] and sc_doc["total_redactions"] >= 6, sc_doc
    with zipfile.ZipFile(io.BytesIO(sc_doc["scrubbed_bytes"]), "r") as zchk:
        doc_xml = zchk.read("word/document.xml").decode("utf-8")
        hdr_xml = zchk.read("word/header1.xml").decode("utf-8")
        core_xml = zchk.read("docProps/core.xml").decode("utf-8")
        app_xml = zchk.read("docProps/app.xml").decode("utf-8")
    for leak in ("Apex Civil", "Consultants LLC", "jane.doe@apexcivil.com", "Pier 7 West Overpass", "CONTRACT-2027-884", "Jane Doe PE", "Marcus Vance"):
        assert leak not in doc_xml + hdr_xml + core_xml + app_xml, f"Leaked {leak!r} in scrubbed .docx!"
    assert "#6 @ 150 c/c" in doc_xml and "<w:b" in doc_xml, "Engineering spec or bold formatting lost!"

    # Simulate AI adding a new review paragraph to the scrubbed .docx, then restore!
    ai_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(sc_doc["scrubbed_bytes"]), "r") as zin, zipfile.ZipFile(ai_buf, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            b = zin.read(info.filename)
            if info.filename == "word/document.xml":
                tok_org = next(k for k, v in sc_doc["restore_map"]["tokens"].items() if "Apex Civil" in v)
                s = b.decode("utf-8").replace(
                    "</w:body>",
                    f'<w:p><w:r><w:t>AI REVIEW: {tok_org} shall verify #6 @ 150 lap splice length per ACI 318-19.</w:t></w:r></w:p></w:body>',
                )
                b = s.encode("utf-8")
            zout.writestr(info, b)
    rs_doc = restore_docx_bytes(ai_buf.getvalue(), sc_doc["restore_map"], filename="RFI_088_AI.docx")
    assert rs_doc["tokens_restored"] >= 6, rs_doc
    with zipfile.ZipFile(io.BytesIO(rs_doc["restored_bytes"]), "r") as zrs:
        rs_xml = zrs.read("word/document.xml").decode("utf-8")
        rs_hdr = zrs.read("word/header1.xml").decode("utf-8")
    assert "Apex Civil Consultants LLC" in rs_xml and "AI REVIEW: Apex Civil Consultants LLC shall verify" in rs_xml
    assert "jane.doe@apexcivil.com" in rs_hdr and "Pier 7 West Overpass" in rs_hdr

    # 2. Build a real OOXML Excel .xlsx with sharedStrings, rich-text runs, inline string & LIVE FORMULAS!
    xlsx_buf = io.BytesIO()
    with zipfile.ZipFile(xlsx_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>')
        zf.writestr(
            "docProps/core.xml",
            '<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Elena Rostova</dc:creator></cp:coreProperties>',
        )
        zf.writestr(
            "xl/sharedStrings.xml",
            '<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="3" uniqueCount="3">'
            '<si><t>Owner: Apex Civil Consultants LLC (ops@apexcivil.com)</t></si>'
            '<si><r><t xml:space="preserve">Site: Pier 7 </t></r><r><t>West Overpass</t></r></si>'
            '<si><t>Structural Concrete f\'c=28MPa (m3)</t></si></sst>',
        )
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="inlineStr"><is><t>Contact: +1 415-555-0199</t></is></c></row>'
            '<row r="2"><c r="A2" t="s"><v>2</v></c><c r="B2"><v>120</v></c><c r="C2"><v>4500</v></c><c r="D2"><f>B2*C2</f><v>540000</v></c></row>'
            '<row r="3"><c r="D3"><f>SUM(D2:D2)</f><v>540000</v></c><c r="E3"><f>IF(D3&gt;100000,INDEX(A2:A2,MATCH(MAX(D2:D2),D2:D2,0)),"LOW")</f></c></row>'
            '</sheetData></worksheet>',
        )
    sc_xls = scrub_xlsx_bytes(xlsx_buf.getvalue(), filename="BOQ_Pier7.xlsx", policy=pol, reversible=True)
    assert sc_xls["ok"] and sc_xls["formulas_preserved"] == 3 and sc_xls["total_redactions"] >= 4, sc_xls
    with zipfile.ZipFile(io.BytesIO(sc_xls["scrubbed_bytes"]), "r") as zx:
        sst_s = zx.read("xl/sharedStrings.xml").decode("utf-8")
        sh1_s = zx.read("xl/worksheets/sheet1.xml").decode("utf-8")
    assert "Apex Civil" not in sst_s and "ops@apexcivil.com" not in sst_s and "Pier 7 West Overpass" not in sst_s
    assert "415-555-0199" not in sh1_s
    assert "<f>B2*C2</f>" in sh1_s and "<f>SUM(D2:D2)</f>" in sh1_s and "INDEX(A2:A2,MATCH(MAX(D2:D2),D2:D2,0))" in sh1_s
    rs_xls = restore_xlsx_bytes(sc_xls["scrubbed_bytes"], sc_xls["restore_map"], filename="BOQ_Pier7.xlsx")
    assert rs_xls["tokens_restored"] >= 4 and rs_xls["formulas_preserved"] == 3
    with zipfile.ZipFile(io.BytesIO(rs_xls["restored_bytes"]), "r") as zxr:
        sst_r = zxr.read("xl/sharedStrings.xml").decode("utf-8")
        sh1_r = zxr.read("xl/worksheets/sheet1.xml").decode("utf-8")
    assert "Apex Civil Consultants LLC" in sst_r and "ops@apexcivil.com" in sst_r and "415-555-0199" in sh1_r
    assert "<f>SUM(D2:D2)</f>" in sh1_r

    # 3. Watch folder + CSV + unified restore_file() + winget zero-python Team Kit
    with tempfile.TemporaryDirectory(prefix="sp_v016_off_") as td:
        tdir = Path(td)
        in_dir, out_dir, rm_dir = tdir / "in", tdir / "out", tdir / "maps"
        in_dir.mkdir()
        (in_dir / "RFI.docx").write_bytes(raw_docx)
        (in_dir / "BOQ.xlsx").write_bytes(xlsx_buf.getvalue())
        (in_dir / "takeoff.csv").write_text("\ufeffItem,Vendor,Qty,Total\nConcrete,Apex Civil Consultants LLC,120,=C2*4500\n", encoding="utf-8")
        wres = process_watch_folder_once(in_dir, out_dir, policy=pol, restore_dir=rm_dir)
        assert wres["ok"] and wres["processed_count"] == 3, wres
        csv_sc = (out_dir / "takeoff.csv").read_text(encoding="utf-8")
        assert "Apex Civil" not in csv_sc and "=C2*4500" in csv_sc
        r_auto = restore_file(out_dir / "BOQ.xlsx", rm_dir / "BOQ.xlsx.restore_map.json", tdir / "BOQ_restored.xlsx")
        assert r_auto["tokens_restored"] >= 4 and r_auto["formulas_preserved"] == 3
        generate_team_starter_kit(tdir / "kit.zip", as_zip=True)
        with zipfile.ZipFile(tdir / "kit.zip", "r") as zk:
            bat_txt = zk.read("SitePulse_ZeroCode_Team_Kit/Start_SitePulse_Watch_Windows.bat").decode("utf-8")
        assert "winget install -e --id Python.Python.3.12" in bat_txt


def test_v016_cover_sheet_multipage_cad_guard() -> None:
    """Verify v0.16 Cover-Sheet full-page owner/project redaction on multi-page CAD PDF."""
    import tempfile
    try:
        import pymupdf as fitz  # type: ignore
        import cv2  # type: ignore
        import numpy as np  # type: ignore
    except ImportError:
        return
    from sitepulse_scrub.cad_redactor import redact_cad_pdf
    from sitepulse_scrub.rules import ScrubPolicy

    with tempfile.TemporaryDirectory(prefix="sp_v016_cov_") as td:
        src = Path(td) / "PlanSet_Cover_2p.pdf"
        dst = Path(td) / "PlanSet_Cover_2p_clean.pdf"
        doc = fitz.open()
        p1 = doc.new_page(width=842, height=595)
        p1.insert_text((220, 140), "COVER SHEET - CONSTRUCTION PLANS", fontsize=22)
        p1.insert_text((210, 210), "CITY OF PACIFICA WATER DISTRICT", fontsize=20)
        p1.insert_text((220, 270), "PREPARED BY NORTHSTAR ENGINEERING CONSULTANTS LLC", fontsize=14)
        p1.insert_text((220, 320), "CONTRACT-2027-774 | BID SET", fontsize=14)
        p2 = doc.new_page(width=842, height=595)
        p2.draw_rect(fitz.Rect(80, 120, 560, 420), color=(0, 0, 0), width=1.5)
        p2.insert_text((140, 250), "CONCRETE f'c = 28 MPa | REBAR #6 @ 150 c/c", fontsize=12)
        doc.save(str(src))
        doc.close()

        rep = redact_cad_pdf(src, dst, policy=ScrubPolicy(preset="iso-19650"), allow_free_page1=True, allow_network=False)
        assert rep["verified_zero_text_and_metadata"] is True
        ps0 = rep["page_stats"][0]
        assert ps0["cover_sheet_detected"] is True, ps0
        assert ps0["canvas_pii_redacted"] >= 3, ps0
        dout = fitz.open(str(dst))
        pix = dout[0].get_pixmap(dpi=100, alpha=False)
        arr = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, 3)
        dout.close()
        patch = arr[int(pix.height * 0.32) : int(pix.height * 0.38), int(pix.width * 0.26) : int(pix.width * 0.50)]
        assert float((patch.mean(axis=2) < 45).mean()) > 0.50, "Cover-sheet owner title was not redacted!"


def test_v017_hybrid_vector_cad_and_corner_logo_guard() -> None:
    """Verify v0.17 Vector-Preserving Hybrid CAD PDF redaction, corner pure-image Logo blackout, 5x+ size win & 0 PII."""
    import io
    import tempfile
    try:
        import pymupdf as fitz  # type: ignore
        from PIL import Image  # type: ignore
    except ImportError:
        return
    from sitepulse_scrub.cad_redactor import redact_cad_pdf
    from sitepulse_scrub.rules import ScrubPolicy

    with tempfile.TemporaryDirectory(prefix="sp_v017_hyb_") as td:
        src = Path(td) / "Pier7_Structural_Vector.pdf"
        dst_hyb = Path(td) / "Pier7_Hybrid_Clean.pdf"
        dst_ras = Path(td) / "Pier7_Raster_Clean.pdf"

        # Create a 64x32 pure-image red/navy company logo PNG to place in top-left non-standard header
        logo_img = Image.new("RGB", (96, 40), (18, 42, 92))
        logo_buf = io.BytesIO()
        logo_img.save(logo_buf, format="PNG")
        logo_bytes = logo_buf.getvalue()

        doc = fitz.open()
        pg = doc.new_page(width=1190, height=842)  # ISO A3 landscape
        # Draw 30 crisp structural CAD vector lines (beam grid, pier outline, rebar stirrups)
        for i in range(15):
            pg.draw_line(fitz.Point(80 + i * 35, 160), fitz.Point(80 + i * 35, 580), color=(0, 0, 0), width=0.8)
            pg.draw_line(fitz.Point(80, 160 + i * 28), fitz.Point(570, 160 + i * 28), color=(0, 0, 0), width=0.8)
        pg.draw_rect(fitz.Rect(75, 155, 580, 590), color=(0, 0, 0), width=1.6)
        # Preserve engineering callouts in main canvas
        pg.insert_text((100, 635), "REBAR: #6 @ 150 c/c TOP & BOT | CONCRETE f'c = 28 MPa | COVER 50 mm", fontsize=11)
        # Plant pure-image company logo in top-left corner (outside ISO-19650 bottom-right title block!)
        pg.insert_image(fitz.Rect(30, 24, 150, 74), stream=logo_bytes)
        # Plant PII in title block + mid-sheet + mailto hyperlink + PDF Info metadata
        pg.insert_text((930, 720), "OWNER: Apex Civil Consultants LLC", fontsize=11)
        pg.insert_text((930, 742), "PE: jane.doe@apexcivil.com | CONTRACT-2027-901", fontsize=10)
        pg.insert_text((100, 670), "Contact site engineer bob.smith@apexcivil.com at 37.774929, -122.419416", fontsize=10)
        pg.insert_link({"kind": fitz.LINK_URI, "from": fitz.Rect(920, 730, 1120, 752), "uri": "mailto:jane.doe@apexcivil.com"})
        doc.set_metadata({"author": "Jane Doe PE", "title": "Confidential Pier 7 Retrofit"})
        doc.save(str(src))
        doc.close()

        pol = ScrubPolicy(preset="iso-19650", custom_entities=["Apex Civil Consultants LLC"])
        r_hyb = redact_cad_pdf(src, dst_hyb, policy=pol, allow_free_page1=True, allow_network=False, ocr_mode="off", mode="hybrid")
        r_ras = redact_cad_pdf(src, dst_ras, policy=pol, allow_free_page1=True, allow_network=False, ocr_mode="off", mode="raster")

        assert r_hyb["mode"] == "hybrid" and r_hyb["vector_preserved"] is True, r_hyb
        assert r_hyb["verified_zero_pii_and_metadata"] is True, r_hyb
        assert r_hyb["post_audit"]["residual_pii_count"] == 0, r_hyb["post_audit"]
        assert r_hyb["post_audit"]["sensitive_links"] == 0, r_hyb["post_audit"]
        assert r_hyb["post_audit"]["vector_drawings_preserved"] >= 20, r_hyb["post_audit"]
        assert r_hyb["page_stats"][0]["corner_logos_redacted"] >= 1, r_hyb["page_stats"][0]

        # Verify engineering specs stayed sharp vector text while every PII token was physically deleted
        out_doc = fitz.open(str(dst_hyb))
        out_txt = out_doc[0].get_text("text")
        assert "#6 @ 150 c/c" in out_txt and "28 MPa" in out_txt, out_txt
        for secret in ("Apex Civil", "jane.doe@apexcivil.com", "bob.smith@apexcivil.com", "CONTRACT-2027-901", "37.774929"):
            assert secret not in out_txt, f"Hybrid PDF leaked {secret!r}"
        # Verify top-left pure-image logo pixels were physically darkened/redacted
        pix = out_doc[0].get_pixmap(dpi=100, alpha=False)
        out_doc.close()
        import numpy as np  # type: ignore
        arr = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, 3)
        logo_patch = arr[int(pix.height * 0.035) : int(pix.height * 0.08), int(pix.width * 0.03) : int(pix.width * 0.11)]
        assert float((logo_patch.mean(axis=2) < 40).mean()) > 0.70, "Corner company logo image was not redacted!"

        # Hybrid vector PDF MUST be dramatically smaller than full raster PNG PDF
        assert r_hyb["output_size_bytes"] * 3 < r_ras["output_size_bytes"], (
            f"Expected hybrid ({r_hyb['output_size_bytes']} B) << raster ({r_ras['output_size_bytes']} B)"
        )


def test_v017_pptx_and_excel_sheet_tabs_charts_pivotcache() -> None:
    """Verify v0.17 PowerPoint .pptx + Excel sheet tabs (with cross-sheet formula sync), charts, pivotCache & Word textboxes."""
    import io
    import re
    import tempfile
    import zipfile
    from sitepulse_scrub.office_scrubber import (
        audit_office_bytes,
        restore_docx_bytes,
        restore_pptx_bytes,
        restore_xlsx_bytes,
        scrub_docx_bytes,
        scrub_pptx_bytes,
        scrub_xlsx_bytes,
    )
    from sitepulse_scrub.restore_vault import restore_file
    from sitepulse_scrub.rules import ScrubPolicy

    pol = ScrubPolicy(custom_entities=["Apex Civil Consultants LLC"], custom_sites=["Pier 7 West Overpass"])

    # 1. Complex Excel .xlsx with sensitive sheet tab names, cross-sheet formulas, definedNames, chart & pivotCache
    xlsx_buf = io.BytesIO()
    with zipfile.ZipFile(xlsx_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>')
        zf.writestr(
            "docProps/core.xml",
            '<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Jane Doe PE</dc:creator></cp:coreProperties>',
        )
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="Apex Civil Consultants LLC" sheetId="1" r:id="rId1"/><sheet name="Pier 7 West Overpass" sheetId="2" r:id="rId2"/></sheets>'
            '<definedNames><definedName name="BOQ_TOTAL">\'Apex Civil Consultants LLC\'!$B$2:$B$5</definedName></definedNames>'
            '</workbook>',
        )
        zf.writestr(
            "xl/sharedStrings.xml",
            '<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2">'
            '<si><t>Concrete f\'c=28MPa</t></si><si><t>Contractor: Apex Civil Consultants LLC (ops@apexcivil.com)</t></si></sst>',
        )
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            '<row r="1"><c r="A1" t="s"><v>1</v></c></row>'
            '<row r="2"><c r="A2" t="s"><v>0</v></c><c r="B2"><v>450000</v></c></row>'
            '</sheetData></worksheet>',
        )
        zf.writestr(
            "xl/worksheets/sheet2.xml",
            '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            '<row r="1"><c r="B1"><f>SUM(\'Apex Civil Consultants LLC\'!B2:B2)+100</f><v>450100</v></c></row>'
            '</sheetData></worksheet>',
        )
        zf.writestr(
            "xl/charts/chart1.xml",
            '<?xml version="1.0" encoding="UTF-8"?><c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            '<c:chart><c:title><c:tx><c:rich><a:p><a:r><a:t>Apex Civil Consultants LLC - Pier 7 West Overpass Cost Breakdown</a:t></a:r></a:p></c:rich></c:tx></c:title>'
            '<c:plotArea><c:barChart><c:ser><c:tx><c:v>Apex Civil Consultants LLC</c:v></c:tx>'
            '<c:cat><c:strRef><c:f>\'Apex Civil Consultants LLC\'!$A$2:$A$2</c:f><c:strCache><c:pt idx="0"><c:v>Pier 7 West Overpass</c:v></c:pt></c:strCache></c:strRef></c:cat>'
            '<c:val><c:numRef><c:f>\'Apex Civil Consultants LLC\'!$B$2:$B$2</c:f></c:numRef></c:val></c:ser></c:barChart></c:plotArea></c:chart></c:chartSpace>',
        )
        zf.writestr(
            "xl/pivotCache/pivotCacheDefinition1.xml",
            '<?xml version="1.0" encoding="UTF-8"?><pivotCacheDefinition xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<cacheSource type="worksheet"><worksheetSource ref="A1:B2" sheet="Apex Civil Consultants LLC"/></cacheSource>'
            '<cacheFields count="1"><cacheField name="Apex Civil Consultants LLC Vendor"><sharedItems><s v="Apex Civil Consultants LLC"/><s v="ops@apexcivil.com"/></sharedItems></cacheField></cacheFields>'
            '</pivotCacheDefinition>',
        )
    raw_xlsx = xlsx_buf.getvalue()
    assert len(audit_office_bytes(raw_xlsx, filename="boq.xlsx", policy=pol)) >= 5

    sc_x = scrub_xlsx_bytes(raw_xlsx, filename="boq.xlsx", policy=pol, reversible=True)
    assert sc_x["ok"] and sc_x["sheet_tabs_renamed"] == 2, sc_x
    assert sc_x["cross_sheet_formula_refs_synced"] >= 3, sc_x
    assert sc_x["charts_scrubbed"] >= 2 and sc_x["pivot_cache_scrubbed"] >= 2, sc_x
    assert sc_x["formulas_preserved"] == 1
    assert audit_office_bytes(sc_x["scrubbed_bytes"], filename="boq.xlsx", policy=pol) == [], (
        audit_office_bytes(sc_x["scrubbed_bytes"], filename="boq.xlsx", policy=pol)
    )
    # Verify Excel sheet name validity (<=31 chars, zero illegal brackets) + formula ref match
    import xml.etree.ElementTree as ET
    with zipfile.ZipFile(io.BytesIO(sc_x["scrubbed_bytes"]), "r") as zx:
        wb_root = ET.fromstring(zx.read("xl/workbook.xml"))
        new_tabs = [el.get("name") or "" for el in wb_root.iter("{http://schemas.openxmlformats.org/spreadsheetml/2006/main}sheet")]
        assert len(new_tabs) == 2
        for tn in new_tabs:
            assert 1 <= len(tn) <= 31 and not re.search(r"[\[\]:\*\?/\\]", tn), f"Invalid Excel sheet name: {tn!r}"
        sh2_xml = zx.read("xl/worksheets/sheet2.xml").decode("utf-8")
        ch1_xml = zx.read("xl/charts/chart1.xml").decode("utf-8")
        pv1_xml = zx.read("xl/pivotCache/pivotCacheDefinition1.xml").decode("utf-8")
        assert new_tabs[0] in sh2_xml and "SUM(" in sh2_xml and "+100" in sh2_xml
        assert new_tabs[0] in ch1_xml and f'sheet="{new_tabs[0]}"' in pv1_xml
        for leak in ("Apex Civil", "Pier 7 West Overpass", "ops@apexcivil.com", "Jane Doe PE"):
            assert leak not in sh2_xml + ch1_xml + pv1_xml

    rs_x = restore_xlsx_bytes(sc_x["scrubbed_bytes"], sc_x["restore_map"], filename="boq.xlsx")
    assert rs_x["sheet_tabs_restored"] == 2 and rs_x["cross_sheet_formula_refs_restored"] >= 3, rs_x
    with zipfile.ZipFile(io.BytesIO(rs_x["restored_bytes"]), "r") as zxr:
        wb_r = zxr.read("xl/workbook.xml").decode("utf-8")
        sh2_r = zxr.read("xl/worksheets/sheet2.xml").decode("utf-8")
        ch1_r = zxr.read("xl/charts/chart1.xml").decode("utf-8")
        pv1_r = zxr.read("xl/pivotCache/pivotCacheDefinition1.xml").decode("utf-8")
        assert 'name="Apex Civil Consultants LLC"' in wb_r and 'name="Pier 7 West Overpass"' in wb_r
        assert "'Apex Civil Consultants LLC'!B2:B2" in sh2_r
        assert "Apex Civil Consultants LLC - Pier 7 West Overpass Cost Breakdown" in ch1_r
        assert 'sheet="Apex Civil Consultants LLC"' in pv1_r and 'v="ops@apexcivil.com"' in pv1_r

    # 2. PowerPoint .pptx (slides split runs, speaker notes, slideMaster, comments + authors, chart & docProps)
    pptx_buf = io.BytesIO()
    with zipfile.ZipFile(pptx_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>')
        zf.writestr(
            "docProps/core.xml",
            '<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Marcus Vance PE</dc:creator></cp:coreProperties>',
        )
        zf.writestr(
            "ppt/slides/slide1.xml",
            '<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            '<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Seismic Review: Apex Civil </a:t></a:r><a:r><a:t>Consultants LLC</a:t></a:r></a:p>'
            '<a:p><a:r><a:t>Site: Pier 7 West Overpass | Concrete f\'c = 28 MPa</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>',
        )
        zf.writestr(
            "ppt/notesSlides/notesSlide1.xml",
            '<?xml version="1.0" encoding="UTF-8"?><p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            '<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Speaker Note: Call jane.doe@apexcivil.com (+1 415-555-0199) before claim hearing.</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:notes>',
        )
        zf.writestr(
            "ppt/slideMasters/slideMaster1.xml",
            '<?xml version="1.0" encoding="UTF-8"?><p:sldMaster xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            '<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>CONFIDENTIAL - Apex Civil Consultants LLC</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sldMaster>',
        )
        zf.writestr(
            "ppt/commentAuthors.xml",
            '<?xml version="1.0" encoding="UTF-8"?><p:cmAuthorLst xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cmAuthor id="0" name="Jane Doe" initials="JD"/></p:cmAuthorLst>',
        )
        zf.writestr(
            "ppt/comments/comment1.xml",
            '<?xml version="1.0" encoding="UTF-8"?><p:cmLst xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cm authorId="0"><p:text>Verify CONTRACT-2027-884 at 37.774929, -122.419416</p:text></p:cm></p:cmLst>',
        )
    raw_pptx = pptx_buf.getvalue()
    assert len(audit_office_bytes(raw_pptx, filename="deck.pptx", policy=pol)) >= 5
    sc_p = scrub_pptx_bytes(raw_pptx, filename="deck.pptx", policy=pol, reversible=True)
    assert sc_p["ok"] and sc_p["total_redactions"] >= 8, sc_p
    assert audit_office_bytes(sc_p["scrubbed_bytes"], filename="deck.pptx", policy=pol) == []
    with zipfile.ZipFile(io.BytesIO(sc_p["scrubbed_bytes"]), "r") as zp:
        all_p_xml = "".join(zp.read(n).decode("utf-8", errors="ignore") for n in zp.namelist())
        for leak in ("Apex Civil", "Pier 7 West Overpass", "jane.doe@apexcivil.com", "415-555-0199", "Marcus Vance", "Jane Doe", "CONTRACT-2027-884"):
            assert leak not in all_p_xml, f"Leaked {leak!r} in scrubbed .pptx"
        assert "Concrete f'c = 28 MPa" in all_p_xml

    rs_p = restore_pptx_bytes(sc_p["scrubbed_bytes"], sc_p["restore_map"], filename="deck.pptx")
    assert rs_p["tokens_restored"] >= 8, rs_p
    with zipfile.ZipFile(io.BytesIO(rs_p["restored_bytes"]), "r") as zpr:
        s1_r = zpr.read("ppt/slides/slide1.xml").decode("utf-8")
        n1_r = zpr.read("ppt/notesSlides/notesSlide1.xml").decode("utf-8")
        m1_r = zpr.read("ppt/slideMasters/slideMaster1.xml").decode("utf-8")
        ca_r = zpr.read("ppt/commentAuthors.xml").decode("utf-8")
        assert "Apex Civil Consultants LLC" in s1_r and "Pier 7 West Overpass" in s1_r
        assert "jane.doe@apexcivil.com" in n1_r and "415-555-0199" in n1_r
        assert "Apex Civil Consultants LLC" in m1_r and 'name="Jane Doe"' in ca_r

    # 3. Unified restore_file() + audit_file() on disk for .pptx & Word DrawingML textbox
    with tempfile.TemporaryDirectory(prefix="sp_v017_disk_") as td:
        p_raw = Path(td) / "deck.pptx"
        p_cln = Path(td) / "deck_clean.pptx"
        p_map = Path(td) / "deck_map.json"
        p_res = Path(td) / "deck_restored.pptx"
        p_raw.write_bytes(raw_pptx)
        assert audit_file(p_raw, policy=pol)["clean"] is False
        p_cln.write_bytes(sc_p["scrubbed_bytes"])
        assert audit_file(p_cln, policy=pol)["clean"] is True
        p_map.write_text(json.dumps(sc_p["restore_map"]), encoding="utf-8")
        rf = restore_file(p_cln, p_map, p_res)
        assert rf["format"] == "pptx" and rf["tokens_restored"] >= 8 and p_res.is_file()

        # Word DrawingML text box (<a:t>) inside word/document.xml
        dx_buf = io.BytesIO()
        with zipfile.ZipFile(dx_buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "word/document.xml",
                '<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                '<w:body><w:p><w:r><w:drawing><a:txBody><a:p><a:r><a:t>Cover Box: Apex Civil Consultants LLC</a:t></a:r></a:p></a:txBody></w:drawing></w:r></w:p></w:body></w:document>',
            )
        sc_d = scrub_docx_bytes(dx_buf.getvalue(), policy=pol)
        assert sc_d["total_redactions"] >= 1 and audit_office_bytes(sc_d["scrubbed_bytes"], filename="t.docx", policy=pol) == []
        rs_d = restore_docx_bytes(sc_d["scrubbed_bytes"], sc_d["restore_map"])
        with zipfile.ZipFile(io.BytesIO(rs_d["restored_bytes"]), "r") as zd:
            assert "Apex Civil Consultants LLC" in zd.read("word/document.xml").decode("utf-8")


if __name__ == "__main__":
    tests = [
        test_rfc8032_ed25519_vectors,
        test_live_offline_license_issuance_and_tamper_guard,
        test_lossless_jpeg_exif_strip_and_binary_audits,
        test_aec_text_scrubber_and_custom_policy,
        test_eval_demo_and_mcp_stdio_subprocess,
        test_batch_compliance_sarif_and_certificate,
        test_ifc_bim_step_audit_and_scrub,
        test_dxf_cad_audit_and_scrub,
        test_landxml_survey_coordinate_shift_and_scrub,
        test_dwg_and_rvt_binary_forensic_metadata_audit,
        test_v39_real_world_hardening_regressions,
        test_gis_geojson_and_kml_scrubber_and_audit,
        test_kmz_native_and_reversible_restore_vault_all_formats,
        test_shapefile_binary_reversible_scrub_and_restore,
        test_bcf_bim_issues_reversible_scrub_and_restore,
        test_local_reversible_llm_proxy_json_and_sse_streaming,
        test_lidar_las_reversible_scrub_and_restore,
        test_geotiff_raster_reversible_scrub_and_restore,
        test_e57_terrestrial_lidar_reversible_scrub_and_restore,
        test_geopackage_gpkg_reversible_scrub_and_restore,
        test_opendrive_xodr_reversible_scrub_and_restore,
        test_citygml_3d_reversible_scrub_and_restore,
        test_v011_persistent_project_vault_cross_file_continuity,
        test_v011_swiss_pdf_compliance_certificate,
        test_v011_team_policy_inheritance_and_cad_template,
        test_v011_multilingual_de_jp_cjk_aec_redaction,
        test_v012_multilingual_pdf_certificates_zero_qmark,
        test_v012_subscription_renewal_refresh_and_cli,
        test_v012_yunet_bundled_model_present,
        test_v013_doctor_watch_folder_and_apac_phones,
        test_v014_zero_code_team_starter_kit_cli_and_zip,
        test_v015_llm_proxy_json_sse_streaming_torture,
        test_v015_watch_free_page1_and_ai_size_guard,
        test_v016_office_docx_xlsx_csv_reversible_and_live_formulas,
        test_v016_cover_sheet_multipage_cad_guard,
        test_v017_hybrid_vector_cad_and_corner_logo_guard,
        test_v017_pptx_and_excel_sheet_tabs_charts_pivotcache,
        test_package_zero_leak_18_rules,
    ]
    for fn in tests:
        fn()
        print(f"PASS: {fn.__name__}")
    print(f"\nALL {len(tests)} SITEPULSE-SCRUB TESTS PASSED.")
