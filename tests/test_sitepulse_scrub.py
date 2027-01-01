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

from sitepulse_scrub.batch_compliance import audit_path, batch_scrub_directory, to_sarif_210
from sitepulse_scrub.binary_audit import audit_file, inspect_jpeg_binary_markers, inspect_mp4_binary, inspect_pdf_binary
from sitepulse_scrub.dxf_scrubber import audit_dxf_text, scrub_dxf_file, scrub_dxf_text
from sitepulse_scrub.ed25519_verify import verify_ed25519
from sitepulse_scrub.eval_runner import run_demo_benchmark
from sitepulse_scrub.exif_stripper import strip_jpeg_bytes
from sitepulse_scrub.ifc_scrubber import audit_ifc_text, scrub_ifc_file, scrub_ifc_text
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
    assert resps[0]["result"]["serverInfo"]["name"] == "sitepulse-guard-eval-mcp"
    assert resps[0]["result"]["serverInfo"]["version"] == "0.3.0"
    assert len(resps[1]["result"]["tools"]) == 10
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
    assert "0.3.0" in ver_proc.stdout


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
        test_package_zero_leak_18_rules,
    ]
    for fn in tests:
        fn()
        print(f"PASS: {fn.__name__}")
    print(f"\nALL {len(tests)} SITEPULSE-SCRUB TESTS PASSED.")
