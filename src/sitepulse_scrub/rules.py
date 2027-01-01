"""International AEC/Civil privacy policy & rule engine (zero hardcoded private entities).

Supports built-in presets (`global-aec`, `ansi-us`, `iso-19650-eu`, `apac-metric`) plus
user-supplied JSON/YAML project blocklists so engineering firms can redact client names,
project codes, site landmarks, and contractor titles without hardcoding secrets in code.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Built-in CAD title-block & stamp margin fractions [x1, y1, x2, y2] in normalized 0..1 coords.
# Calibrated to protect bottom-left / center engineering notes, sections & scale bars!
CAD_LAYOUT_PRESETS: dict[str, dict[str, list[list[float]]]] = {
    "iso-19650": {
        "landscape": [[0.76, 0.80, 0.995, 0.995]],
        "portrait": [[0.58, 0.83, 0.995, 0.995]],
    },
    "ansi-us": {
        "landscape": [[0.885, 0.01, 0.995, 0.99]],
        "portrait": [[0.62, 0.84, 0.995, 0.995]],
    },
    "dot-bottom-strip": {
        "landscape": [[0.01, 0.915, 0.995, 0.995]],
        "portrait": [[0.01, 0.915, 0.995, 0.995]],
    },
    "apac-metric": {
        "landscape": [[0.72, 0.81, 0.995, 0.995]],
        "portrait": [[0.58, 0.83, 0.995, 0.995]],
    },
    "none": {
        "landscape": [],
        "portrait": [],
    },
}

DEFAULT_SENSITIVE_TEXT_RULES: list[tuple[str, str, str]] = [
    # Contacts & identity
    ("email", r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", "[EMAIL]"),
    # Requires '+' country code, '(area)' parens, or '-' hyphens so bare numeric triplets (TIN faces / CAD dims) never false-positive
    (
        "phone_intl",
        r"(?<!\d)(?:\+\d{1,3}[\s\-]+(?:\(\d{2,4}\)|\d{1,4})[\s\-]\d{3,4}[\s\-]\d{3,4}|\(\d{2,4}\)[\s\-]?\d{3,4}[\s\-]\d{3,4}|\d{2,4}\-\d{3,4}\-\d{3,4})(?!\d)",
        "[PHONE]",
    ),
    ("phone_mobile_10", r"(?<!\d)09\d{2}[\-\s]?\d{3}[\-\s]?\d{3}(?!\d)", "[PHONE]"),
    ("ssn_like", r"\b\d{3}-\d{2}-\d{4}\b", "[GOV_ID]"),
    ("national_id_alpha", r"\b[A-Z][12]\d{8}\b", "[GOV_ID]"),
    # Geolocation & Survey Coordinates (WGS84, DMS, UTM/Grid Easting-Northing)
    (
        "gps_wgs84",
        r"(?:(?:lat(?:itude)?|lon(?:gitude)?|gps|coord(?:inates)?)\s*[:=]?\s*)?"
        r"[-+]?(?:[1-8]?\d\.\d{4,8})\s*[,;/]\s*[-+]?(?:1[0-7]\d|\d{1,2})\.\d{4,8}\b",
        "[GPS_COORD]",
    ),
    (
        "survey_grid_coord",
        r"\b(?:[NE]|Northing|Easting|X|Y)\s*[:=]\s*(?:[1-9]\d{5,6}(?:\.\d+)?)\b",
        "[SURVEY_COORD]",
    ),
    # AEC Contract, RFI, Permit, Invoice & Tax Identifiers
    (
        "contract_or_permit_id",
        r"\b(?:CONTRACT|CONT|PROJ|PERMIT|PO|WO|RFI|SUB)[-#_ ]?(?:20\d{2}|1[01]\d)[-_]?[A-Z0-9]{2,8}\b",
        "[CONTRACT_ID]",
    ),
    (
        "tax_vat_id",
        r"\b(?:VAT|EIN|TIN|ABN|GST)\s*[:#]?\s*[A-Z]{0,2}\d{2}[\-]?\d{6,9}\b",
        "[TAX_ID]",
    ),
    # Generic Western Company / Firm Suffixes (never hardcodes any specific real company)
    (
        "org_suffix_en",
        r"\b[A-Z][A-Za-z0-9&'\-]{1,24}(?:\s+[A-Z][A-Za-z0-9&'\-]{1,24}){0,3}\s+"
        r"(?:Construction|Contracting|Engineering|Consultants?|Architects?|Builders?)\s+"
        r"(?:Inc\.?|LLC|LLP|Ltd\.?|Corp\.?|PLC|GmbH|Co\.?)\b",
        "[ORG_01]",
    ),
    # Street addresses (EN generic)
    (
        "street_address_en",
        r"\b\d{1,5}\s+[A-Z][A-Za-z0-9.\-]{1,20}(?:\s+[A-Z][A-Za-z0-9.\-]{1,20}){0,2}\s+"
        r"(?:Street|St\.|Avenue|Ave\.|Boulevard|Blvd\.|Road|Rd\.|Drive|Dr\.|Lane|Ln\.|Parkway|Pkwy\.)\b",
        "[SITE_ADDRESS]",
    ),
    # Author / plot-stamp attribution (explicit label + colon/hyphen)
    (
        "author_role_stamp",
        r"\b(?:DRAWN|CHECKED|DESIGNED|APPROVED|PREPARED|REVIEWED|SEALED|SIGNED|SUBMITTED|PLOTTED)\s+BY\s*[:\-]\s*[A-Z][A-Za-z0-9.,'\- ]{2,40}",
        "[REDACTED_AUTHOR]",
    ),
    # Exact calendar dates (ISO / US / EU / ROC-style numeric dates)
    ("iso_date", r"\b20[12]\d[-/.](?:0[1-9]|1[0-2])[-/.](?:0[1-9]|[12]\d|3[01])\b", "[DATE]"),
    ("us_slash_date", r"\b(?:0[1-9]|1[0-2])/(?:0[1-9]|[12]\d|3[01])/20[12]\d\b", "[DATE]"),
]

DEFAULT_CAD_KEYWORDS: list[str] = [
    "owner", "client", "contractor", "architect", "engineer of record", "prepared by",
    "approved by", "checked by", "drawn by", "project no", "contract no", "permit no",
    "sheet title", "tel:", "fax:", "e-mail", "email", "confidential", "proprietary",
    "pe seal", "license no", "stamp", "signature", "date issued",
    "plot date", "plot time", "file name", "drawing file", "plotted by",
]


@dataclass
class ScrubPolicy:
    name: str = "global-aec-default"
    preset: str = "iso-19650"
    site_token: str = "[SITE_01]"
    org_token: str = "[ORG_01]"
    project_token: str = "[PROJECT_01]"
    scrub_dates: bool = True
    scrub_coordinates: bool = True
    scrub_contacts: bool = True
    scrub_orgs: bool = True
    scrub_addresses: bool = True
    custom_entities: list[str] = field(default_factory=list)
    custom_sites: list[str] = field(default_factory=list)
    custom_projects: list[str] = field(default_factory=list)
    custom_regexes: list[dict[str, str]] = field(default_factory=list)
    cad_keywords: list[str] = field(default_factory=lambda: list(DEFAULT_CAD_KEYWORDS))
    cad_redact_seals: bool = True
    cad_redact_plot_stamps: bool = True
    cad_target_width: int = 3600
    cad_banner_text: str = "[TITLE BLOCK / OWNER / PE SEAL REDACTED - SITEPULSE GUARD]"

    def compile_text_rules(self) -> list[tuple[str, re.Pattern[str], str]]:
        rules: list[tuple[str, re.Pattern[str], str]] = []
        # 1. User custom exact literals first (longest first to prevent partial overlap)
        for label, items, tok in [
            ("custom_project", self.custom_projects, self.project_token),
            ("custom_entity", self.custom_entities, self.org_token),
            ("custom_site", self.custom_sites, self.site_token),
        ]:
            cleaned = sorted({s.strip() for s in items if s and s.strip()}, key=len, reverse=True)
            if cleaned:
                pat = "|".join(re.escape(x) for x in cleaned)
                rules.append((label, re.compile(pat, re.IGNORECASE), tok))

        # 2. User custom regexes
        for idx, item in enumerate(self.custom_regexes):
            pattern = str(item.get("pattern") or "").strip()
            if not pattern:
                continue
            rname = str(item.get("name") or f"custom_regex_{idx + 1}")
            repl = str(item.get("replacement") or "[REDACTED]")
            flags = re.IGNORECASE if item.get("ignore_case", True) else 0
            rules.append((rname, re.compile(pattern, flags), repl))

        # 3. Standard built-in international AEC rules
        skip_map = {
            "iso_date": not self.scrub_dates,
            "us_slash_date": not self.scrub_dates,
            "gps_wgs84": not self.scrub_coordinates,
            "survey_grid_coord": not self.scrub_coordinates,
            "email": not self.scrub_contacts,
            "phone_intl": not self.scrub_contacts,
            "phone_mobile_10": not self.scrub_contacts,
            "ssn_like": not self.scrub_contacts,
            "national_id_alpha": not self.scrub_contacts,
            "org_suffix_en": not self.scrub_orgs,
            "street_address_en": not self.scrub_addresses,
        }
        for name, raw_pat, repl in DEFAULT_SENSITIVE_TEXT_RULES:
            if skip_map.get(name, False):
                continue
            out_repl = self.org_token if repl == "[ORG_01]" else repl
            rules.append((name, re.compile(raw_pat), out_repl))
        return rules

    def cad_title_zones(self, is_landscape: bool) -> list[list[float]]:
        preset_cfg = CAD_LAYOUT_PRESETS.get(self.preset, CAD_LAYOUT_PRESETS["iso-19650"])
        return preset_cfg["landscape" if is_landscape else "portrait"]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "preset": self.preset,
            "site_token": self.site_token,
            "org_token": self.org_token,
            "project_token": self.project_token,
            "scrub_dates": self.scrub_dates,
            "scrub_coordinates": self.scrub_coordinates,
            "scrub_contacts": self.scrub_contacts,
            "scrub_orgs": self.scrub_orgs,
            "scrub_addresses": self.scrub_addresses,
            "custom_entities": self.custom_entities,
            "custom_sites": self.custom_sites,
            "custom_projects": self.custom_projects,
            "custom_regexes": self.custom_regexes,
            "cad_keywords": self.cad_keywords,
            "cad_redact_seals": self.cad_redact_seals,
            "cad_redact_plot_stamps": self.cad_redact_plot_stamps,
            "cad_target_width": self.cad_target_width,
            "cad_banner_text": self.cad_banner_text,
        }


def load_policy(policy_path: str | Path | None = None, *, preset: str = "iso-19650") -> ScrubPolicy:
    """Load ScrubPolicy from a JSON or YAML file, or return a calibrated default preset."""
    if not policy_path:
        return ScrubPolicy(preset=preset if preset in CAD_LAYOUT_PRESETS else "iso-19650")

    p = Path(policy_path)
    raw_text = p.read_text(encoding="utf-8")
    if p.suffix.lower() in {".yaml", ".yml"}:
        try:
            import yaml  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "YAML policy files require optional dependency PyYAML (`pip install sitepulse-scrub[yaml]`) or use .json format."
            ) from exc
        data = yaml.safe_load(raw_text) or {}
    else:
        data = json.loads(raw_text)

    if not isinstance(data, dict):
        raise ValueError("Policy file must contain a JSON/YAML object at top level.")

    base = ScrubPolicy(preset=str(data.get("preset", preset)))
    for field_name in base.to_dict():
        if field_name in data and data[field_name] is not None:
            setattr(base, field_name, data[field_name])
    return base


def sample_policy_template(preset: str = "iso-19650") -> dict[str, Any]:
    """Generate a ready-to-customize starter policy JSON for enterprise AEC teams."""
    p = ScrubPolicy(
        name=f"aec-project-policy-{preset}",
        preset=preset if preset in CAD_LAYOUT_PRESETS else "iso-19650",
        custom_entities=["Acme Heavy Civil LLC", "Metro Transit Authority"],
        custom_sites=["North River Bridge Pier 4", "Station B2"],
        custom_projects=["PROJ-2027-042"],
        custom_regexes=[
            {"name": "internal_drawing_code", "pattern": r"\bDWG-[A-Z]{2}-\d{4}\b", "replacement": "[DWG_REF]"}
        ],
    )
    return p.to_dict()
