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
    # Covers US, EU & APAC landlines (including single-hyphen 02-27208889, full-width （02）2720-8889, and TEL:/FAX: labels)
    # while never matching bare engineering codes (e.g. PCC 0331012002) or TIN numeric triplets!
    (
        "phone_intl",
        r"(?<!\d)(?:\+\d{1,3}[\s\-]+(?:\(\d{1,4}\)|\d{1,4})[\s\-]?\d{3,4}[\s\-]?\d{3,4}|"
        r"[\(\uFF08]0?\d{1,4}[\)\uFF09][\s\-]?\d{3,4}[\s\-]?\d{3,4}|"
        r"0\d{1,3}\-\d{6,8}|"
        r"\d{2,4}\-\d{3,4}\-\d{3,4})(?!\d)"
        r"|(?:TEL|FAX|\u96fb\u8a71|\u50b3\u771f)\s*[:\uff1a]?\s*(?:\+?\d[\d\s\-()]{7,18}\d)",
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
    # Generic European (DE/FR/NL/IT) AEC Firm Suffixes
    (
        "org_suffix_eu",
        r"\b(?:Ingenieurb[\u00fc]ro|Architekturb[\u00fc]ro|Planungsb[\u00fc]ro|Baugesellschaft)\s+"
        r"[A-Z\u00c4\u00d6\u00dc][A-Za-z0-9\u00c4\u00d6\u00dc\u00e4\u00f6\u00fc\u00df&'\- ]{1,36}"
        r"(?:\s+(?:GmbH|mbH|AG|KG|OHG|B\.V\.|S\.A\.S\.|S\.r\.l\.))?\b"
        r"|\b[A-Z\u00c4\u00d6\u00dc][A-Za-z0-9\u00c4\u00d6\u00dc\u00e4\u00f6\u00fc\u00df&'\-]{1,24}"
        r"(?:\s+[A-Z\u00c4\u00d6\u00dc][A-Za-z0-9\u00c4\u00d6\u00dc\u00e4\u00f6\u00fc\u00df&'\-]{1,24}){0,2}\s+"
        r"(?:Bau|Ingenieur|Architektur|Technik)\s+(?:GmbH|AG|B\.V\.|S\.A\.S\.|S\.r\.l\.)\b",
        "[ORG_01]",
    ),
    # Generic CJK / JP AEC Firm & Licensed Practice Suffixes (Unicode-escaped, zero hardcoded entities)
    (
        "org_suffix_cjk",
        "[\u4e00-\u9fff]{2,10}(?:"
        "\u71df\u9020(?:\u80a1\u4efd)?\u6709\u9650\u516c\u53f8|"
        "\u5de5\u7a0b\u9867\u554f(?:\u80a1\u4efd)?\u6709\u9650\u516c\u53f8|"
        "\u5efa\u8a2d(?:\u80a1\u4efd)?\u6709\u9650\u516c\u53f8|"
        "\u5de5\u7a0b(?:\u80a1\u4efd)?\u6709\u9650\u516c\u53f8|"
        "\u571f\u6728\u6280\u5e2b\u4e8b\u52d9\u6240|\u7d50\u69cb\u6280\u5e2b\u4e8b\u52d9\u6240|"
        "\u96fb\u6a5f\u6280\u5e2b\u4e8b\u52d9\u6240|\u5efa\u7bc9\u5e2b\u4e8b\u52d9\u6240|"
        "\u6280\u5e2b\u4e8b\u52d9\u6240|\u8a2d\u8a08\u4e8b\u52d9\u6240|\u5efa\u8a2d\u682a\u5f0f\u4f1a\u793e)"
        "|\u682a\u5f0f\u4f1a\u793e[\u4e00-\u9fff\u30a0-\u30ff]{2,10}(?:\u5efa\u8a2d|\u5de5\u696d|\u8a2d\u8a08|\u30b3\u30f3\u30b5\u30eb\u30bf\u30f3\u30c8)",
        "[ORG_01]",
    ),
    # Generic ROC/CJK Tax Registration Label (Unicode-escaped)
    (
        "tax_id_cjk",
        "(?:\u7d71\u4e00\u7de8\u865f|\u7d71\u7de8)\\s*[:\uff1a#]?\\s*\\d{8}",
        "[TAX_ID]",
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
    # Multilingual DE / JP / ZH generic CAD title-block & org anchors
    "bauherr", "auftraggeber", "gezeichnet", "gepr\u00fcft", "freigegeben", "projekt-nr",
    "\u696d\u4e3b", "\u4e3b\u8fa6\u6a5f\u95dc", "\u627f\u652c\u5ee0\u5546", "\u76e3\u9020\u55ae\u4f4d",
    "\u8a2d\u8a08\u55ae\u4f4d", "\u6280\u5e2b\u7c3d\u8b49", "\u5de5\u7a0b\u540d\u7a31", "\u5951\u7d04\u7de8\u865f",
    "\u5de5\u7a0b\u9867\u554f", "\u80a1\u4efd\u6709\u9650\u516c\u53f8", "\u71df\u9020\u6709\u9650\u516c\u53f8",
    "\u6280\u5e2b\u4e8b\u52d9\u6240", "\u5efa\u7bc9\u5e2b\u4e8b\u52d9\u6240", "\u96fb\u8a71", "\u50b3\u771f",
    "\u767a\u6ce8\u8005", "\u65bd\u5de5\u8005", "\u8a2d\u8a08\u8005", "\u682a\u5f0f\u4f1a\u793e",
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
    cad_custom_zones: dict[str, list[list[float]]] = field(default_factory=dict)
    extends_chain: list[str] = field(default_factory=list)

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
            "org_suffix_eu": not self.scrub_orgs,
            "org_suffix_cjk": not self.scrub_orgs,
            "street_address_en": not self.scrub_addresses,
        }
        for name, raw_pat, repl in DEFAULT_SENSITIVE_TEXT_RULES:
            if skip_map.get(name, False):
                continue
            out_repl = self.org_token if repl == "[ORG_01]" else repl
            rules.append((name, re.compile(raw_pat), out_repl))
        return rules

    def cad_title_zones(self, is_landscape: bool) -> list[list[float]]:
        key = "landscape" if is_landscape else "portrait"
        if self.cad_custom_zones and isinstance(self.cad_custom_zones.get(key), list):
            return self.cad_custom_zones[key]
        preset_cfg = CAD_LAYOUT_PRESETS.get(self.preset, CAD_LAYOUT_PRESETS["iso-19650"])
        return preset_cfg[key]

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
            "cad_custom_zones": self.cad_custom_zones,
            "extends_chain": self.extends_chain,
        }


def load_cad_template(template_path: str | Path) -> dict[str, Any]:
    """Load a reusable company CAD title-block mask template (`.spg-template.json`)."""
    tp = Path(template_path)
    if not tp.is_file():
        raise FileNotFoundError(f"CAD template not found: {tp}")
    data = json.loads(tp.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("CAD template must be a JSON object.")
    norm_zones: dict[str, list[list[float]]] = {}
    for orient in ("landscape", "portrait"):
        raw = data.get(orient) or data.get(f"{orient}_zones") or data.get("boxes")
        if isinstance(raw, list):
            parsed: list[list[float]] = []
            for item in raw:
                if isinstance(item, dict) and all(k in item for k in ("x1", "y1", "x2", "y2")):
                    parsed.append([float(item["x1"]), float(item["y1"]), float(item["x2"]), float(item["y2"])])
                elif isinstance(item, (list, tuple)) and len(item) >= 4:
                    parsed.append([float(item[0]), float(item[1]), float(item[2]), float(item[3])])
            if parsed:
                norm_zones[orient] = parsed
    return {
        "schema": str(data.get("schema") or "sitepulse-cad-template/1.0"),
        "template_name": str(data.get("template_name") or tp.stem),
        "preset": str(data.get("preset") or "iso-19650"),
        "zones": norm_zones,
    }


def _read_policy_raw(p: Path) -> dict[str, Any]:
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
    return data


def _merge_policy_dicts(parent: dict[str, Any], child: dict[str, Any]) -> dict[str, Any]:
    """Deep-merge Team policy inheritance: lists union cleanly, scalars override."""
    merged = dict(parent)
    union_list_keys = {"custom_entities", "custom_sites", "custom_projects", "cad_keywords"}
    for k, v in child.items():
        if v is None or k == "extends":
            continue
        if k in union_list_keys and isinstance(v, list):
            prev = merged.get(k) if isinstance(merged.get(k), list) else []
            seen: list[str] = []
            for item in list(prev) + list(v):
                s = str(item)
                if s not in seen:
                    seen.append(s)
            merged[k] = seen
        elif k == "custom_regexes" and isinstance(v, list):
            prev_rx = merged.get(k) if isinstance(merged.get(k), list) else []
            merged[k] = list(prev_rx) + list(v)
        elif k == "cad_custom_zones" and isinstance(v, dict):
            prev_z = dict(merged.get(k) or {}) if isinstance(merged.get(k), dict) else {}
            prev_z.update(v)
            merged[k] = prev_z
        else:
            merged[k] = v
    return merged


def _resolve_policy_with_extends(p: Path, visited: set[Path], chain: list[str]) -> dict[str, Any]:
    rp = p.resolve()
    if rp in visited:
        raise ValueError(f"Circular policy inheritance detected in `extends`: {rp}")
    visited.add(rp)
    raw = _read_policy_raw(rp)
    ext = raw.get("extends")
    merged: dict[str, Any] = {}
    if ext:
        parents = [ext] if isinstance(ext, str) else list(ext)
        for rel in parents:
            parent_path = Path(rel)
            if not parent_path.is_absolute():
                parent_path = (rp.parent / parent_path).resolve()
            parent_data = _resolve_policy_with_extends(parent_path, visited, chain)
            merged = _merge_policy_dicts(merged, parent_data)
    chain.append(str(rp.name))
    return _merge_policy_dicts(merged, raw)


def load_policy(
    policy_path: str | Path | None = None,
    *,
    preset: str = "iso-19650",
    template_path: str | Path | None = None,
) -> ScrubPolicy:
    """Load ScrubPolicy with recursive Team `extends` policy inheritance & optional `.spg-template.json`."""
    if not policy_path:
        base = ScrubPolicy(preset=preset if preset in CAD_LAYOUT_PRESETS else "iso-19650")
    else:
        chain: list[str] = []
        data = _resolve_policy_with_extends(Path(policy_path), set(), chain)
        base = ScrubPolicy(preset=str(data.get("preset", preset)))
        for field_name in base.to_dict():
            if field_name in data and data[field_name] is not None:
                setattr(base, field_name, data[field_name])
        base.extends_chain = chain
        if data.get("cad_template_path") and not template_path:
            t_rel = Path(str(data["cad_template_path"]))
            template_path = t_rel if t_rel.is_absolute() else (Path(policy_path).resolve().parent / t_rel)

    if template_path:
        tpl = load_cad_template(template_path)
        if tpl.get("zones"):
            base.cad_custom_zones = tpl["zones"]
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
