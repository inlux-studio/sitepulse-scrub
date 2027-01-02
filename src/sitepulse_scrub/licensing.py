"""Dual-track license verification for SitePulse Guard (Ed25519 Offline + Polar.sh Native).

Supports:
  1. Air-gapped offline Ed25519 signed keys (`SPG-(PRO|TEAM)-YYYYMMDD-KEYID8-B32SIG103`)
     verified locally with zero network access using the embedded 32-byte public key.
  2. Polar.sh Native License Keys (`ILX-...` / Polar org `INLUX`) validated via Polar's
     public customer-portal endpoint with a 24-hour local cache so CI pipelines stay resilient.
"""
from __future__ import annotations

import base64
import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from .ed25519_verify import verify_ed25519

# Production Ed25519 public key (SPG-ED25519-V1). Private key never leaves the issuer vault.
DEFAULT_PUBLIC_KEY_HEX = "f14762a932b1b77429dfd08999f7df1e56583060d6508708b97d94c7933eb650"

# Polar.sh Merchant of Record Organization ID for INLUX
POLAR_ORG_ID = "4bf851d9-7533-4fc5-966e-4d918b9160e2"
POLAR_VALIDATE_URL = "https://api.polar.sh/v1/customer-portal/license-keys/validate"
EDGE_VERIFY_URL = "https://starter.sitepulsefoundry.com/api/v1/license/verify"
UPGRADE_URL = "https://starter.sitepulsefoundry.com/#licensing"

SPG_KEY_RE = re.compile(r"^SPG-(PRO|TEAM)-(\d{8})-([0-9A-F]{8})-([A-Z2-7]{103})$")
POLAR_KEY_RE = re.compile(r"^[A-Z0-9][A-Z0-9\-]{14,90}$")

TIER_RANK = {"free": 0, "pro": 1, "team": 2}
FREE_AUDIT_FILE_LIMIT = 100

PRO_FEATURES = {
    "redact_cad",
    "redact_photo",
    "batch_scrub",
    "sarif_report",
    "compliance_certificate",
}
TEAM_FEATURES = {
    "unlimited_ci_seats",
    "policy_inheritance",
}


@dataclass
class LicenseStatus:
    valid: bool
    tier: str
    mode: str
    key_id: str = ""
    expires_at: str = ""
    days_remaining: int = 0
    reason: str = "FREE_TIER"
    message: str = "Running SitePulse Guard OSS Free Core."
    upgrade_url: str = UPGRADE_URL
    auto_refreshed: bool = False
    refreshed_key: str = ""

    def allows(self, feature: str) -> bool:
        if feature in TEAM_FEATURES:
            return self.valid and TIER_RANK.get(self.tier, 0) >= TIER_RANK["team"]
        if feature in PRO_FEATURES:
            return self.valid and TIER_RANK.get(self.tier, 0) >= TIER_RANK["pro"]
        return True

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["entitlements"] = {
            "single_file_audit": True,
            "single_file_strip_exif": True,
            "single_file_scrub_text": True,
            "open_eval_harness": True,
            "mcp_stdio_free_tools": True,
            "cad_pdf_deep_redaction": self.allows("redact_cad"),
            "photo_visual_redaction": self.allows("redact_photo"),
            "batch_directory_scrub": self.allows("batch_scrub"),
            "sarif_and_compliance_cert": self.allows("compliance_certificate"),
            "team_ci_seats": self.allows("unlimited_ci_seats"),
        }
        return d


def _cache_path() -> Path:
    base = Path(os.environ.get("SITEPULSE_HOME", Path.home() / ".sitepulse"))
    return base / "license_cache.json"


def _read_cache() -> dict[str, Any]:
    cp = _cache_path()
    if not cp.is_file():
        return {}
    try:
        return json.loads(cp.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _write_cache(data: dict[str, Any]) -> None:
    try:
        cp = _cache_path()
        cp.parent.mkdir(parents=True, exist_ok=True)
        cp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except Exception:
        pass


def _license_key_file() -> Path:
    return Path(os.environ.get("SITEPULSE_HOME", Path.home() / ".sitepulse")) / "license.key"


def save_license_key(key: str) -> Path:
    """Persist a verified license key to ~/.sitepulse/license.key (or $SITEPULSE_HOME/license.key)."""
    kf = _license_key_file()
    kf.parent.mkdir(parents=True, exist_ok=True)
    kf.write_text(key.strip() + "\n", encoding="utf-8")
    return kf


def _resolve_license_key_with_source(explicit_key: str | None = None) -> tuple[str, str]:
    if explicit_key and explicit_key.strip():
        return explicit_key.strip(), "arg"
    env_key = os.environ.get("SITEPULSE_LICENSE_KEY", "").strip()
    if env_key:
        return env_key, "env"
    key_file = _license_key_file()
    if key_file.is_file():
        try:
            txt = key_file.read_text(encoding="utf-8").strip()
            if txt:
                return txt, "file"
        except Exception:
            return "", "none"
    return "", "none"


def resolve_license_key(explicit_key: str | None = None) -> str:
    """Resolve license key from CLI arg, env var, or ~/.sitepulse/license.key."""
    return _resolve_license_key_with_source(explicit_key)[0]


def _verify_offline_ed25519(
    raw_key: str,
    *,
    public_key_hex: str = DEFAULT_PUBLIC_KEY_HEX,
    today: date | None = None,
) -> LicenseStatus:
    m = SPG_KEY_RE.match(raw_key)
    if not m:
        return LicenseStatus(
            valid=False,
            tier="free",
            mode="invalid",
            reason="INVALID_FORMAT",
            message="License key format not recognized.",
        )
    tier_code, exp_ymd, key_id, sig_b32 = m.groups()
    payload = f"SPG-{tier_code}-{exp_ymd}-{key_id}".encode("utf-8")
    padded = sig_b32 + "=" * ((8 - len(sig_b32) % 8) % 8)
    try:
        sig_bytes = base64.b32decode(padded, casefold=False)
        pub_bytes = bytes.fromhex(public_key_hex)
    except Exception:
        return LicenseStatus(
            valid=False,
            tier="free",
            mode="offline_ed25519",
            key_id=key_id,
            reason="MALFORMED_SIGNATURE",
            message="Malformed Ed25519 license signature.",
        )

    if not verify_ed25519(pub_bytes, payload, sig_bytes):
        return LicenseStatus(
            valid=False,
            tier="free",
            mode="offline_ed25519",
            key_id=key_id,
            reason="INVALID_SIGNATURE",
            message="Ed25519 cryptographic signature verification failed.",
        )

    try:
        exp_date = datetime.strptime(exp_ymd, "%Y%m%d").date()
    except ValueError:
        return LicenseStatus(
            valid=False,
            tier="free",
            mode="offline_ed25519",
            key_id=key_id,
            reason="INVALID_EXPIRY",
            message="License expiry date is invalid.",
        )

    ref_today = today or datetime.now(timezone.utc).date()
    if exp_date < ref_today:
        return LicenseStatus(
            valid=False,
            tier="free",
            mode="offline_ed25519",
            key_id=key_id,
            expires_at=exp_date.isoformat(),
            days_remaining=0,
            reason="EXPIRED",
            message=f"License expired on {exp_date.isoformat()}. Renew at {UPGRADE_URL}",
        )

    days_left = (exp_date - ref_today).days
    tier = "team" if tier_code == "TEAM" else "pro"
    return LicenseStatus(
        valid=True,
        tier=tier,
        mode="offline_ed25519",
        key_id=key_id,
        expires_at=exp_date.isoformat(),
        days_remaining=days_left,
        reason="OK",
        message=f"SitePulse Guard {tier.upper()} active offline through {exp_date.isoformat()} ({days_left}d remaining).",
    )


def _verify_polar_native(raw_key: str, *, allow_network: bool = True) -> LicenseStatus:
    cache = _read_cache()
    now = time.time()
    cached = cache.get(raw_key)
    if isinstance(cached, dict) and now < float(cached.get("cache_until", 0)):
        return LicenseStatus(
            valid=True,
            tier=str(cached.get("tier", "pro")),
            mode="polar_cached",
            key_id=str(cached.get("key_id", "")),
            expires_at=str(cached.get("expires_at", "")),
            days_remaining=int(cached.get("days_remaining", 30)),
            reason="OK_CACHED",
            message=f"SitePulse Guard {str(cached.get('tier', 'pro')).upper()} active (Polar cached).",
        )

    if not allow_network:
        return LicenseStatus(
            valid=False,
            tier="free",
            mode="polar_offline_unavailable",
            reason="NETWORK_DISABLED",
            message="Polar native key requires network validation or an offline SPG- Ed25519 key.",
        )

    body = json.dumps({"key": raw_key, "organization_id": POLAR_ORG_ID}).encode("utf-8")
    req = urllib.request.Request(
        POLAR_VALIDATE_URL,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "sitepulse-scrub/0.1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=6.0) as resp:
            if resp.status != 200:
                raise RuntimeError(f"HTTP {resp.status}")
            d = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as he:
        if he.code in (400, 404, 422):
            return LicenseStatus(
                valid=False,
                tier="free",
                mode="polar_online",
                reason="POLAR_KEY_INVALID",
                message="Polar license key is invalid, expired, or revoked.",
            )
        return LicenseStatus(
            valid=False,
            tier="free",
            mode="polar_online",
            reason="POLAR_HTTP_ERROR",
            message=f"Polar license check returned HTTP {he.code}.",
        )
    except Exception as exc:
        return LicenseStatus(
            valid=False,
            tier="free",
            mode="polar_online",
            reason="POLAR_UNREACHABLE",
            message=f"Could not reach Polar validation endpoint ({type(exc).__name__}). Use an offline SPG- key for air-gapped CI.",
        )

    status = str(d.get("status") or "").lower()
    if status != "granted":
        return LicenseStatus(
            valid=False,
            tier="free",
            mode="polar_online",
            reason="POLAR_REVOKED",
            message=f"Polar license key status is {status or 'disabled'}.",
        )

    exp_raw = str(d.get("expires_at") or "")
    exp_iso = exp_raw[:10] if len(exp_raw) >= 10 else "subscription_active"
    days_left = 30
    if len(exp_raw) >= 10:
        try:
            exp_dt = datetime.strptime(exp_raw[:10], "%Y-%m-%d").date()
            today_utc = datetime.now(timezone.utc).date()
            if exp_dt < today_utc:
                return LicenseStatus(
                    valid=False,
                    tier="free",
                    mode="polar_online",
                    expires_at=exp_dt.isoformat(),
                    reason="EXPIRED",
                    message=f"Polar license expired on {exp_dt.isoformat()}.",
                )
            days_left = (exp_dt - today_utc).days
        except ValueError:
            pass

    meta_str = json.dumps(d).lower()
    tier = "team" if ("team" in meta_str or "99" in meta_str) else "pro"
    kid = str(d.get("id") or "")[:8].upper()
    cache[raw_key] = {
        "tier": tier,
        "key_id": kid,
        "expires_at": exp_iso,
        "days_remaining": days_left,
        "cache_until": now + 86400.0,
    }
    _write_cache(cache)
    return LicenseStatus(
        valid=True,
        tier=tier,
        mode="polar_online",
        key_id=kid,
        expires_at=exp_iso,
        days_remaining=days_left,
        reason="OK",
        message=f"SitePulse Guard {tier.upper()} verified via Polar.sh (expires: {exp_iso}).",
    )


def _fetch_edge_refresh(raw_key: str, *, verify_url: str = EDGE_VERIFY_URL, timeout: float = 6.0) -> dict[str, Any]:
    body = json.dumps({"license_key": raw_key}).encode("utf-8")
    req = urllib.request.Request(
        verify_url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "sitepulse-scrub/0.12.0",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status}")
        return json.loads(resp.read().decode("utf-8"))


def refresh_license_key(
    license_key: str | None = None,
    *,
    verify_url: str = EDGE_VERIFY_URL,
    save_to_disk: bool = True,
    public_key_hex: str = DEFAULT_PUBLIC_KEY_HEX,
    today: date | None = None,
) -> dict[str, Any]:
    """Query SitePulse Edge to rotate an expiring or renewed monthly subscription Ed25519 key.

    Cryptographically verifies any returned `refreshed_ed25519_key` locally against the embedded
    Ed25519 public key before trusting or persisting it to `~/.sitepulse/license.key`.
    """
    raw_in, source = _resolve_license_key_with_source(license_key)
    raw = raw_in.upper()
    if not raw:
        return {
            "ok": False,
            "refreshed": False,
            "reason": "NO_LICENSE_KEY",
            "message": f"No license key found in --key, SITEPULSE_LICENSE_KEY, or {_license_key_file()}.",
        }
    local_before = verify_license(raw, allow_network=False, public_key_hex=public_key_hex, today=today)
    try:
        edge_resp = _fetch_edge_refresh(raw, verify_url=verify_url)
    except Exception as exc:
        return {
            "ok": local_before.valid,
            "refreshed": False,
            "source": source,
            "tier": local_before.tier,
            "key_id": local_before.key_id,
            "expires_at": local_before.expires_at,
            "days_remaining": local_before.days_remaining,
            "reason": "EDGE_UNREACHABLE",
            "message": f"Could not reach license refresh endpoint ({type(exc).__name__}); local status={local_before.reason}.",
        }

    new_key = str(edge_resp.get("refreshed_ed25519_key") or "").strip().upper()
    if new_key and new_key.startswith("SPG-"):
        verified_new = _verify_offline_ed25519(new_key, public_key_hex=public_key_hex, today=today)
        if not verified_new.valid:
            return {
                "ok": False,
                "refreshed": False,
                "reason": "REFRESHED_KEY_SIGNATURE_INVALID",
                "message": "Refreshed key returned by server failed local Ed25519 signature verification.",
            }
        saved_path = str(save_license_key(new_key)) if save_to_disk else ""
        return {
            "ok": True,
            "refreshed": True,
            "source": source,
            "old_key_id": local_before.key_id,
            "new_key_id": verified_new.key_id,
            "tier": verified_new.tier,
            "expires_at": verified_new.expires_at,
            "days_remaining": verified_new.days_remaining,
            "license_key": new_key,
            "saved_path": saved_path,
            "reason": "OK_AUTO_REFRESHED",
            "message": (
                f"Renewed SitePulse Guard {verified_new.tier.upper()} key ({verified_new.key_id}) "
                f"valid through {verified_new.expires_at} ({verified_new.days_remaining}d remaining)."
            ),
        }

    if edge_resp.get("reason") == "REVOKED":
        return {
            "ok": False,
            "refreshed": False,
            "source": source,
            "tier": "free",
            "key_id": local_before.key_id,
            "reason": "REVOKED",
            "message": "Subscription or order has been revoked/refunded.",
        }

    return {
        "ok": bool(edge_resp.get("valid", local_before.valid)),
        "refreshed": False,
        "source": source,
        "tier": str(edge_resp.get("tier") or local_before.tier),
        "key_id": str(edge_resp.get("key_id") or local_before.key_id),
        "expires_at": str(edge_resp.get("expires_at") or local_before.expires_at),
        "days_remaining": int(edge_resp.get("days_remaining", local_before.days_remaining)),
        "reason": str(edge_resp.get("reason") or local_before.reason),
        "message": (
            f"Current key ({local_before.key_id or 'ACTIVE'}) is already up to date through "
            f"{edge_resp.get('expires_at') or local_before.expires_at}."
            if edge_resp.get("valid")
            else f"No active renewal found ({edge_resp.get('reason') or local_before.reason}). Manage subscription at {UPGRADE_URL}"
        ),
    }


def verify_license(
    license_key: str | None = None,
    *,
    allow_network: bool = True,
    public_key_hex: str = DEFAULT_PUBLIC_KEY_HEX,
    today: date | None = None,
    verify_url: str = EDGE_VERIFY_URL,
) -> LicenseStatus:
    """Verify a SitePulse Guard license key (offline Ed25519 first, auto-refresh on renewal if online, then Polar native)."""
    raw_in, source = _resolve_license_key_with_source(license_key)
    raw = raw_in.upper()
    if not raw:
        return LicenseStatus(
            valid=False,
            tier="free",
            mode="free",
            reason="NO_LICENSE_KEY",
            message=f"SitePulse Guard OSS Free Core active. Upgrade to Pro ($29/mo) or Team ($99/mo) at {UPGRADE_URL}",
        )

    if raw.startswith("SPG-"):
        st = _verify_offline_ed25519(raw, public_key_hex=public_key_hex, today=today)
        # If expired or within 7 days of expiry and online, transparently fetch renewed monthly subscription key!
        if allow_network and (st.reason == "EXPIRED" or (st.valid and st.days_remaining < 7)):
            try:
                edge_resp = _fetch_edge_refresh(raw, verify_url=verify_url)
                new_key = str(edge_resp.get("refreshed_ed25519_key") or "").strip().upper()
                if new_key and new_key.startswith("SPG-"):
                    ref_st = _verify_offline_ed25519(new_key, public_key_hex=public_key_hex, today=today)
                    if ref_st.valid:
                        if source == "file":
                            save_license_key(new_key)
                        ref_st.auto_refreshed = True
                        ref_st.refreshed_key = new_key
                        ref_st.reason = "OK_AUTO_REFRESHED"
                        ref_st.message = (
                            f"SitePulse Guard {ref_st.tier.upper()} auto-renewed through "
                            f"{ref_st.expires_at} ({ref_st.days_remaining}d remaining)."
                        )
                        return ref_st
            except Exception:
                pass
        return st

    if POLAR_KEY_RE.match(raw):
        return _verify_polar_native(raw, allow_network=allow_network)

    return LicenseStatus(
        valid=False,
        tier="free",
        mode="invalid",
        reason="INVALID_FORMAT",
        message="Unrecognized license key format. Expected SPG-PRO-... / SPG-TEAM-... or Polar ILX-... key.",
    )


def require_entitlement(feature: str, license_key: str | None = None, *, allow_network: bool = True) -> LicenseStatus:
    """Check feature entitlement; raises PermissionError with clear upgrade info if locked."""
    st = verify_license(license_key, allow_network=allow_network)
    if not st.allows(feature):
        needed = "Team ($99/mo)" if feature in TEAM_FEATURES else "Pro ($29/mo)"
        raise PermissionError(
            f"Feature '{feature}' requires SitePulse Guard {needed}. "
            f"Current status: {st.reason}. Set SITEPULSE_LICENSE_KEY or pass --license-key. "
            f"Get an instant Polar.sh / offline Ed25519 key at {UPGRADE_URL}"
        )
    return st
