"""
VulnSense AI - Data Loader

Loads the vulnerability dataset (CSV) and organisation profiles (JSON)
without assuming exact column names. Column names found in the wild are
mapped to a small set of canonical internal fields.

Parsing is split into two layers:
  - parse_vulnerabilities_csv_text() / parse_profiles_json_text() work on
    raw string content, and are used both by the startup file loader AND
    by the /api/upload/* endpoints, so uploaded files get exactly the same
    flexible-column handling as the bundled sample dataset.
  - load_vulnerabilities() / load_profiles() are thin wrappers that read a
    file from disk and hand its content to the parsers above. The original
    file on disk is never modified.
"""
from __future__ import annotations

import io
import json
import re
from pathlib import Path
from typing import Any

import pandas as pd

# Canonical internal field -> list of possible source column names (lowercased,
# punctuation-insensitive). Extend this list if a new dataset uses a different
# header; do NOT change canonical names elsewhere in the codebase.
COLUMN_ALIAS_MAP: dict[str, list[str]] = {
    "cve": ["cve", "cve_id", "cveid", "id"],
    "vendor": ["vendor", "supplier", "publisher"],
    "product": ["product", "productname", "software", "component"],
    "affected_versions": [
        "affectedversions", "affected_versions", "affected", "versionrange",
        "affected_version_range",
    ],
    "cvss": ["cvss", "cvssscore", "cvss_score", "basescore"],
    "kev": ["kev", "iskev", "cisakev", "kevlisted", "exploited"],
    "epss": ["epss", "epssscore", "epss_score"],
    "description": ["description", "summary", "desc"],
    "references": ["references", "reference", "referenceurl", "referenceurls", "url", "urls"],
    "published_date": ["publicationdate", "published_date", "publisheddate", "published"],
    "updated_date": ["updatedate", "updated_date", "lastmodified", "modifieddate", "updated"],
}

# Same idea for the gold set (profile_id, cve, expected_match_status, notes).
GOLD_SET_COLUMN_ALIAS_MAP: dict[str, list[str]] = {
    "profile_id": ["profileid", "profile_id", "profile", "org", "organisation", "organisationid"],
    "cve": ["cve", "cve_id", "cveid", "id"],
    "expected_match_status": [
        "expectedmatchstatus", "expected_match_status", "expected", "expectedstatus", "status",
    ],
    "notes": ["notes", "note", "comment", "comments"],
}

REQUIRED_VULN_FIELDS = {"cve", "vendor", "product"}
REQUIRED_PROFILE_FIELDS = {"name", "exposure", "technologies", "services"}
REQUIRED_GOLD_SET_FIELDS = {"profile_id", "cve", "expected_match_status"}

VALID_EXPOSURE = {"internet-facing", "internal", "mixed"}
VALID_IMPORTANCE = {"critical", "high", "medium", "low", "normal"}
VALID_MATCH_STATUSES = {"AFFECTED", "NOT_AFFECTED", "NEEDS_VERIFICATION", "UNKNOWN"}


class DataValidationError(ValueError):
    """Raised when uploaded data fails validation. Message is user-facing."""


def _normalise_header(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.strip().lower())


def _build_reverse_map(alias_map: dict[str, list[str]]) -> dict[str, str]:
    reverse: dict[str, str] = {}
    for canonical, variants in alias_map.items():
        for v in variants:
            reverse[_normalise_header(v)] = canonical
    return reverse


REVERSE_COLUMN_MAP = _build_reverse_map(COLUMN_ALIAS_MAP)
REVERSE_GOLD_SET_COLUMN_MAP = _build_reverse_map(GOLD_SET_COLUMN_ALIAS_MAP)


def _parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if pd.isna(value):
        return False
    text = str(value).strip().lower()
    return text in {"true", "yes", "1", "y", "known"}


def _parse_float(value: Any) -> float | None:
    try:
        if value is None or (isinstance(value, float) and pd.isna(value)):
            return None
        return float(value)
    except (ValueError, TypeError):
        return None


def _rename_with_alias_map(df: pd.DataFrame, reverse_map: dict[str, str]) -> pd.DataFrame:
    rename_map = {}
    for col in df.columns:
        canonical = reverse_map.get(_normalise_header(col))
        if canonical:
            rename_map[col] = canonical
    return df.rename(columns=rename_map)


def parse_vulnerabilities_csv_text(csv_text: str, source_name: str = "uploaded file") -> list[dict[str, Any]]:
    """Parse vulnerability CSV content (already decoded to text) into
    canonical records. Raises DataValidationError with a user-facing
    message if the content can't be reasonably interpreted as a
    vulnerability dataset."""
    try:
        df = pd.read_csv(io.StringIO(csv_text), dtype=str, keep_default_na=True)
    except Exception as exc:
        raise DataValidationError(f"Could not parse '{source_name}' as CSV: {exc}") from exc

    if df.empty:
        raise DataValidationError(f"'{source_name}' contains no data rows.")

    df = _rename_with_alias_map(df, REVERSE_COLUMN_MAP)

    missing = REQUIRED_VULN_FIELDS - set(df.columns)
    if missing:
        raise DataValidationError(
            f"'{source_name}' is missing required column(s) after header mapping: "
            f"{', '.join(sorted(missing))}. Expected at least a CVE identifier, vendor, and "
            f"product column (any common naming variant is accepted)."
        )

    records: list[dict[str, Any]] = []
    for _, row in df.iterrows():
        cve = row.get("cve")
        if not isinstance(cve, str) or not cve.strip():
            continue
        record = {
            "cve": cve.strip(),
            "vendor": (row.get("vendor") or "Unknown").strip() if isinstance(row.get("vendor"), str) else "Unknown",
            "product": (row.get("product") or "Unknown").strip() if isinstance(row.get("product"), str) else "Unknown",
            "affected_versions": row.get("affected_versions") if isinstance(row.get("affected_versions"), str) else None,
            "cvss": _parse_float(row.get("cvss")),
            "kev": _parse_bool(row.get("kev")),
            "epss": _parse_float(row.get("epss")),
            "description": row.get("description") if isinstance(row.get("description"), str) else None,
            "references": row.get("references") if isinstance(row.get("references"), str) else None,
            "published_date": row.get("published_date") if isinstance(row.get("published_date"), str) else None,
            "updated_date": row.get("updated_date") if isinstance(row.get("updated_date"), str) else None,
        }
        records.append(record)

    if not records:
        raise DataValidationError(f"'{source_name}' had no rows with a usable CVE identifier.")

    return records


def parse_profiles_json_text(json_text: str, source_name: str = "uploaded file") -> list[dict[str, Any]]:
    """Parse an organisation-profiles JSON file (a list of profile objects,
    or a single profile object) into a validated list of profile dicts."""
    try:
        data = json.loads(json_text)
    except Exception as exc:
        raise DataValidationError(f"Could not parse '{source_name}' as JSON: {exc}") from exc

    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise DataValidationError(f"'{source_name}' must contain a JSON list of profile objects (or a single object).")
    if not data:
        raise DataValidationError(f"'{source_name}' contains no profiles.")

    validated: list[dict[str, Any]] = []
    for i, profile in enumerate(data):
        if not isinstance(profile, dict):
            raise DataValidationError(f"Profile entry {i + 1} in '{source_name}' is not a JSON object.")
        label = profile.get("name", f"profile #{i + 1}")

        missing = REQUIRED_PROFILE_FIELDS - set(profile.keys())
        if missing:
            raise DataValidationError(
                f"Profile '{label}' in '{source_name}' is missing required field(s): {', '.join(sorted(missing))}."
            )

        if profile["exposure"] not in VALID_EXPOSURE:
            raise DataValidationError(
                f"Profile '{label}' has invalid exposure '{profile['exposure']}'. "
                f"Must be one of: {', '.join(sorted(VALID_EXPOSURE))}."
            )

        if not isinstance(profile["technologies"], list) or not profile["technologies"]:
            raise DataValidationError(f"Profile '{label}' must declare at least one technology.")
        for t in profile["technologies"]:
            if not isinstance(t, dict) or "vendor" not in t or "product" not in t:
                raise DataValidationError(
                    f"Profile '{label}' has a technology entry missing 'vendor' or 'product'."
                )
            t.setdefault("version", "unknown")

        if not isinstance(profile["services"], list) or not profile["services"]:
            raise DataValidationError(f"Profile '{label}' must declare at least one service.")
        for s in profile["services"]:
            if not isinstance(s, dict) or "name" not in s or "importance" not in s:
                raise DataValidationError(
                    f"Profile '{label}' has a service entry missing 'name' or 'importance'."
                )
            if s["importance"] not in VALID_IMPORTANCE:
                raise DataValidationError(
                    f"Profile '{label}' service '{s['name']}' has invalid importance '{s['importance']}'. "
                    f"Must be one of: {', '.join(sorted(VALID_IMPORTANCE))}."
                )

        profile.setdefault("id", re.sub(r"[^a-z0-9]+", "-", str(label).lower()).strip("-") or f"profile-{i + 1}")
        validated.append(profile)

    ids = [p["id"] for p in validated]
    if len(ids) != len(set(ids)):
        raise DataValidationError(f"'{source_name}' contains duplicate profile ids after normalisation: check for repeated names.")

    return validated


def parse_gold_set_csv_text(csv_text: str, source_name: str = "uploaded file") -> list[dict[str, Any]]:
    """Parse a gold-set CSV (profile_id, cve, expected_match_status[, notes])
    used to validate the engine's output against known-correct answers."""
    try:
        df = pd.read_csv(io.StringIO(csv_text), dtype=str, keep_default_na=True)
    except Exception as exc:
        raise DataValidationError(f"Could not parse '{source_name}' as CSV: {exc}") from exc

    if df.empty:
        raise DataValidationError(f"'{source_name}' contains no data rows.")

    df = _rename_with_alias_map(df, REVERSE_GOLD_SET_COLUMN_MAP)

    missing = REQUIRED_GOLD_SET_FIELDS - set(df.columns)
    if missing:
        raise DataValidationError(
            f"'{source_name}' is missing required column(s): {', '.join(sorted(missing))}. "
            f"Expected profile_id, cve, and expected_match_status columns."
        )

    records: list[dict[str, Any]] = []
    for i, row in df.iterrows():
        status = (row.get("expected_match_status") or "").strip().upper()
        if status not in VALID_MATCH_STATUSES:
            raise DataValidationError(
                f"Row {i + 1} of '{source_name}' has invalid expected_match_status '{status}'. "
                f"Must be one of: {', '.join(sorted(VALID_MATCH_STATUSES))}."
            )
        records.append({
            "profile_id": (row.get("profile_id") or "").strip(),
            "cve": (row.get("cve") or "").strip(),
            "expected_match_status": status,
            "notes": row.get("notes") if isinstance(row.get("notes"), str) else None,
        })
    return records


# ---------------------------------------------------------------------------
# Disk-based loaders (used at startup for the bundled sample dataset)
# ---------------------------------------------------------------------------

def load_vulnerabilities(csv_path: str | Path) -> list[dict[str, Any]]:
    csv_path = Path(csv_path)
    if not csv_path.exists():
        raise FileNotFoundError(f"Vulnerability dataset not found at {csv_path}")
    return parse_vulnerabilities_csv_text(csv_path.read_text(encoding="utf-8"), source_name=csv_path.name)


def load_profiles(json_path: str | Path) -> list[dict[str, Any]]:
    json_path = Path(json_path)
    if not json_path.exists():
        raise FileNotFoundError(f"Profiles file not found at {json_path}")
    return parse_profiles_json_text(json_path.read_text(encoding="utf-8"), source_name=json_path.name)


def load_gold_set(csv_path: str | Path) -> list[dict[str, Any]]:
    csv_path = Path(csv_path)
    if not csv_path.exists():
        raise FileNotFoundError(f"Gold set not found at {csv_path}")
    return parse_gold_set_csv_text(csv_path.read_text(encoding="utf-8"), source_name=csv_path.name)
