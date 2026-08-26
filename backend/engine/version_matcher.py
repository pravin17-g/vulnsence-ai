"""
VulnSense AI - Version Matching

Compares an organisation's installed version of a product against a
vulnerability's affected version range, and returns one of:

  AFFECTED            - installed version falls inside the affected range
  NOT_AFFECTED        - installed version falls outside the affected range
  NEEDS_VERIFICATION  - installed version is known but the affected range
                         could not be parsed confidently, OR the version
                         string itself is ambiguous
  UNKNOWN             - installed version was not supplied by the org profile

We NEVER guess. If we can't parse both sides confidently, we say so instead
of asserting AFFECTED or NOT_AFFECTED.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from packaging.version import InvalidVersion, Version

UNKNOWN_VERSION_TOKENS = {"", "unknown", "n/a", "na", "?", "not known", "unspecified"}


def _clean_version_token(token: str) -> str:
    return token.strip().rstrip(".")


def parse_version(raw: str) -> Version | None:
    """Attempt to parse a version string loosely (pads missing segments)."""
    raw = _clean_version_token(raw)
    if not raw:
        return None
    # Allow things like "2019", "8.3", "2.4.49"
    candidate = raw
    try:
        return Version(candidate)
    except InvalidVersion:
        # Try to salvage the leading numeric portion, e.g. "7.7p1" -> "7.7"
        match = re.match(r"^\d+(\.\d+)*", candidate)
        if match:
            try:
                return Version(match.group(0))
            except InvalidVersion:
                return None
        return None


def parse_range(raw_range: str | None) -> tuple[Version | None, Version | None] | None:
    """Parse a range string like '2.4.0 - 2.4.51' into (low, high).
    Returns None if the string can't be confidently parsed."""
    if not raw_range or not raw_range.strip():
        return None
    raw_range = raw_range.strip()

    # Common format: "LOW - HIGH"
    if "-" in raw_range:
        parts = [p.strip() for p in raw_range.split("-")]
        if len(parts) == 2:
            low = parse_version(parts[0])
            high = parse_version(parts[1])
            if low is not None and high is not None:
                return (low, high)
            return None

    # Single version means "only this version is affected"
    single = parse_version(raw_range)
    if single is not None:
        return (single, single)

    return None


@dataclass
class VersionMatchResult:
    status: str  # AFFECTED | NOT_AFFECTED | NEEDS_VERIFICATION | UNKNOWN
    reason: str
    installed_version: str | None
    affected_range: str | None


def match_version(installed_version: str | None, affected_versions_raw: str | None) -> VersionMatchResult:
    installed_raw = (installed_version or "").strip()

    if not installed_raw or installed_raw.lower() in UNKNOWN_VERSION_TOKENS:
        return VersionMatchResult(
            status="UNKNOWN",
            reason="Organisation profile does not specify an installed version for this technology.",
            installed_version=None,
            affected_range=affected_versions_raw,
        )

    parsed_installed = parse_version(installed_raw)
    if parsed_installed is None:
        return VersionMatchResult(
            status="NEEDS_VERIFICATION",
            reason=f"Installed version '{installed_raw}' could not be parsed confidently; verify manually.",
            installed_version=installed_raw,
            affected_range=affected_versions_raw,
        )

    parsed_range = parse_range(affected_versions_raw)
    if parsed_range is None:
        return VersionMatchResult(
            status="NEEDS_VERIFICATION",
            reason="Affected version range in the vulnerability record could not be parsed confidently; verify manually.",
            installed_version=installed_raw,
            affected_range=affected_versions_raw,
        )

    low, high = parsed_range
    if low <= parsed_installed <= high:
        return VersionMatchResult(
            status="AFFECTED",
            reason=f"Installed version {installed_raw} falls within the affected range {low} - {high}.",
            installed_version=installed_raw,
            affected_range=affected_versions_raw,
        )
    else:
        return VersionMatchResult(
            status="NOT_AFFECTED",
            reason=f"Installed version {installed_raw} is outside the affected range {low} - {high}.",
            installed_version=installed_raw,
            affected_range=affected_versions_raw,
        )
