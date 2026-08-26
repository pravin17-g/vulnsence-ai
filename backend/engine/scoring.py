"""
VulnSense AI - Transparent Risk Scoring

A visible, deterministic, weighted scoring model. No ML / opaque model is
used for the core risk score. Every point awarded is returned to the caller
as a named "signal" so the UI can show a full breakdown.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from engine.config import (
    CVSS_CRITICAL_THRESHOLD,
    CVSS_HIGH_THRESHOLD,
    EPSS_HIGH_THRESHOLD,
    EPSS_MEDIUM_THRESHOLD,
    PRIORITY_THRESHOLDS,
    SCORING_WEIGHTS,
)


@dataclass
class Signal:
    name: str
    value: object
    points: int
    detail: str = ""


@dataclass
class ScoreResult:
    score: int
    priority: str
    signals: list[Signal] = field(default_factory=list)


def priority_for_score(score: int) -> str:
    for label, threshold in PRIORITY_THRESHOLDS:
        if score >= threshold:
            return label
    return PRIORITY_THRESHOLDS[-1][0]


def compute_score(
    *,
    vuln: dict,
    version_status: str,
    match_quality: str,
    service_importance: str | None,
    exposure_applies: bool,
) -> ScoreResult:
    """Compute the transparent risk score for a single (org-tech, vuln, service)
    combination. Only called for candidates whose version_status is AFFECTED
    or NEEDS_VERIFICATION (NOT_AFFECTED candidates are excluded before this
    is ever called - see decision_engine.py)."""
    signals: list[Signal] = []
    total = 0

    kev = bool(vuln.get("kev"))
    if kev:
        pts = SCORING_WEIGHTS["kev_confirmed_exploitation"]
        total += pts
        signals.append(Signal("Confirmed exploitation (CISA KEV)", True, pts,
                               "This CVE is listed in the CISA Known Exploited Vulnerabilities catalog."))
    else:
        signals.append(Signal("Confirmed exploitation (CISA KEV)", False, 0,
                               "Not currently listed in CISA KEV."))

    epss = vuln.get("epss")
    if epss is not None:
        if epss >= EPSS_HIGH_THRESHOLD:
            pts = SCORING_WEIGHTS["epss_high"]
            total += pts
            signals.append(Signal("EPSS exploitation probability", f"{epss*100:.0f}%", pts,
                                   f"EPSS score of {epss:.2f} is at/above the high threshold ({EPSS_HIGH_THRESHOLD})."))
        elif epss >= EPSS_MEDIUM_THRESHOLD:
            pts = SCORING_WEIGHTS["epss_medium"]
            total += pts
            signals.append(Signal("EPSS exploitation probability", f"{epss*100:.0f}%", pts,
                                   f"EPSS score of {epss:.2f} is at/above the medium threshold ({EPSS_MEDIUM_THRESHOLD})."))
        else:
            signals.append(Signal("EPSS exploitation probability", f"{epss*100:.0f}%", 0,
                                   "EPSS score is below the medium threshold."))
    else:
        signals.append(Signal("EPSS exploitation probability", "Not available in supplied data", 0, ""))

    if exposure_applies:
        pts = SCORING_WEIGHTS["internet_facing"]
        total += pts
        signals.append(Signal("Internet exposure", True, pts,
                               "Organisation exposure setting indicates this technology may be internet-reachable."))
    else:
        signals.append(Signal("Internet exposure", False, 0,
                               "Organisation exposure setting is 'internal' or this technology is not linked to an exposed service."))

    if service_importance == "critical":
        pts = SCORING_WEIGHTS["critical_service"]
        total += pts
        signals.append(Signal("Service importance", "critical", pts,
                               "This technology backs a service marked 'critical' in the organisation profile."))
    elif service_importance == "high":
        pts = SCORING_WEIGHTS["high_service"]
        total += pts
        signals.append(Signal("Service importance", "high", pts,
                               "This technology backs a service marked 'high' importance in the organisation profile."))
    elif service_importance:
        signals.append(Signal("Service importance", service_importance, 0,
                               "Service importance does not meet the critical/high scoring threshold."))
    else:
        signals.append(Signal("Service importance", "Not linked to a named service", 0, ""))

    cvss = vuln.get("cvss")
    if cvss is not None:
        if cvss >= CVSS_CRITICAL_THRESHOLD:
            pts = SCORING_WEIGHTS["cvss_critical"]
            total += pts
            signals.append(Signal("CVSS base score", cvss, pts, f"CVSS {cvss} is at/above {CVSS_CRITICAL_THRESHOLD}."))
        elif cvss >= CVSS_HIGH_THRESHOLD:
            pts = SCORING_WEIGHTS["cvss_high"]
            total += pts
            signals.append(Signal("CVSS base score", cvss, pts, f"CVSS {cvss} is at/above {CVSS_HIGH_THRESHOLD}."))
        else:
            signals.append(Signal("CVSS base score", cvss, 0, f"CVSS {cvss} is below the high threshold."))
    else:
        signals.append(Signal("CVSS base score", "Not available in supplied data", 0, ""))

    if match_quality == "EXACT":
        pts = SCORING_WEIGHTS["strong_product_match"]
        total += pts
        signals.append(Signal("Product/version match quality", "Exact", pts,
                               "Vendor and product matched exactly (no alias needed)."))
    else:
        signals.append(Signal("Product/version match quality", "Alias-based", 0,
                               "Match relied on the product alias table."))

    # Version certainty is always shown as a signal (req: version certainty
    # is one of the allowed signal types) but does not add points - it
    # instead affects confidence, computed separately.
    signals.append(Signal(
        "Version certainty",
        version_status,
        0,
        "Installed version confirmed against the affected range." if version_status == "AFFECTED"
        else "Installed version could not be confirmed - see confidence rating.",
    ))

    score = max(0, min(100, total))
    priority = priority_for_score(score)
    return ScoreResult(score=score, priority=priority, signals=signals)


def compute_confidence(*, version_status: str, match_quality: str, vuln: dict) -> tuple[str, str]:
    """Confidence is deliberately separate from the risk score (req #13)."""
    missing_fields = []
    if vuln.get("cvss") is None:
        missing_fields.append("CVSS")
    if vuln.get("epss") is None:
        missing_fields.append("EPSS")
    if not vuln.get("references"):
        missing_fields.append("reference URL")

    if version_status == "NEEDS_VERIFICATION" or version_status == "UNKNOWN":
        return "LOW", ("Risk may require verification because the installed version could not be "
                        "confirmed against the affected range.")

    if match_quality != "EXACT" or missing_fields:
        detail = "Product match relied on an alias" if match_quality != "EXACT" else ""
        if missing_fields:
            joiner = "; " if detail else ""
            detail += f"{joiner}missing fields in source data: {', '.join(missing_fields)}."
        return "MEDIUM", detail or "Some uncertainty exists in the supporting evidence."

    return "HIGH", "Product confidently matched, version confirmed, affected range verified, evidence fields available."
