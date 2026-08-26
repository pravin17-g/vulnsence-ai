"""
VulnSense AI - Decision Engine

The single source of truth for turning (organisation profile, vulnerability
dataset) into a ranked, evidence-backed Top N list. This module is pure
Python / deterministic - it has no dependency on Ollama or any network
call, so it works even if the AI layer is completely unavailable.

Pipeline (see project spec section 4):
  profile -> product/vendor matching -> version matching -> affected-range
  check -> candidate vulnerabilities -> transparent scoring -> ranking ->
  evidence/provenance
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from engine.config import EXPOSURE_GRANTS_INTERNET_SIGNAL, TOP_N_RESULTS
from engine.product_matcher import match_product
from engine.scoring import compute_confidence, compute_score
from engine.version_matcher import match_version


@dataclass
class Candidate:
    cve: str
    priority: str
    score: int
    confidence: str
    confidence_detail: str
    match_status: str
    match_reason: str
    matched_technology: dict
    service: dict | None
    vulnerability: dict
    signals: list[dict] = field(default_factory=list)
    excluded: bool = False
    exclusion_reason: str | None = None


def _service_for_technology(profile: dict, tech: dict) -> dict | None:
    """Heuristic link: in this prototype, an organisation's technologies are
    considered to potentially back ANY declared service, and we use the
    highest-importance service as the representative one for scoring. This
    keeps the profile schema simple (technologies and services are declared
    separately, as required) while still letting service importance drive
    the score."""
    services = profile.get("services") or []
    if not services:
        return None
    importance_rank = {"critical": 4, "high": 3, "medium": 2, "normal": 2, "low": 1}
    return max(services, key=lambda s: importance_rank.get(s.get("importance", "low"), 0))


def _exposure_applies(profile: dict) -> bool:
    return profile.get("exposure") in EXPOSURE_GRANTS_INTERNET_SIGNAL


def analyze(profile: dict, vulnerabilities: list[dict], top_n: int = TOP_N_RESULTS) -> dict:
    """Run the full deterministic pipeline for one organisation profile.

    Returns a dict with:
      - top_results: list[Candidate as dict], ranked, length <= top_n
      - all_candidates: every AFFECTED/NEEDS_VERIFICATION match (pre-ranking)
      - excluded: NOT_AFFECTED matches with their exclusion reason (for
        transparency / the negative-test demonstration)
      - stats: summary counts for the dashboard
    """
    technologies = profile.get("technologies") or []
    service = _service_for_technology(profile, {})
    exposure_applies = _exposure_applies(profile)

    matched_candidates: list[Candidate] = []
    excluded_candidates: list[Candidate] = []
    total_matched_products = 0

    for vuln in vulnerabilities:
        for tech in technologies:
            product_result = match_product(tech, vuln)
            if not product_result.matched:
                continue

            total_matched_products += 1
            version_result = match_version(tech.get("version"), vuln.get("affected_versions"))

            if version_result.status == "NOT_AFFECTED":
                excluded_candidates.append(Candidate(
                    cve=vuln["cve"],
                    priority="EXCLUDED",
                    score=0,
                    confidence="N/A",
                    confidence_detail="",
                    match_status="NOT_AFFECTED",
                    match_reason=version_result.reason,
                    matched_technology=tech,
                    service=service,
                    vulnerability=vuln,
                    signals=[],
                    excluded=True,
                    exclusion_reason=version_result.reason,
                ))
                continue

            # AFFECTED or NEEDS_VERIFICATION or UNKNOWN all proceed to scoring,
            # but UNKNOWN/NEEDS_VERIFICATION never let us assert AFFECTED - we
            # never guess (req #9). They are scored with reduced confidence.
            effective_status = version_result.status
            score_result = compute_score(
                vuln=vuln,
                version_status=effective_status,
                match_quality=product_result.match_quality,
                service_importance=(service or {}).get("importance"),
                exposure_applies=exposure_applies,
            )
            confidence, confidence_detail = compute_confidence(
                version_status=effective_status,
                match_quality=product_result.match_quality,
                vuln=vuln,
            )

            label = "NEEDS VERIFICATION" if effective_status in ("NEEDS_VERIFICATION", "UNKNOWN") else effective_status

            matched_candidates.append(Candidate(
                cve=vuln["cve"],
                priority=score_result.priority,
                score=score_result.score,
                confidence=confidence,
                confidence_detail=confidence_detail,
                match_status=label,
                match_reason=version_result.reason,
                matched_technology=tech,
                service=service,
                vulnerability=vuln,
                signals=[s.__dict__ for s in score_result.signals],
                excluded=False,
            ))

    # De-duplicate: same CVE could match more than one technology entry in
    # rare cases; keep the highest-scoring instance.
    best_by_cve: dict[str, Candidate] = {}
    for c in matched_candidates:
        existing = best_by_cve.get(c.cve)
        if existing is None or c.score > existing.score:
            best_by_cve[c.cve] = c

    ranked = sorted(best_by_cve.values(), key=lambda c: (-c.score, c.cve))
    top_results = ranked[:top_n]

    stats = {
        "total_vulnerabilities_analyzed": len(vulnerabilities),
        "matched_technologies_checked": total_matched_products,
        "total_matched_candidates": len(ranked),
        "excluded_not_affected": len(excluded_candidates),
        "urgent": sum(1 for c in ranked if c.priority == "URGENT"),
        "high": sum(1 for c in ranked if c.priority == "HIGH"),
        "medium": sum(1 for c in ranked if c.priority == "MEDIUM"),
        "low": sum(1 for c in ranked if c.priority == "LOW"),
        "needs_verification": sum(1 for c in ranked if c.match_status == "NEEDS VERIFICATION"),
        "returned": len(top_results),
        "requested": top_n,
    }
    if len(ranked) < top_n:
        stats["shortfall_reason"] = (
            f"Only {len(ranked)} vulnerability record(s) matched this organisation's declared "
            f"technologies after version filtering, so fewer than {top_n} results are available."
        )

    return {
        "profile_name": profile.get("name"),
        "top_results": [_candidate_to_dict(c, rank=i + 1) for i, c in enumerate(top_results)],
        "excluded": [_candidate_to_dict(c) for c in excluded_candidates],
        "stats": stats,
    }


def validate_gold_set(
    gold_rows: list[dict],
    profiles_by_id: dict[str, dict],
    vulnerabilities: list[dict],
) -> dict:
    """Run each (profile_id, cve, expected_match_status) row from an uploaded
    gold set through the same product/version matching the main pipeline
    uses, and report whether the engine's actual status agrees. This is a
    correctness check for a candidate dataset+profile combination, not part
    of the ranking pipeline itself."""
    vulns_by_cve = {v["cve"]: v for v in vulnerabilities}
    rows_out = []
    passed = 0
    failed = 0
    skipped = 0

    for row in gold_rows:
        profile = profiles_by_id.get(row["profile_id"])
        vuln = vulns_by_cve.get(row["cve"])

        if profile is None or vuln is None:
            skipped += 1
            rows_out.append({
                **row,
                "actual_match_status": None,
                "result": "SKIPPED",
                "detail": (
                    f"Profile '{row['profile_id']}' not found." if profile is None
                    else f"CVE '{row['cve']}' not found in dataset."
                ),
            })
            continue

        technologies = profile.get("technologies") or []
        best_status = None
        for tech in technologies:
            product_result = match_product(tech, vuln)
            if not product_result.matched:
                continue
            version_result = match_version(tech.get("version"), vuln.get("affected_versions"))
            best_status = version_result.status
            break  # first matching technology determines status, mirrors analyze()

        if best_status is None:
            actual = "NO_PRODUCT_MATCH"
        else:
            actual = best_status

        expected = row["expected_match_status"]
        is_pass = actual == expected
        if is_pass:
            passed += 1
        else:
            failed += 1

        rows_out.append({
            **row,
            "actual_match_status": actual,
            "result": "PASS" if is_pass else "FAIL",
            "detail": row.get("notes") or "",
        })

    return {
        "total": len(gold_rows),
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "rows": rows_out,
    }


def run_negative_test(profile: dict, vulnerabilities: list[dict], target_cve: str) -> dict:
    """Deliberately re-run the pipeline restricted to one known CVE so the
    UI can show, unambiguously, that a high-CVSS vulnerability was excluded
    because the installed version is out of range."""
    vuln = next((v for v in vulnerabilities if v["cve"] == target_cve), None)
    if vuln is None:
        return {"found": False, "reason": f"{target_cve} not present in supplied dataset."}

    technologies = profile.get("technologies") or []
    for tech in technologies:
        product_result = match_product(tech, vuln)
        if not product_result.matched:
            continue
        version_result = match_version(tech.get("version"), vuln.get("affected_versions"))
        return {
            "found": True,
            "cve": vuln["cve"],
            "cvss": vuln.get("cvss"),
            "kev": vuln.get("kev"),
            "installed_version": tech.get("version"),
            "affected_range": vuln.get("affected_versions"),
            "match_status": version_result.status,
            "decision": "EXCLUDED - not ranked for this organisation" if version_result.status == "NOT_AFFECTED" else "INCLUDED",
            "reason": version_result.reason,
        }
    return {"found": False, "reason": "No matching technology in this organisation's profile for this CVE's product."}


def _candidate_to_dict(c: Candidate, rank: int | None = None) -> dict[str, Any]:
    vuln = c.vulnerability
    result = {
        "rank": rank,
        "cve": c.cve,
        "priority": c.priority,
        "title": vuln.get("description") or "No description available in supplied data.",
        "affected_product": f"{vuln.get('vendor', 'Unknown')} {vuln.get('product', 'Unknown')}".strip(),
        "matched_technology": f"{c.matched_technology.get('vendor', '')} {c.matched_technology.get('product', '')}".strip(),
        "installed_version": c.matched_technology.get("version") or "Not available in supplied data",
        "match_status": c.match_status,
        "match_reason": c.match_reason,
        "score": c.score,
        "confidence": c.confidence,
        "confidence_detail": c.confidence_detail,
        "signals": c.signals,
        "service": c.service,
        "excluded": c.excluded,
        "exclusion_reason": c.exclusion_reason,
        "evidence": {
            "cvss": vuln.get("cvss"),
            "kev": vuln.get("kev"),
            "epss": vuln.get("epss"),
            "affected_versions": vuln.get("affected_versions") or "Not available in supplied data",
            "published_date": vuln.get("published_date") or "Not available in supplied data",
            "updated_date": vuln.get("updated_date") or "Not available in supplied data",
            "reference_url": vuln.get("references") or None,
        },
        "source": "Supplied vulnerability dataset (NVD/CISA KEV/FIRST EPSS-style fields)",
    }
    return result
