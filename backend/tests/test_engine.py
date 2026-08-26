"""
VulnSense AI - Automated tests for the deterministic engine.

Run with:
    cd backend
    pytest tests/ -v

These tests do NOT require Ollama or FastAPI to be running - they exercise
the pure-Python decision engine directly, per the "must work without
Ollama" requirement.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest

from ai.ollama_service import generate_explanation
from engine.data_loader import (
    DataValidationError,
    load_profiles,
    load_vulnerabilities,
    parse_gold_set_csv_text,
    parse_profiles_json_text,
    parse_vulnerabilities_csv_text,
)
from engine.decision_engine import analyze, run_negative_test, validate_gold_set
from engine.product_matcher import match_product
from engine.version_matcher import match_version

DATA_DIR = Path(__file__).parent.parent / "data"


@pytest.fixture(scope="module")
def vulnerabilities():
    return load_vulnerabilities(DATA_DIR / "vulnerabilities.csv")


@pytest.fixture(scope="module")
def profiles():
    return {p["id"]: p for p in load_profiles(DATA_DIR / "profiles.json")}


# --- Test 1: product/alias matching -----------------------------------------
def test_product_alias_match():
    org_tech = {"vendor": "Apache", "product": "HTTP Server", "version": "2.4.49"}
    vuln = {"vendor": "Apache", "product": "HTTP Server", "affected_versions": "2.4.0 - 2.4.51"}
    result = match_product(org_tech, vuln)
    assert result.matched is True

    org_tech2 = {"vendor": "Apache", "product": "Apache", "version": "2.4.49"}
    result2 = match_product(org_tech2, vuln)
    assert result2.matched is True, "Bare 'Apache' should alias to 'Apache HTTP Server'"


# --- Test 2: affected version -----------------------------------------------
def test_version_affected():
    result = match_version("2.4.49", "2.4.0 - 2.4.51")
    assert result.status == "AFFECTED"


# --- Test 3: unaffected version (also the mandatory negative-test case) ----
def test_version_not_affected():
    result = match_version("2.4.60", "2.4.0 - 2.4.51")
    assert result.status == "NOT_AFFECTED"
    assert "outside" in result.reason.lower()


# --- Test 4: unknown version -------------------------------------------------
def test_version_unknown():
    result = match_version("unknown", "2.4.0 - 2.4.51")
    assert result.status == "UNKNOWN"

    result2 = match_version(None, "2.4.0 - 2.4.51")
    assert result2.status == "UNKNOWN"


def test_version_needs_verification_on_unparseable_range():
    result = match_version("2.4.49", "some future release")
    assert result.status == "NEEDS_VERIFICATION"


# --- Test 5: KEV increases priority -----------------------------------------
def test_kev_increases_priority(profiles, vulnerabilities):
    result = analyze(profiles["abc-college"], vulnerabilities, top_n=10)
    kev_hit = next((r for r in result["top_results"] if r["cve"] == "CVE-2021-41773"), None)
    assert kev_hit is not None
    kev_signal = next(s for s in kev_hit["signals"] if "KEV" in s["name"])
    assert kev_signal["points"] > 0
    assert kev_hit["priority"] in ("URGENT", "HIGH")


# --- Test 6: internet exposure increases priority ---------------------------
def test_internet_exposure_increases_score(vulnerabilities):
    internet_profile = {
        "id": "t1", "name": "T1", "exposure": "internet-facing",
        "technologies": [{"vendor": "Apache", "product": "HTTP Server", "version": "2.4.49"}],
        "services": [{"name": "Svc", "importance": "low"}],
    }
    internal_profile = {
        "id": "t2", "name": "T2", "exposure": "internal",
        "technologies": [{"vendor": "Apache", "product": "HTTP Server", "version": "2.4.49"}],
        "services": [{"name": "Svc", "importance": "low"}],
    }
    r_internet = analyze(internet_profile, vulnerabilities, top_n=10)
    r_internal = analyze(internal_profile, vulnerabilities, top_n=10)
    score_internet = next(r["score"] for r in r_internet["top_results"] if r["cve"] == "CVE-2021-41773")
    score_internal = next(r["score"] for r in r_internal["top_results"] if r["cve"] == "CVE-2021-41773")
    assert score_internet > score_internal


# --- Test 7: critical service increases priority ----------------------------
def test_critical_service_increases_score(vulnerabilities):
    critical_profile = {
        "id": "t3", "name": "T3", "exposure": "internal",
        "technologies": [{"vendor": "Apache", "product": "HTTP Server", "version": "2.4.49"}],
        "services": [{"name": "Svc", "importance": "critical"}],
    }
    low_profile = {
        "id": "t4", "name": "T4", "exposure": "internal",
        "technologies": [{"vendor": "Apache", "product": "HTTP Server", "version": "2.4.49"}],
        "services": [{"name": "Svc", "importance": "low"}],
    }
    r_crit = analyze(critical_profile, vulnerabilities, top_n=10)
    r_low = analyze(low_profile, vulnerabilities, top_n=10)
    score_crit = next(r["score"] for r in r_crit["top_results"] if r["cve"] == "CVE-2021-41773")
    score_low = next(r["score"] for r in r_low["top_results"] if r["cve"] == "CVE-2021-41773")
    assert score_crit > score_low


# --- Test 8: two profiles produce different rankings ------------------------
def test_profiles_produce_different_rankings(profiles, vulnerabilities):
    result_a = analyze(profiles["abc-college"], vulnerabilities, top_n=5)
    result_b = analyze(profiles["small-manufacturer"], vulnerabilities, top_n=5)
    cves_a = [r["cve"] for r in result_a["top_results"]]
    cves_b = [r["cve"] for r in result_b["top_results"]]
    assert cves_a != cves_b


# --- Test 9: Ollama unavailable -> deterministic fallback works ------------
def test_ollama_fallback_when_unreachable(monkeypatch):
    import ai.ollama_service as svc
    # Point at a URL nothing is listening on so the request fails fast.
    monkeypatch.setattr(svc, "OLLAMA_BASE_URL", "http://127.0.0.1:1")
    monkeypatch.setattr(svc, "OLLAMA_TIMEOUT_SECONDS", 0.5)
    facts = {
        "cve": "CVE-2021-41773", "kev": True, "exposure": "internet-facing",
        "service_importance": "critical", "match_status": "AFFECTED",
    }
    explanation = generate_explanation(facts)
    assert explanation["generated_by"] == "deterministic_fallback"
    assert "CVE-2021-41773" in explanation["why_it_matters"]
    assert explanation["next_step"]


# --- Mandatory negative-test demonstration ----------------------------------
def test_mandatory_negative_test_demo(profiles, vulnerabilities):
    result = run_negative_test(profiles["small-manufacturer"], vulnerabilities, "CVE-2021-41773")
    assert result["found"] is True
    assert result["match_status"] == "NOT_AFFECTED"
    assert result["decision"].startswith("EXCLUDED")
    assert result["cvss"] == 9.8
    assert "outside" in result["reason"].lower()


def test_excluded_candidates_are_not_in_top_results(profiles, vulnerabilities):
    result = analyze(profiles["small-manufacturer"], vulnerabilities, top_n=10)
    top_cves = [r["cve"] for r in result["top_results"]]
    assert "CVE-2021-41773" not in top_cves, "Version-excluded CVE must never appear in ranked results"
    excluded_cves = [e["cve"] for e in result["excluded"]]
    assert "CVE-2021-41773" in excluded_cves


def test_every_result_has_at_least_three_signals(profiles, vulnerabilities):
    result = analyze(profiles["abc-college"], vulnerabilities, top_n=5)
    for r in result["top_results"]:
        assert len(r["signals"]) >= 3


def test_no_fabricated_evidence_missing_fields_labeled(profiles, vulnerabilities):
    result = analyze(profiles["abc-college"], vulnerabilities, top_n=5)
    for r in result["top_results"]:
        # every evidence field must either be a real value or an explicit
        # "Not available" label - never silently absent/None -> ""
        for key in ("affected_versions", "published_date", "updated_date"):
            assert r["evidence"][key] not in (None, "")


# --- Upload feature: flexible-header CSV parsing ----------------------------
def test_upload_vulnerabilities_flexible_headers():
    custom_csv = (
        "CVE ID,Supplier,Software,Version Range,Base Score,Exploited,EPSS Score,Summary,URL,Published,Updated\n"
        'CVE-9999-0001,Acme,Widget Server,1.0 - 2.0,9.1,TRUE,0.8,"Test vuln",https://example.com/a,2024-01-01,2024-01-02\n'
    )
    records = parse_vulnerabilities_csv_text(custom_csv, source_name="custom.csv")
    assert len(records) == 1
    assert records[0]["cve"] == "CVE-9999-0001"
    assert records[0]["vendor"] == "Acme"
    assert records[0]["product"] == "Widget Server"
    assert records[0]["cvss"] == 9.1
    assert records[0]["kev"] is True


def test_upload_vulnerabilities_rejects_missing_columns():
    bad_csv = "Name,Description\nfoo,bar\n"
    with pytest.raises(DataValidationError):
        parse_vulnerabilities_csv_text(bad_csv, source_name="bad.csv")


def test_upload_profiles_single_object_and_validation():
    good = (
        '{"name": "Test Clinic", "exposure": "mixed", '
        '"technologies": [{"vendor": "Apache", "product": "HTTP Server", "version": "2.4.55"}], '
        '"services": [{"name": "Patient Portal", "importance": "critical"}]}'
    )
    parsed = parse_profiles_json_text(good, source_name="clinic.json")
    assert len(parsed) == 1
    assert parsed[0]["id"] == "test-clinic"

    bad_exposure = (
        '[{"name":"X","exposure":"outer-space","technologies":[{"vendor":"a","product":"b"}],'
        '"services":[{"name":"s","importance":"low"}]}]'
    )
    with pytest.raises(DataValidationError):
        parse_profiles_json_text(bad_exposure, source_name="bad.json")

    bad_importance = (
        '[{"name":"X","exposure":"internal","technologies":[{"vendor":"a","product":"b"}],'
        '"services":[{"name":"s","importance":"catastrophic"}]}]'
    )
    with pytest.raises(DataValidationError):
        parse_profiles_json_text(bad_importance, source_name="bad2.json")


def test_upload_gold_set_and_validation_end_to_end(vulnerabilities):
    custom_vuln_csv = (
        "cve,vendor,product,affected_versions\n"
        "CVE-9999-0001,Acme,Widget Server,1.0 - 2.0\n"
        "CVE-9999-0002,Acme,Widget Server,3.0 - 4.0\n"
    )
    custom_records = parse_vulnerabilities_csv_text(custom_vuln_csv, source_name="custom.csv")
    combined = vulnerabilities + custom_records

    custom_profile = {
        "id": "test-clinic", "name": "Test Clinic", "exposure": "mixed",
        "technologies": [{"vendor": "Acme", "product": "Widget Server", "version": "1.5"}],
        "services": [{"name": "Portal", "importance": "critical"}],
    }

    gold_csv = (
        "profile_id,cve,expected_match_status\n"
        "test-clinic,CVE-9999-0001,AFFECTED\n"
        "test-clinic,CVE-9999-0002,NOT_AFFECTED\n"
    )
    gold_rows = parse_gold_set_csv_text(gold_csv, source_name="gold.csv")

    result = validate_gold_set(gold_rows, {"test-clinic": custom_profile}, combined)
    assert result["total"] == 2
    assert result["passed"] == 2
    assert result["failed"] == 0


def test_upload_data_flows_through_full_pipeline():
    custom_vuln_csv = "cve,vendor,product,affected_versions,cvss,kev\nCVE-9999-0001,Acme,Widget Server,1.0 - 2.0,9.1,TRUE\n"
    custom_records = parse_vulnerabilities_csv_text(custom_vuln_csv, source_name="custom.csv")
    custom_profile = {
        "id": "test-clinic", "name": "Test Clinic", "exposure": "internet-facing",
        "technologies": [{"vendor": "Acme", "product": "Widget Server", "version": "1.5"}],
        "services": [{"name": "Portal", "importance": "critical"}],
    }
    result = analyze(custom_profile, custom_records, top_n=5)
    assert len(result["top_results"]) == 1
    assert result["top_results"][0]["cve"] == "CVE-9999-0001"
    assert result["top_results"][0]["priority"] == "URGENT"
