"""
VulnSense AI - FastAPI backend entrypoint.

Run with:
    uvicorn main:app --reload
"""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from ai.ollama_service import check_ollama_available, generate_explanation
from engine.data_loader import (
    DataValidationError,
    load_gold_set,
    load_profiles,
    load_vulnerabilities,
    parse_gold_set_csv_text,
    parse_profiles_json_text,
    parse_vulnerabilities_csv_text,
)
from engine.decision_engine import analyze, run_negative_test, validate_gold_set
from models.schemas import AnalyzeByIdRequest, AnalyzeRequest, CompareRequest, NegativeTestRequest

DATA_DIR = Path(__file__).parent / "data"
MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB — generous for a CSV/JSON dataset, prevents abuse

app = FastAPI(title="VulnSense AI", description="Personalised Vulnerability Triage", version="1.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# In-memory data store. Each dataset independently tracks whether it's the
# bundled sample data or something the user uploaded, so the UI can show
# "Using default sample data" vs "Using your uploaded data (filename, N rows)".
# Nothing here is ever written back to the files in backend/data/ - uploads
# only ever replace the in-memory cache for the running process.
# ---------------------------------------------------------------------------
_VULN_CACHE: list[dict] | None = None
_VULN_SOURCE: dict = {"origin": "default", "filename": None}

_PROFILE_CACHE: list[dict] | None = None
_PROFILE_SOURCE: dict = {"origin": "default", "filename": None}

_GOLD_SET_CACHE: list[dict] | None = None
_GOLD_SET_SOURCE: dict = {"origin": "none", "filename": None}


def get_vulnerabilities() -> list[dict]:
    global _VULN_CACHE
    if _VULN_CACHE is None:
        _VULN_CACHE = load_vulnerabilities(DATA_DIR / "vulnerabilities.csv")
    return _VULN_CACHE


def get_profiles() -> list[dict]:
    global _PROFILE_CACHE
    if _PROFILE_CACHE is None:
        _PROFILE_CACHE = load_profiles(DATA_DIR / "profiles.json")
    return _PROFILE_CACHE


def get_gold_set() -> list[dict] | None:
    return _GOLD_SET_CACHE


def find_profile(profile_id: str) -> dict:
    for p in get_profiles():
        if p.get("id") == profile_id:
            return p
    raise HTTPException(status_code=404, detail=f"Profile '{profile_id}' not found.")


async def _read_upload_text(file: UploadFile) -> str:
    contents = await file.read()
    if len(contents) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail=f"File exceeds the {MAX_UPLOAD_BYTES // (1024*1024)}MB upload limit.")
    try:
        return contents.decode("utf-8-sig")  # handles Excel-exported CSVs with a BOM
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"File is not valid UTF-8 text: {exc}") from exc


def _attach_ai_explanations(result: dict, profile: dict, use_ai: bool) -> dict:
    if not use_ai:
        for r in result["top_results"]:
            r["ai_explanation"] = None
        return result

    for r in result["top_results"]:
        facts = {
            "cve": r["cve"],
            "vendor_product": r["affected_product"],
            "installed_version": r["installed_version"],
            "match_status": r["match_status"],
            "priority": r["priority"],
            "score": r["score"],
            "confidence": r["confidence"],
            "kev": r["evidence"]["kev"],
            "cvss": r["evidence"]["cvss"],
            "epss": r["evidence"]["epss"],
            "exposure": profile.get("exposure"),
            "service_importance": (r.get("service") or {}).get("importance"),
            "affected_versions": r["evidence"]["affected_versions"],
        }
        r["ai_explanation"] = generate_explanation(facts)
    return result


# ---------------------------------------------------------------------------
# Health / status
# ---------------------------------------------------------------------------

@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "ollama_available": check_ollama_available(),
        "vulnerabilities_loaded": len(get_vulnerabilities()),
        "profiles_loaded": len(get_profiles()),
    }


@app.get("/api/data-status")
def data_status():
    """Tells the UI whether each dataset is the bundled sample data or
    something the user uploaded, so it can show that state clearly."""
    return {
        "vulnerabilities": {**_VULN_SOURCE, "count": len(get_vulnerabilities())},
        "profiles": {**_PROFILE_SOURCE, "count": len(get_profiles())},
        "gold_set": {**_GOLD_SET_SOURCE, "count": len(_GOLD_SET_CACHE) if _GOLD_SET_CACHE else 0},
    }


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------

@app.get("/api/profiles")
def list_profiles():
    return get_profiles()


@app.get("/api/vulnerabilities")
def list_vulnerabilities():
    return get_vulnerabilities()


@app.get("/api/vulnerabilities/{cve}")
def get_vulnerability(cve: str):
    for v in get_vulnerabilities():
        if v["cve"].lower() == cve.lower():
            return v
    raise HTTPException(status_code=404, detail=f"{cve} not found in supplied dataset.")


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

@app.post("/api/analyze")
def analyze_endpoint(req: AnalyzeByIdRequest):
    profile = find_profile(req.profile_id)
    result = analyze(profile, get_vulnerabilities(), top_n=req.top_n)
    result = _attach_ai_explanations(result, profile, req.use_ai_explanations)
    return result


@app.post("/api/analyze/custom")
def analyze_custom_endpoint(req: AnalyzeRequest):
    """Analyze a profile submitted directly by the user (not from profiles.json)."""
    profile = req.profile.model_dump()
    result = analyze(profile, get_vulnerabilities(), top_n=req.top_n)
    result = _attach_ai_explanations(result, profile, req.use_ai_explanations)
    return result


@app.post("/api/analyze/compare")
def compare_endpoint(req: CompareRequest):
    profile_a = find_profile(req.profile_id_a)
    profile_b = find_profile(req.profile_id_b)
    result_a = analyze(profile_a, get_vulnerabilities(), top_n=req.top_n)
    result_b = analyze(profile_b, get_vulnerabilities(), top_n=req.top_n)

    ranks_a = {r["cve"]: r["rank"] for r in result_a["top_results"]}
    ranks_b = {r["cve"]: r["rank"] for r in result_b["top_results"]}
    all_cves = set(ranks_a) | set(ranks_b)

    diff = []
    for cve in sorted(all_cves):
        diff.append({
            "cve": cve,
            "profile_a_rank": ranks_a.get(cve, "Not relevant"),
            "profile_b_rank": ranks_b.get(cve, "Not relevant"),
            "changed": ranks_a.get(cve) != ranks_b.get(cve),
        })

    return {
        "profile_a": {"id": profile_a.get("id"), "name": profile_a.get("name"), "result": result_a},
        "profile_b": {"id": profile_b.get("id"), "name": profile_b.get("name"), "result": result_b},
        "diff": diff,
    }


@app.post("/api/negative-test")
def negative_test_endpoint(req: NegativeTestRequest):
    profile = find_profile(req.profile_id)
    return run_negative_test(profile, get_vulnerabilities(), req.cve)


# ---------------------------------------------------------------------------
# Uploads — bring your own vulnerabilities.csv / profiles.json / gold_set.csv
# ---------------------------------------------------------------------------

@app.post("/api/upload/vulnerabilities")
async def upload_vulnerabilities(file: UploadFile = File(...)):
    """Replace the in-memory vulnerability dataset with an uploaded CSV.
    Uses the same flexible column-mapping as the bundled sample dataset, so
    common header variants (e.g. 'CVE ID', 'CVSS Score') are accepted
    without any changes to the file. Validates before replacing the cache -
    a bad upload never clobbers a working dataset."""
    global _VULN_CACHE, _VULN_SOURCE
    text = await _read_upload_text(file)
    try:
        records = parse_vulnerabilities_csv_text(text, source_name=file.filename or "uploaded file")
    except DataValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    _VULN_CACHE = records
    _VULN_SOURCE = {"origin": "uploaded", "filename": file.filename}
    return {
        "message": f"Loaded {len(records)} vulnerability record(s) from '{file.filename}'.",
        "count": len(records),
        "sample_cves": [r["cve"] for r in records[:5]],
    }


@app.post("/api/upload/profiles")
async def upload_profiles(file: UploadFile = File(...)):
    """Replace the in-memory organisation profiles with an uploaded JSON
    file (a list of profile objects, or a single profile object).
    Validates structure (exposure value, technologies, services,
    importance values) before replacing the cache."""
    global _PROFILE_CACHE, _PROFILE_SOURCE
    text = await _read_upload_text(file)
    try:
        profiles = parse_profiles_json_text(text, source_name=file.filename or "uploaded file")
    except DataValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    _PROFILE_CACHE = profiles
    _PROFILE_SOURCE = {"origin": "uploaded", "filename": file.filename}
    return {
        "message": f"Loaded {len(profiles)} profile(s) from '{file.filename}'.",
        "count": len(profiles),
        "profiles": [{"id": p["id"], "name": p["name"]} for p in profiles],
    }


@app.post("/api/upload/gold-set")
async def upload_gold_set(file: UploadFile = File(...)):
    """Load an uploaded gold-set CSV (profile_id, cve, expected_match_status)
    for validation via /api/validate/gold-set. This does not affect ranking
    - it's a correctness check for the currently loaded dataset+profiles."""
    global _GOLD_SET_CACHE, _GOLD_SET_SOURCE
    text = await _read_upload_text(file)
    try:
        rows = parse_gold_set_csv_text(text, source_name=file.filename or "uploaded file")
    except DataValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    _GOLD_SET_CACHE = rows
    _GOLD_SET_SOURCE = {"origin": "uploaded", "filename": file.filename}
    return {
        "message": f"Loaded {len(rows)} gold-set row(s) from '{file.filename}'.",
        "count": len(rows),
    }


@app.post("/api/validate/gold-set")
def validate_gold_set_endpoint():
    """Run the currently loaded gold set against the currently loaded
    dataset + profiles and report pass/fail per row. Falls back to the
    bundled sample gold set if none has been explicitly loaded yet."""
    global _GOLD_SET_CACHE, _GOLD_SET_SOURCE
    gold_rows = get_gold_set()
    if gold_rows is None:
        try:
            _GOLD_SET_CACHE = load_gold_set(DATA_DIR / "gold_set.csv")
            _GOLD_SET_SOURCE = {"origin": "default", "filename": "gold_set.csv"}
            gold_rows = _GOLD_SET_CACHE
        except FileNotFoundError:
            raise HTTPException(
                status_code=400,
                detail="No gold set is loaded. Upload one via /api/upload/gold-set first.",
            )

    profiles_by_id = {p["id"]: p for p in get_profiles()}
    return validate_gold_set(gold_rows, profiles_by_id, get_vulnerabilities())


@app.post("/api/reset")
def reset_to_defaults():
    """Discard any uploaded data and reload the bundled sample dataset,
    profiles, and gold set. Does not touch files on disk - only resets the
    in-memory cache for this running process."""
    global _VULN_CACHE, _VULN_SOURCE, _PROFILE_CACHE, _PROFILE_SOURCE, _GOLD_SET_CACHE, _GOLD_SET_SOURCE
    _VULN_CACHE = load_vulnerabilities(DATA_DIR / "vulnerabilities.csv")
    _VULN_SOURCE = {"origin": "default", "filename": None}
    _PROFILE_CACHE = load_profiles(DATA_DIR / "profiles.json")
    _PROFILE_SOURCE = {"origin": "default", "filename": None}
    try:
        _GOLD_SET_CACHE = load_gold_set(DATA_DIR / "gold_set.csv")
        _GOLD_SET_SOURCE = {"origin": "default", "filename": "gold_set.csv"}
    except FileNotFoundError:
        _GOLD_SET_CACHE = None
        _GOLD_SET_SOURCE = {"origin": "none", "filename": None}
    return {
        "message": "Reset to bundled sample data.",
        "vulnerabilities": len(_VULN_CACHE),
        "profiles": len(_PROFILE_CACHE),
        "gold_set": len(_GOLD_SET_CACHE) if _GOLD_SET_CACHE else 0,
    }


@app.get("/")
def root():
    return {"message": "VulnSense AI backend is running. See /docs for the API."}
