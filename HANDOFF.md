# VulnSense AI — Project Handoff Document

**Purpose of this document:** This is a complete, self-contained handoff for the VulnSense AI
project so development can continue in a new chat session with zero prior context. Paste this
whole document into a new conversation along with the project files (or the zip archive) to
resume work seamlessly.

---

## 1. Project Goal

Build a local, offline-capable cybersecurity prototype called **VulnSense AI — Personalised
Vulnerability Triage**, for a 24-hour student challenge.

**Tagline:** "From thousands of vulnerabilities to the 5 vulnerabilities that actually matter to
this organisation."

**Core idea:** Given (1) a fictional organisation profile (technologies, versions, exposure,
services) and (2) a vulnerability dataset (CSV), produce a **personalised Top 5 vulnerability
action list** — not a generic CVSS-sorted CVE dashboard. Each result must show priority,
plain-language explanation, organisation-specific context, evidence, confidence, a recommended
next action, and source/provenance.

**Central design mandate (explicitly emphasized by the requester):** Build it as an
*"organisation-aware vulnerability decision engine,"* not as *"CVSS sorting dashboard +
ChatGPT."* The deterministic engine is the source of truth; an LLM (Ollama) is optional and used
only to phrase explanations from facts the engine has already verified — it must never invent
facts, and the app must work fully with Ollama switched off.

---

## 2. Hard Requirements (from the original spec — do not violate these)

- **Personalisation:** ranking must depend on the org profile; different profiles → different
  Top 5s.
- **Matching:** match org technologies to vulnerabilities via vendor, product, aliases, version —
  never just sort all CVEs by CVSS.
- **Version handling:** if installed version known, compare against affected range; if outside
  range, exclude and show why; if unknown, mark `NEEDS VERIFICATION` and reduce confidence —
  **never guess**.
- **Transparent ranking:** deterministic, visible rules only. No opaque ML model for the core
  risk score.
- **≥3 visible signals** per Top 5 result (KEV, EPSS, CVSS, exposure, service importance, product
  match quality, version certainty).
- **Evidence:** every claim traceable to the original record (source, CVE, dates, reference URL,
  fields used).
- **Safe recommendations only:** verify version, apply patch, review vendor guidance, restrict
  exposure, monitor, escalate — never exploit code or offensive instructions.
- **Mandatory negative test:** a high-CVSS vulnerability must be demonstrably **excluded** when
  the installed version is outside the affected range (even CVSS 9.8 + KEV-listed).
- **No fabricated data:** missing fields must show "Unknown" / "Not available in supplied data" —
  never invented CVEs, CVSS, EPSS, KEV status, versions, or vendor claims.
- **No offensive security features** anywhere (no scanning, exploit execution, malware,
  credential attacks, recon against real systems).
- Must run **fully locally**, no paid APIs, no cloud deployment required.

---

## 3. Technology Stack

| Layer | Choice |
|---|---|
| Frontend | React 18 + Vite, plain CSS (no UI framework), responsive |
| Backend | Python, FastAPI, Pydantic v2 |
| Data processing | pandas, Python's `packaging` library (real semantic version comparison) |
| AI (optional) | Ollama, local, model configurable via env vars |
| Testing | pytest |

---

## 4. Architecture / Pipeline

```
Organisation Profile
        │
        ▼
 Profile Processor
        │
        ▼
Product / Vendor Matching   → engine/product_matcher.py  (alias table, vendor grouping)
        │
        ▼
  Version Matching          → engine/version_matcher.py  (AFFECTED / NOT_AFFECTED /
        │                                                  NEEDS_VERIFICATION / UNKNOWN)
        ▼
Affected Range Check (NOT_AFFECTED candidates excluded here, with a reason — never scored)
        │
        ▼
Candidate Vulnerabilities
        │
        ▼
Transparent Risk Scoring    → engine/scoring.py (weighted, all weights in engine/config.py)
        │
        ▼
   Top 5 Ranking            → engine/decision_engine.py (orchestrates entire pipeline)
        │
        ▼
Evidence / Provenance Builder
        │
        ▼
 Ollama Explanation Layer   → ai/ollama_service.py (optional; deterministic fallback built in)
        │
        ▼
   Top 5 Result Cards       → React frontend
```

`engine/decision_engine.py` is the single source of truth. It is **pure Python + pandas**, with
**no dependency on FastAPI or Ollama** — it can be run, tested, or scripted with zero network
access. This was a deliberate decision so the deterministic engine could be validated even in a
sandboxed dev environment with no internet.

---

## 5. Complete Folder Structure

```
vulnsense-ai/
├── README.md                        Full project documentation (see section 12 below)
├── HANDOFF.md                       This document
├── .gitignore
├── backend/
│   ├── main.py                       FastAPI app + all endpoints, CORS enabled
│   ├── requirements.txt
│   ├── .env.example
│   ├── engine/
│   │   ├── __init__.py
│   │   ├── config.py                 Scoring weights, priority thresholds, product/vendor
│   │   │                             alias tables, exposure mapping — ALL tunable constants
│   │   ├── data_loader.py            Flexible CSV/JSON loader; maps arbitrary column names
│   │   │                             to canonical internal fields; never modifies source file
│   │   ├── product_matcher.py        Vendor/product normalisation + alias-based matching
│   │   ├── version_matcher.py        Semantic version range matching (AFFECTED/NOT_AFFECTED/
│   │   │                             NEEDS_VERIFICATION/UNKNOWN); uses `packaging.Version`
│   │   ├── scoring.py                Transparent weighted scoring + separate confidence calc
│   │   └── decision_engine.py        Orchestrates: match → version-check → score → rank →
│   │                                 evidence-build; also `run_negative_test()`
│   ├── ai/
│   │   ├── __init__.py
│   │   └── ollama_service.py         Ollama call w/ strict fact-grounding system prompt;
│   │                                 deterministic template fallback; gracefully degrades
│   │                                 if `httpx` isn't installed or Ollama unreachable
│   ├── models/
│   │   ├── __init__.py
│   │   └── schemas.py                Pydantic models: Technology, Service,
│   │                                 OrganisationProfile, AnalyzeRequest, AnalyzeByIdRequest,
│   │                                 CompareRequest, NegativeTestRequest
│   ├── data/
│   │   ├── vulnerabilities.csv       20 sample CVE-style records (frozen/synthetic dataset)
│   │   ├── profiles.json             3 sample organisation profiles
│   │   └── gold_set.csv              Known-correct expected match statuses for sanity-checks
│   └── tests/
│       ├── __init__.py
│       └── test_engine.py            13 automated tests covering all required scenarios
└── frontend/
    ├── package.json
    ├── vite.config.js
    ├── index.html
    ├── .env.example
    └── src/
        ├── main.jsx                  React root render
        ├── App.jsx                   Tab navigation (Dashboard/Compare/Negative Test),
        │                             Ollama status pill, top bar, footer disclaimer
        ├── api.js                    Fetch wrapper for all backend endpoints
        ├── index.css                 Full "security console" dark design system (~450 lines)
        └── components/
            ├── Dashboard.jsx          Profile select → Analyse → summary stats → Top 5 cards
            ├── ProfileSelector.jsx    Clickable profile cards w/ tech/service chips
            ├── SummaryCards.jsx       6 summary stat tiles (analysed/matched/urgent/etc.)
            ├── ResultCard.jsx         Full result card: evidence chips, score ledger
            │                         (expandable "Why this score?"), next step, source link
            ├── CompareProfiles.jsx    Side-by-side Top 5 + diff table + explanation note
            └── NegativeTest.jsx       Interactive negative-test demonstration panel
```

**File count:** 35 project files (excluding `node_modules`/`.venv`, which are not committed).

---

## 6. All Files Created — Full Manifest

### Backend
1. `backend/main.py` — FastAPI app, endpoint definitions, in-memory cache for dataset/profiles
2. `backend/requirements.txt` — fastapi, uvicorn[standard], pydantic, pandas, packaging, httpx, pytest
3. `backend/.env.example` — `OLLAMA_MODEL`, `OLLAMA_BASE_URL`, `OLLAMA_TIMEOUT_SECONDS`
4. `backend/engine/__init__.py` — empty package marker
5. `backend/engine/config.py` — all constants (see Section 8 below for exact values)
6. `backend/engine/data_loader.py` — `load_vulnerabilities()`, `load_profiles()`, column-alias map
7. `backend/engine/product_matcher.py` — `normalise()`, `match_product()`, `ProductMatchResult` dataclass
8. `backend/engine/version_matcher.py` — `parse_version()`, `parse_range()`, `match_version()`, `VersionMatchResult` dataclass
9. `backend/engine/scoring.py` — `compute_score()`, `compute_confidence()`, `Signal`/`ScoreResult` dataclasses, `priority_for_score()`
10. `backend/engine/decision_engine.py` — `analyze()`, `run_negative_test()`, `Candidate` dataclass, `_candidate_to_dict()`
11. `backend/ai/__init__.py`
12. `backend/ai/ollama_service.py` — `generate_explanation()`, `check_ollama_available()`, `_deterministic_fallback()`, `SYSTEM_PROMPT`
13. `backend/models/__init__.py`
14. `backend/models/schemas.py` — all Pydantic models
15. `backend/data/vulnerabilities.csv` — 20 records (Apache HTTP Server, WordPress, MySQL, OpenSSH, Windows Server, SQL Server, plus 1 "noise" record for Solarwinds Serv-U)
16. `backend/data/profiles.json` — ABC College, Small Manufacturer, Small Office
17. `backend/data/gold_set.csv` — 6 known-correct match assertions
18. `backend/tests/__init__.py`
19. `backend/tests/test_engine.py` — 13 pytest test functions

### Frontend
20. `frontend/package.json` — react, react-dom, @vitejs/plugin-react, vite
21. `frontend/vite.config.js`
22. `frontend/index.html`
23. `frontend/.env.example` — `VITE_API_BASE_URL=http://localhost:8000`
24. `frontend/src/main.jsx`
25. `frontend/src/App.jsx`
26. `frontend/src/api.js`
27. `frontend/src/index.css`
28. `frontend/src/components/Dashboard.jsx`
29. `frontend/src/components/ProfileSelector.jsx`
30. `frontend/src/components/SummaryCards.jsx`
31. `frontend/src/components/ResultCard.jsx`
32. `frontend/src/components/CompareProfiles.jsx`
33. `frontend/src/components/NegativeTest.jsx`

### Project root
34. `README.md` — full documentation (architecture, formulas, install/run, tests, demo script, limitations, ethics)
35. `.gitignore` — excludes `__pycache__`, `.venv`, `node_modules`, `dist`, `.env`, logs

---

## 7. "Database" / Data Schema

**There is no database in this prototype** — data is loaded from flat files on each backend
startup and cached in memory (`_VULN_CACHE`, `_PROFILE_CACHE` module-level globals in `main.py`).
This was a deliberate scope decision for a 24-hour prototype; a production version would replace
this with a real datastore, but the schema below is what any such migration would need to
preserve.

### Canonical internal vulnerability record schema (post-`data_loader.py` normalisation)

```python
{
    "cve": str,                    # e.g. "CVE-2021-41773"
    "vendor": str,                 # e.g. "Apache"
    "product": str,                # e.g. "HTTP Server"
    "affected_versions": str|None, # e.g. "2.4.49 - 2.4.49"
    "cvss": float|None,            # e.g. 9.8
    "kev": bool,                   # CISA KEV listed
    "epss": float|None,            # e.g. 0.97 (0-1 scale)
    "description": str|None,
    "references": str|None,        # reference URL
    "published_date": str|None,    # ISO-ish date string, not parsed to datetime
    "updated_date": str|None,
}
```

### Source CSV column-name aliases handled by `data_loader.py`

`COLUMN_ALIAS_MAP` maps many possible header spellings to each canonical field, e.g.:
- `cve` ← `cve_id`, `cveid`, `id`
- `vendor` ← `supplier`, `publisher`
- `product` ← `productname`, `software`, `component`
- `affected_versions` ← `affectedversions`, `affected`, `versionrange`, `affected_version_range`
- `cvss` ← `cvssscore`, `cvss_score`, `basescore`
- `kev` ← `iskev`, `cisakev`, `kevlisted`, `exploited`
- `epss` ← `epssscore`, `epss_score`
- `references` ← `reference`, `referenceurl`, `referenceurls`, `url`, `urls`
- `published_date` ← `publicationdate`, `publisheddate`, `published`
- `updated_date` ← `updatedate`, `lastmodified`, `modifieddate`, `updated`

Matching is done on a normalised header (lowercased, non-alphanumeric stripped), so `"CVE ID"`,
`"cve-id"`, and `"cveId"` all resolve identically.

### Organisation profile schema (`profiles.json` / Pydantic `OrganisationProfile`)

```python
{
    "id": str | None,
    "name": str,
    "type": str | None,
    "exposure": Literal["internet-facing", "internal", "mixed"],
    "technologies": [
        { "vendor": str, "product": str, "version": str | None }   # version defaults to "unknown"
    ],
    "services": [
        { "name": str, "importance": Literal["critical","high","medium","low","normal"] }
    ],
}
```

### Result / Candidate schema (returned by `analyze()`, consumed by frontend)

```python
{
    "rank": int | None,
    "cve": str,
    "priority": "URGENT"|"HIGH"|"MEDIUM"|"LOW"|"EXCLUDED",
    "title": str,                     # description or fallback text
    "affected_product": str,          # "{vendor} {product}"
    "matched_technology": str,        # org's tech entry, formatted
    "installed_version": str,
    "match_status": "AFFECTED"|"NOT_AFFECTED"|"NEEDS VERIFICATION",
    "match_reason": str,
    "score": int,                     # 0-100
    "confidence": "HIGH"|"MEDIUM"|"LOW",
    "confidence_detail": str,
    "signals": [ { "name": str, "value": Any, "points": int, "detail": str } ],
    "service": { "name": str, "importance": str } | None,
    "excluded": bool,
    "exclusion_reason": str | None,
    "evidence": {
        "cvss": float | None,
        "kev": bool,
        "epss": float | None,
        "affected_versions": str,
        "published_date": str,
        "updated_date": str,
        "reference_url": str | None,
    },
    "source": str,
    "ai_explanation": { "why_it_matters": str, "next_step": str, "generated_by": str } | None,
}
```

---

## 8. Important Code Decisions (with exact current values)

### 8.1 Scoring weights (`backend/engine/config.py` → `SCORING_WEIGHTS`)

```python
SCORING_WEIGHTS = {
    "kev_confirmed_exploitation": 40,
    "epss_high": 25,                  # EPSS >= 0.60
    "epss_medium": 12,                # EPSS >= 0.20
    "internet_facing": 20,
    "critical_service": 15,
    "high_service": 8,
    "cvss_critical": 10,              # CVSS >= 9.0
    "cvss_high": 5,                   # CVSS >= 7.0
    "strong_product_match": 5,        # exact alias match, not fuzzy
}
EPSS_HIGH_THRESHOLD = 0.60
EPSS_MEDIUM_THRESHOLD = 0.20
CVSS_CRITICAL_THRESHOLD = 9.0
CVSS_HIGH_THRESHOLD = 7.0
```

Score is capped to `[0, 100]` in `scoring.compute_score()`.

### 8.2 Priority thresholds

```python
PRIORITY_THRESHOLDS = [
    ("URGENT", 90),
    ("HIGH", 70),
    ("MEDIUM", 45),
    ("LOW", 0),
]
```
Explicitly documented in the README as **project-defined, not an industry standard** (not CVSS,
not SSVC).

### 8.3 Product alias table (kept intentionally small, per spec)

```python
PRODUCT_ALIASES = {
    "apache http server": ["apache", "apache http server", "apache httpd", "httpd", "apache2", "http server"],
    "openssh": ["openssh", "open ssh", "ssh"],
    "wordpress": ["wordpress", "wp"],
    "mysql": ["mysql", "mysql server", "oracle mysql"],
    "windows server": ["windows server", "windows", "win server", "microsoft windows server"],
    "sql server": ["sql server", "mssql", "microsoft sql server"],
}
```

**Important fix made during development:** the initial alias list for Apache did NOT include the
bare string `"http server"`. Since the sample dataset stores vendor="Apache" and product="HTTP
Server" as *separate fields*, `"HTTP Server"` alone would not canonicalise and matching silently
failed. Fixed by adding `"http server"` to the alias list. **Lesson for continuing dev:** when
adding new products to this table, always test against how vendor/product are split in the actual
CSV, not just the display name.

### 8.4 Vendor alias groups (secondary/soft signal, not a hard gate)

```python
VENDOR_ALIASES = {
    "oracle": ["oracle", "mysql"],
    "mysql": ["mysql", "oracle"],
    "openbsd": ["openbsd", "openssh"],
    "microsoft": ["microsoft"],
    "apache": ["apache"],
    "wordpress": ["wordpress"],
}
```
Design decision: vendor mismatch **never blocks** a product match (real datasets are inconsistent
about vendor attribution — e.g. MySQL is sometimes credited to "Oracle", sometimes to "MySQL"
itself) — it only downgrades match quality from `EXACT` to `ALIAS`, which in turn affects
confidence (see 8.6) and the `strong_product_match` scoring signal.

### 8.5 Version matching (`backend/engine/version_matcher.py`)

- Uses `packaging.version.Version` for real semantic comparison (not string comparison).
- Handles two range formats: `"LOW - HIGH"` and a single version (treated as `low == high`,
  i.e. "only this exact version is affected").
- `UNKNOWN_VERSION_TOKENS = {"", "unknown", "n/a", "na", "?", "not known", "unspecified"}` — any
  of these in the org's declared version → `UNKNOWN` status, never guessed.
- If either side fails to parse (garbled version string, unparseable range like "some future
  release"), status is `NEEDS_VERIFICATION` — the engine explicitly refuses to assert
  AFFECTED/NOT_AFFECTED without being able to parse both sides.
- Fallback parsing: if a version string like `"7.7p1"` fails strict parsing, the code salvages
  the leading numeric portion (`"7.7"`) via regex before giving up.

### 8.6 Confidence logic (kept separate from risk score — explicit requirement)

- `LOW` — version status is `NEEDS_VERIFICATION` or `UNKNOWN` (regardless of how high the score is)
- `MEDIUM` — version confirmed, but product match was alias-based OR the vulnerability record is
  missing CVSS/EPSS/reference URL
- `HIGH` — exact product match, version confirmed AFFECTED, and CVSS/EPSS/reference all present

This deliberately means a `NEEDS_VERIFICATION` item can still have a **high risk score** (if KEV +
exposure + critical service all apply) while carrying **low confidence** — the UI must show both,
never collapse one into the other.

### 8.7 Service-to-technology linking (simplification, documented as a limitation)

Every technology in an org profile is scored against the **single highest-importance service**
declared in that profile (`_service_for_technology()` in `decision_engine.py`), rather than an
explicit per-technology service mapping. This keeps the profile schema simple as specified, but is
called out in the README's Limitations section as something a production version should replace
with explicit technology→service links.

### 8.8 Deduplication

If the same CVE matches more than one of an org's declared technologies (rare, but possible), only
the **highest-scoring instance** is kept (`best_by_cve` dict in `decision_engine.analyze()`).

### 8.9 Ollama safety design

- `ai/ollama_service.py` sends the LLM **only a small dict of already-verified facts** — never the
  raw dataset, never a free-text CVE description to summarize.
- System prompt (`SYSTEM_PROMPT` constant) explicitly forbids inventing/changing CVE numbers,
  versions, vendors, CVSS/EPSS/KEV values, remediation details; forbids claiming the org is
  "secure"; forbids exploit code or offensive instructions; requires stating "not available" for
  missing facts rather than filling them in.
- Expected response format is `WHY: ...\nNEXT: ...`; if the model doesn't follow this format, or
  returns empty content, or the HTTP call fails/times out for any reason, the code **falls back**
  to `_deterministic_fallback()` — a template built from the same verified facts, no network call.
- **Resilience fix made during development:** `httpx` import is wrapped in `try/except ImportError`
  so the whole service (and therefore the whole app) degrades gracefully even if `httpx` isn't
  installed in the environment, rather than crashing at import time. `check_ollama_available()`
  and `generate_explanation()` both check an `_HTTPX_AVAILABLE` flag first.

### 8.10 Design/UI decision

Dark "security console" aesthetic: near-black background (`--bg-0: #0b0f14`) with a teal accent
(`--accent: #2dd4bf`), monospace (`var(--mono)`) used specifically for CVE IDs, scores, and the
score-breakdown "ledger" (styled like an itemized receipt with right-aligned +points) to reinforce
the "transparent, auditable" feel that's central to the product's value proposition. Priority
badges use semantic colors: URGENT=red, HIGH=orange, MEDIUM=yellow, LOW=green, EXCLUDED=grey.

---

## 9. API Endpoints (all implemented in `backend/main.py`)

| Method | Path | Request body | Notes |
|---|---|---|---|
| GET | `/api/health` | — | Returns `{status, ollama_available, vulnerabilities_loaded, profiles_loaded}` |
| GET | `/api/profiles` | — | Returns all sample profiles from `profiles.json` |
| GET | `/api/vulnerabilities` | — | Returns the full loaded/normalised dataset |
| GET | `/api/vulnerabilities/{cve}` | — | Case-insensitive CVE lookup; 404 if not found |
| POST | `/api/analyze` | `AnalyzeByIdRequest {profile_id, top_n=5, use_ai_explanations=true}` | Runs pipeline for a sample profile by ID |
| POST | `/api/analyze/custom` | `AnalyzeRequest {profile: OrganisationProfile, top_n, use_ai_explanations}` | Runs pipeline for a user-submitted profile (not in profiles.json) — **exists in code but has no dedicated frontend form yet**, see Remaining Tasks |
| POST | `/api/analyze/compare` | `CompareRequest {profile_id_a, profile_id_b, top_n=5}` | Runs both profiles, returns both results + a CVE-by-CVE rank diff |
| POST | `/api/negative-test` | `NegativeTestRequest {profile_id="small-manufacturer", cve="CVE-2021-41773"}` | Runs one CVE through matching+version-check only, returns explicit INCLUDED/EXCLUDED decision |
| GET | `/` | — | Root health message |

CORS: `allow_origins=["*"]`, all methods/headers allowed — fine for local dev, **should be
restricted before any real deployment**.

---

## 10. Environment Variables

### Backend (`backend/.env.example`)
```
OLLAMA_MODEL=llama3.2
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_TIMEOUT_SECONDS=8
```
Read via `os.environ.get()` in `ai/ollama_service.py` with these exact defaults if unset — no
`.env` file loading library (e.g. `python-dotenv`) is wired in yet; `.env.example` currently
documents intent but **is not automatically loaded** unless the user exports these vars or the
run environment sources them. See Remaining Tasks.

### Frontend (`frontend/.env.example`)
```
VITE_API_BASE_URL=http://localhost:8000
```
Read via `import.meta.env.VITE_API_BASE_URL` in `frontend/src/api.js`, with `http://localhost:8000`
as the hardcoded fallback if unset.

---

## 11. Current Implementation Status

### ✅ Fully implemented and verified
- Entire deterministic engine (matching, version-checking, scoring, ranking, negative test) —
  **manually executed end-to-end against the real dataset/profiles** and confirmed correct
  (see Section 13 for exact verification runs and outputs).
- All FastAPI endpoints, written and syntax-checked (`py_compile` passed on every backend file).
- All React components, written and syntax-checked (via local TypeScript compiler `tsc --noEmit`,
  since `npm install` could not reach the npm registry in the dev sandbox — see Section 14).
- Full README with architecture, formulas, install steps, test list, demo script, limitations,
  ethics section.
- 13 pytest test functions covering every required test scenario from the spec.
- Sample dataset (20 CVEs), 3 sample profiles, gold set.

### ⚠️ Written but NOT live-tested (no network in dev sandbox)
- `pip install -r requirements.txt` has never actually been run — dependency versions in
  `requirements.txt` are believed compatible but unverified against each other.
- `npm install && npm run dev` has never actually been run — the Vite dev server has never
  actually started, and the React app has never rendered in a real browser.
- The actual HTTP round-trip (frontend → FastAPI → JSON response → render) has never been
  exercised. All engine logic was verified by calling `engine/decision_engine.py` functions
  directly in a Python script, not via the API layer.
- `pytest tests/ -v` has never actually been run (pytest wasn't installed in the sandbox); the
  same assertions were manually re-implemented and run as a plain Python script instead, and all
  passed — but the actual `pytest` command itself is unverified.

### ❌ Not implemented
- No `run.sh` / `run.bat` convenience script to start both servers together (the user asked about
  this in the prior turn; it was offered but not yet built).
- No dedicated frontend UI for `POST /api/analyze/custom` (submitting a brand-new organisation
  profile from the UI, per spec section 5's "profile must be reusable... allow new profiles to be
  entered"). Only the 3 sample profiles are selectable in the current `ProfileSelector.jsx`.
- No `.env` auto-loading (e.g. `python-dotenv`) in the backend — `.env.example` exists but isn't
  wired to actually load into `os.environ`.
- No persistent storage/database — everything is in-memory, reloaded from flat files on backend
  restart (this was a deliberate scope decision, documented above, not an oversight).
- No CI configuration, no Docker/docker-compose setup.
- No frontend loading state for the initial "health check" / Ollama pill beyond a bare boolean
  (no retry logic if the backend comes up after the frontend has already failed once).

---

## 12. Errors Encountered and Fixes Already Made

| # | Error | Root cause | Fix applied |
|---|---|---|---|
| 1 | `pip install --break-system-packages fastapi ...` failed with `403 Forbidden` from `registry.npmjs.org`-equivalent (PyPI) | Dev sandbox has no outbound network access | Could not install; instead verified logic by importing modules directly with `pandas`/`packaging` (which happened to already be present in the sandbox) and running assertions manually |
| 2 | `npm install` failed with `403 Forbidden - GET https://registry.npmjs.org/@vitejs%2fplugin-react` | Same — no network access in sandbox | Could not install/run Vite dev server; instead syntax-checked every `.jsx` file using a locally-available global TypeScript compiler (`tsc --noEmit --jsx react-jsx`) found at `/home/claude/.npm-global/lib/node_modules/typescript` |
| 3 | Manual test script failed: `assert r.matched, "alias match failed"` for `{"vendor":"Apache","product":"Apache"}` against `{"vendor":"Apache","product":"HTTP Server"}` | `PRODUCT_ALIASES["apache http server"]` list did not include the bare string `"http server"` — the sample CSV stores vendor and product as separate fields (`Apache` / `HTTP Server`), so `"HTTP Server"` alone never canonicalised | Added `"http server"` to the `apache http server` alias list in `engine/config.py` |
| 4 | (Anticipated, pre-empted) `ollama_service.py` would crash at import time in any environment without `httpx` installed | N/A — preempted during initial build | Wrapped `import httpx` in `try/except ImportError`, added `_HTTPX_AVAILABLE` flag, checked before every network call in `generate_explanation()` and `check_ollama_available()` |
| 5 | Stray literal directory named `{engine,ai,models,tests,data}` appeared in the zip listing | An earlier `mkdir -p .../backend/{engine,ai,models,tests,data}` brace-expansion command was run from a shell context where brace expansion apparently didn't fire as expected on the first attempt, then a second corrected `mkdir -p` call created the real subdirectories correctly — but the literal-named directory from the first attempt was left behind | `rm -rf` on the literal-named directory before final zip packaging; confirmed removed via `unzip -l | grep "{engine"` returning nothing |

**No unresolved errors remain in the code as of this handoff** — all known issues above were
fixed. The only open risk is item set "⚠️ Written but NOT live-tested" in Section 11, which is a
verification gap, not a known bug.

---

## 13. Verification Runs Performed (exact commands + confirmed results)

All of the following were executed directly in the dev sandbox against the real files and
produced the results shown — this is the evidence base for "implementation status: verified"
claims above.

1. **Product alias matching:** `match_product({"vendor":"Apache","product":"Apache",...}, {"vendor":"Apache","product":"HTTP Server"})` → `matched=True` ✅ (after fix #3 above)
2. **Version AFFECTED:** `match_version("2.4.49", "2.4.0 - 2.4.51")` → `status="AFFECTED"` ✅
3. **Version NOT_AFFECTED:** `match_version("2.4.60", "2.4.0 - 2.4.51")` → `status="NOT_AFFECTED"`, reason contains "outside" ✅
4. **Version UNKNOWN:** `match_version("unknown", ...)` and `match_version(None, ...)` → both `status="UNKNOWN"` ✅
5. **Two profiles differ:** `analyze(abc_college, ...)` top5 = `['CVE-2012-2122','CVE-2016-6662','CVE-2021-41773','CVE-2021-42013','CVE-2023-38408']`; `analyze(small_manufacturer, ...)` top5 = `['CVE-2020-0796','CVE-2021-34527','CVE-2023-38408','CVE-2024-6387','CVE-2022-26809']` — only one CVE overlaps (at different ranks) ✅
6. **KEV increases priority:** CVE-2021-41773 (KEV=True) scored into URGENT/HIGH band for ABC College ✅
7. **Internet exposure increases score:** identical Apache 2.4.49 candidate scored higher under `exposure="internet-facing"` than `exposure="internal"` ✅
8. **Critical service increases score:** identical candidate scored higher when linked to a `"critical"` service vs `"low"` ✅
9. **Ollama fallback:** `generate_explanation()` with `httpx` unavailable in sandbox → returned `generated_by="deterministic_fallback"`, explanation text correctly included the real CVE ID ✅
10. **Mandatory negative test:** `run_negative_test(small_manufacturer, vulns, "CVE-2021-41773")` → `match_status="NOT_AFFECTED"`, `decision="EXCLUDED - not ranked for this organisation"`, `cvss=9.8`, reason: `"Installed version 2.4.60 is outside the affected range 2.4.49 - 2.4.49."` ✅ — also independently re-verified for `CVE-2023-25690` (CVSS 9.8, range `2.4.0 - 2.4.55`) with the same exclusion outcome ✅
11. **Excluded CVE never in ranked results:** confirmed `CVE-2021-41773` absent from Small Manufacturer's top5 (present only in the `excluded` list) ✅
12. **Compare/diff logic:** simulated `/api/analyze/compare` logic between ABC College and Small Manufacturer → 9 of 9 unique CVEs across both lists showed `changed=True` ✅
13. **Shortfall messaging:** a synthetic org profile with only one matching technology returned `stats.returned=1` and a populated `stats.shortfall_reason` string ✅
14. **Static checks:** `python3 -m py_compile main.py models/schemas.py ai/ollama_service.py engine/*.py` → no errors ✅; `tsc --noEmit --jsx react-jsx ...` across all `.jsx` files → no errors ✅

---

## 14. Known Environment Constraints During Development

- The development sandbox had **no outbound network access** (`pip install`, `npm install`, and
  `npm run dev` all failed with `403 Forbidden` against their respective registries).
- `pandas` and the `packaging` library happened to be pre-installed in the sandbox, which is what
  made direct engine verification possible without a proper `pip install`.
- A global TypeScript compiler was available at
  `/home/claude/.npm-global/lib/node_modules/typescript`, which was used for JSX syntax-checking
  in place of an actual Vite build.
- **Node.js v22.22.2** and **Python 3.12.3** were confirmed present in the sandbox.
- Because of the above, **the next engineer/session should treat "run it for real" as the first
  and highest-priority remaining task** — the code has never actually been executed via
  `uvicorn`/`npm run dev` end-to-end, only validated at the unit/logic level.

---

## 15. Remaining Tasks (in priority order)

1. **Do a real, live end-to-end run.** This is the single most important remaining task:
   ```bash
   cd backend && python -m venv .venv && source .venv/bin/activate
   pip install -r requirements.txt
   uvicorn main:app --reload
   ```
   In a second terminal:
   ```bash
   cd frontend && npm install && npm run dev
   ```
   Then open `http://localhost:5173`, click through the full demo flow (Dashboard → Analyse →
   Compare Profiles → Negative Test), and fix any runtime issues that surface — none are known,
   but none have been ruled out either, since this has never actually been run as a live app.

2. **Run the real test suite:** `cd backend && pytest tests/ -v` — confirm all 13 tests pass
   under `pytest` itself, not just the manually-reimplemented assertions.

3. **Build a "New Profile" form in the frontend** that POSTs to the already-implemented
   `/api/analyze/custom` endpoint, so a user can define a brand-new organisation (not just pick
   from the 3 samples) — this fulfills spec section 5's "new profiles can be entered" requirement,
   which currently has backend support but no frontend UI.

4. **Wire up `.env` loading** in the backend (e.g. add `python-dotenv` to `requirements.txt` and
   call `load_dotenv()` at the top of `main.py`), so `backend/.env` is actually read rather than
   requiring exported shell variables.

5. **Add convenience run scripts** (`run.sh` for Mac/Linux, `run.bat` for Windows) that start both
   the backend and frontend together — this was explicitly requested by the user in the previous
   turn and offered but not yet built.

6. **Consider adding `python-dotenv`-driven config validation** — e.g. warn at startup if
   `OLLAMA_BASE_URL` is set but unreachable, rather than only discovering this per-request.

7. **Optional polish (not required by spec, but natural next steps):**
   - Add pagination or a "show all matched, not just top 5" toggle to `/api/analyze`.
   - Add a loading skeleton for result cards instead of the single spinner line.
   - Add basic input validation feedback in a future "New Profile" form (e.g. reject empty
     technology lists).
   - Consider persisting analysis history (would require the database layer explicitly scoped out
     of this prototype — see Section 7).

---

## 16. Exact Instructions for Continuing Development in a New Chat

If you are picking this project up in a new conversation, here is what to say and do:

1. **Paste this entire HANDOFF.md** into the new chat as the first message, along with either the
   full `vulnsense-ai/` project files or the `vulnsense-ai.zip` archive.
2. **State the immediate goal**, e.g.: *"Continue this project. First, actually run it end-to-end
   (backend + frontend) and fix anything that breaks, since it's only been logic-verified so far,
   not live-tested."*
3. **Reference exact file paths** from Section 5/6 above when asking for changes — e.g. "update
   the scoring weights in `backend/engine/config.py`" rather than describing the change abstractly,
   so the assistant can locate the right file immediately.
4. **If continuing in an environment with network access** (unlike the sandbox this was built in),
   explicitly mention that — it changes what's possible to verify immediately (real `pip
   install`/`npm install`/`pytest` runs) versus what was done here (direct logic execution +
   static syntax checks only).
5. **Preserve the core design constraints** listed in Section 2 when requesting new features —
   in particular: keep the risk-scoring engine deterministic and free of ML/opaque models, keep
   Ollama strictly optional and fact-grounded, and keep the negative-test behavior intact (a
   version-excluded CVE must never re-enter the ranked list no matter what other features are
   added).

---

---

## 17. Addendum — "Bring Your Own Data" Feature (added after initial handoff)

After the initial build, the project was extended so users can **upload their own
`vulnerabilities.csv`, `profiles.json`, and `gold_set.csv`** at runtime instead of being limited
to the 3 bundled sample profiles and 20 sample CVEs. This section documents exactly what changed.

### 17.1 Design approach
- `engine/data_loader.py` was refactored: the flexible column-mapping/parsing logic that used to
  be inline inside `load_vulnerabilities()`/`load_profiles()` was extracted into standalone
  **text-based parser functions** — `parse_vulnerabilities_csv_text()`, `parse_profiles_json_text()`,
  `parse_gold_set_csv_text()` — each raising a new `DataValidationError` (subclass of `ValueError`)
  with a **user-facing** message on bad input. The disk-based `load_*()` functions now just read a
  file's text and hand it to these parsers, so uploaded files get **identical** validation/mapping
  to the bundled sample data.
- A new `parse_gold_set_csv_text()` + `engine/decision_engine.validate_gold_set()` pairing lets a
  user upload a gold set (`profile_id, cve, expected_match_status`) and get a PASS/FAIL/SKIPPED
  report comparing the engine's actual match status against their expected answers — a
  correctness check, not part of ranking.
- `main.py` gained an in-memory data store with **per-dataset origin tracking**
  (`_VULN_SOURCE`, `_PROFILE_SOURCE`, `_GOLD_SET_SOURCE`, each `{"origin": "default"|"uploaded"|"none", "filename": ...}`)
  so the UI can show "Sample data (20 rows)" vs "Your file: acme_vulns.csv (143 rows)".
- **Nothing is ever written to disk.** Uploads only replace the in-memory cache for the running
  backend process. A `POST /api/reset` (and a "Reset to sample data" button) reloads the bundled
  files from `backend/data/` at any time.
- Uploads are capped at 5MB (`MAX_UPLOAD_BYTES` in `main.py`) and validated **before** replacing
  the cache — a malformed upload returns a 422 with a specific error message and the previously
  working dataset stays in place.

### 17.2 New backend endpoints
```
POST /api/upload/vulnerabilities   multipart/form-data, field "file" — a .csv
POST /api/upload/profiles          multipart/form-data, field "file" — a .json
POST /api/upload/gold-set          multipart/form-data, field "file" — a .csv
POST /api/validate/gold-set        runs the loaded gold set against loaded data+profiles
GET  /api/data-status              {vulnerabilities, profiles, gold_set} each with origin/filename/count
POST /api/reset                    discards uploads, reloads bundled sample data
```
Requires the new dependency **`python-multipart==0.0.9`** (added to `requirements.txt`) — FastAPI
needs it to parse `multipart/form-data` file uploads. This was NOT previously in the dependency
list and must be installed for the upload endpoints to work.

### 17.3 New frontend
- `frontend/src/components/UploadPanel.jsx` — three drag-and-drop upload cards (vulnerabilities,
  profiles, gold set), each showing a source tag ("Sample data" vs "Your file: X (N rows)"),
  inline success/error feedback per upload, a "Reset to sample data" button, and a "Run Gold Set
  Validation" button that renders a PASS/FAIL/SKIPPED table.
- `frontend/src/api.js` gained `uploadVulnerabilities()`, `uploadProfiles()`, `uploadGoldSet()`,
  `validateGoldSet()`, `resetToDefaults()`, and a shared `uploadFile()` helper using `FormData`.
- `App.jsx` gained a 4th tab ("Upload Data") and a `dataVersion` counter: uploading or resetting
  calls `onDataChanged()`, which refetches `/api/profiles` and bumps `dataVersion`, which is used
  as a `key` prop on `Dashboard`/`CompareProfiles`/`NegativeTest` so they fully remount and never
  hold onto a stale selected-profile-id after the profile list changes underneath them.
- New CSS added to `index.css` under `/* Upload panel */`: `.upload-grid`, `.upload-card`,
  `.dropzone` (with drag-over state), `.upload-source-tag`, `.goldset-row`/`.goldset-summary`, etc.

### 17.4 Validation rules enforced on upload
**Vulnerabilities CSV:** requires a CVE/vendor/product column (any aliased header name accepted,
same alias table as before); rows with no CVE value are silently skipped; all other fields
optional. Rejected (422) if required columns are entirely absent or the file has zero valid rows.

**Profiles JSON:** accepts a single object or a list. Each profile requires `name`, `exposure`
(must be exactly `internet-facing`/`internal`/`mixed`), non-empty `technologies` (each needs
`vendor`+`product`; `version` defaults to `"unknown"` if omitted), and non-empty `services` (each
needs `name`+`importance`, importance must be exactly `critical`/`high`/`medium`/`low`/`normal`).
`id` is auto-generated from `name` (slugified) if not supplied. Duplicate ids after normalisation
are rejected.

**Gold set CSV:** requires `profile_id`, `cve`, `expected_match_status` columns (aliased header
names accepted); `expected_match_status` must be exactly one of `AFFECTED`/`NOT_AFFECTED`/
`NEEDS_VERIFICATION`/`UNKNOWN` (case-insensitive on input, normalised to uppercase).

### 17.5 Verification performed for this addendum
Same sandbox constraint as the original build (no network access) — verified by direct execution,
not live `pytest`/`uvicorn`/`npm run dev`:
- Regression: bundled sample files still load correctly through the refactored parsers (20 vulns,
  3 profiles, 6 gold rows) — confirms the refactor didn't change existing behavior.
- Custom CSV with entirely different headers (`CVE ID`, `Supplier`, `Software`, `Base Score`,
  `Exploited`, etc.) correctly mapped to canonical fields.
- CSV missing required columns correctly rejected with `DataValidationError`.
- Single-object (non-list) profile JSON correctly parsed and auto-assigned a slugified id.
- Invalid `exposure` value and invalid `importance` value both correctly rejected.
- Gold-set validation against fully custom (non-bundled) data correctly returned PASS for a
  matching AFFECTED case and a matching NOT_AFFECTED case, and correctly SKIPPED a row
  referencing a nonexistent profile id.
- A fully custom vulnerability+profile pair (no bundled data involved at all) flowed correctly
  through `analyze()` end-to-end, producing a correctly-scored URGENT result.
- `python3 -m py_compile` clean on all modified backend files; `tsc --noEmit` clean on all
  modified/new frontend files.
- 5 new pytest test functions were added to `tests/test_engine.py`
  (`test_upload_vulnerabilities_flexible_headers`, `test_upload_vulnerabilities_rejects_missing_columns`,
  `test_upload_profiles_single_object_and_validation`, `test_upload_gold_set_and_validation_end_to_end`,
  `test_upload_data_flows_through_full_pipeline`) and their bodies were manually executed and
  confirmed passing — but, as with the rest of the suite, `pytest` itself has never been run in
  this environment.

### 17.6 Still not done for this feature (update to Section 15's remaining tasks)
- **`python-multipart` has never actually been installed or exercised** — the multipart parsing
  path in FastAPI is unverified beyond "the code is structurally correct and other FastAPI
  UploadFile usage is a well-trodden path." This should be the first thing checked in a live run.
- No client-side pre-validation before upload (e.g. checking file extension before sending) — all
  validation is server-side; a wrong-format file will round-trip to the server and back before the
  user sees an error. Acceptable for a prototype, but worth noting.
- No size/row-count warning in the UI before upload (only a 5MB hint text) — the actual 413
  rejection only happens after the browser has already sent the file.
- No "preview before committing" step — an uploaded file immediately replaces the active dataset
  on successful validation; there's no staging/confirm step.
- `gold_set.csv` upload has no corresponding "download a template" affordance — a user starting
  from scratch has to infer the expected column names from the README rather than downloading a
  blank template from the UI.

*End of handoff document.*
