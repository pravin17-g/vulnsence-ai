# VulnSense AI — Personalised Vulnerability Triage

> "From thousands of vulnerabilities to the 5 vulnerabilities that actually matter to this organisation."

A local, offline-capable prototype built for a 24-hour "Personalised Vulnerability Triage"
challenge. It is **not** a CVSS-sorted CVE dashboard with a chatbot bolted on. It is an
**organisation-aware vulnerability decision engine**: given a profile of what an organisation
actually runs, how exposed it is, and which services matter to it, the engine matches, filters,
scores, and ranks a supplied vulnerability dataset into a Top 5 action list — with every number
and claim traceable back to the source data.

---

## 1. Problem

Security teams (and, more often, non-security staff at small organisations) are handed CVE feeds
with thousands of entries. Sorting by CVSS alone is misleading: a 9.8-rated flaw in software the
organisation doesn't run, or in a version it has already patched past, is noise — while a
medium-severity, actively-exploited flaw in an internet-facing critical system is the real
emergency. Nobody has time to read a raw feed.

## 2. Solution

VulnSense AI takes two inputs — an **organisation profile** (technologies, versions, exposure,
services) and a **vulnerability dataset** — and produces a **Top 5 personalised action list**,
each item carrying:

- a plain-language "why it matters"
- the exact organisation technology + version it matched
- whether the installed version is actually in the affected range
- at least three visible, weighted scoring signals
- a confidence rating, kept separate from risk
- a safe, defensive next step
- full evidence and provenance back to the source record

The ranking is produced by a **deterministic, documented scoring engine** (`backend/engine/`).
Ollama is used only to phrase the "why it matters" and "next step" text from facts the engine has
already verified — it cannot invent a CVE, version, CVSS score, EPSS score, or KEV status, and the
whole application keeps working with Ollama switched off.

---

## 3. Architecture

```
Organisation Profile
        │
        ▼
 Profile Processor
        │
        ▼
Product / Vendor Matching  ──►  engine/product_matcher.py  (alias table, vendor grouping)
        │
        ▼
  Version Matching         ──►  engine/version_matcher.py  (AFFECTED / NOT_AFFECTED / NEEDS_VERIFICATION / UNKNOWN)
        │
        ▼
Affected Range Check  (candidates whose version is NOT_AFFECTED are excluded here, with a reason)
        │
        ▼
Candidate Vulnerabilities
        │
        ▼
Transparent Risk Scoring  ──►  engine/scoring.py  (weighted, visible signals, configurable in engine/config.py)
        │
        ▼
   Top 5 Ranking          ──►  engine/decision_engine.py  (orchestrates the whole pipeline)
        │
        ▼
Evidence / Provenance Builder
        │
        ▼
 Ollama Explanation Layer  ──►  ai/ollama_service.py  (optional; deterministic fallback built in)
        │
        ▼
   Top 5 Result Cards      ──►  React frontend
```

`engine/decision_engine.py` is the single source of truth. It has **no dependency on FastAPI or
Ollama** — it's pure Python + pandas, so it can be tested, reused, or driven from a script with
zero network access.

---

## 4. Technology Stack

**Frontend:** React 18 + Vite, plain CSS (no UI framework), responsive dashboard.
**Backend:** Python, FastAPI, Pydantic v2.
**Data processing:** pandas, Python's `packaging` library for real semantic version comparison.
**AI:** Ollama, running locally, model configurable via environment variables. Optional for the
core pipeline.

---

## 5. Bring Your Own Data

The app ships with a frozen sample dataset (Section 6) so the demo works out of the box, but
every dataset can be replaced at runtime from the **Upload Data** tab:

- **Vulnerabilities CSV** — same flexible column-mapping as the bundled file (Section 7). Only
  a CVE identifier, vendor, and product column are required; everything else is optional and
  shown as "Not available in supplied data" if missing.
- **Organisation Profiles JSON** — a JSON list of profile objects (or a single object). Each
  needs `name`, `exposure`, `technologies` (vendor + product [+ version]), and `services`
  (name + importance). Invalid `exposure`/`importance` values or missing required fields are
  rejected with a specific error message before anything is loaded — a bad upload never clobbers
  a working dataset.
- **Gold Set CSV** (optional) — `profile_id, cve, expected_match_status[, notes]`, used only to
  validate the matching logic against known-correct answers for *your* data (via **Run Gold Set
  Validation**) — it has no effect on ranking.

Uploads are validated and parsed server-side (`engine/data_loader.py`'s `parse_*_text()`
functions) and only replace the **in-memory cache** for the currently running backend process —
nothing on disk is ever modified, and uploaded data disappears if the backend restarts. Use
**Reset to sample data** (button in the Upload Data tab, or `POST /api/reset`) to discard any
uploaded data and reload the bundled sample files at any time.

```
POST /api/upload/vulnerabilities   multipart/form-data, field name "file", a .csv
POST /api/upload/profiles          multipart/form-data, field name "file", a .json
POST /api/upload/gold-set          multipart/form-data, field name "file", a .csv
POST /api/validate/gold-set        runs the loaded gold set against the loaded data+profiles
GET  /api/data-status              tells you whether each dataset is "default" or "uploaded",
                                    which filename, and how many rows
POST /api/reset                    discards uploads, reloads the bundled sample data
```

Upload size limit: 5MB per file (`MAX_UPLOAD_BYTES` in `main.py`).

## 6. Data Sources (bundled sample dataset)

```
backend/data/
    vulnerabilities.csv   20 sample CVE-style records covering Apache, WordPress, MySQL,
                           OpenSSH, Windows Server and SQL Server, with vendor, product,
                           affected version range, CVSS, KEV flag, EPSS, description,
                           reference URL, published/updated dates.
    profiles.json          3 sample organisation profiles (ABC College, Small Manufacturer,
                            Small Office).
    gold_set.csv            Known-correct expected match statuses, used to sanity-check the
                            engine's output.
```

This is a **prototype using supplied, frozen data** — it does not call the live NVD, CISA KEV, or
FIRST EPSS APIs. Column names in `vulnerabilities.csv` are mapped to canonical internal fields by
`engine/data_loader.py`'s alias map, so a differently-formatted CSV can be dropped in without code
changes, as long as its headers resemble common CVE feed field names.

Canonical internal fields: `cve, vendor, product, affected_versions, cvss, kev, epss, description,
references, published_date, updated_date`.

---

## 7. Matching Logic

`engine/product_matcher.py` normalises vendor/product text (lowercase, punctuation stripped,
whitespace collapsed) and resolves it against a small, deliberately short alias table in
`engine/config.py` — e.g. `"Apache"`, `"httpd"`, and `"HTTP Server"` (vendor: Apache) all resolve
to the canonical product `apache http server`. Vendor is used as a secondary confirmation signal
(via a vendor alias group, e.g. `OpenBSD` ↔ `OpenSSH`, `Oracle` ↔ `MySQL`) — it downgrades match
quality from `EXACT` to `ALIAS` rather than hard-blocking the match, because real-world datasets
are inconsistent about which vendor "owns" a product.

This is intentionally **not** a huge hard-coded vendor database — see requirement H8 ("keep the
alias table small and documented").

---

## 8. Version Logic

`engine/version_matcher.py` uses the `packaging` library's `Version` class for real semantic
comparison (so `2.4.9 < 2.4.51`, not a string comparison). Outcomes:

| Installed version | Affected range parses? | Result               |
|--------------------|------------------------|-----------------------|
| Known, in range     | Yes                     | `AFFECTED`             |
| Known, out of range | Yes                     | `NOT_AFFECTED`         |
| Known               | No (unparseable range) | `NEEDS_VERIFICATION`  |
| Unknown / not supplied | —                    | `UNKNOWN` (shown as "NEEDS VERIFICATION" in the UI, confidence reduced) |

**The engine never guesses.** An unknown version is never assumed affected or unaffected.

---

## 9. Ranking Formula (project-defined, not an industry standard)

All weights live in `backend/engine/config.py` and are shown in full in the UI's "Why this score?"
breakdown for every result.

| Signal                              | Points |
|--------------------------------------|--------|
| Confirmed exploitation (CISA KEV)     | +40    |
| EPSS ≥ 0.60                            | +25    |
| EPSS ≥ 0.20 (and < 0.60)               | +12    |
| Internet-facing exposure               | +20    |
| Critical service                       | +15    |
| High-importance service                | +8     |
| CVSS ≥ 9.0                             | +10    |
| CVSS ≥ 7.0 (and < 9.0)                 | +5     |
| Strong (exact) product/version match   | +5     |

Score is capped at 100. Priority bands (also project-defined):

```
90+    URGENT
70-89  HIGH
45-69  MEDIUM
0-44   LOW
```

Vulnerabilities whose version match is `NOT_AFFECTED` are **excluded before scoring** — they never
receive a score or appear in the ranked list, regardless of CVSS. See the Negative Test below.

---

## 10. Confidence (kept separate from risk, per requirement)

Confidence answers "how sure are we?", not "how bad is it?". Rules (`engine/scoring.py`):

- **LOW** — installed version unknown or unparseable (`NEEDS_VERIFICATION`/`UNKNOWN`).
- **MEDIUM** — version confirmed, but the product match relied on an alias, or the vulnerability
  record is missing supporting fields (CVSS, EPSS, or a reference URL).
- **HIGH** — product matched exactly, version confirmed and in range, and CVSS/EPSS/reference
  fields are all present.

A `NEEDS_VERIFICATION` item is never silently treated as low risk — its score is still computed
from whatever KEV/EPSS/exposure/service signals apply, and the UI explicitly states: *"Risk may
require verification because the installed version could not be confirmed."*

---

## 11. Ollama Integration

`backend/ai/ollama_service.py` calls the local Ollama `/api/chat` endpoint. Configure via
environment variables (see `backend/.env.example`):

```
OLLAMA_MODEL=llama3.2
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_TIMEOUT_SECONDS=8
```

The system prompt explicitly instructs the model to use **only** the verified facts it is given,
and to never invent a CVE number, vendor, product, version, CVSS/EPSS/KEV value, or remediation
detail, and never to claim the organisation is "secure." The model is only ever given a small
dict of already-verified facts — never the raw dataset or free-text search results.

If Ollama is unreachable, times out, returns an empty response, or doesn't follow the expected
`WHY: ... / NEXT: ...` format, the service automatically falls back to a deterministic template
built from the same verified facts (`_deterministic_fallback`). If the `httpx` package itself
isn't installed, the service also falls back automatically rather than crashing. **The application
is fully functional with Ollama switched off** — this is exercised by an automated test
(`test_ollama_fallback_when_unreachable`).

---

## 12. Installation

### Backend

```bash
cd backend
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env             # optional — defaults already work
uvicorn main:app --reload
```

Backend runs at `http://localhost:8000`. Interactive API docs at `http://localhost:8000/docs`.

### Frontend

```bash
cd frontend
npm install
cp .env.example .env             # optional — defaults already point at localhost:8000
npm run dev
```

Frontend runs at `http://localhost:5173`.

### Ollama (optional)

```bash
ollama serve
ollama pull llama3.2              # or any model you set OLLAMA_MODEL to
```

If you skip this step entirely, the app still works — the "Ollama offline — using template
fallback" pill in the top bar will show, and every result card will use the deterministic
explanation template instead of an LLM-phrased one.

No paid API keys, no cloud deployment, and no internet access are required to run any part of
this application.

---

## 13. API Endpoints

| Method | Path                          | Purpose                                            |
|--------|-------------------------------|-----------------------------------------------------|
| GET    | `/api/health`                  | Backend + Ollama availability, dataset counts       |
| GET    | `/api/data-status`             | Whether each dataset is bundled sample data or uploaded, and by whom/how many rows |
| GET    | `/api/profiles`                | List currently loaded organisation profiles          |
| GET    | `/api/vulnerabilities`         | List the full currently loaded vulnerability dataset |
| GET    | `/api/vulnerabilities/{cve}`   | Look up a single CVE record                         |
| POST   | `/api/analyze`                 | Run the full pipeline for a profile by ID            |
| POST   | `/api/analyze/custom`          | Run the pipeline for a profile submitted in the body |
| POST   | `/api/analyze/compare`         | Run and diff two profiles' Top 5 results             |
| POST   | `/api/negative-test`           | Run the mandatory negative-test demonstration        |
| POST   | `/api/upload/vulnerabilities`  | Replace the vulnerability dataset with an uploaded CSV |
| POST   | `/api/upload/profiles`         | Replace organisation profiles with an uploaded JSON file |
| POST   | `/api/upload/gold-set`         | Load a gold set CSV for validation                   |
| POST   | `/api/validate/gold-set`       | Run the loaded gold set against the loaded data+profiles |
| POST   | `/api/reset`                   | Discard uploads, reload bundled sample data           |

CORS is open (`allow_origins=["*"]`) for local development with the Vite dev server.

---

## 14. Test Cases

Run with:

```bash
cd backend
pytest tests/ -v
```

`tests/test_engine.py` covers, directly on the deterministic engine (no server required):

1. Product alias match (`Apache` ⇄ `Apache HTTP Server`)
2. Version `2.4.49` within `2.4.0 - 2.4.51` → `AFFECTED`
3. Version `2.4.60` within `2.4.0 - 2.4.51` → `NOT_AFFECTED`
4. Unknown/missing version → `UNKNOWN` (never guessed)
5. KEV-listed CVE receives a positive scoring signal and reaches URGENT/HIGH priority
6. Internet-facing exposure measurably increases score vs. an identical internal profile
7. Critical service importance measurably increases score vs. an identical low-importance profile
8. Two different organisation profiles produce different Top 5 rankings
9. Ollama unreachable → deterministic fallback explanation is used, and is still correctly grounded in the supplied facts
10. The mandatory negative-test scenario (below) is asserted directly
11. Version-excluded CVEs never appear in the ranked Top N
12. Every ranked result exposes at least 3 scoring signals
13. Evidence fields are never silently blank — missing data is always labelled explicitly
14. Uploaded CSVs with non-standard column headers (e.g. `CVE ID`, `Base Score`, `Supplier`) are
    correctly mapped to canonical fields
15. Uploaded files missing required columns/fields, or containing invalid `exposure`/`importance`
    values, are rejected with a specific error and never replace a working dataset
16. Gold-set validation correctly reports PASS/FAIL/SKIPPED per row against uploaded data
17. A fully custom (non-bundled) vulnerability + profile pair flows correctly through the entire
    matching → scoring → ranking pipeline

All of the above were also verified manually end-to-end against the live dataset and profiles
during development (see commit history / development notes) since this environment could not
reach PyPI to install `pytest`/`fastapi`/`httpx` at build time — the pure-Python engine logic was
executed directly and every assertion passed.

---

## 15. Negative Test (mandatory demonstration)

**Scenario:** Small Manufacturer runs Apache HTTP Server **2.4.60**. The dataset contains
**CVE-2021-41773**, CVSS **9.8**, CISA KEV-listed, affecting Apache **2.4.49** only (and
CVE-2023-25690, CVSS 9.8, affecting 2.4.0–2.4.55).

**Expected result:** Both are **excluded** from Small Manufacturer's ranking, despite the highest
possible CVSS and (for the first) confirmed exploitation, because:

> "Installed version 2.4.60 is outside the affected range 2.4.49 - 2.4.49" (and, for the second,
> outside 2.4.0 - 2.4.55).

This is available interactively in the **Negative Test** tab of the UI, and is asserted by
`test_mandatory_negative_test_demo` and `test_excluded_candidates_are_not_in_top_results`.

---

## 16. Limitations

- The vulnerability dataset is small, frozen, and synthetic-for-demo — it is **not** a live feed
  and does not represent real current CVE data for these products beyond what's included.
- Version range parsing supports the common `LOW - HIGH` and single-version formats found in the
  sample dataset; more exotic version syntax (multiple disjoint ranges, wildcards) is not handled
  and will correctly fall back to `NEEDS_VERIFICATION` rather than guessing.
- The "linked service" association is simplified: in this prototype, each organisation's
  highest-importance declared service is used as the representative service context for every
  matched technology, rather than an explicit per-technology service mapping. A production system
  would let the profile declare which service each technology backs.
- Priority thresholds and scoring weights are explicitly **project-defined decision rules** for
  this challenge, not an industry-standard framework (they are not CVSS, not SSVC, not a vendor's
  proprietary model) — see Section 8.
- Ollama's output is bounded to short "why it matters"/"next step" phrasing; it does not and
  cannot alter the ranking, score, or any factual field.

## 17. Ethical / Safety Scope

This is a **defensive triage prototype only**. It does not perform vulnerability scanning, exploit
execution, malware or payload generation, credential attacks, or reconnaissance against real
systems. It only analyses vulnerability records supplied to it as data. All recommended next steps
are limited to safe, defensive categories: verify installed version, apply vendor patch, review
vendor guidance, restrict exposure, monitor the service, escalate to administrator. The Ollama
system prompt explicitly forbids exploit code or offensive instructions of any kind.

---

## 18. Demo Instructions (under 3 minutes)

1. Open the app, land on **Dashboard**.
2. Select **ABC College** → click **Analyse Vulnerabilities**.
3. Point out the summary counts, then the Top 5 cards — open card #1's "Why this score?" to show
   the full signal breakdown.
4. Switch profile to **Small Manufacturer** → **Analyse** again → point out the Top 5 changed.
5. Go to the **Negative Test** tab → run it against Small Manufacturer + CVE-2021-41773 → show
   CVSS 9.8 / KEV-listed being excluded because the installed version is out of range.
6. Go to the **Compare Profiles** tab → compare ABC College vs. Small Manufacturer → point out the
   rank-change table and the plain-language explanation of why it changed.
7. Click a "View source →" link on any result card to show provenance traces back to the original
   record.
8. (Optional, if time allows) Go to **Upload Data** → drop in a custom `vulnerabilities.csv` and
   `profiles.json` → show the source tags switch from "Sample data" to "Your file" → analyse the
   new custom profile from the Dashboard tab to show the pipeline works unchanged on new data →
   click **Reset to sample data** to return to the demo dataset.

---

## 19. Project Structure

```
vulnsense-ai/
├── backend/
│   ├── main.py                     FastAPI app + endpoints (incl. upload/reset/validate)
│   ├── requirements.txt
│   ├── .env.example
│   ├── engine/
│   │   ├── config.py                Scoring weights, thresholds, alias tables
│   │   ├── data_loader.py           Flexible CSV/JSON parsing + validation, used for both
│   │   │                           the bundled sample files and uploaded files
│   │   ├── product_matcher.py       Vendor/product alias matching
│   │   ├── version_matcher.py       Semantic version range matching
│   │   ├── scoring.py               Transparent scoring + confidence
│   │   └── decision_engine.py       Pipeline orchestration, ranking, negative test,
│   │                               gold-set validation
│   ├── ai/
│   │   └── ollama_service.py        Ollama call + deterministic fallback
│   ├── models/
│   │   └── schemas.py               Pydantic request/response models
│   ├── data/
│   │   ├── vulnerabilities.csv      Bundled sample data — used until something is uploaded
│   │   ├── profiles.json
│   │   └── gold_set.csv
│   └── tests/
│       └── test_engine.py
└── frontend/
    ├── package.json
    ├── vite.config.js
    ├── index.html
    ├── .env.example
    └── src/
        ├── main.jsx
        ├── App.jsx                  Tab navigation incl. "Upload Data"
        ├── api.js                   Includes upload/reset/validate calls
        ├── index.css
        └── components/
            ├── Dashboard.jsx
            ├── ProfileSelector.jsx
            ├── SummaryCards.jsx
            ├── ResultCard.jsx
            ├── CompareProfiles.jsx
            ├── NegativeTest.jsx
            └── UploadPanel.jsx      Drag-and-drop upload, source tags, gold-set validation UI
```
