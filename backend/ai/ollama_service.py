"""
VulnSense AI - Ollama Explanation Layer

This module is OPTIONAL. The deterministic decision_engine.py is the
source of truth for ranking and is never affected by anything in this
file. Ollama is used ONLY to phrase plain-language explanations from
facts that the decision engine has already computed and verified.

Safety rules enforced here:
  - The LLM is given ONLY verified structured facts (never the raw dataset).
  - The prompt explicitly forbids inventing CVEs, versions, vendors,
    CVSS/EPSS/KEV values, or remediation steps.
  - If Ollama is unreachable, times out, or returns something unusable,
    we fall back to a deterministic template - the app must keep working.
"""
from __future__ import annotations

import os
from typing import Any

try:
    import httpx
    _HTTPX_AVAILABLE = True
except ImportError:  # pragma: no cover - environment without httpx installed
    httpx = None
    _HTTPX_AVAILABLE = False

OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3.2")
OLLAMA_TIMEOUT_SECONDS = float(os.environ.get("OLLAMA_TIMEOUT_SECONDS", "8"))

SYSTEM_PROMPT = """You are a cybersecurity triage assistant writing short, plain-language \
explanations for non-expert readers (e.g. a college administrator, not a security engineer).

You will be given VERIFIED FACTS about a single vulnerability match. You must follow these \
rules exactly:
1. Only use the facts supplied to you. Never invent or guess any fact.
2. Never invent, change, or guess a CVE number, product name, vendor name, version number, \
CVSS score, EPSS score, or KEV status. Use exactly the values given.
3. Never invent remediation/patch details beyond the safe, generic next-step categories provided.
4. Never claim the organisation is "secure" or "safe" - only describe this specific finding.
5. Never provide exploit code, attack instructions, or offensive security guidance of any kind.
6. If a fact is marked "Not available in supplied data", say it is not available - do not fill \
it in.
7. Keep your answer to 2-3 short sentences for "why it matters" and 1 short sentence for the \
next step wording. Plain English, no jargon dumps.
8. Output ONLY the explanation text. No preamble, no markdown headers, no repeating these rules.
"""


def _build_user_prompt(facts: dict[str, Any]) -> str:
    lines = [f"{k}: {v}" for k, v in facts.items()]
    return (
        "Here are the verified facts for one vulnerability match. Write:\n"
        "1) A 'why it matters' explanation (2-3 short sentences) for a non-expert reader.\n"
        "2) A concise next-step sentence, chosen only from safe defensive actions such as: "
        "verify installed version, apply vendor patch, review vendor guidance, restrict exposure, "
        "monitor the service, escalate to administrator.\n\n"
        "Facts:\n" + "\n".join(lines) +
        "\n\nRespond in this exact format:\nWHY: <text>\nNEXT: <text>"
    )


def _deterministic_fallback(facts: dict[str, Any]) -> dict[str, str]:
    """Always-available, no-network explanation built from a template. This
    is what ships if Ollama is unavailable, and it is intentionally
    conservative and generic."""
    reasons = []
    if facts.get("kev") is True:
        reasons.append("confirmed exploitation")
    if facts.get("exposure"):
        reasons.append("internet exposure")
    if facts.get("service_importance") in ("critical", "high"):
        reasons.append("the importance of the affected service")
    if not reasons:
        reasons.append("its risk score based on the visible scoring signals")

    version_note = ""
    if facts.get("match_status") in ("NEEDS VERIFICATION", "UNKNOWN"):
        version_note = " The installed version could not be confirmed, so this should be verified before acting."

    why = (
        f"This vulnerability ({facts.get('cve', 'this CVE')}) matched a technology this "
        f"organisation uses and is prioritised because of {', '.join(reasons)}.{version_note}"
    )
    next_step = "Verify the installed version and apply the vendor's security update, or review vendor guidance if a patch is not yet available."
    return {"why_it_matters": why, "next_step": next_step, "generated_by": "deterministic_fallback"}


def generate_explanation(facts: dict[str, Any]) -> dict[str, str]:
    """Generate a plain-language explanation for one candidate. Always
    returns a usable result - falls back to a deterministic template on
    any failure."""
    if not _HTTPX_AVAILABLE:
        return _deterministic_fallback(facts)

    try:
        payload = {
            "model": OLLAMA_MODEL,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": _build_user_prompt(facts)},
            ],
            "stream": False,
        }
        with httpx.Client(timeout=OLLAMA_TIMEOUT_SECONDS) as client:
            resp = client.post(f"{OLLAMA_BASE_URL}/api/chat", json=payload)
            resp.raise_for_status()
            data = resp.json()
            content = data.get("message", {}).get("content", "").strip()
            if not content:
                raise ValueError("Empty response from Ollama")

            why, next_step = "", ""
            for line in content.splitlines():
                if line.strip().upper().startswith("WHY:"):
                    why = line.split(":", 1)[1].strip()
                elif line.strip().upper().startswith("NEXT:"):
                    next_step = line.split(":", 1)[1].strip()

            if not why or not next_step:
                # Model didn't follow format - fall back rather than guess.
                raise ValueError("Ollama response did not follow expected format")

            return {"why_it_matters": why, "next_step": next_step, "generated_by": f"ollama:{OLLAMA_MODEL}"}
    except Exception:
        return _deterministic_fallback(facts)


def check_ollama_available() -> bool:
    if not _HTTPX_AVAILABLE:
        return False
    try:
        with httpx.Client(timeout=2.0) as client:
            resp = client.get(f"{OLLAMA_BASE_URL}/api/tags")
            return resp.status_code == 200
    except Exception:
        return False
