"""
VulnSense AI - Central configuration for the deterministic decision engine.

Every number in this file is a PROJECT-DEFINED decision rule, not an
industry standard. The README explains this. Keeping all weights and
thresholds in one place is what makes the ranking "transparent": nothing
about how a score is computed lives outside this file or scoring.py.
"""

# ---------------------------------------------------------------------------
# SCORING WEIGHTS
# Each signal contributes points to the final risk score (0-100+, capped).
# ---------------------------------------------------------------------------
SCORING_WEIGHTS = {
    "kev_confirmed_exploitation": 40,   # CISA KEV listed / confirmed exploitation
    "epss_high": 25,                    # EPSS >= EPSS_HIGH_THRESHOLD
    "epss_medium": 12,                  # EPSS >= EPSS_MEDIUM_THRESHOLD
    "internet_facing": 20,              # organisation exposure includes this tech
    "critical_service": 15,             # affects a "critical" importance service
    "high_service": 8,                  # affects a "high" importance service
    "cvss_critical": 10,                # CVSS >= 9.0
    "cvss_high": 5,                     # CVSS >= 7.0
    "strong_product_match": 5,          # exact vendor+product alias match (not fuzzy)
}

EPSS_HIGH_THRESHOLD = 0.60
EPSS_MEDIUM_THRESHOLD = 0.20

CVSS_CRITICAL_THRESHOLD = 9.0
CVSS_HIGH_THRESHOLD = 7.0

# ---------------------------------------------------------------------------
# PRIORITY THRESHOLDS
# Project-defined bands mapping a numeric score to a human priority label.
# ---------------------------------------------------------------------------
PRIORITY_THRESHOLDS = [
    ("URGENT", 90),
    ("HIGH", 70),
    ("MEDIUM", 45),
    ("LOW", 0),
]

# ---------------------------------------------------------------------------
# CONFIDENCE RULES (kept separate from risk score by design - see req. #13)
# ---------------------------------------------------------------------------
CONFIDENCE_LEVELS = {
    "HIGH": "Product confidently matched, version known, affected range verified, "
            "evidence fields available.",
    "MEDIUM": "Product matched but some uncertainty exists (e.g. partial evidence "
               "fields, alias-based match).",
    "LOW": "Version unknown, incomplete vulnerability record, or weak product match.",
}

# ---------------------------------------------------------------------------
# PRODUCT ALIAS TABLE (kept intentionally small & documented, per req. #8)
# Keys are canonical product names. Values are alternative names/spellings
# that should resolve to the same canonical product during matching.
# ---------------------------------------------------------------------------
PRODUCT_ALIASES = {
    "apache http server": [
        "apache", "apache http server", "apache httpd", "httpd", "apache2", "http server"
    ],
    "openssh": [
        "openssh", "open ssh", "ssh"
    ],
    "wordpress": [
        "wordpress", "wp"
    ],
    "mysql": [
        "mysql", "mysql server", "oracle mysql"
    ],
    "windows server": [
        "windows server", "windows", "win server", "microsoft windows server"
    ],
    "sql server": [
        "sql server", "mssql", "microsoft sql server"
    ],
}

# Vendor aliases: some datasets list the "vendor" differently for the same
# real-world product family (e.g. MySQL is sometimes attributed to "Oracle"
# and sometimes to "MySQL" itself, OpenSSH to "OpenBSD"). We normalise these
# so vendor differences alone don't break a legitimate product match.
VENDOR_ALIASES = {
    "oracle": ["oracle", "mysql"],
    "mysql": ["mysql", "oracle"],
    "openbsd": ["openbsd", "openssh"],
    "microsoft": ["microsoft"],
    "apache": ["apache"],
    "wordpress": ["wordpress"],
}

# ---------------------------------------------------------------------------
# EXPOSURE MAPPING
# How an organisation's declared exposure setting is interpreted per-tech.
# "internet-facing" and "mixed" both count as *possible* internet exposure
# for any technology backing a service; "internal" never grants the
# internet_facing signal.
# ---------------------------------------------------------------------------
EXPOSURE_GRANTS_INTERNET_SIGNAL = {"internet-facing", "mixed"}

TOP_N_RESULTS = 5
