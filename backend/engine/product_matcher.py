"""
VulnSense AI - Product/Vendor Matching

Normalises vendor/product strings and matches an organisation's declared
technology against a vulnerability record using the alias table in
config.py. Deliberately NOT a huge hard-coded vendor database - just enough
aliasing to handle common naming variance (e.g. "Apache" vs
"Apache HTTP Server").
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from engine.config import PRODUCT_ALIASES, VENDOR_ALIASES


def normalise(text: str | None) -> str:
    if not text:
        return ""
    text = text.strip().lower()
    text = re.sub(r"[^a-z0-9\s]", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def _canonical_product(product_text: str) -> str | None:
    norm = normalise(product_text)
    for canonical, aliases in PRODUCT_ALIASES.items():
        if norm == canonical or norm in [normalise(a) for a in aliases]:
            return canonical
    return None


def _canonical_vendor_group(vendor_text: str) -> set[str]:
    norm = normalise(vendor_text)
    for canonical, aliases in VENDOR_ALIASES.items():
        if norm == canonical or norm in [normalise(a) for a in aliases]:
            return set(normalise(a) for a in aliases) | {canonical}
    return {norm} if norm else set()


@dataclass
class ProductMatchResult:
    matched: bool
    match_quality: str  # "EXACT", "ALIAS", "NONE"
    canonical_product: str | None
    org_technology: dict | None


def match_product(org_tech: dict, vuln: dict) -> ProductMatchResult:
    """Determine whether an organisation technology entry refers to the
    same product as a vulnerability record, using canonical product names
    and vendor alias groups."""
    org_product_canonical = _canonical_product(org_tech.get("product", ""))
    vuln_product_canonical = _canonical_product(vuln.get("product", ""))

    org_product_norm = normalise(org_tech.get("product", ""))
    vuln_product_norm = normalise(vuln.get("product", ""))

    product_match = False
    quality = "NONE"

    if org_product_canonical and vuln_product_canonical:
        if org_product_canonical == vuln_product_canonical:
            product_match = True
            quality = "EXACT" if org_product_norm == vuln_product_norm else "ALIAS"
    elif org_product_norm and org_product_norm == vuln_product_norm:
        product_match = True
        quality = "EXACT"

    if not product_match:
        return ProductMatchResult(False, "NONE", None, None)

    # Vendor is a secondary confirmation signal, not a hard gate: some
    # datasets attribute the same product to different vendor names
    # (e.g. MySQL is credited to "Oracle" in one row and "MySQL" in
    # another). If vendor groups don't overlap at all we still allow the
    # match but it never upgrades to EXACT quality.
    org_vendor_group = _canonical_vendor_group(org_tech.get("vendor", ""))
    vuln_vendor_group = _canonical_vendor_group(vuln.get("vendor", ""))
    vendor_overlap = bool(org_vendor_group & vuln_vendor_group)

    if not vendor_overlap and quality == "EXACT":
        quality = "ALIAS"

    return ProductMatchResult(
        matched=True,
        match_quality=quality,
        canonical_product=org_product_canonical or vuln_product_canonical,
        org_technology=org_tech,
    )
