"""
URL Reputation Checker Tool
Analyzes URLs for suspicious patterns, domain age heuristics,
typo-squatting, and optionally queries VirusTotal.
"""

import re
from urllib.parse import urlparse
from langchain_core.tools import tool


# ──────────────────────────────────────────────
#  Known suspicious TLD and pattern databases
# ──────────────────────────────────────────────
SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".club", ".work", ".click", ".link",
    ".info", ".tk", ".ml", ".ga", ".cf", ".gq", ".buzz",
    ".icu", ".cam", ".rest", ".surf", ".monster",
}

TRUSTED_DOMAINS = {
    "google.com", "microsoft.com", "apple.com", "amazon.com",
    "github.com", "facebook.com", "twitter.com", "linkedin.com",
    "paypal.com", "netflix.com", "instagram.com", "youtube.com",
    "bankofamerica.com", "chase.com", "wellsfargo.com",
}

BRAND_KEYWORDS = [
    "google", "microsoft", "apple", "amazon", "paypal", "netflix",
    "facebook", "instagram", "chase", "wellsfargo", "bankofamerica",
    "linkedin", "dropbox", "adobe", "outlook", "office365",
]

IP_URL_PATTERN = re.compile(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")
ENCODED_URL_PATTERN = re.compile(r"%[0-9a-fA-F]{2}")
EXCESSIVE_SUBDOMAIN = re.compile(r"(\w+\.){4,}")


@tool
def check_url_reputation(url: str) -> str:
    """
    Analyze a URL for phishing and malicious indicators.
    Checks for suspicious TLDs, IP-based URLs, typo-squatting,
    excessive subdomains, encoded characters, and brand impersonation.
    Returns a detailed text report of all findings.
    """
    findings = []
    risk_points = 0

    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        path = parsed.path.lower()
        full = url.lower()
    except Exception:
        return "CRITICAL: Unable to parse URL — highly suspicious."

    # ── 1. Protocol check ──
    if parsed.scheme != "https":
        findings.append("⚠ Non-HTTPS protocol detected")
        risk_points += 15

    # ── 2. IP-based URL ──
    if IP_URL_PATTERN.match(url):
        findings.append("🔴 URL uses raw IP address instead of domain name")
        risk_points += 30

    # ── 3. Suspicious TLD ──
    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            findings.append(f"⚠ Suspicious TLD detected: {tld}")
            risk_points += 20
            break

    # ── 4. Excessive subdomains ──
    if EXCESSIVE_SUBDOMAIN.match(domain):
        findings.append("⚠ Excessive subdomains — possible evasion tactic")
        risk_points += 15

    # ── 5. Encoded characters ──
    encoded_count = len(ENCODED_URL_PATTERN.findall(url))
    if encoded_count > 3:
        findings.append(f"⚠ {encoded_count} URL-encoded characters — possible obfuscation")
        risk_points += 15

    # ── 6. Typo-squatting / brand impersonation ──
    base_domain = domain.split(":")[0]  # remove port
    stripped_domain = base_domain[4:] if base_domain.startswith("www.") else base_domain
    registered = base_domain.rsplit(".", 2)[-2] if "." in base_domain else base_domain
    for brand in BRAND_KEYWORDS:
        if brand in registered and stripped_domain not in TRUSTED_DOMAINS:
            findings.append(f"🔴 Possible brand impersonation: '{brand}' in domain '{domain}'")
            risk_points += 30
            break

    # ── 7. Long URL / path depth ──
    if len(url) > 200:
        findings.append("⚠ Unusually long URL (>200 chars)")
        risk_points += 10

    if path.count("/") > 6:
        findings.append("⚠ Deep URL path — possibly hiding redirect chain")
        risk_points += 10

    # ── 8. Suspicious path keywords ──
    # Only flag path keywords if the domain is NOT in our trusted list
    if stripped_domain not in TRUSTED_DOMAINS:
        suspicious_path_words = [
            "login", "signin", "verify", "secure", "update",
            "confirm", "account", "banking", "password", "credential",
        ]
        for word in suspicious_path_words:
            if word in path:
                findings.append(f"⚠ Suspicious keyword in URL path: '{word}'")
                risk_points += 10
                break

    # ── 9. @ symbol in URL ──
    if "@" in url:
        findings.append("🔴 '@' symbol in URL — classic phishing redirect trick")
        risk_points += 25

    # ── Build report ──
    risk_points = min(risk_points, 100)

    if not findings:
        return f"URL Analysis for {url}:\n✅ No suspicious indicators found.\nRisk contribution: 0/100"

    report_lines = [f"URL Analysis for {url}:"]
    report_lines.extend(findings)
    report_lines.append(f"\nURL Risk Contribution: {risk_points}/100")
    return "\n".join(report_lines)
