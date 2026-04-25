"""
Header & Metadata Analyzer Tool
Examines HTTP headers, meta tags, form actions, and structural
indicators for phishing red flags.
"""

import re
from urllib.parse import urlparse
from langchain_core.tools import tool


@tool
def analyze_headers_and_meta(
    url: str,
    headers: dict,
    meta_tags: dict,
    forms: list[dict],
    links: list[str],
) -> str:
    """
    Analyze HTTP headers, meta tags, page forms, and outbound links
    for phishing and security indicators. Checks for missing security
    headers, suspicious form targets, cross-domain exfiltration,
    and deceptive metadata. Returns a detailed findings report.
    """
    findings = []
    risk_points = 0
    page_domain = urlparse(url).netloc.lower()

    # ─────────────────────────────────────────
    #  1. Security Headers analysis
    # ─────────────────────────────────────────
    important_headers = {
        "content-security-policy": "Content-Security-Policy",
        "x-frame-options": "X-Frame-Options",
        "x-content-type-options": "X-Content-Type-Options",
        "strict-transport-security": "Strict-Transport-Security",
        "x-xss-protection": "X-XSS-Protection",
    }

    normalized_headers = {k.lower(): v for k, v in headers.items()} if headers else {}
    missing_headers = []
    for key, display_name in important_headers.items():
        if key not in normalized_headers:
            missing_headers.append(display_name)

    if missing_headers:
        findings.append(f"⚠ Missing security headers: {', '.join(missing_headers)}")
        risk_points += min(len(missing_headers) * 3, 15)

    # ─────────────────────────────────────────
    #  2. Suspicious redirects in headers
    # ─────────────────────────────────────────
    location = normalized_headers.get("location", "")
    if location:
        loc_domain = urlparse(location).netloc.lower()
        if loc_domain and loc_domain != page_domain:
            findings.append(f"🔴 Redirect to different domain: {loc_domain}")
            risk_points += 20

    # ─────────────────────────────────────────
    #  3. Form action analysis
    # ─────────────────────────────────────────
    if forms:
        for i, form in enumerate(forms):
            action = form.get("action", "")
            if action:
                action_domain = urlparse(action).netloc.lower()
                if action_domain and action_domain != page_domain:
                    findings.append(
                        f"🔴 Form #{i+1} submits to external domain: {action_domain}"
                    )
                    risk_points += 25

            # Check for password fields
            inputs = form.get("inputs", [])
            has_password = any(
                inp.get("type", "").lower() == "password" for inp in inputs
                if isinstance(inp, dict)
            )
            if has_password:
                findings.append(f"⚠ Form #{i+1} contains a password field")
                risk_points += 10

            # Check for hidden fields with suspicious names
            hidden_fields = [
                inp for inp in inputs
                if isinstance(inp, dict) and inp.get("type", "").lower() == "hidden"
            ]
            if len(hidden_fields) > 3:
                findings.append(
                    f"⚠ Form #{i+1} has {len(hidden_fields)} hidden fields — possible data exfiltration"
                )
                risk_points += 10

    # ─────────────────────────────────────────
    #  4. Meta tag analysis
    # ─────────────────────────────────────────
    if meta_tags:
        # Auto-refresh redirect
        refresh = meta_tags.get("http-equiv-refresh", meta_tags.get("refresh", ""))
        if refresh and "url=" in str(refresh).lower():
            findings.append(f"🔴 Meta refresh redirect detected: {refresh}")
            risk_points += 20

        # Robots noindex (hiding from search engines)
        robots = meta_tags.get("robots", "").lower()
        if "noindex" in robots and "nofollow" in robots:
            findings.append("⚠ Page hidden from search engines (noindex, nofollow)")
            risk_points += 10

    # ─────────────────────────────────────────
    #  5. Outbound link analysis
    # ─────────────────────────────────────────
    if links:
        external_links = []
        for link in links[:100]:  # cap at 100 links
            try:
                link_domain = urlparse(link).netloc.lower()
                if link_domain and link_domain != page_domain:
                    external_links.append(link_domain)
            except Exception:
                continue

        unique_external = set(external_links)

        if len(unique_external) > 15:
            findings.append(
                f"⚠ High number of external domains linked: {len(unique_external)}"
            )
            risk_points += 5

        # Data URI links
        data_links = [l for l in links if l.strip().startswith("data:")]
        if data_links:
            findings.append(f"🔴 {len(data_links)} data: URI link(s) found — possible payload delivery")
            risk_points += 15

        # javascript: links
        js_links = [l for l in links if l.strip().lower().startswith("javascript:")]
        if js_links:
            findings.append(f"⚠ {len(js_links)} javascript: link(s) found")
            risk_points += 10

    # ── Build report ──
    risk_points = min(risk_points, 100)

    if not findings:
        return (
            "Header & Metadata Analysis:\n"
            "✅ No suspicious indicators in headers, forms, or metadata.\n"
            "Risk contribution: 0/100"
        )

    report_lines = ["Header & Metadata Analysis:"]
    report_lines.extend(findings)
    report_lines.append(f"\nHeader/Meta Risk Contribution: {risk_points}/100")
    return "\n".join(report_lines)
