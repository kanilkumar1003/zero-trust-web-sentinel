"""
Threat Scoring Tool
Aggregates findings from all other tools and produces
a final risk score and threat level classification.
"""

from langchain_core.tools import tool


@tool
def compute_threat_score(
    url_report: str,
    content_report: str,
    header_report: str,
) -> str:
    """
    Compute an aggregate threat score from the individual tool reports.
    Takes the text outputs of the URL checker, content analyzer, and
    header analyzer, extracts their risk contributions, and produces
    a weighted final score with a threat level classification.
    Returns the final score, threat level, and a summary.
    """
    import re

    def extract_risk(report: str) -> int:
        """Extract the risk contribution number from a report string."""
        match = re.search(r"(?:Risk [Cc]ontribution|Risk):\s*(\d+)/100", report)
        return int(match.group(1)) if match else 0

    url_risk = extract_risk(url_report)
    content_risk = extract_risk(content_report)
    header_risk = extract_risk(header_report)

    # Weighted aggregation
    weights = {"url": 0.35, "content": 0.40, "header": 0.25}
    weighted_score = (
        url_risk * weights["url"]
        + content_risk * weights["content"]
        + header_risk * weights["header"]
    )
    final_score = min(round(weighted_score), 100)

    # Classify threat level
    if final_score <= 10:
        level = "safe"
        emoji = "🟢"
        advice = "This page appears safe. No significant threat indicators were found."
    elif final_score <= 30:
        level = "low"
        emoji = "🟡"
        advice = "Minor indicators detected. Exercise normal caution."
    elif final_score <= 55:
        level = "medium"
        emoji = "🟠"
        advice = "Several suspicious indicators found. Verify the page source before entering any information."
    elif final_score <= 80:
        level = "high"
        emoji = "🔴"
        advice = "Strong phishing/social engineering indicators detected. Avoid entering personal data."
    else:
        level = "critical"
        emoji = "⛔"
        advice = "CRITICAL THREAT: This page exhibits multiple high-confidence phishing indicators. Leave immediately."

    report = f"""
═══════════════════════════════════════
  THREAT ASSESSMENT SUMMARY
═══════════════════════════════════════
  {emoji} Threat Level : {level.upper()}
  📊 Risk Score   : {final_score}/100

  Component Breakdown:
  ├─ URL Analysis    : {url_risk}/100  (weight: {weights['url']:.0%})
  ├─ Content Analysis: {content_risk}/100  (weight: {weights['content']:.0%})
  └─ Header/Meta     : {header_risk}/100  (weight: {weights['header']:.0%})

  💡 Recommendation: {advice}
═══════════════════════════════════════
"""
    return report.strip()
