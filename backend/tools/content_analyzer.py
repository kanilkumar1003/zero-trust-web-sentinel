"""
Content Analyzer Tool
Scans page body text for phishing language patterns, urgency cues,
social engineering tactics, and credential-harvesting indicators.
"""

import re
from langchain_core.tools import tool


# ──────────────────────────────────────────────
#  Pattern databases
# ──────────────────────────────────────────────
URGENCY_PHRASES = [
    r"immediate(?:ly)?[\s\-]?(?:action|response|attention)",
    r"act\s+now",
    r"urgent(?:ly)?",
    r"your\s+account\s+(?:has\s+been|will\s+be)\s+(?:suspended|locked|closed|disabled|compromised)",
    r"within\s+\d+\s+hours?",
    r"limited\s+time",
    r"expires?\s+(?:today|soon|immediately)",
    r"failure\s+to\s+(?:respond|verify|update|comply)",
    r"unauthorized\s+(?:access|activity|transaction)",
    r"unusual\s+(?:activity|sign[\s-]?in|login)",
]

CREDENTIAL_HARVESTING = [
    r"(?:enter|verify|confirm|update|provide)\s+your\s+(?:password|credentials?|ssn|social\s+security)",
    r"(?:credit|debit)\s+card\s+(?:number|details|information)",
    r"bank\s+(?:account|routing)\s+(?:number|details)",
    r"(?:re[\s-]?)?verify\s+(?:your\s+)?identity",
    r"personal\s+(?:information|details|data)",
    r"login\s+credentials?",
    r"one[\s-]?time\s+(?:password|code|pin)",
]

IMPERSONATION_PHRASES = [
    r"(?:dear|hello)\s+(?:valued?\s+)?(?:customer|user|member|client)",
    r"(?:we\s+have\s+)?detected\s+suspicious",
    r"security\s+(?:alert|notice|warning|update|department)",
    r"(?:official|authorized|verified)\s+(?:notice|communication|message)",
    r"(?:tech|customer|it)\s+support",
    r"help\s*desk",
]

REWARD_SCAM = [
    r"(?:you(?:'ve|'re|\s+have|\s+are)?\s+)?(?:won|selected|chosen|picked)",
    r"(?:claim|collect|redeem)\s+(?:your\s+)?(?:prize|reward|winnings|gift)",
    r"congratulations",
    r"(?:free|complimentary)\s+(?:gift|iphone|laptop|vacation|cruise|money)",
    r"lottery\s+(?:winner|winning)",
    r"(?:million|thousand)\s+(?:dollar|pound|euro)",
]

THREAT_LANGUAGE = [
    r"(?:legal|criminal)\s+(?:action|proceedings|consequences)",
    r"(?:law\s+)?enforcement",
    r"(?:arrest|prosecute|warrant)",
    r"(?:fine|penalty)\s+of\s+\$",
    r"failure\s+to\s+comply",
]


def _count_pattern_matches(text: str, patterns: list[str]) -> list[str]:
    """Return list of matched pattern descriptions."""
    matches = []
    for pattern in patterns:
        found = re.findall(pattern, text, re.IGNORECASE)
        if found:
            matches.append(found[0] if isinstance(found[0], str) else found[0][0])
    return matches


@tool
def analyze_content(body_text: str) -> str:
    """
    Analyze the visible text content of a webpage for phishing
    and social engineering indicators. Checks for urgency language,
    credential harvesting attempts, impersonation, reward scams,
    and threatening language. Returns a detailed findings report.
    """
    if not body_text or len(body_text.strip()) < 20:
        return "Content Analysis:\n⚠ Insufficient text content to analyze. This itself may be suspicious (e.g., redirect page)."

    findings = []
    risk_points = 0
    text = body_text[:10000]  # cap analysis to first 10k chars

    # ── 1. Urgency language ──
    urgency_matches = _count_pattern_matches(text, URGENCY_PHRASES)
    if urgency_matches:
        findings.append(
            f"🔴 Urgency/pressure language detected ({len(urgency_matches)} instances): "
            f"'{', '.join(urgency_matches[:3])}'"
        )
        risk_points += min(len(urgency_matches) * 10, 30)

    # ── 2. Credential harvesting ──
    cred_matches = _count_pattern_matches(text, CREDENTIAL_HARVESTING)
    if cred_matches:
        findings.append(
            f"🔴 Credential harvesting language ({len(cred_matches)} instances): "
            f"'{', '.join(cred_matches[:3])}'"
        )
        risk_points += min(len(cred_matches) * 12, 35)

    # ── 3. Impersonation ──
    impersonation_matches = _count_pattern_matches(text, IMPERSONATION_PHRASES)
    if impersonation_matches:
        findings.append(
            f"⚠ Impersonation indicators ({len(impersonation_matches)} instances): "
            f"'{', '.join(impersonation_matches[:3])}'"
        )
        risk_points += min(len(impersonation_matches) * 8, 20)

    # ── 4. Reward / prize scams ──
    reward_matches = _count_pattern_matches(text, REWARD_SCAM)
    if reward_matches:
        findings.append(
            f"⚠ Reward/prize scam language ({len(reward_matches)} instances): "
            f"'{', '.join(reward_matches[:3])}'"
        )
        risk_points += min(len(reward_matches) * 10, 25)

    # ── 5. Threatening language ──
    threat_matches = _count_pattern_matches(text, THREAT_LANGUAGE)
    if threat_matches:
        findings.append(
            f"🔴 Threatening/coercive language ({len(threat_matches)} instances): "
            f"'{', '.join(threat_matches[:3])}'"
        )
        risk_points += min(len(threat_matches) * 10, 25)

    # ── 6. Excessive exclamation / caps ──
    exclamation_count = text.count("!")
    if exclamation_count > 5:
        findings.append(f"⚠ Excessive exclamation marks: {exclamation_count} found")
        risk_points += 5

    words = text.split()
    caps_words = [w for w in words if w.isupper() and len(w) > 2]
    if len(caps_words) > 10:
        findings.append(f"⚠ Excessive ALL-CAPS words: {len(caps_words)} found")
        risk_points += 5

    # ── 7. Hidden text / zero-width characters ──
    zero_width = ["\u200b", "\u200c", "\u200d", "\ufeff"]
    zw_count = sum(text.count(c) for c in zero_width)
    if zw_count > 0:
        findings.append(f"🔴 Zero-width/invisible characters detected: {zw_count}")
        risk_points += 15

    # ── Build report ──
    risk_points = min(risk_points, 100)

    if not findings:
        return "Content Analysis:\n✅ No phishing or social engineering language patterns detected.\nRisk contribution: 0/100"

    report_lines = ["Content Analysis:"]
    report_lines.extend(findings)
    report_lines.append(f"\nContent Risk Contribution: {risk_points}/100")
    return "\n".join(report_lines)
