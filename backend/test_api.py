"""
End-to-end API test for Zero-Trust Sentinel backend.
Tests all endpoints and the individual tool functions directly.
"""

import asyncio
import json
import sys
import httpx


API_BASE = "http://localhost:8000"


# ─── Test Data ───
SAFE_PAGE = {
    "url": "https://www.google.com/search?q=weather",
    "title": "weather - Google Search",
    "body_text": "Weather forecast for your area. Today will be sunny with highs of 75F.",
    "links": ["https://www.google.com", "https://maps.google.com", "https://news.google.com"],
    "forms": [{"action": "https://www.google.com/search", "method": "GET", "inputs": [{"type": "text", "name": "q", "id": "search-input", "placeholder": "Search"}]}],
    "meta_tags": {"description": "Google Search"},
    "headers": {},
    "sender_info": None,
    "raw_html_snippet": "",
}

PHISHING_PAGE = {
    "url": "https://secure-paypal-login.xyz/verify/account",
    "title": "PayPal - Verify Your Account",
    "body_text": (
        "Dear valued customer, Your account has been suspended due to unusual activity. "
        "Please verify your identity immediately by entering your password. "
        "Failure to respond within 24 hours will result in permanent account closure. "
        "Act now to avoid legal action! Unauthorized access was detected. "
        "Confirm your credentials to restore access. You won a prize!"
    ),
    "links": [
        "https://secure-paypal-login.xyz/verify",
        "https://evil-site.tk/redirect",
        "javascript:void(0)",
    ],
    "forms": [
        {
            "action": "https://evil-site.tk/steal",
            "method": "POST",
            "inputs": [
                {"type": "email", "name": "email", "id": "user-email", "placeholder": "Email"},
                {"type": "password", "name": "pass", "id": "user-pass", "placeholder": "Password"},
                {"type": "hidden", "name": "token1", "id": "", "placeholder": ""},
                {"type": "hidden", "name": "token2", "id": "", "placeholder": ""},
                {"type": "hidden", "name": "token3", "id": "", "placeholder": ""},
                {"type": "hidden", "name": "token4", "id": "", "placeholder": ""},
            ],
        }
    ],
    "meta_tags": {"robots": "noindex, nofollow"},
    "headers": {},
    "sender_info": None,
    "raw_html_snippet": "",
}


def header(title: str):
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}")


def result(label: str, passed: bool, detail: str = ""):
    icon = "✅" if passed else "❌"
    msg = f"  {icon} {label}"
    if detail:
        msg += f" — {detail}"
    print(msg)
    return passed


async def main():
    all_passed = True
    
    async with httpx.AsyncClient(timeout=10.0) as client:
        
        # ═══════════════════════════════════════
        #  1. Root endpoint
        # ═══════════════════════════════════════
        header("1. Root Endpoint (GET /)")
        try:
            r = await client.get(f"{API_BASE}/")
            data = r.json()
            p1 = result("Status 200", r.status_code == 200, f"Got {r.status_code}")
            p2 = result("Service name", data.get("service") == "Zero-Trust Web Sentinel")
            p3 = result("Status operational", data.get("status") == "operational")
            p4 = result("Version present", "version" in data, data.get("version", ""))
            all_passed &= p1 and p2 and p3 and p4
        except Exception as e:
            result("Root endpoint reachable", False, str(e))
            all_passed = False

        # ═══════════════════════════════════════
        #  2. Health endpoint
        # ═══════════════════════════════════════
        header("2. Health Endpoint (GET /health)")
        try:
            r = await client.get(f"{API_BASE}/health")
            data = r.json()
            p1 = result("Status 200", r.status_code == 200)
            p2 = result("Status healthy", data.get("status") == "healthy")
            p3 = result("LLM provider present", "llm_provider" in data, data.get("llm_provider"))
            p4 = result("API key configured", data.get("api_key_configured") == True)
            all_passed &= p1 and p2 and p3 and p4
        except Exception as e:
            result("Health endpoint", False, str(e))
            all_passed = False

        # ═══════════════════════════════════════
        #  3. Analyze endpoint — validation
        # ═══════════════════════════════════════
        header("3. Analyze Endpoint — Input Validation")
        try:
            # Missing URL should return 400 or 422
            r = await client.post(f"{API_BASE}/analyze", json={"title": "test"})
            p1 = result("Missing URL returns error", r.status_code in (400, 422), f"Got {r.status_code}")
            all_passed &= p1
        except Exception as e:
            result("Validation test", False, str(e))
            all_passed = False

        # ═══════════════════════════════════════
        #  4. Analyze endpoint — response schema
        # ═══════════════════════════════════════
        header("4. Analyze Endpoint — Schema Test (with phishing payload)")
        try:
            r = await client.post(
                f"{API_BASE}/analyze",
                json=PHISHING_PAGE,
                timeout=120.0,
            )
            p1 = result("Status 200", r.status_code == 200, f"Got {r.status_code}")
            data = r.json()
            
            # Check required fields in response
            required_fields = ["threat_level", "risk_score", "summary", "indicators", "recommendations", "agent_reasoning"]
            for field in required_fields:
                p = result(f"Field '{field}' present", field in data)
                all_passed &= p
            
            # Check threat_level is valid enum
            valid_levels = ["safe", "low", "medium", "high", "critical"]
            p = result(
                "Valid threat_level",
                data.get("threat_level") in valid_levels,
                f"Got '{data.get('threat_level')}'"
            )
            all_passed &= p
            
            # Check risk_score is in range
            score = data.get("risk_score", -1)
            p = result("risk_score in range [0,100]", 0 <= score <= 100, f"Got {score}")
            all_passed &= p
            
            # Check indicators is a list
            p = result("indicators is list", isinstance(data.get("indicators"), list), f"Count: {len(data.get('indicators', []))}")
            all_passed &= p
            
            # Print full response for inspection
            print(f"\n  📋 Full Response:")
            print(f"     threat_level: {data.get('threat_level')}")
            print(f"     risk_score:   {data.get('risk_score')}")
            print(f"     summary:      {data.get('summary', '')[:120]}...")
            print(f"     indicators:   {len(data.get('indicators', []))} found")
            print(f"     recs:         {len(data.get('recommendations', []))} found")

        except Exception as e:
            result("Analyze endpoint", False, str(e))
            all_passed = False

        # ═══════════════════════════════════════
        #  5. CORS headers
        # ═══════════════════════════════════════
        header("5. CORS Configuration")
        try:
            r = await client.options(
                f"{API_BASE}/analyze",
                headers={
                    "Origin": "chrome-extension://test",
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "Content-Type",
                },
            )
            has_cors = "access-control-allow-origin" in r.headers
            p = result("CORS headers present", has_cors, r.headers.get("access-control-allow-origin", "missing"))
            all_passed &= p
        except Exception as e:
            result("CORS test", False, str(e))
            all_passed = False

    # ═══════════════════════════════════════
    #  6. Tool functions (direct unit tests)
    # ═══════════════════════════════════════
    header("6. Tool Functions — Direct Unit Tests")
    
    # Add backend to sys.path for direct imports
    sys.path.insert(0, ".")
    
    try:
        from tools.url_checker import check_url_reputation
        
        # Test safe URL
        safe_result = check_url_reputation.invoke({"url": "https://www.google.com/search"})
        p1 = result("URL checker — safe URL", "No suspicious" in safe_result, "Returns clean report")
        
        # Test phishing URL
        phish_result = check_url_reputation.invoke({"url": "https://paypal-secure-login.xyz/verify/account"})
        p2 = result("URL checker — phishing URL", "Suspicious TLD" in phish_result or "paypal" in phish_result.lower(), "Detects indicators")
        
        # Test IP-based URL
        ip_result = check_url_reputation.invoke({"url": "http://192.168.1.100/login"})
        p3 = result("URL checker — IP URL", "IP address" in ip_result, "Detects IP usage")
        
        all_passed &= p1 and p2 and p3
        print(f"\n  📋 Phishing URL report:\n{phish_result}")
    except Exception as e:
        result("URL checker tool", False, str(e))
        all_passed = False

    try:
        from tools.content_analyzer import analyze_content
        
        # Test safe content
        safe_result = analyze_content.invoke({"body_text": "Welcome to our website. We offer products and services to help you with your daily tasks."})
        p1 = result("Content analyzer — safe text", "No phishing" in safe_result, "Returns clean report")
        
        # Test phishing content
        phish_result = analyze_content.invoke({
            "body_text": "URGENT! Your account has been suspended. Verify your identity immediately by entering your password. Failure to respond within 24 hours will result in account closure. Dear valued customer, you won a prize! Claim your reward now!"
        })
        p2 = result("Content analyzer — phishing text", "Urgency" in phish_result or "urgency" in phish_result.lower(), "Detects urgency")
        p3 = result("Content analyzer — credential harvesting", "credential" in phish_result.lower() or "harvesting" in phish_result.lower() or "password" in phish_result.lower(), "Detects credential request")
        
        all_passed &= p1 and p2 and p3
        print(f"\n  📋 Phishing content report:\n{phish_result}")
    except Exception as e:
        result("Content analyzer tool", False, str(e))
        all_passed = False

    try:
        from tools.header_analyzer import analyze_headers_and_meta
        
        # Test with suspicious setup
        phish_result = analyze_headers_and_meta.invoke({
            "url": "https://example.com",
            "headers": {},
            "meta_tags": {"robots": "noindex, nofollow"},
            "forms": [
                {
                    "action": "https://evil-site.tk/steal",
                    "method": "POST",
                    "inputs": [
                        {"type": "password", "name": "pass"},
                        {"type": "hidden", "name": "h1"},
                        {"type": "hidden", "name": "h2"},
                        {"type": "hidden", "name": "h3"},
                        {"type": "hidden", "name": "h4"},
                    ],
                }
            ],
            "links": ["javascript:void(0)", "https://external.com/redirect"],
        })
        p1 = result("Header analyzer — form to external domain", "external domain" in phish_result.lower() or "evil" in phish_result.lower(), "Detects cross-domain form")
        p2 = result("Header analyzer — password field", "password" in phish_result.lower(), "Detects password field")
        p3 = result("Header analyzer — noindex detection", "noindex" in phish_result.lower() or "search engines" in phish_result.lower(), "Detects hidden from search")
        
        all_passed &= p1 and p2 and p3
        print(f"\n  📋 Header analysis report:\n{phish_result}")
    except Exception as e:
        result("Header analyzer tool", False, str(e))
        all_passed = False

    try:
        from tools.threat_scorer import compute_threat_score
        
        # Test scoring with high risk reports
        score_result = compute_threat_score.invoke({
            "url_report": "URL Analysis:\n⚠ Suspicious TLD: .xyz\n🔴 Brand impersonation\nURL Risk Contribution: 50/100",
            "content_report": "Content Analysis:\n🔴 Urgency language\nContent Risk Contribution: 70/100",
            "header_report": "Header Analysis:\n🔴 Form submits to external domain\nHeader/Meta Risk Contribution: 60/100",
        })
        p1 = result("Threat scorer — produces report", "THREAT ASSESSMENT" in score_result, "Returns formatted report")
        p2 = result("Threat scorer — calculates score", "/100" in score_result, "Includes numeric score")
        
        # Check the score makes sense (should be high)
        import re
        score_match = re.search(r"Risk Score\s*:\s*(\d+)/100", score_result)
        if score_match:
            score = int(score_match.group(1))
            p3 = result("Threat scorer — high risk scored correctly", score >= 50, f"Score: {score}/100")
        else:
            p3 = result("Threat scorer — score extractable", False, "Could not extract score")
        
        all_passed &= p1 and p2 and p3
        print(f"\n  📋 Threat score report:\n{score_result}")
    except Exception as e:
        result("Threat scorer tool", False, str(e))
        all_passed = False

    # ═══════════════════════════════════════
    #  Summary
    # ═══════════════════════════════════════
    header("TEST SUMMARY")
    if all_passed:
        print("  🎉 ALL TESTS PASSED!")
    else:
        print("  ⚠️  Some tests failed. Check above for details.")
    
    return 0 if all_passed else 1


if __name__ == "__main__":
    exit_code = asyncio.run(main())
    sys.exit(exit_code)
