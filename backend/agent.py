"""
Zero-Trust Sentinel — Agent Loop (google-genai SDK)
Implements the same agentic loop pattern as 10_full_agent.py:
    User -> LLM -> Tool Call -> Tool Result -> LLM -> ... -> Final Answer

Uses the google-genai SDK directly (no LangChain/LangGraph) so we can
use gemini-3.1-flash-lite which is not supported by langchain-google-genai.

Includes comprehensive logging of every LLM prompt, response, and tool
call for the Session 3 assignment requirement.
"""

from google import genai
from config import settings
from models import PageData, AnalysisResponse, ThreatIndicator, ThreatLevel

# Import the raw tool functions (bypassing the @tool decorator)
from tools.url_checker import check_url_reputation
from tools.content_analyzer import analyze_content
from tools.header_analyzer import analyze_headers_and_meta
from tools.threat_scorer import compute_threat_score

import json
import re
import time

# ──────────────────────────────────────────────
#  Configuration
# ──────────────────────────────────────────────
GEMINI_MODEL = "gemini-3.1-flash-lite-preview"
THROTTLE_SECONDS = 20  # Wait before each LLM call to stay under free-tier RPM limits
MAX_ITERATIONS = 10    # Safety cap on agentic loop iterations

# ──────────────────────────────────────────────
#  Global Log Store (for /logs endpoint)
# ──────────────────────────────────────────────
_last_analysis_log: str = ""


def get_last_log() -> str:
    """Return the logs from the most recent analysis."""
    return _last_analysis_log


# ──────────────────────────────────────────────
#  Gemini Client
# ──────────────────────────────────────────────
def _get_client():
    """Create the google-genai client."""
    return genai.Client(api_key=settings.GOOGLE_API_KEY)


def _call_llm(client, prompt: str, logs: list[str]) -> str:
    """
    Send a prompt to Gemini and return the text response.
    Sleeps for THROTTLE_SECONDS before each call to stay under rate limits.
    Matches the call_llm pattern from 10_full_agent.py.
    """
    logs.append(f"  [THROTTLE] Waiting {THROTTLE_SECONDS}s to respect rate limits...")
    print(f"  [waiting {THROTTLE_SECONDS}s to respect rate limits...]", flush=True)
    time.sleep(THROTTLE_SECONDS)

    response = client.models.generate_content(
        model=GEMINI_MODEL,
        contents=prompt,
    )
    return response.text


# ──────────────────────────────────────────────
#  System Prompt
# ──────────────────────────────────────────────
SYSTEM_PROMPT = """You are the Zero-Trust Web Sentinel, a cybersecurity AI agent that detects phishing and social engineering threats.

You have access to the following tools:

1. check_url_reputation(url: str) -> str
   Analyze a URL for suspicious TLDs, IP-based URLs, typo-squatting, and brand impersonation.

2. analyze_content(body_text: str) -> str
   Scan page text for urgency language, credential harvesting, impersonation, and reward scams.

3. analyze_headers_and_meta(url: str, headers: dict, meta_tags: dict, forms: list, links: list) -> str
   Check security headers, form targets, meta redirects, and external links.

4. compute_threat_score(url_report: str, content_report: str, header_report: str) -> str
   Aggregate the three tool reports into a final weighted risk score.

You must respond in ONE of these two JSON formats:

If you need to use a tool:
{"tool_name": "<name>", "tool_arguments": {"<arg>": "<value>"}}

If you have the final answer (after running all 4 tools):
{"answer": {"threat_level": "safe|low|medium|high|critical", "risk_score": <0-100>, "summary": "<executive summary>", "indicators": [{"category": "<name>", "detail": "<explanation>", "severity": "safe|low|medium|high|critical"}], "recommendations": ["<action>"], "agent_reasoning": "<your reasoning>"}}

IMPORTANT RULES:
- Respond with ONLY the JSON. No other text. No markdown code fences.
- Run ALL 4 tools in order: check_url_reputation, then analyze_content, then analyze_headers_and_meta, then compute_threat_score.
- After getting the threat score, provide your final answer.
- For analyze_headers_and_meta, you do NOT need to pass the full data; just use the tool name and the system will auto-fill the page data.
"""


# ──────────────────────────────────────────────
#  Tool Registry
# ──────────────────────────────────────────────
def _execute_tool(tool_name: str, tool_args: dict, page_data: dict, logs: list[str]) -> str:
    """Execute a tool by name with given arguments."""

    if tool_name == "check_url_reputation":
        url = tool_args.get("url", page_data.get("url", ""))
        return check_url_reputation.invoke({"url": url})

    elif tool_name == "analyze_content":
        body_text = tool_args.get("body_text", page_data.get("body_text", ""))
        return analyze_content.invoke({"body_text": body_text})

    elif tool_name == "analyze_headers_and_meta":
        return analyze_headers_and_meta.invoke({
            "url": tool_args.get("url", page_data.get("url", "")),
            "headers": tool_args.get("headers", page_data.get("headers", {})),
            "meta_tags": tool_args.get("meta_tags", page_data.get("meta_tags", {})),
            "forms": tool_args.get("forms", page_data.get("forms", [])),
            "links": tool_args.get("links", page_data.get("links", [])),
        })

    elif tool_name == "compute_threat_score":
        return compute_threat_score.invoke({
            "url_report": tool_args.get("url_report", ""),
            "content_report": tool_args.get("content_report", ""),
            "header_report": tool_args.get("header_report", ""),
        })

    else:
        return json.dumps({"error": f"Unknown tool: {tool_name}"})


# ──────────────────────────────────────────────
#  Response Parser (same pattern as 10_full_agent)
# ──────────────────────────────────────────────
def _parse_llm_response(text: str) -> dict:
    """Parse the LLM's response, handling common formatting issues."""
    text = text.strip()

    # Remove markdown code fences if present
    if text.startswith("```"):
        lines = text.split("\n")
        lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
        if text.startswith("json"):
            text = text[4:].strip()

    # Try direct parse
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    # Try to find JSON object in the text
    json_match = re.search(r'\{.*\}', text, re.DOTALL)
    if json_match:
        try:
            return json.loads(json_match.group())
        except json.JSONDecodeError:
            pass

    raise ValueError(f"Could not parse LLM response: {text[:200]}")


# ──────────────────────────────────────────────
#  The Agent Loop (same pattern as 10_full_agent.py)
# ──────────────────────────────────────────────
def _run_agent_loop(page_data: dict, logs: list[str]) -> dict:
    """
    Run the agentic loop:
        User query -> LLM -> [Tool call -> Result -> LLM]* -> Final answer

    This is the SAME pattern as 10_full_agent.py but applied to
    threat analysis instead of math/weather.
    """
    client = _get_client()

    user_query = f"""Analyze this webpage for phishing/social engineering threats:

URL: {page_data['url']}
Title: {page_data.get('title', '')}
Body Text (first 3000 chars): {page_data.get('body_text', '')[:3000]}
Links (first 20): {json.dumps(page_data.get('links', [])[:20])}
Forms: {json.dumps(page_data.get('forms', []))}
Meta Tags: {json.dumps(page_data.get('meta_tags', {}))}
Headers: {json.dumps(page_data.get('headers', {}))}

Run all 4 tools in order, then give your final answer."""

    logs.append(f"\n  [USER INPUT] URL: {page_data['url']}")
    logs.append(f"  [USER INPUT] Title: {page_data.get('title', '')}")
    logs.append(f"  [USER INPUT] Body length: {len(page_data.get('body_text', ''))} chars")

    # Conversation history — the agent's "working memory"
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_query},
    ]

    for iteration in range(MAX_ITERATIONS):
        logs.append(f"\n--- Iteration {iteration + 1} ---")
        print(f"\n--- Iteration {iteration + 1} ---", flush=True)

        # Build prompt from message history
        prompt = ""
        for msg in messages:
            if msg["role"] == "system":
                prompt += msg["content"] + "\n\n"
            elif msg["role"] == "user":
                prompt += f"User: {msg['content']}\n\n"
            elif msg["role"] == "assistant":
                prompt += f"Assistant: {msg['content']}\n\n"
            elif msg["role"] == "tool":
                prompt += f"Tool Result: {msg['content']}\n\n"

        # Call the LLM
        logs.append(f"  [LLM] Sending request to Gemini ({GEMINI_MODEL})...")
        response_text = _call_llm(client, prompt, logs)
        logs.append(f"  [LLM RESPONSE] {response_text[:800]}")
        print(f"  LLM: {response_text[:200].strip()}", flush=True)

        # Parse the response
        try:
            parsed = _parse_llm_response(response_text)
        except (ValueError, json.JSONDecodeError) as e:
            logs.append(f"  [PARSE ERROR] {e}")
            print(f"  Parse error: {e}", flush=True)
            messages.append({"role": "assistant", "content": response_text})
            messages.append({"role": "user", "content": "Please respond with valid JSON only. No markdown, no extra text."})
            continue

        # Check if it's a final answer
        if "answer" in parsed:
            logs.append(f"  [FINAL ANSWER] Received final assessment")
            print(f"  Final answer received!", flush=True)
            answer = parsed["answer"]
            if isinstance(answer, str):
                try:
                    answer = json.loads(answer)
                except json.JSONDecodeError:
                    answer = {"summary": answer}
            return answer

        # It's a tool call — execute it
        if "tool_name" in parsed:
            tool_name = parsed["tool_name"]
            tool_args = parsed.get("tool_arguments", {})

            logs.append(f"\n  [TOOL CALL] -> {tool_name}")
            logs.append(f"  [TOOL ARGS] {json.dumps(tool_args, default=str)[:500]}")
            print(f"  -> Calling tool: {tool_name}", flush=True)

            try:
                tool_result = _execute_tool(tool_name, tool_args, page_data, logs)
                logs.append(f"  [TOOL RESULT] {str(tool_result)[:800]}")
                print(f"  -> Result: {str(tool_result)[:150]}", flush=True)
            except Exception as e:
                tool_result = json.dumps({"error": str(e)})
                logs.append(f"  [TOOL ERROR] {str(e)}")

            messages.append({"role": "assistant", "content": response_text})
            messages.append({"role": "tool", "content": str(tool_result)})

    logs.append(f"\n  [WARNING] Max iterations ({MAX_ITERATIONS}) reached")
    return None


# ──────────────────────────────────────────────
#  Public API — called by main.py
# ──────────────────────────────────────────────
async def analyze_page(data: PageData) -> AnalysisResponse:
    """
    Run the full agent analysis pipeline on page data.
    Returns a structured AnalysisResponse with embedded LLM logs.
    """
    global _last_analysis_log

    logs: list[str] = []
    logs.append("=" * 70)
    logs.append("  ZERO-TRUST WEB SENTINEL — AGENT LOOP LOG")
    logs.append(f"  LLM: {GEMINI_MODEL} (google-genai SDK)")
    logs.append(f"  Throttle: {THROTTLE_SECONDS}s per LLM call")
    logs.append("=" * 70)

    start_time = time.time()

    page_data = {
        "url": data.url,
        "title": data.title,
        "body_text": data.body_text,
        "links": data.links,
        "forms": data.forms,
        "meta_tags": data.meta_tags,
        "headers": data.headers,
        "sender_info": data.sender_info,
    }

    try:
        result = _run_agent_loop(page_data, logs)

        elapsed = round(time.time() - start_time, 2)
        logs.append(f"\n{'=' * 70}")
        logs.append(f"  AGENT LOOP COMPLETE — {elapsed}s total")
        logs.append("=" * 70)

        full_log = "\n".join(logs)
        _last_analysis_log = full_log
        print("\n" + full_log)

        if result:
            indicators = []
            for ind in result.get("indicators", []):
                try:
                    indicators.append(ThreatIndicator(
                        category=ind.get("category", "Unknown"),
                        detail=ind.get("detail", ""),
                        severity=ThreatLevel(ind.get("severity", "low")),
                    ))
                except (ValueError, KeyError):
                    indicators.append(ThreatIndicator(
                        category=ind.get("category", "Unknown"),
                        detail=ind.get("detail", ""),
                        severity=ThreatLevel.LOW,
                    ))

            return AnalysisResponse(
                threat_level=ThreatLevel(result.get("threat_level", "low")),
                risk_score=max(0, min(100, result.get("risk_score", 0))),
                summary=result.get("summary", "Analysis complete."),
                indicators=indicators,
                recommendations=result.get("recommendations", []),
                agent_reasoning=result.get("agent_reasoning", ""),
                llm_logs=full_log,
            )

        return AnalysisResponse(
            threat_level=ThreatLevel.MEDIUM,
            risk_score=50,
            summary="Agent loop completed but could not produce a final assessment.",
            indicators=[],
            recommendations=["Manual review recommended."],
            agent_reasoning="Max iterations reached without final answer.",
            llm_logs=full_log,
        )

    except Exception as e:
        logs.append(f"\n  [AGENT ERROR] {str(e)}")
        elapsed = round(time.time() - start_time, 2)
        logs.append(f"\n{'=' * 70}")
        logs.append(f"  AGENT LOOP FAILED — {elapsed}s")
        logs.append("=" * 70)

        full_log = "\n".join(logs)
        _last_analysis_log = full_log
        print("\n" + full_log)

        return AnalysisResponse(
            threat_level=ThreatLevel.MEDIUM,
            risk_score=50,
            summary=f"Agent encountered an error during analysis: {str(e)}",
            indicators=[
                ThreatIndicator(
                    category="Analysis Error",
                    detail=str(e),
                    severity=ThreatLevel.MEDIUM,
                )
            ],
            recommendations=[
                "The automated analysis encountered an issue.",
                "Exercise caution and manually verify the page.",
            ],
            agent_reasoning=f"Error: {str(e)}",
            llm_logs=full_log,
        )
