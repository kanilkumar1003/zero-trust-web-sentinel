"""
Pydantic models for request/response schemas.
"""

from pydantic import BaseModel, Field
from typing import Optional
from enum import Enum


# ──────────────────────────────────────────────
#  Enums
# ──────────────────────────────────────────────
class ThreatLevel(str, Enum):
    SAFE = "safe"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# ──────────────────────────────────────────────
#  Request
# ──────────────────────────────────────────────
class PageData(BaseModel):
    """Data extracted from the webpage by the Chrome extension."""

    url: str = Field(..., description="The full URL of the page being analyzed")
    title: str = Field(default="", description="Page title")
    body_text: str = Field(default="", description="Visible text content of the page")
    links: list[str] = Field(default_factory=list, description="All href links found on the page")
    forms: list[dict] = Field(default_factory=list, description="Form actions and input fields")
    meta_tags: dict = Field(default_factory=dict, description="Meta tag key-value pairs")
    headers: dict = Field(default_factory=dict, description="HTTP response headers if available")
    sender_info: Optional[str] = Field(default=None, description="Email sender info (for webmail)")
    raw_html_snippet: str = Field(default="", description="First 3000 chars of raw HTML")


# ──────────────────────────────────────────────
#  Response
# ──────────────────────────────────────────────
class ThreatIndicator(BaseModel):
    """A single threat indicator found by an agent tool."""

    category: str = Field(..., description="e.g. 'Suspicious URL', 'Phishing Keywords'")
    detail: str = Field(..., description="Human-readable explanation")
    severity: ThreatLevel = Field(default=ThreatLevel.LOW)


class AnalysisResponse(BaseModel):
    """Final threat report returned to the extension."""

    threat_level: ThreatLevel = Field(..., description="Overall threat level")
    risk_score: int = Field(..., ge=0, le=100, description="Numeric risk score 0-100")
    summary: str = Field(..., description="One-paragraph executive summary")
    indicators: list[ThreatIndicator] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    agent_reasoning: str = Field(default="", description="The agent's chain-of-thought")
    llm_logs: str = Field(default="", description="Full LLM interaction logs for the agentic loop")
