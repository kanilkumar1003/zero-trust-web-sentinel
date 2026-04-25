"""
Zero-Trust Web Sentinel — FastAPI Backend
Main application entry point with the /analyze endpoint.
"""

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse
from contextlib import asynccontextmanager
import uvicorn

from config import settings
from models import PageData, AnalysisResponse
from agent import analyze_page, get_last_log


# ──────────────────────────────────────────────
#  App lifespan
# ──────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown events."""
    print("=" * 50)
    print("  Zero-Trust Web Sentinel API")
    print("  LLM Provider:", settings.llm_provider.upper())
    print("=" * 50)
    yield
    print("Sentinel shutting down.")


# ──────────────────────────────────────────────
#  FastAPI App
# ──────────────────────────────────────────────
app = FastAPI(
    title="Zero-Trust Web Sentinel API",
    description="AI-powered phishing and social engineering threat analysis agent",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS — allow extension to call the API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, restrict to extension origin
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ──────────────────────────────────────────────
#  Routes
# ──────────────────────────────────────────────
@app.get("/")
async def root():
    """Health check endpoint."""
    return {
        "service": "Zero-Trust Web Sentinel",
        "status": "operational",
        "version": "1.0.0",
    }


@app.get("/health")
async def health():
    """Detailed health check."""
    return {
        "status": "healthy",
        "llm_provider": settings.llm_provider,
        "api_key_configured": settings.llm_provider != "none",
    }


@app.post("/analyze", response_model=AnalysisResponse)
async def analyze_endpoint(data: PageData):
    """
    Analyze a webpage for phishing and social engineering threats.

    Accepts page data extracted by the Chrome extension and returns
    a comprehensive threat assessment produced by the AI agent.
    """
    if not data.url:
        raise HTTPException(status_code=400, detail="URL is required")

    if settings.llm_provider == "none":
        raise HTTPException(
            status_code=500,
            detail="No LLM API key configured. Set GOOGLE_API_KEY in .env",
        )

    try:
        result = await analyze_page(data)
        return result
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Analysis failed: {str(e)}",
        )


# ──────────────────────────────────────────────
#  LLM Logs Endpoints (Assignment Requirement)
# ──────────────────────────────────────────────
@app.get("/logs", response_class=PlainTextResponse)
async def get_logs():
    """
    Return the full LLM interaction logs from the last analysis.
    This is the 'copy-paste your LLM logs' deliverable for the Session 3 assignment.
    Shows the complete agent loop: LLM calls → Tool selections → Tool results → Final answer.
    """
    log = get_last_log()
    if not log:
        return "No analysis has been run yet. Analyze a page first."
    return log


@app.get("/logs/html", response_class=HTMLResponse)
async def get_logs_html():
    """
    Returns the LLM logs in a pretty HTML page for easy viewing and copy-pasting.
    """
    log = get_last_log()
    if not log:
        log = "No analysis has been run yet. Analyze a page first."

    # Escape HTML entities
    import html
    escaped_log = html.escape(log)

    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>Zero-Trust Sentinel — LLM Agent Logs</title>
        <style>
            * {{ margin: 0; padding: 0; box-sizing: border-box; }}
            body {{
                background: #0a0e17;
                color: #c9d1d9;
                font-family: 'JetBrains Mono', 'Fira Code', 'Consolas', monospace;
                padding: 24px;
            }}
            h1 {{
                color: #58a6ff;
                font-size: 20px;
                margin-bottom: 8px;
            }}
            .subtitle {{
                color: #8b949e;
                font-size: 13px;
                margin-bottom: 20px;
            }}
            .controls {{
                display: flex;
                gap: 12px;
                margin-bottom: 16px;
            }}
            button {{
                background: #21262d;
                color: #c9d1d9;
                border: 1px solid #30363d;
                padding: 8px 16px;
                border-radius: 6px;
                cursor: pointer;
                font-family: inherit;
                font-size: 13px;
                transition: all 0.2s;
            }}
            button:hover {{
                background: #30363d;
                border-color: #58a6ff;
                color: #58a6ff;
            }}
            pre {{
                background: #161b22;
                border: 1px solid #21262d;
                border-radius: 8px;
                padding: 20px;
                overflow-x: auto;
                font-size: 12.5px;
                line-height: 1.6;
                white-space: pre-wrap;
                word-wrap: break-word;
            }}
            .copied {{
                background: #238636 !important;
                border-color: #2ea043 !important;
                color: #fff !important;
            }}
        </style>
    </head>
    <body>
        <h1>🛡️ Zero-Trust Web Sentinel — Agent Loop Logs</h1>
        <p class="subtitle">Session 3 Assignment — LLM Interaction Trace</p>
        <div class="controls">
            <button id="copyBtn" onclick="copyLogs()">📋 Copy All Logs</button>
            <button onclick="location.reload()">🔄 Refresh</button>
        </div>
        <pre id="logContent">{escaped_log}</pre>
        <script>
            function copyLogs() {{
                const text = document.getElementById('logContent').textContent;
                navigator.clipboard.writeText(text).then(() => {{
                    const btn = document.getElementById('copyBtn');
                    btn.textContent = '✅ Copied!';
                    btn.classList.add('copied');
                    setTimeout(() => {{
                        btn.textContent = '📋 Copy All Logs';
                        btn.classList.remove('copied');
                    }}, 2000);
                }});
            }}
        </script>
    </body>
    </html>
    """


# ──────────────────────────────────────────────
#  Entrypoint
# ──────────────────────────────────────────────
if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=True,
        log_level="warning",
        access_log=False,
    )
