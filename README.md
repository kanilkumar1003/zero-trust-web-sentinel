# Zero-Trust Web Sentinel 🛡️

An AI-powered Chrome Extension + Python API system that detects phishing and social engineering threats in real-time using an agentic backend.

### 🎥 [Watch the Demo Video Here](https://youtu.be/7okRQROOrVE)

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────┐
│                   Chrome Extension                       │
│  ┌──────────┐  ┌──────────┐  ┌────────────────────────┐ │
│  │ Content  │→ │  Popup   │→ │ Background Service     │ │
│  │ Script   │  │   UI     │  │ Worker                 │ │
│  └──────────┘  └──────────┘  └───────────┬────────────┘ │
└──────────────────────────────────────────┼──────────────┘
                                           │ POST /analyze
                                           ▼
┌─────────────────────────────────────────────────────────┐
│                   FastAPI Backend                         │
│  ┌──────────────────────────────────────────────────┐   │
│  │         Agent Loop (Groq Llama 3.3 70B)           │   │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────┐│   │
│  │  │URL Check │ │Content   │ │Header    │ │Threat ││   │
│  │  │Tool      │ │Analyzer  │ │Analyzer  │ │Scorer ││   │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────┘│   │
│  └──────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────┘
```

## 🚀 Quick Start

### 1. Backend Setup

```bash
cd backend
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # macOS/Linux

pip install -r requirements.txt

# Configure your API key
cp .env.example .env
# Edit .env and add your GROQ_API_KEY (from console.groq.com/keys)

python main.py
```

The API will be running at `http://localhost:8000`.

### 2. Extension Setup

1. Open Chrome and navigate to `chrome://extensions/`
2. Enable **Developer mode** (top right)
3. Click **Load unpacked**
4. Select the `extension/` folder
5. Click the Sentinel icon in your toolbar to start scanning pages

## 🧠 Agent Tools

| Tool | Purpose | Weight |
|------|---------|--------|
| **URL Reputation Checker** | Detects suspicious TLDs, IP URLs, typo-squatting, brand impersonation | 35% |
| **Content Analyzer** | Scans for urgency language, credential harvesting, reward scams | 40% |
| **Header & Meta Analyzer** | Checks security headers, form targets, meta redirects, external links | 25% |
| **Threat Scorer** | Aggregates all tool outputs into a final weighted risk score (0-100) | — |

## 🎨 Threat Levels

| Level | Score | Color |
|-------|-------|-------|
| 🟢 Safe | 0–10 | Emerald |
| 🔵 Low | 11–30 | Cyan |
| 🟡 Medium | 31–55 | Amber |
| 🟠 High | 56–80 | Orange |
| 🔴 Critical | 81–100 | Red |

## 📁 Project Structure

```
Zero-Trust Sentinel/
├── backend/
│   ├── main.py              # FastAPI app & /analyze endpoint
│   ├── agent.py             # Agent orchestration (Groq API)
│   ├── models.py            # Pydantic request/response schemas
│   ├── config.py            # Environment configuration
│   ├── requirements.txt     # Python dependencies
│   ├── .env.example         # Env template
│   └── tools/
│       ├── url_checker.py       # URL reputation analysis
│       ├── content_analyzer.py  # Phishing content detection
│       ├── header_analyzer.py   # Header & metadata inspection
│       └── threat_scorer.py     # Aggregate scoring engine
├── extension/
│   ├── manifest.json        # Chrome MV3 manifest
│   ├── content.js           # Page data extractor
│   ├── background.js        # Service worker (API bridge)
│   ├── popup.html           # Extension popup UI
│   ├── popup.css            # Dark glassmorphism styles
│   ├── popup.js             # Popup orchestration logic
│   └── icons/               # Extension icons
└── README.md
```

## 🔐 Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `GROQ_API_KEY` | Yes* | Groq API key (Free Tier, 30 RPM) |
| `GOOGLE_API_KEY` | Optional | Google Gemini key (Fallback) |

*A valid `GROQ_API_KEY` from Groq Console is required by default.

## 🛠️ Tech Stack

- **Backend**: Python 3.11+, FastAPI, LangChain, Google GenAI
- **Extension**: Chrome Manifest V3, Vanilla JS/CSS
- **AI**: Gemini 3.1 Flash Lite via tool-calling agent
- **Design**: Dark glassmorphism with gradient accents

## 📜 License

MIT
