/**
 * Zero-Trust Web Sentinel — Popup Logic
 * Orchestrates the analysis flow: extract → send → display
 */

(() => {
  "use strict";

  // ── DOM References ──
  const apiStatus = document.getElementById("api-status");
  const stateIdle = document.getElementById("state-idle");
  const stateScanning = document.getElementById("state-scanning");
  const stateResults = document.getElementById("state-results");
  const stateError = document.getElementById("state-error");

  const btnAnalyze = document.getElementById("btn-analyze");
  const btnRescan = document.getElementById("btn-rescan");
  const btnRetry = document.getElementById("btn-retry");

  const scanPhase = document.getElementById("scan-phase");
  const stepExtract = document.getElementById("step-extract");
  const stepUrl = document.getElementById("step-url");
  const stepContent = document.getElementById("step-content");
  const stepHeaders = document.getElementById("step-headers");
  const stepScoring = document.getElementById("step-scoring");

  const threatMeter = document.getElementById("threat-meter");
  const threatLevelText = document.getElementById("threat-level-text");
  const meterFill = document.getElementById("meter-fill");
  const riskScoreEl = document.getElementById("risk-score");
  const summaryText = document.getElementById("summary-text");
  const indicatorCount = document.getElementById("indicator-count");
  const indicatorsList = document.getElementById("indicators-list");
  const recommendationsList = document.getElementById("recommendations-list");
  const reasoningText = document.getElementById("reasoning-text");
  const errorMessage = document.getElementById("error-message");
  const llmLogsText = document.getElementById("llm-logs-text");
  const btnOpenLogs = document.getElementById("btn-open-logs");
  const btnCopyLogs = document.getElementById("btn-copy-logs");

  // ── State Management ──
  function showState(panel) {
    [stateIdle, stateScanning, stateResults, stateError].forEach((p) =>
      p.classList.remove("active")
    );
    panel.classList.add("active");
  }

  // ── API Health Check ──
  async function checkHealth() {
    try {
      const response = await new Promise((resolve) => {
        chrome.runtime.sendMessage({ action: "checkHealth" }, resolve);
      });
      if (response?.healthy) {
        apiStatus.className = "status-badge online";
        apiStatus.querySelector(".status-text").textContent = "API Online";
      } else {
        apiStatus.className = "status-badge offline";
        apiStatus.querySelector(".status-text").textContent = "API Offline";
      }
    } catch {
      apiStatus.className = "status-badge offline";
      apiStatus.querySelector(".status-text").textContent = "API Offline";
    }
  }

  // ── Scan Step Animations ──
  const steps = [stepExtract, stepUrl, stepContent, stepHeaders, stepScoring];
  const stepLabels = [
    "Extracting page data...",
    "Checking URL reputation...",
    "Analyzing content patterns...",
    "Scanning headers & metadata...",
    "Computing threat score...",
  ];

  function resetSteps() {
    steps.forEach((s) => {
      s.classList.remove("active", "done");
      s.querySelector(".step-icon").textContent = "◯";
    });
  }

  function activateStep(index) {
    if (index > 0) {
      steps[index - 1].classList.remove("active");
      steps[index - 1].classList.add("done");
      steps[index - 1].querySelector(".step-icon").textContent = "";
    }
    if (index < steps.length) {
      steps[index].classList.add("active");
      steps[index].querySelector(".step-icon").textContent = "◉";
      scanPhase.textContent = stepLabels[index];
    }
  }

  function completeAllSteps() {
    steps.forEach((s) => {
      s.classList.remove("active");
      s.classList.add("done");
      s.querySelector(".step-icon").textContent = "";
    });
    scanPhase.textContent = "Analysis complete!";
  }

  // ── Animated Number Counter ──
  function animateNumber(element, target, duration = 1000) {
    const start = parseInt(element.textContent) || 0;
    const diff = target - start;
    const startTime = performance.now();

    function update(currentTime) {
      const elapsed = currentTime - startTime;
      const progress = Math.min(elapsed / duration, 1);
      const eased = 1 - Math.pow(1 - progress, 3); // ease-out cubic
      element.textContent = Math.round(start + diff * eased);
      if (progress < 1) requestAnimationFrame(update);
    }
    requestAnimationFrame(update);
  }

  // ── Render Results ──
  function renderResults(result) {
    // Threat level
    const level = result.threat_level || "low";
    threatMeter.className = `threat-meter level-${level}`;
    threatLevelText.textContent = level.toUpperCase();

    // Score animation
    const score = result.risk_score || 0;
    animateNumber(riskScoreEl, score, 1200);

    // Meter bar
    setTimeout(() => {
      meterFill.style.width = `${score}%`;
    }, 100);

    // Summary
    summaryText.textContent = result.summary || "No summary available.";

    // Indicators
    const indicators = result.indicators || [];
    indicatorCount.textContent = indicators.length;
    indicatorsList.innerHTML = "";

    indicators.forEach((ind) => {
      const item = document.createElement("div");
      item.className = `indicator-item severity-${ind.severity}`;
      item.innerHTML = `
        <div style="flex:1">
          <div class="indicator-category">${escapeHtml(ind.category)}</div>
          <div class="indicator-detail">${escapeHtml(ind.detail)}</div>
        </div>
        <span class="indicator-severity severity-${ind.severity}">${ind.severity}</span>
      `;
      indicatorsList.appendChild(item);
    });

    if (indicators.length === 0) {
      indicatorsList.innerHTML = `
        <div style="text-align:center;padding:12px;color:var(--text-muted);font-size:12px;">
          ✅ No threat indicators detected
        </div>
      `;
    }

    // Recommendations
    const recs = result.recommendations || [];
    recommendationsList.innerHTML = "";
    recs.forEach((rec) => {
      const li = document.createElement("li");
      li.textContent = rec;
      recommendationsList.appendChild(li);
    });

    if (recs.length === 0) {
      recommendationsList.innerHTML = `<li>No specific recommendations.</li>`;
    }

    // Agent reasoning
    reasoningText.textContent = result.agent_reasoning || "No reasoning trace available.";

    // LLM Agent Loop Logs
    llmLogsText.textContent = result.llm_logs || "No LLM logs available. Check the /logs endpoint.";
  }

  // ── Run Analysis ──
  async function runAnalysis() {
    showState(stateScanning);
    resetSteps();

    try {
      // Step 1: Extract page data
      activateStep(0);
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

      if (!tab?.id) throw new Error("No active tab found.");

      // Inject content script if needed, then extract data
      let extractedData;
      try {
        const response = await chrome.tabs.sendMessage(tab.id, { action: "extractPageData" });
        if (response?.success) {
          extractedData = response.data;
        } else {
          throw new Error(response?.error || "Content script not responding");
        }
      } catch {
        // Content script not injected yet, inject it
        await chrome.scripting.executeScript({
          target: { tabId: tab.id },
          files: ["content.js"],
        });
        // Wait a moment for injection
        await new Promise((r) => setTimeout(r, 300));
        const response = await chrome.tabs.sendMessage(tab.id, { action: "extractPageData" });
        if (!response?.success) throw new Error("Failed to extract page data.");
        extractedData = response.data;
      }

      // Step 2-5: Simulate progress while backend processes
      activateStep(1);
      await sleep(600);
      activateStep(2);

      // Send to backend
      const analysisPromise = new Promise((resolve, reject) => {
        chrome.runtime.sendMessage(
          { action: "analyzeData", data: extractedData },
          (response) => {
            if (response?.success) resolve(response.result);
            else reject(new Error(response?.error || "Analysis failed"));
          }
        );
      });

      // Continue step animation while waiting
      await sleep(800);
      activateStep(3);
      await sleep(600);
      activateStep(4);

      const result = await analysisPromise;

      // Done
      completeAllSteps();
      await sleep(500);

      renderResults(result);
      showState(stateResults);

    } catch (error) {
      console.error("Analysis error:", error);
      errorMessage.textContent = error.message || "An unknown error occurred.";
      showState(stateError);
    }
  }

  // ── Utility ──
  function sleep(ms) {
    return new Promise((r) => setTimeout(r, ms));
  }

  function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = text;
    return div.innerHTML;
  }

  // ── Event Listeners ──
  btnAnalyze.addEventListener("click", runAnalysis);
  btnRescan.addEventListener("click", runAnalysis);
  btnRetry.addEventListener("click", runAnalysis);

  // LLM Logs buttons
  btnOpenLogs.addEventListener("click", () => {
    chrome.tabs.create({ url: "http://localhost:8000/logs/html" });
  });

  btnCopyLogs.addEventListener("click", () => {
    const logsText = llmLogsText.textContent;
    navigator.clipboard.writeText(logsText).then(() => {
      const originalText = btnCopyLogs.innerHTML;
      btnCopyLogs.innerHTML = `
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <polyline points="20 6 9 17 4 12"/>
        </svg>
        Copied!`;
      btnCopyLogs.style.borderColor = "#22c55e";
      btnCopyLogs.style.color = "#22c55e";
      setTimeout(() => {
        btnCopyLogs.innerHTML = originalText;
        btnCopyLogs.style.borderColor = "";
        btnCopyLogs.style.color = "";
      }, 2000);
    });
  });

  // ── Init ──
  checkHealth();
  setInterval(checkHealth, 15000);
})();
