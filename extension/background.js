/**
 * Zero-Trust Web Sentinel — Background Service Worker
 * Handles communication between the popup/content script and the FastAPI backend.
 */

const API_BASE_URL = "http://localhost:8000";

/**
 * Send page data to the backend for analysis.
 * @param {Object} pageData - Extracted page data from content script
 * @returns {Promise<Object>} Analysis response from the backend
 */
async function analyzePageData(pageData) {
  const response = await fetch(`${API_BASE_URL}/analyze`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(pageData),
  });

  if (!response.ok) {
    const errorBody = await response.text();
    throw new Error(`API error (${response.status}): ${errorBody}`);
  }

  return await response.json();
}

/**
 * Check if the backend API is reachable.
 * @returns {Promise<boolean>}
 */
async function checkApiHealth() {
  try {
    const response = await fetch(`${API_BASE_URL}/health`, {
      method: "GET",
      signal: AbortSignal.timeout(5000),
    });
    return response.ok;
  } catch {
    return false;
  }
}

// ── Message handler ──
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === "analyzeData") {
    analyzePageData(message.data)
      .then((result) => {
        sendResponse({ success: true, result });
      })
      .catch((error) => {
        sendResponse({ success: false, error: error.message });
      });
    return true; // async
  }

  if (message.action === "checkHealth") {
    checkApiHealth()
      .then((healthy) => {
        sendResponse({ success: true, healthy });
      })
      .catch(() => {
        sendResponse({ success: false, healthy: false });
      });
    return true;
  }
});
