/**
 * Zero-Trust Web Sentinel — Content Script
 * Extracts webpage context data: text, URLs, forms, meta tags, etc.
 * Runs on every page and responds to messages from the popup/background.
 */

(() => {
  "use strict";

  /**
   * Extract all relevant data from the current page.
   * @returns {Object} Page data payload
   */
  function extractPageData() {
    // ── 1. Basic info ──
    const url = window.location.href;
    const title = document.title || "";

    // ── 2. Visible body text (cleaned) ──
    const bodyText = (document.body?.innerText || "").substring(0, 8000);

    // ── 3. All links ──
    const anchorElements = document.querySelectorAll("a[href]");
    const links = [];
    anchorElements.forEach((a) => {
      const href = a.getAttribute("href");
      if (href && href.trim() !== "#" && href.trim() !== "") {
        try {
          const absoluteUrl = new URL(href, window.location.origin).href;
          links.push(absoluteUrl);
        } catch {
          links.push(href);
        }
      }
    });

    // ── 4. Forms ──
    const formElements = document.querySelectorAll("form");
    const forms = [];
    formElements.forEach((form) => {
      const inputs = [];
      form.querySelectorAll("input, select, textarea").forEach((input) => {
        inputs.push({
          type: input.type || "text",
          name: input.name || "",
          id: input.id || "",
          placeholder: input.placeholder || "",
        });
      });
      forms.push({
        action: form.action || "",
        method: (form.method || "GET").toUpperCase(),
        inputs: inputs,
      });
    });

    // ── 5. Meta tags ──
    const metaTags = {};
    document.querySelectorAll("meta").forEach((meta) => {
      const name =
        meta.getAttribute("name") ||
        meta.getAttribute("property") ||
        meta.getAttribute("http-equiv") ||
        "";
      const content = meta.getAttribute("content") || "";
      if (name && content) {
        metaTags[name.toLowerCase()] = content;
      }
    });

    // ── 6. Sender info (webmail heuristic) ──
    let senderInfo = null;
    // Gmail
    const gmailSender = document.querySelector('[data-hovercard-id]');
    if (gmailSender) {
      senderInfo = gmailSender.getAttribute("data-hovercard-id") || gmailSender.innerText;
    }
    // Outlook
    const outlookSender = document.querySelector('[autoid="_pe_b"]');
    if (!senderInfo && outlookSender) {
      senderInfo = outlookSender.innerText;
    }
    // Generic: look for "From:" pattern
    if (!senderInfo) {
      const fromMatch = bodyText.match(/from:\s*([^\n\r]+)/i);
      if (fromMatch) {
        senderInfo = fromMatch[1].trim().substring(0, 200);
      }
    }

    // ── 7. Raw HTML snippet ──
    const rawHtmlSnippet = (document.documentElement?.outerHTML || "").substring(0, 3000);

    return {
      url,
      title,
      body_text: bodyText,
      links: [...new Set(links)].slice(0, 100), // deduplicate, cap at 100
      forms,
      meta_tags: metaTags,
      headers: {}, // populated by background.js if possible
      sender_info: senderInfo,
      raw_html_snippet: rawHtmlSnippet,
    };
  }

  // ── Listen for extraction requests ──
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.action === "extractPageData") {
      try {
        const data = extractPageData();
        sendResponse({ success: true, data });
      } catch (error) {
        sendResponse({ success: false, error: error.message });
      }
    }
    return true; // keep channel open for async response
  });
})();
