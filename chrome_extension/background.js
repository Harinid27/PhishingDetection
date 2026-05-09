// ── State ────────────────────────────────────────────────────────────────────
const tabPredictions = {};   // cached final results per tab
const pendingUrls    = {};   // promises for URLs captured at 'loading'

// Flask API endpoint
const API_URL    = "http://127.0.0.1:5000/predict";
const WARNING_PAGE = chrome.runtime.getURL("warning.html");

// ── Helper: run model and return prediction data ──────────────────────────────
async function analyzeUrl(url) {
    const response = await fetch(API_URL, {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify({ url })
    });
    if (!response.ok) throw new Error(`Server error ${response.status}`);
    return response.json();   // { prediction, confidence, message, explanation? }
}

// ── Helper: set badge ─────────────────────────────────────────────────────────
function setBadge(tabId, text, color) {
    chrome.action.setBadgeText({ text, tabId });
    chrome.action.setBadgeBackgroundColor({ color, tabId });
}

// ── Helper: fire Chrome system notification ───────────────────────────────────
function showNotification(notifId, url, data) {
    const pct    = Math.round(data.confidence * 100);
    const reason = data.explanation && data.explanation.length > 0
        ? data.explanation[0].description || data.explanation[0].feature
        : 'Suspicious URL pattern detected';

    chrome.notifications.create(notifId, {
        type:     'basic',
        iconUrl:  'icons/icon48.png',
        title:    '⚠️ Phishing Site Detected & Blocked',
        message:  `${url}`,
        contextMessage: `Confidence: ${pct}% · ${reason}`,
        priority: 2
    });
}

// ── Main tabs.onUpdated listener ──────────────────────────────────────────────
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
    if (!tab.url) return;

    // ── STAGE 1: Capture URL early at 'loading' ───────────────────────────────
    if (changeInfo.status === 'loading' && tab.url.startsWith('http')) {
        // Skip our own warning page and bypass-flagged URLs
        if (tab.url.startsWith(chrome.runtime.getURL('')) ||
            tab.url.includes('__phishing_bypass=1')) return;

        const urlToAnalyze = tab.url;

        // Show loading badge
        setBadge(tabId, '...', '#FFA500');

        // Store the Promise itself so STAGE 2 can await it!
        pendingUrls[tabId] = analyzeUrl(urlToAnalyze)
            .then(data => ({ url: urlToAnalyze, data, offline: false }))
            .catch(err => {
                console.error("Analysis failed:", err);
                return { url: urlToAnalyze, data: null, offline: true };
            });
        return;
    }

    // ── STAGE 2: Act on 'complete' ────────────────────────────────────────────
    if (changeInfo.status !== 'complete') return;

    const pendingPromise = pendingUrls[tabId];
    if (!pendingPromise) return;

    // Await the STAGE 1 prediction to finish before deciding what to do
    const pending = await pendingPromise;
    delete pendingUrls[tabId];   // clean up now that it's resolved

    // ── Case A: Chrome navigated to a non-http page (block page / error / NTP) ─
    if (!tab.url.startsWith('http')) {
        if (pending && !pending.offline && pending.data && pending.data.prediction === 1) {
            // Chrome blocked a phishing URL — show OS notification
            const notifId = `phishing_${tabId}_${Date.now()}`;
            showNotification(notifId, pending.url, pending.data);
            tabPredictions[tabId] = { ...pending.data, status: 'blocked_by_chrome' };
            setBadge(tabId, '!', '#FF0000');
        } else if (pending && pending.offline) {
            tabPredictions[tabId] = { status: 'offline' };
            setBadge(tabId, 'OFF', '#555577');
        }
        return;
    }

    // ── Case B: Page fully loaded at an http URL ──────────────────────────────
    // Skip our own warning page
    if (tab.url.startsWith(chrome.runtime.getURL(''))) return;
    // Skip bypass URLs
    if (tab.url.includes('__phishing_bypass=1')) return;

    if (pending.offline) {
        tabPredictions[tabId] = { status: 'offline' };
        setBadge(tabId, 'OFF', '#555577');
        return;
    }

    if (!pending.data) {
        tabPredictions[tabId] = { status: 'error', error: 'No response from server' };
        setBadge(tabId, 'ERR', '#808080');
        return;
    }

    const data = pending.data;
    tabPredictions[tabId] = { ...data, status: 'ok' };

    if (data.prediction === 1) {
        // Phishing — Chrome did NOT block it → show our full-page warning
        setBadge(tabId, '!', '#FF0000');
        const explanation = data.explanation || [];
        const params = new URLSearchParams({
            url:         tab.url,
            confidence:  data.confidence,
            explanation: JSON.stringify(explanation)
        });
        chrome.tabs.update(tabId, { url: `${WARNING_PAGE}?${params.toString()}` });
    } else {
        // Safe
        setBadge(tabId, 'OK', '#00C853');
    }
});

// ── Popup message handler ─────────────────────────────────────────────────────
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === 'getPrediction') {
        sendResponse(tabPredictions[request.tabId] || null);
    }
    return true;
});

// ── Tab cleanup ───────────────────────────────────────────────────────────────
chrome.tabs.onRemoved.addListener((tabId) => {
    delete tabPredictions[tabId];
    delete pendingUrls[tabId];
});
