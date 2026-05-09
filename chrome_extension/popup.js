document.addEventListener('DOMContentLoaded', async () => {
    const urlDisplay   = document.getElementById('urlDisplay');
    const statusBox    = document.getElementById('statusBox');
    const statusIcon   = document.getElementById('statusIcon');
    const statusText   = document.getElementById('statusText');
    const gaugeSection = document.getElementById('gaugeSection');
    const gaugeLabel   = document.getElementById('gaugeLabel');
    const gaugePct     = document.getElementById('gaugePct');
    const gaugeFill    = document.getElementById('gaugeFill');
    const explanBox    = document.getElementById('explanationBox');
    const explanList   = document.getElementById('explanationList');
    const tipsBox      = document.getElementById('tipsBox');
    const errorBox     = document.getElementById('errorBox');
    const errorText    = document.getElementById('errorText');

    // ── Get active tab ──
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

    if (!tab || !tab.url) {
        urlDisplay.textContent = 'No active tab';
        showError('Could not detect the current tab URL.');
        return;
    }

    urlDisplay.textContent = tab.url;
    urlDisplay.title       = tab.url;

    // Internal/local pages are always safe — UNLESS it is our own phishing warning page
    if (!tab.url.startsWith('http')) {
        const warningBase = chrome.runtime.getURL('warning.html');
        if (tab.url.startsWith(warningBase)) {
            // The tab is showing our warning page → read phishing data from query params
            try {
                const params      = new URLSearchParams(new URL(tab.url).search);
                const confidence  = parseFloat(params.get('confidence') || '0');
                const blockedUrl  = params.get('url') || tab.url;
                let   explanation = [];
                try { explanation = JSON.parse(decodeURIComponent(params.get('explanation') || '[]')); } catch (_) {}

                urlDisplay.textContent = blockedUrl;
                urlDisplay.title       = blockedUrl;
                renderResult({ prediction: 1, confidence, message: 'Phishing', explanation, status: 'ok' });
            } catch (_) {
                showError('Could not read warning page data.');
            }
        } else {
            // Truly a non-http local/internal page — treat as safe
            showSafe(1.0);
        }
        return;
    }

    // ── Try cached prediction from background.js ──
    try {
        chrome.runtime.sendMessage({ action: 'getPrediction', tabId: tab.id }, (response) => {
            if (chrome.runtime.lastError) {
                fetchDirect(tab.url);
                return;
            }

            if (!response) {
                // Not yet analyzed → fetch directly
                fetchDirect(tab.url);
            } else if (response.status === 'offline') {
                showOffline();
            } else if (response.status === 'blocked_by_chrome') {
                // Chrome blocked the phishing site — show info in popup
                renderResult(response, true);
            } else if (response.status === 'error') {
                showError(response.error || 'Analysis error.');
            } else {
                renderResult(response);
            }
        });
    } catch (e) {
        fetchDirect(tab.url);
    }

    // ── Direct fetch fallback ──
    async function fetchDirect(url) {
        try {
            const res = await fetch('http://127.0.0.1:5000/predict', {
                method:  'POST',
                headers: { 'Content-Type': 'application/json' },
                body:    JSON.stringify({ url })
            });
            if (!res.ok) throw new Error(`Server returned ${res.status}`);
            const data = await res.json();
            renderResult({ ...data, status: 'ok' });
        } catch (err) {
            // Likely a network error → backend offline
            if (err.message.includes('fetch') || err.name === 'TypeError') {
                showOffline();
            } else {
                showError('Unable to analyze URL.');
            }
        }
    }

    // ── Render result ──
    function renderResult(data, blockedByChrome = false) {
        statusBox.classList.remove('loading');

        if (data.prediction === 1) {
            // Phishing
            statusBox.classList.add('phishing');

            if (blockedByChrome) {
                statusIcon.textContent = '🛑';
                statusText.textContent = 'Phishing — Blocked by Chrome';
                // Small note under the title
                const note = document.createElement('p');
                note.style.cssText = 'font-size:11px;opacity:0.7;margin-top:4px;color:#c08080;';
                note.textContent = 'Chrome stopped this site. Our model also confirmed it as phishing.';
                statusText.parentNode.appendChild(note);
            } else {
                statusIcon.textContent = '🚨';
                statusText.textContent = 'Phishing Detected!';
            }

            const pct = Math.round(data.confidence * 100);
            showGauge(pct, 'phish-fill', 'Phishing probability');

            // SHAP explanations
            if (data.explanation && data.explanation.length > 0) {
                explanList.innerHTML = '';
                data.explanation.forEach(exp => {
                    const li = document.createElement('li');
                    li.textContent = exp.description || exp.feature || 'Suspicious URL pattern';
                    explanList.appendChild(li);
                });
                explanBox.classList.remove('hidden');
            }

            tipsBox.classList.remove('hidden');

        } else {
            // Safe
            statusBox.classList.add('safe');
            statusIcon.textContent = '✅';
            statusText.textContent = 'Safe';

            const safePct = Math.round((1.0 - data.confidence) * 100);
            showGauge(safePct, 'safe-fill', 'Safety confidence');
        }
    }

    function showGauge(pct, fillClass, label) {
        gaugeLabel.textContent = label;
        gaugePct.textContent   = `${pct}%`;
        gaugeFill.classList.add(fillClass);
        gaugeSection.classList.remove('hidden');
        setTimeout(() => { gaugeFill.style.width = `${pct}%`; }, 80);
    }

    function showSafe(confidence) {
        statusBox.classList.remove('loading');
        statusBox.classList.add('safe');
        statusIcon.textContent = '✅';
        statusText.textContent = 'Safe';
        const pct = Math.round((1.0 - confidence) * 100);
        showGauge(Math.max(100 - pct, pct), 'safe-fill', 'Safety confidence');
    }

    function showOffline() {
        statusBox.classList.remove('loading');
        statusBox.classList.add('offline');
        statusIcon.textContent = '⚡';
        statusText.textContent = 'Backend Offline';
        showGauge(0, 'offline-fill', 'Server status');

        errorBox.classList.remove('hidden');
        errorText.textContent = '⚠️ The Flask analysis server is not running. Start app.py to enable phishing detection.';
    }

    function showError(msg) {
        statusBox.classList.remove('loading');
        statusBox.classList.add('offline');
        statusIcon.textContent = '⚠️';
        statusText.textContent = 'Error';
        errorBox.classList.remove('hidden');
        errorText.textContent = msg;
    }
});
