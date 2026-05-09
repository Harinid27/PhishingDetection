/**
 * warning.js
 * Reads phishing data from URL query params injected by background.js
 * and populates the warning page dynamically.
 */

(function () {
    const params = new URLSearchParams(window.location.search);

    const blockedUrl  = params.get('url')         || 'Unknown URL';
    const confidence  = parseFloat(params.get('confidence') || '0');
    let   explanation = [];

    try {
        explanation = JSON.parse(decodeURIComponent(params.get('explanation') || '[]'));
    } catch (_) {
        explanation = [];
    }

    // --- Populate URL ---
    const urlEl = document.getElementById('blockedUrl');
    if (urlEl) urlEl.textContent = blockedUrl;

    // --- Confidence bar ---
    const pct = Math.round(confidence * 100);
    const confPctEl = document.getElementById('confidencePercent');
    const confBarEl = document.getElementById('confidenceBar');
    if (confPctEl) confPctEl.textContent = `${pct}%`;
    if (confBarEl) {
        // Animate after a short delay so CSS transition fires
        setTimeout(() => { confBarEl.style.width = `${pct}%`; }, 100);
    }

    // --- SHAP Explanations ---
    const explSection = document.getElementById('explanationSection');
    const explList    = document.getElementById('explanationList');

    if (explanation.length > 0 && explList) {
        explanation.forEach(exp => {
            const li = document.createElement('li');
            li.textContent = exp.description || exp.feature || 'Suspicious URL pattern detected';
            explList.appendChild(li);
        });
    } else if (explSection) {
        // Hide section if no explanations
        explSection.style.display = 'none';
    }

    /**
     * Store the original URL in session storage so proceed can navigate there.
     * We avoid putting the raw URL in a button href to prevent script injection.
     */
    sessionStorage.setItem('phishing_original_url', blockedUrl);
})();


function goBack() {
    // Try browser history first; if no history, close the tab
    if (window.history.length > 1) {
        window.history.back();
    } else {
        window.close();
    }
}

function proceedAnyway() {
    const originalUrl = sessionStorage.getItem('phishing_original_url');
    if (originalUrl) {
        // Navigate to the original URL with a bypass param so background.js doesn't redirect again
        const separator = originalUrl.includes('?') ? '&' : '?';
        window.location.href = originalUrl + separator + '__phishing_bypass=1';
    }
}
