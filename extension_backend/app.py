import os
import re
import pickle
import warnings
import numpy as np
from urllib.parse import urlparse, parse_qs
from flask import Flask, request, jsonify
from flask_cors import CORS

# ── Suppress noisy startup warnings ─────────────────────────────────────────
os.environ['TF_ENABLE_ONEDNN_OPTS'] = '0'   # silence oneDNN floating-point noise
os.environ['TF_CPP_MIN_LOG_LEVEL']  = '2'   # silence TF INFO + WARNING logs
warnings.filterwarnings('ignore', category=UserWarning)   # silence XGBoost pickle warning
warnings.filterwarnings('ignore', category=FutureWarning) # silence any future deprecations

import tensorflow as tf
tf.get_logger().setLevel('ERROR')           # suppress TF GPU / absl warnings
from tensorflow.keras.models import load_model
from tensorflow.keras.preprocessing.sequence import pad_sequences
import xgboost as xgb
import shap

app = Flask(__name__)
CORS(app)

# Define paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CODE_DIR = os.path.abspath(os.path.join(BASE_DIR, '..', 'Code'))

CHAR2IDX_PATH = os.path.join(CODE_DIR, 'char2idx.pkl')
CNN_LSTM_PATH = os.path.join(CODE_DIR, 'cnn_lstm_feature_extractor.keras')
XGB_PATH     = os.path.join(CODE_DIR, 'xgboost_phishing_model.pkl')

MAX_LEN = 200

# Suspicious TLDs commonly used in phishing
SUSPICIOUS_TLDS = {
    'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'club', 'online',
    'site', 'website', 'space', 'fun', 'icu', 'monster', 'click',
    'live', 'buzz', 'win', 'bid', 'loan', 'work', 'party', 'trade',
    'date', 'review', 'stream', 'download', 'accountant', 'men', 'pw',
    'info', 'biz', 'cc', 'ws', 'su', 'cn', 'ru', 'ng', 'id', 'br', 'ru'
}

# Keywords frequently found in phishing URLs
PHISHING_KEYWORDS = {
    'login', 'signin', 'sign-in', 'secure', 'verify', 'verification',
    'account', 'update', 'confirm', 'banking', 'bank', 'paypal',
    'password', 'credential', 'wallet', 'payment', 'checkout', 'alert',
    'suspended', 'unusual', 'limited', 'validate', 'authorize', 'auth',
    'webscr', 'ebayisapi', 'cmd', 'dispatch', 'service', 'support',
    'admin', 'billing', 'invoice', 'document', 'share', 'drive', 'mail'
}

print("Loading models and preprocessors...")
try:
    with open(CHAR2IDX_PATH, 'rb') as f:
        char2idx = pickle.load(f)

    cnn_lstm = load_model(CNN_LSTM_PATH)

    with open(XGB_PATH, 'rb') as f:
        xgb_model = pickle.load(f)

    print("Initializing SHAP explainer...")
    explainer = shap.TreeExplainer(xgb_model)

    print("All models loaded successfully.")
except Exception as e:
    print(f"Error loading models: {e}")


def url_to_seq(url):
    """Convert URL to character index sequence with www. heuristic."""
    url = url.lower()

    if "://" in url:
        scheme, rest = url.split("://", 1)

        if "/" in rest:
            domain, path = rest.split("/", 1)
            path = "/" + path
        else:
            domain = rest
            path = ""

        parts = domain.split('.')
        is_ip = all(p.isdigit() for p in parts)
        if not domain.startswith("www.") and not is_ip:
            domain = f"www.{domain}"

        url = f"{scheme}://{domain}{path}"

    return [char2idx.get(c, 0) for c in url][:MAX_LEN]


def url_structural_features(url):
    """
    Extract human-readable structural properties from the URL.
    Returns an ordered list of (signal_name, is_suspicious, description) tuples.
    These rules are broad because they only surface if the URL is ALREADY predicted as phishing.
    """
    signals = []
    url_lower = url.lower()

    try:
        parsed = urlparse(url_lower)
        hostname = parsed.hostname or ""
        path     = parsed.path or ""
        query    = parsed.query or ""
        tld      = hostname.split('.')[-1] if '.' in hostname else ""
        subdomain_parts = hostname.split('.')[:-2] if hostname.count('.') >= 2 else []
    except Exception:
        hostname, path, query, tld, subdomain_parts = "", "", "", "", []

    # --- Scheme / early URL zone ---
    is_http = url_lower.startswith("http://") and not url_lower.startswith("https://")
    signals.append((
        "insecure_scheme",
        is_http,
        "Uses insecure HTTP instead of HTTPS"
    ))

    # --- Domain zone ---
    is_ip = bool(re.fullmatch(r'(\d{1,3}\.){3}\d{1,3}', hostname))
    signals.append((
        "ip_address",
        is_ip,
        "Uses an IP address instead of a domain name"
    ))

    has_many_subdomains = len(subdomain_parts) >= 2
    signals.append((
        "excessive_subdomains",
        has_many_subdomains,
        f"Contains multiple subdomains ({len(subdomain_parts) + 1} levels) — a common phishing evasion tactic"
    ))

    has_suspicious_tld = tld in SUSPICIOUS_TLDS
    signals.append((
        "suspicious_tld",
        has_suspicious_tld,
        f"Top-level domain (.{tld}) is frequently abused by malicious sites"
    ))

    domain_digit_count = sum(c.isdigit() for c in hostname)
    has_many_digits = domain_digit_count >= 2 and not is_ip
    signals.append((
        "digits_in_domain",
        has_many_digits,
        f"Domain contains numbers ({domain_digit_count} digits) — unusual for legitimate brands"
    ))

    has_hyphen_in_domain = '-' in hostname
    signals.append((
        "hyphen_in_domain",
        has_hyphen_in_domain,
        "Domain uses hyphens to masquerade as a legitimate brand"
    ))

    domain_len = len(hostname)
    signals.append((
        "long_domain",
        domain_len > 25,
        f"Domain name is unusually long ({domain_len} characters)"
    ))

    # --- URL length zone ---
    url_len = len(url)
    is_very_long = url_len > 55
    signals.append((
        "long_url",
        is_very_long,
        f"URL is unusually long ({url_len} characters) to hide its actual destination"
    ))

    # --- Path zone ---
    path_depth = path.count('/')
    has_deep_path = path_depth >= 3
    signals.append((
        "deep_path",
        has_deep_path,
        f"Suspiciously deep URL path ({path_depth} levels) meant to hide the payload"
    ))

    found_keywords = [kw for kw in PHISHING_KEYWORDS if kw in url_lower]
    has_phishing_keywords = len(found_keywords) > 0
    signals.append((
        "phishing_keywords",
        has_phishing_keywords,
        f"Contains social engineering keywords: {', '.join(found_keywords[:3])}"
    ))

    # --- Query / end zone ---
    has_at_symbol = '@' in url
    signals.append((
        "at_symbol",
        has_at_symbol,
        "URL contains '@' character to redirect traffic unexpectedly"
    ))

    has_encoded_chars = '%' in url or '//' in path[1:]
    signals.append((
        "encoded_chars",
        has_encoded_chars,
        "Uses encoded characters (%) to disguise the true web address"
    ))

    query_params = len(parse_qs(query))
    has_many_query_params = query_params >= 3
    signals.append((
        "many_query_params",
        has_many_query_params,
        f"Contains excessive URL parameters ({query_params}) often used for tracking tokens in spam"
    ))

    return signals


def generate_readable_explanations(shap_values, url, top_n=3):
    """
    Generate human-readable explanations based on extracted URL features,
    and pair them with the highest SHAP impact scores.
    """
    signals = url_structural_features(url)
    
    # Filter to only the suspicious signals present in this exact URL
    active_signals = [(name, desc) for name, is_suspicious, desc in signals if is_suspicious]
    
    # If the AI caught it but our structural rules didn't, provide one clear fallback
    if not active_signals:
        active_signals = [("pattern_anomaly", "Obfuscated text, unusual character pattern, or misspelled brand detected")]
        
    explanations = []
    
    # Get the highest absolute SHAP values to pair with the signals
    top_impacts = np.sort(np.abs(shap_values))[::-1][:len(active_signals)]
    
    # Create explanations but limit to top_n
    for i, (name, desc) in enumerate(active_signals[:top_n]):
        impact_val = float(top_impacts[i]) if i < len(top_impacts) else 0.0
        explanations.append({
            "feature": name,
            "description": desc,
            "impact": round(impact_val, 4)
        })

    return explanations


@app.route('/predict', methods=['POST'])
def predict():
    try:
        data = request.json
        if not data or 'url' not in data:
            return jsonify({'error': 'No URL provided'}), 400

        url = data['url']
        print(f"Analyzing URL: {url}")

        # Step 1: Preprocessing
        seq      = url_to_seq(url)
        X_padded = pad_sequences([seq], maxlen=MAX_LEN, padding='post')

        # Step 2: Feature Extraction
        deep_features = cnn_lstm.predict(X_padded, verbose=0)

        # Step 3: Classification
        probs      = xgb_model.predict_proba(deep_features)
        confidence = float(probs[0][1])
        prediction = 1 if confidence >= 0.5 else 0
        message    = "Phishing" if prediction == 1 else "Safe"

        result = {
            'prediction': prediction,
            'confidence': confidence,
            'message':    message
        }

        if prediction == 1:
            try:
                shap_values = explainer.shap_values(deep_features)

                if isinstance(shap_values, list):
                    instance_shap = shap_values[1][0] if len(shap_values) > 1 else shap_values[0][0]
                else:
                    instance_shap = shap_values[0]

                explanations = generate_readable_explanations(instance_shap, url, top_n=3)
                result['explanation'] = explanations

            except Exception as e:
                print(f"SHAP explanation error: {e}")
                # Fallback: surface raw URL signals as explanation
                signals = url_structural_features(url)
                fallback = [
                    {"feature": name, "description": desc, "impact": None}
                    for name, suspicious, desc in signals if suspicious
                ]
                if fallback:
                    result['explanation'] = fallback[:3]

        print(f"Result: {result}")
        return jsonify(result)

    except Exception as e:
        print(f"Prediction error: {e}")
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    # use_reloader=False  → models load ONCE (not twice as with debug reloader)
    # debug=False         → no Werkzeug reloader spawning a second process
    app.run(host='127.0.0.1', port=5000, debug=False, use_reloader=False)
