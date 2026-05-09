import os
import pickle
import numpy as np
import tensorflow as tf
from tensorflow.keras.models import load_model
from tensorflow.keras.preprocessing.sequence import pad_sequences
import xgboost as xgb

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CODE_DIR = os.path.abspath(os.path.join(BASE_DIR, '..', 'Code'))

CHAR2IDX_PATH = os.path.join(CODE_DIR, 'char2idx.pkl')
CNN_LSTM_PATH = os.path.join(CODE_DIR, 'cnn_lstm_feature_extractor.keras')
XGB_PATH = os.path.join(CODE_DIR, 'xgboost_phishing_model.pkl')

print("Loading...")
with open(CHAR2IDX_PATH, 'rb') as f:
    char2idx = pickle.load(f)
cnn_lstm = load_model(CNN_LSTM_PATH)
with open(XGB_PATH, 'rb') as f:
    xgb_model = pickle.load(f)

print(f"XGB Classes: {xgb_model.classes_}")

def trace_url(url):
    print(f"\n--- Tracing: {url} ---")
    
    url_lower = url.lower()
    
    if "://" in url_lower:
        scheme, rest = url_lower.split("://", 1)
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
            
        url_lower = f"{scheme}://{domain}{path}"
        print(f"Heuristic URL: {url_lower}")

    seq = [char2idx.get(c, 0) for c in url_lower][:200]
    print(f"Seq Length: {len(seq)}, First 10: {seq[:10]}")
    
    X_padded = pad_sequences([seq], maxlen=200, padding='post')
    print(f"Padded shape: {X_padded.shape}")
    
    deep_features = cnn_lstm.predict(X_padded, verbose=0)
    print(f"Deep Feature Shape: {deep_features.shape}, Mean activation: {np.mean(deep_features):.4f}")
    
    probs = xgb_model.predict_proba(deep_features)
    print(f"XGBoost Probs: class 0={probs[0][0]:.4f}, class 1={probs[0][1]:.4f}")
    pred = xgb_model.predict(deep_features)
    print(f"XGBoost direct prediction: {pred[0]}")

test_urls = [
    "https://www.google.com/",
    "https://github.com/",
    "https://github.com/login",
    "http://secure-login-paypal.com/update",
    "https://www.wikipedia.org",
    "https://lms.sece.ac.in/moodle/login/index.php"
]

for u in test_urls:
    trace_url(u)
