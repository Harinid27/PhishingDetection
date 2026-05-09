import requests
import json
import time

API_URL = "http://127.0.0.1:5000/predict"

def test_url(url):
    print(f"\nTesting URL: {url}")
    try:
        response = requests.post(
            API_URL, 
            json={"url": url},
            headers={"Content-Type": "application/json"}
        )
        if response.status_code == 200:
            print("Response:", json.dumps(response.json(), indent=2))
        else:
            print(f"Error {response.status_code}: {response.text}")
    except requests.exceptions.ConnectionError:
        print("Backend server is not running or unreachable.")

if __name__ == "__main__":
    print("Sending test requests to", API_URL)
    test_urls = [
        "https://www.google.com/",
        "https://github.com/",
        "http://secure-login-paypal.com/update",
        "https://github.com/login"
    ]
    
    for u in test_urls:
        test_url(u)
        time.sleep(1)
