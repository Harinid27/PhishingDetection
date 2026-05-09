# Phishing Detection Extension

This project is a Chrome extension that detects phishing websites using a deep learning (CNN-LSTM) and machine learning (XGBoost) approach. The system analyzes the URL structure and extracts deep features to classify whether a website is a phishing attempt or a safe site. When a phishing site is detected, the extension provides a detailed explanation of its findings using SHAP.

## Project Structure

* **`chrome_extension/`**: Contains the frontend of the project - the Chrome browser extension.
  * `manifest.json`: Configuration for the extension.
  * `background.js`: Listens to URL changes and sends them to the backend API.
  * `popup.html`, `popup.css`, `popup.js`: The extension's pop-up UI.
  * `warning.html`, `warning.css`, `warning.js`: The full-page warning displayed when a phishing site is blocked.
* **`extension_backend/`**: Contains the Python Flask backend API.
  * `app.py`: The main Flask server that hosts the machine learning model.
  * `requirements.txt`: Python dependencies required to run the server.
* **`Code/`**: Contains the Jupyter notebooks and data processing logic used to train the models.
  * *Note*: Large model checkpoints and datasets are ignored from the repository to adhere to GitHub file size limits.

## How to Run

### 1. Setup the Backend

Ensure you have Python installed. It's recommended to create a virtual environment first.

```bash
cd extension_backend
python -m venv venv

# On Windows
venv\Scripts\activate

# On macOS/Linux
source venv/bin/activate

pip install -r requirements.txt
```

Start the Flask server:
```bash
python app.py
```
The server will start on `http://127.0.0.1:5000`.

### 2. Install the Chrome Extension

1. Open Google Chrome and go to `chrome://extensions/`.
2. Enable **Developer mode** in the top right corner.
3. Click **Load unpacked** in the top left corner.
4. Select the `chrome_extension` folder in this repository.

The extension is now installed. When you browse the web, it will send the URL of your active tab to the local Python backend. If the site is determined to be a phishing site, a warning screen will be shown with an explanation.

## Tech Stack
- **Frontend**: HTML, CSS, JavaScript (Chrome Extension API)
- **Backend**: Python, Flask
- **Machine Learning**: TensorFlow (CNN-LSTM Feature Extractor), XGBoost (Classifier), SHAP (Model Interpretability)
