# PhishGuard AI (Flask demo)

PhishGuard AI is a small Flask web app that demonstrates simple, heuristic-based phishing detection for emails and URLs with a dark, modern cybersecurity UI.

## Features

- Input box for email text or URL
- One-click **Analyze** button
- Heuristic phishing detection using:
  - Suspicious keywords: `urgent`, `verify`, `login`, `password`
  - URL length (if the input looks like a URL)
  - Presence of `@`
- Animated, dark-mode cybersecurity UI
- Results panel with risk level and explanation list

## Getting started

### 1. Create and activate a virtual environment (optional but recommended)

```bash
cd Phishguard-ai
python3 -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Run the app

```bash
python app.py
```

Then open `http://127.0.0.1:5000/` in your browser.

## API

- `POST /analyze`
  - Request JSON: `{ "input": "<email text or URL>" }`
  - Response JSON:
    ```json
    {
      "verdict": "High phishing risk detected",
      "label": "high",
      "score": 5,
      "reasons": [
        "Contains suspicious keyword: 'urgent'",
        "URL is unusually long",
        "Contains '@', which can indicate an email or obfuscated URL"
      ]
    }
    ```

> **Note:** This is a demo-only heuristic scanner, not a production security tool. Always be cautious with links and never share credentials with untrusted sources.

