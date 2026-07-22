# CyberShield

CyberShield is an AI powered phishing URL detection dashboard built with FastAPI. The application scans user-submitted URLs, extracts phishing-related features, and returns a risk score with a user-friendly cybersecurity-themed interface.

## Features

- FastAPI backend with clean architecture
- Rule-based phishing risk scoring engine
- URL feature extraction
- Responsive dark-themed dashboard
- Swagger API documentation
- Health check endpoint
- Future-ready design for ML model integration

## Folder Structure

```
CyberShield/
├── app/
│   ├── api/
│   │   └── routes.py
│   ├── core/
│   │   ├── constants.py
│   │   ├── detector.py
│   │   ├── features.py
│   │   └── validator.py
│   ├── models/
│   │   ├── request.py
│   │   └── response.py
│   ├── services/
│   │   └── scanner.py
│   ├── static/
│   │   ├── css/
│   │   │   └── style.css
│   │   └── js/
 │   │       └── script.js
 │   └── templates/
 │       └── index.html
 ├── run.py
 ├── README.md
 └── requirements.txt
```

## Installation

1. Create and activate a Python 3.12+ virtual environment
2. Install dependencies:

```bash
pip install -r requirements.txt
```

## Requirements

- Python 3.12+
- FastAPI
- Uvicorn
- Jinja2
- Pydantic

## How to Run

Start the application using:

```bash
python run.py
```

Open `http://127.0.0.1:8000` in your browser.

## API Endpoints

- `GET /` — Homepage dashboard
- `GET /health` — Health monitoring endpoint
- `POST /scan` — Scan a URL for phishing risk

### `POST /scan`

Request body:

```json
{
  "url": "https://example.com/login"
}
```

Response body:

```json
{
  "status": "Legitimate",
  "risk_score": 15,
  "confidence": 85,
  "features": {
    "https": true,
    "length": 31,
    "domain_length": 11,
    "dots": 1,
    "hyphens": 0,
    "digits": 0,
    "slashes": 2,
    "special_chars": 0,
    "at_symbol": false,
    "ip_address": false,
    "suspicious_keyword": false,
    "query_parameters": 0,
    "tld": "com",
    "subdomain_count": 0
  }
}
```

## Future Improvements

- Replace rule-based detection with ML models (Random Forest, XGBoost, LightGBM)
- Persist scan history in a database
- Add user authentication and reporting
- Add 404/500 error pages and logging middleware
- Add Docker support

## License

MIT License
