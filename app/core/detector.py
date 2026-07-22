"""Rule-based phishing detection engine that can be replaced by ML later."""
from app.core.features import extract_url_features
from app.core.malicious_db import malicious_db


def compute_risk_score(features: dict) -> int:
    """Compute a risk score from extracted URL features."""
    values = {
        "https": features.get("https", False),
        "length": features.get("length", 0),
        "domain_length": features.get("domain_length", 0),
        "dots": features.get("dots", 0),
        "hyphens": features.get("hyphens", 0),
        "digits": features.get("digits", 0),
        "slashes": features.get("slashes", 0),
        "special_chars": features.get("special_chars", 0),
        "at_symbol": features.get("at_symbol", False),
        "ip_address": features.get("ip_address", False),
        "suspicious_keyword": features.get("suspicious_keyword", False),
        "query_parameters": features.get("query_parameters", 0),
        "subdomain_count": features.get("subdomain_count", 0),
    }

    score = 0

    if not values["https"]:
        score += 18

    score += min(values["length"], 90) // 25
    score += min(values["domain_length"], 24) // 6
    score += values["dots"] * 2
    score += values["hyphens"] * 3
    score += values["digits"] * 2
    score += values["slashes"] * 1
    score += values["special_chars"] * 2

    if values["at_symbol"]:
        score += 20
    if values["ip_address"]:
        score += 25
    if values["suspicious_keyword"]:
        score += 28

    score += min(values["query_parameters"], 4) * 3
    score += min(values["subdomain_count"], 3) * 4

    return max(0, min(100, score))


def classify_risk(score: int) -> str:
    """Classify the phishing risk based on score boundaries."""
    if score >= 70:
        return "Highly Suspicious"
    if score >= 30:
        return "Suspicious"
    return "Legitimate"


def evaluate_url(url: str) -> tuple[dict, int, str, int]:
    """Extract features and evaluate URL risk with confidence."""
    features = extract_url_features(url)

    db_score = malicious_db.get_dataset_score(url) if malicious_db.loaded else 0
    risk_score = compute_risk_score(features) + max(0, db_score)
    risk_score = min(max(int(risk_score), 0), 100)
    status = classify_risk(risk_score)

    confidence = 100 - risk_score if status == "Legitimate" else 50 + (risk_score // 2)
    confidence = min(max(confidence, 25), 99)

    return features, risk_score, status, confidence
