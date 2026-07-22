"""Feature extraction from URLs for phishing risk assessment."""
from urllib.parse import urlparse, parse_qs
import re
from app.core.constants import SUSPICIOUS_KEYWORDS


def count_special_characters(url: str) -> int:
    """Count special characters that are often used in phishing URLs."""
    return len(re.findall(r"[!$%^&*()_+=|\\{}\[\]:;\"'<>,.?~-]", url))


def contains_ip_address(hostname: str) -> bool:
    """Detect if the hostname is a raw IPv4 or IPv6 address."""
    if not hostname:
        return False
    ipv4_match = re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", hostname)
    ipv6_match = re.fullmatch(r"\[?[0-9a-fA-F:]+\]?", hostname)
    return bool(ipv4_match or ipv6_match)


def contains_suspicious_keyword(url: str) -> bool:
    """Check URL for suspicious phishing-related keywords."""
    lowered = url.lower()
    return any(keyword in lowered for keyword in SUSPICIOUS_KEYWORDS)


def count_subdomains(hostname: str) -> int:
    """Count subdomains in the hostname excluding the registered domain."""
    if not hostname:
        return 0
    segments = hostname.split(".")
    return max(0, len(segments) - 2)


def extract_tld(hostname: str) -> str:
    """Return the top-level domain for the hostname."""
    if not hostname:
        return ""
    segments = hostname.split(".")
    return segments[-1]


def extract_url_features(url: str) -> dict:
    """Extract numeric and boolean features from a URL for scoring."""
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    query_params = len(parse_qs(parsed.query))
    return {
        "https": parsed.scheme.lower() == "https",
        "length": len(url),
        "domain_length": len(hostname),
        "dots": hostname.count("."),
        "hyphens": hostname.count("-"),
        "digits": sum(c.isdigit() for c in url),
        "slashes": url.count("/"),
        "special_chars": count_special_characters(url),
        "at_symbol": "@" in url,
        "ip_address": contains_ip_address(hostname),
        "suspicious_keyword": contains_suspicious_keyword(url),
        "query_parameters": query_params,
        "tld": extract_tld(hostname),
        "subdomain_count": count_subdomains(hostname),
    }
