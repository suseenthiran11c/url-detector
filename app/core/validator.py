"""Input validation and URL normalization utilities."""
from urllib.parse import urlparse


def normalize_url(url: str) -> str:
    """Ensure the input URL includes a scheme and normalize it for scanning."""
    raw_url = url.strip()
    if not raw_url:
        raise ValueError("URL cannot be empty.")

    parsed = urlparse(raw_url)
    if not parsed.scheme:
        raw_url = f"https://{raw_url}"
        parsed = urlparse(raw_url)

    if not parsed.netloc:
        raise ValueError("Invalid URL format. Provide a valid URL such as https://example.com.")

    return raw_url


def extract_hostname(url: str) -> str:
    """Return the hostname component of a URL."""
    parsed = urlparse(url)
    return parsed.hostname or ""
