"""Malicious URL database loaded from CSV for efficient detection."""
import csv
import os
from pathlib import Path
from urllib.parse import urlparse


class MaliciousURLDatabase:
    """In-memory database of known malicious and phishing URLs for fast lookup."""

    def __init__(self):
        self.urls = {}  # {normalized_url: type}
        self.domains = {}  # {domain: [url_types]}
        self.domain_stats = {}  # {domain: {type: count}}
        self.loaded = False

    def load_from_csv(self, csv_path: str) -> None:
        """Load malicious URLs from CSV file into memory for fast lookups."""
        if not os.path.exists(csv_path):
            print(f"Warning: CSV file not found at {csv_path}")
            return

        try:
            with open(csv_path, "r", encoding="utf-8") as file:
                reader = csv.DictReader(file)
                for row in reader:
                    if not row or "url" not in row:
                        continue
                    
                    url = row["url"].strip()
                    url_type = row.get("type", "malicious").strip().lower()
                    
                    if not url:
                        continue
                    
                    # Normalize the URL for consistent lookup
                    normalized_url = self._normalize_url(url)
                    self.urls[normalized_url] = url_type
                    
                    # Extract and index by domain for partial matching
                    domain = self._extract_domain(normalized_url)
                    if domain not in self.domains:
                        self.domains[domain] = set()
                    self.domains[domain].add(url_type)

                    if domain not in self.domain_stats:
                        self.domain_stats[domain] = {}
                    self.domain_stats[domain][url_type] = self.domain_stats[domain].get(url_type, 0) + 1
            
            self.loaded = True
            print(f"Loaded {len(self.urls)} malicious URLs from database")
        except Exception as e:
            print(f"Error loading CSV: {e}")

    def _normalize_url(self, url: str) -> str:
        """Normalize URL for consistent lookup."""
        url = url.strip().lower()
        if not url.startswith(("http://", "https://")):
            url = f"https://{url}"
        return url

    def _extract_domain(self, url: str) -> str:
        """Extract and normalize the hostname from a URL."""
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            if domain.startswith("www."):
                return domain[4:]
            return domain
        except:
            return ""

    def _is_malicious_type(self, threat_type: str) -> bool:
        """Treat only non-benign threat labels as malicious."""
        if not threat_type:
            return False
        normalized = threat_type.strip().lower()
        benign_types = {"benign", "safe", "legitimate", "unknown", "none"}
        return normalized not in benign_types

    def is_malicious(self, url: str) -> tuple[bool, str]:
        """
        Check if URL is in malicious database.
        
        Returns:
            tuple: (is_malicious: bool, threat_type: str)
        """
        if not self.loaded:
            return False, "unknown"
        
        normalized = self._normalize_url(url)
        
        if normalized in self.urls:
            threat_type = self.urls[normalized]
            return self._is_malicious_type(threat_type), threat_type
        
        if normalized.startswith("https://"):
            without_scheme = normalized[8:]
        elif normalized.startswith("http://"):
            without_scheme = normalized[7:]
        else:
            without_scheme = normalized
        
        if without_scheme in self.urls:
            threat_type = self.urls[without_scheme]
            return self._is_malicious_type(threat_type), threat_type
        
        return False, "unknown"

    def get_dataset_score(self, url: str) -> int:
        """Return a weighted signal from the CSV dataset without hard-blocking benign URLs."""
        if not self.loaded:
            return 0

        normalized = self._normalize_url(url)
        domain = self._extract_domain(normalized)
        if not domain:
            return 0

        if normalized in self.urls:
            threat_type = self.urls[normalized]
            if self._is_malicious_type(threat_type):
                return 35
            return -10

        if domain in self.domain_stats:
            stats = self.domain_stats[domain]
            malicious_count = sum(count for threat_type, count in stats.items() if self._is_malicious_type(threat_type))
            benign_count = sum(count for threat_type, count in stats.items() if not self._is_malicious_type(threat_type))

            if malicious_count and malicious_count >= 2 and malicious_count >= benign_count:
                weight = min(30, 8 + malicious_count * 3)
                if "phishing" in stats:
                    weight += 8
                return weight

            if benign_count and malicious_count == 0:
                return -5

        return 0

    def get_stats(self) -> dict:
        """Get database statistics."""
        if not self.loaded:
            return {"status": "not_loaded"}
        
        type_counts = {}
        for url_type in self.urls.values():
            type_counts[url_type] = type_counts.get(url_type, 0) + 1
        
        return {
            "total_urls": len(self.urls),
            "unique_domains": len(self.domains),
            "type_distribution": type_counts,
            "status": "loaded",
        }


# Global database instance
malicious_db = MaliciousURLDatabase()

# Determine CSV path relative to project root
CSV_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))),
    "malicious_phish.csv",
    "malicious_phish.csv"
)

# Load the database on module import
if os.path.exists(CSV_PATH):
    malicious_db.load_from_csv(CSV_PATH)
else:
    # Try alternative paths
    alt_paths = [
        Path(__file__).parent.parent.parent / "malicious_phish.csv" / "malicious_phish.csv",
        Path(__file__).parent.parent.parent / "malicious_phish.csv",
    ]
    for alt_path in alt_paths:
        if alt_path.exists():
            malicious_db.load_from_csv(str(alt_path))
            break
