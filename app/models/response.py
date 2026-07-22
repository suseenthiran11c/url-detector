from pydantic import BaseModel
from typing import Dict, Optional


class FeatureSummary(BaseModel):
    https: bool
    length: int
    domain_length: int
    dots: int
    hyphens: int
    digits: int
    slashes: int
    special_chars: int
    at_symbol: bool
    ip_address: bool
    suspicious_keyword: bool
    query_parameters: int
    tld: str
    subdomain_count: int


class DatabaseInfo(BaseModel):
    database_loaded: bool
    match_found: bool
    threat_type: Optional[str] = None


class ScanResponse(BaseModel):
    status: str
    risk_score: int
    confidence: int
    features: FeatureSummary
    database_info: DatabaseInfo
