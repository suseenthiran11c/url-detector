"""Scanner service coordinating URL validation and risk evaluation."""
from app.core.validator import normalize_url
from app.core.detector import evaluate_url
from app.core.malicious_db import malicious_db
from app.models.response import ScanResponse, FeatureSummary, DatabaseInfo


class ScannerService:
    """Service layer for scanning URLs and packaging results."""

    def scan_url(self, url: str) -> ScanResponse:
        normalized_url = normalize_url(url)
        features, risk_score, status, confidence = evaluate_url(normalized_url)
        
        # Check database for threat information
        database_loaded = malicious_db.loaded
        match_found = False
        threat_type = None
        
        if database_loaded:
            is_malicious, detected_type = malicious_db.is_malicious(normalized_url)
            match_found = is_malicious
            if is_malicious:
                threat_type = detected_type
        
        database_info = DatabaseInfo(
            database_loaded=database_loaded,
            match_found=match_found,
            threat_type=threat_type
        )
        
        return ScanResponse(
            status=status,
            risk_score=risk_score,
            confidence=confidence,
            features=FeatureSummary(**features),
            database_info=database_info,
        )
