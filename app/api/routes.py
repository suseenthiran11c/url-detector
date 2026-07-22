"""FastAPI routing layer for CyberShield endpoints."""
from fastapi import APIRouter, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from app.services.scanner import ScannerService
from app.models.request import ScanRequest
from app.core.constants import DEFAULT_STATUS_OK
from app.core.malicious_db import malicious_db

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")

scanner = ScannerService()


@router.get("/", response_class=HTMLResponse)
async def homepage(request: Request):
    """Return the CyberShield dashboard homepage."""
    return templates.TemplateResponse(request, "index.html", {"request": request})


@router.get("/favicon.ico")
async def favicon():
    """Redirect browser favicon requests to the static icon asset."""
    return RedirectResponse(url="/static/images/favicon.png")


@router.get("/hello")
async def hello():
    """Return app details for the hello endpoint."""
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content={
            "message": "Hello from CyberShield",
            "app_details": {
                "name": "CyberShield",
                "description": "AI-powered phishing URL detection dashboard",
                "version": "1.0.0",
                "status": DEFAULT_STATUS_OK,
                "features": [
                    "Phishing URL scanning",
                    "Risk scoring",
                    "Malicious URL database lookup",
                    "FastAPI dashboard"
                ]
            }
        }
    )


@router.get("/health")
async def health():
    """Return a simple health status for monitoring."""
    db_stats = malicious_db.get_stats()
    return {
        "status": DEFAULT_STATUS_OK,
        "database": db_stats
    }


@router.post("/scan")
async def scan_url(payload: ScanRequest):
    """Accept a URL payload and return the phishing scan response."""
    try:
        result = scanner.scan_url(payload.url)
        return JSONResponse(status_code=status.HTTP_200_OK, content=result.dict())
    except Exception as exc:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error": "Unable to analyze URL.", "details": str(exc)},
        )
