from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from app.api.routes import router
from app.core.constants import API_TITLE, API_DESCRIPTION

app = FastAPI(title=API_TITLE, description=API_DESCRIPTION)
app.include_router(router)
app.mount("/static", StaticFiles(directory="app/static"), name="static")
