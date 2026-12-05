from contextlib import asynccontextmanager
import os
from collections.abc import AsyncIterator

import httpx
from fastapi import FastAPI, Request, Response

from app.backend_client import BackendClient
from app.scenario import PassThroughScenario


BACKEND_URL = os.environ.get("BACKEND_URL", "http://backend:8000")
RELAY_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    async with httpx.AsyncClient(timeout=30.0) as http_client:
        app.state.backend = BackendClient(http_client, BACKEND_URL)
        app.state.scenario = PassThroughScenario()
        yield


app = FastAPI(lifespan=lifespan)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.api_route("/{path:path}", methods=RELAY_METHODS)
async def relay(path: str, request: Request) -> Response:
    return await request.app.state.scenario.handle(
        request,
        path,
        request.app.state.backend,
    )
