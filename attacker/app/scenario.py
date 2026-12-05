from fastapi import Request, Response

from app.backend_client import BackendClient


class PassThroughScenario:
    async def handle(
        self,
        request: Request,
        path: str,
        backend: BackendClient,
    ) -> Response:
        return await backend.forward(request, path)
