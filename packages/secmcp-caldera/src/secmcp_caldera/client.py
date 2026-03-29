from typing import Any

import httpx
from secmcp_shared.errors import APIAuthenticationError, APIConnectionError


class CalderaAPIClient:
    """HTTP client for Caldera REST API v2.

    Auth: KEY header with API key.
    Base path: /api/v2/
    """

    def __init__(self, caldera_url: str, api_key: str, timeout: float = 30.0):
        self._client = httpx.AsyncClient(
            base_url=caldera_url.rstrip("/"),
            headers={"KEY": api_key},
            timeout=timeout,
        )

    async def get(self, path: str, params: dict | None = None) -> Any:
        try:
            response = await self._client.get(f"/api/v2{path}", params=params)
        except httpx.ConnectError as e:
            raise APIConnectionError(f"Cannot reach Caldera at configured URL: {e}") from e
        if response.status_code == 401:
            raise APIAuthenticationError("Invalid Caldera API key")
        response.raise_for_status()
        return response.json()

    async def post(self, path: str, json: dict | None = None) -> Any:
        try:
            response = await self._client.post(f"/api/v2{path}", json=json)
        except httpx.ConnectError as e:
            raise APIConnectionError(f"Cannot reach Caldera at configured URL: {e}") from e
        if response.status_code == 401:
            raise APIAuthenticationError("Invalid Caldera API key")
        response.raise_for_status()
        return response.json()

    async def patch(self, path: str, json: dict | None = None) -> Any:
        try:
            response = await self._client.patch(f"/api/v2{path}", json=json)
        except httpx.ConnectError as e:
            raise APIConnectionError(f"Cannot reach Caldera at configured URL: {e}") from e
        if response.status_code == 401:
            raise APIAuthenticationError("Invalid Caldera API key")
        response.raise_for_status()
        return response.json()

    async def close(self) -> None:
        await self._client.aclose()
