from typing import Any

import httpx
from secmcp_shared.errors import (
    APIAuthenticationError,
    APIConnectionError,
    RateLimitExceededError,
)


class VirusTotalAPIClient:
    """HTTP client for VirusTotal API v3.

    Owns its own httpx.AsyncClient. No base class -- keep it simple
    until the pattern is proven across 3+ servers.
    """

    def __init__(self, api_url: str, api_key: str, timeout: float = 30.0):
        self._client = httpx.AsyncClient(
            base_url=api_url,
            headers={"x-apikey": api_key},
            timeout=timeout,
        )

    async def get(self, path: str, params: dict | None = None) -> dict[str, Any]:
        try:
            response = await self._client.get(path, params=params)
        except httpx.ConnectError as e:
            raise APIConnectionError(f"Cannot reach VirusTotal API: {e}") from e

        if response.status_code == 401:
            raise APIAuthenticationError("Invalid VirusTotal API key")
        if response.status_code == 429:
            raise RateLimitExceededError("VirusTotal API rate limit exceeded")
        response.raise_for_status()
        result: dict[str, Any] = response.json()
        return result

    async def post(
        self,
        path: str,
        json: dict | None = None,
        data: dict | None = None,
        files: dict | None = None,
    ) -> dict[str, Any]:
        try:
            response = await self._client.post(path, json=json, data=data, files=files)
        except httpx.ConnectError as e:
            raise APIConnectionError(f"Cannot reach VirusTotal API: {e}") from e

        if response.status_code == 401:
            raise APIAuthenticationError("Invalid VirusTotal API key")
        if response.status_code == 429:
            raise RateLimitExceededError("VirusTotal API rate limit exceeded")
        response.raise_for_status()
        result: dict[str, Any] = response.json()
        return result

    async def close(self) -> None:
        await self._client.aclose()
