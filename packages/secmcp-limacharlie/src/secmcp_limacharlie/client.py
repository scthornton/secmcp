import time
from typing import Any

import httpx
from secmcp_shared.errors import APIAuthenticationError, APIConnectionError


class LimaCharlieAPIClient:
    """HTTP client for LimaCharlie REST API.

    Auth: JWT exchange. Call jwt.limacharlie.io to get a short-lived token,
    then use Bearer auth for all API calls. Token refreshed when expired.
    """

    def __init__(
        self,
        oid: str,
        api_key: str,
        api_url: str = "https://api.limacharlie.io",
        jwt_url: str = "https://jwt.limacharlie.io",
        timeout: float = 30.0,
    ):
        self.oid = oid
        self._api_key = api_key
        self._api_url = api_url.rstrip("/")
        self._jwt_url = jwt_url
        self._jwt: str | None = None
        self._jwt_expiry: float = 0.0
        self._client = httpx.AsyncClient(timeout=timeout)

    async def _ensure_jwt(self) -> str:
        if self._jwt and time.time() < self._jwt_expiry - 60:
            return self._jwt
        try:
            resp = await self._client.get(
                self._jwt_url,
                params={"oid": self.oid, "secret": self._api_key},
            )
        except httpx.ConnectError as e:
            raise APIConnectionError(f"Cannot reach LimaCharlie JWT endpoint: {e}") from e
        if resp.status_code != 200:
            raise APIAuthenticationError("Failed to obtain LimaCharlie JWT")
        data = resp.json()
        self._jwt = data.get("jwt", resp.text)
        # Parse exp from JWT if available, otherwise default to ~1 hour
        self._jwt_expiry = time.time() + 3500
        return self._jwt

    async def get(self, path: str, params: dict | None = None) -> Any:
        jwt = await self._ensure_jwt()
        try:
            resp = await self._client.get(
                f"{self._api_url}{path}",
                headers={"Authorization": f"Bearer {jwt}"},
                params=params,
            )
        except httpx.ConnectError as e:
            raise APIConnectionError(f"Cannot reach LimaCharlie API: {e}") from e
        if resp.status_code == 401:
            raise APIAuthenticationError("LimaCharlie authentication failed")
        resp.raise_for_status()
        return resp.json()

    async def post(self, path: str, json: dict | None = None) -> Any:
        jwt = await self._ensure_jwt()
        try:
            resp = await self._client.post(
                f"{self._api_url}{path}",
                headers={"Authorization": f"Bearer {jwt}"},
                json=json,
            )
        except httpx.ConnectError as e:
            raise APIConnectionError(f"Cannot reach LimaCharlie API: {e}") from e
        if resp.status_code == 401:
            raise APIAuthenticationError("LimaCharlie authentication failed")
        resp.raise_for_status()
        return resp.json()

    async def delete(self, path: str) -> Any:
        jwt = await self._ensure_jwt()
        try:
            resp = await self._client.delete(
                f"{self._api_url}{path}",
                headers={"Authorization": f"Bearer {jwt}"},
            )
        except httpx.ConnectError as e:
            raise APIConnectionError(f"Cannot reach LimaCharlie API: {e}") from e
        if resp.status_code == 401:
            raise APIAuthenticationError("LimaCharlie authentication failed")
        resp.raise_for_status()
        return resp.json() if resp.content else {}

    async def close(self) -> None:
        await self._client.aclose()
