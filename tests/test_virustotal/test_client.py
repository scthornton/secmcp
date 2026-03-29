import httpx
import pytest
import respx

from secmcp_shared.errors import (
    APIAuthenticationError,
    APIConnectionError,
    RateLimitExceededError,
)
from secmcp_virustotal.client import VirusTotalAPIClient

API_URL = "https://www.virustotal.com/api/v3"


@pytest.fixture
def client():
    return VirusTotalAPIClient(api_url=API_URL, api_key="test-key")


class TestVirusTotalAPIClient:
    @respx.mock
    async def test_get_success(self, client):
        respx.get(f"{API_URL}/files/abc123").mock(
            return_value=httpx.Response(200, json={"data": {"id": "abc123"}})
        )
        result = await client.get("/files/abc123")
        assert result["data"]["id"] == "abc123"

    @respx.mock
    async def test_get_sends_api_key_header(self, client):
        route = respx.get(f"{API_URL}/files/abc123").mock(
            return_value=httpx.Response(200, json={"data": {}})
        )
        await client.get("/files/abc123")
        assert route.calls[0].request.headers["x-apikey"] == "test-key"

    @respx.mock
    async def test_get_401_raises_auth_error(self, client):
        respx.get(f"{API_URL}/files/abc123").mock(return_value=httpx.Response(401))
        with pytest.raises(APIAuthenticationError, match="Invalid VirusTotal API key"):
            await client.get("/files/abc123")

    @respx.mock
    async def test_get_429_raises_rate_limit_error(self, client):
        respx.get(f"{API_URL}/files/abc123").mock(return_value=httpx.Response(429))
        with pytest.raises(RateLimitExceededError):
            await client.get("/files/abc123")

    @respx.mock
    async def test_connection_error(self, client):
        respx.get(f"{API_URL}/files/abc123").mock(side_effect=httpx.ConnectError("refused"))
        with pytest.raises(APIConnectionError, match="Cannot reach VirusTotal"):
            await client.get("/files/abc123")

    @respx.mock
    async def test_post_success(self, client):
        respx.post(f"{API_URL}/files").mock(
            return_value=httpx.Response(200, json={"data": {"id": "analysis-id"}})
        )
        result = await client.post("/files", json={"test": True})
        assert result["data"]["id"] == "analysis-id"

    @respx.mock
    async def test_post_401_raises_auth_error(self, client):
        respx.post(f"{API_URL}/urls").mock(return_value=httpx.Response(401))
        with pytest.raises(APIAuthenticationError):
            await client.post("/urls", data={"url": "http://example.com"})

    @respx.mock
    async def test_post_429_raises_rate_limit_error(self, client):
        respx.post(f"{API_URL}/urls").mock(return_value=httpx.Response(429))
        with pytest.raises(RateLimitExceededError):
            await client.post("/urls", data={"url": "http://example.com"})

    async def test_close(self, client):
        await client.close()
