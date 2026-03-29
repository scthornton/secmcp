"""Tests for LimaCharlie API client with JWT exchange."""

import httpx
import pytest
import respx

from secmcp_shared.errors import APIAuthenticationError, APIConnectionError
from secmcp_limacharlie.client import LimaCharlieAPIClient

JWT_URL = "https://jwt.limacharlie.io"
API_URL = "https://api.limacharlie.io"
TEST_JWT = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.test"


@pytest.fixture
def client():
    return LimaCharlieAPIClient(
        oid="test-org", api_key="test-key", api_url=API_URL, jwt_url=JWT_URL
    )


class TestLimaCharlieAPIClient:
    @respx.mock
    async def test_jwt_exchange_on_first_request(self, client):
        """First request triggers JWT exchange."""
        respx.get(JWT_URL).mock(return_value=httpx.Response(200, json={"jwt": TEST_JWT}))
        respx.get(f"{API_URL}/v1/sensors/test-org").mock(
            return_value=httpx.Response(200, json={"sensors": []})
        )
        result = await client.get("/v1/sensors/test-org")
        assert result["sensors"] == []
        # JWT endpoint was called
        assert respx.calls[0].request.url.host == "jwt.limacharlie.io"

    @respx.mock
    async def test_jwt_sent_as_bearer(self, client):
        """API requests use Bearer auth with the JWT."""
        respx.get(JWT_URL).mock(return_value=httpx.Response(200, json={"jwt": TEST_JWT}))
        route = respx.get(f"{API_URL}/v1/sensors/test-org").mock(
            return_value=httpx.Response(200, json={})
        )
        await client.get("/v1/sensors/test-org")
        assert route.calls[0].request.headers["Authorization"] == f"Bearer {TEST_JWT}"

    @respx.mock
    async def test_jwt_exchange_failure_raises_auth_error(self, client):
        """Failed JWT exchange raises APIAuthenticationError."""
        respx.get(JWT_URL).mock(return_value=httpx.Response(403, text="Forbidden"))
        with pytest.raises(APIAuthenticationError, match="Failed to obtain"):
            await client.get("/v1/sensors/test-org")

    @respx.mock
    async def test_jwt_endpoint_connection_error(self, client):
        """Connection error to JWT endpoint raises APIConnectionError."""
        respx.get(JWT_URL).mock(side_effect=httpx.ConnectError("refused"))
        with pytest.raises(APIConnectionError, match="JWT endpoint"):
            await client.get("/v1/sensors/test-org")

    @respx.mock
    async def test_api_401_raises_auth_error(self, client):
        """401 from API raises APIAuthenticationError."""
        respx.get(JWT_URL).mock(return_value=httpx.Response(200, json={"jwt": TEST_JWT}))
        respx.get(f"{API_URL}/v1/sensors/test-org").mock(return_value=httpx.Response(401))
        with pytest.raises(APIAuthenticationError, match="authentication failed"):
            await client.get("/v1/sensors/test-org")

    @respx.mock
    async def test_api_connection_error(self, client):
        """Connection error to API raises APIConnectionError."""
        respx.get(JWT_URL).mock(return_value=httpx.Response(200, json={"jwt": TEST_JWT}))
        respx.get(f"{API_URL}/v1/sensors/test-org").mock(side_effect=httpx.ConnectError("refused"))
        with pytest.raises(APIConnectionError, match="Cannot reach LimaCharlie"):
            await client.get("/v1/sensors/test-org")

    @respx.mock
    async def test_post_success(self, client):
        """POST requests work with JWT auth."""
        respx.get(JWT_URL).mock(return_value=httpx.Response(200, json={"jwt": TEST_JWT}))
        respx.post(f"{API_URL}/v1/rules/d-r/test-org").mock(
            return_value=httpx.Response(200, json={"created": True})
        )
        result = await client.post("/v1/rules/d-r/test-org", json={"name": "test"})
        assert result["created"] is True

    @respx.mock
    async def test_delete_success(self, client):
        """DELETE requests work with JWT auth."""
        respx.get(JWT_URL).mock(return_value=httpx.Response(200, json={"jwt": TEST_JWT}))
        respx.delete(f"{API_URL}/v1/rules/d-r/test-org/rule1").mock(
            return_value=httpx.Response(200, json={"deleted": True})
        )
        result = await client.delete("/v1/rules/d-r/test-org/rule1")
        assert result["deleted"] is True

    @respx.mock
    async def test_delete_empty_response(self, client):
        """DELETE with empty response body returns empty dict."""
        respx.get(JWT_URL).mock(return_value=httpx.Response(200, json={"jwt": TEST_JWT}))
        respx.delete(f"{API_URL}/v1/rules/d-r/test-org/rule1").mock(
            return_value=httpx.Response(204, content=b"")
        )
        result = await client.delete("/v1/rules/d-r/test-org/rule1")
        assert result == {}

    @respx.mock
    async def test_jwt_reused_when_valid(self, client):
        """JWT is cached and not re-fetched on subsequent requests."""
        jwt_route = respx.get(JWT_URL).mock(
            return_value=httpx.Response(200, json={"jwt": TEST_JWT})
        )
        respx.get(f"{API_URL}/v1/sensors/test-org").mock(
            return_value=httpx.Response(200, json={})
        )
        await client.get("/v1/sensors/test-org")
        await client.get("/v1/sensors/test-org")
        # JWT endpoint called only once
        assert jwt_route.call_count == 1

    async def test_close(self, client):
        await client.close()
