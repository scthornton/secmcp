import httpx
import pytest
import respx

from secmcp_shared.errors import APIAuthenticationError, APIConnectionError
from secmcp_caldera.client import CalderaAPIClient

CALDERA_URL = "http://localhost:8888"


@pytest.fixture
def client():
    return CalderaAPIClient(caldera_url=CALDERA_URL, api_key="test-key")


class TestCalderaAPIClient:
    @respx.mock
    async def test_get_success(self, client):
        respx.get(f"{CALDERA_URL}/api/v2/agents").mock(
            return_value=httpx.Response(200, json=[{"paw": "abc123"}])
        )
        result = await client.get("/agents")
        assert result == [{"paw": "abc123"}]

    @respx.mock
    async def test_get_sends_key_header(self, client):
        route = respx.get(f"{CALDERA_URL}/api/v2/agents").mock(
            return_value=httpx.Response(200, json=[])
        )
        await client.get("/agents")
        assert route.calls[0].request.headers["KEY"] == "test-key"

    @respx.mock
    async def test_get_401_raises_auth_error(self, client):
        respx.get(f"{CALDERA_URL}/api/v2/agents").mock(return_value=httpx.Response(401))
        with pytest.raises(APIAuthenticationError, match="Invalid Caldera API key"):
            await client.get("/agents")

    @respx.mock
    async def test_connection_error(self, client):
        respx.get(f"{CALDERA_URL}/api/v2/agents").mock(side_effect=httpx.ConnectError("refused"))
        with pytest.raises(APIConnectionError, match="Cannot reach Caldera"):
            await client.get("/agents")

    @respx.mock
    async def test_post_success(self, client):
        respx.post(f"{CALDERA_URL}/api/v2/operations").mock(
            return_value=httpx.Response(200, json={"id": "op-1"})
        )
        result = await client.post("/operations", json={"name": "test"})
        assert result["id"] == "op-1"

    @respx.mock
    async def test_post_401_raises_auth_error(self, client):
        respx.post(f"{CALDERA_URL}/api/v2/operations").mock(return_value=httpx.Response(401))
        with pytest.raises(APIAuthenticationError):
            await client.post("/operations", json={})

    @respx.mock
    async def test_patch_success(self, client):
        respx.patch(f"{CALDERA_URL}/api/v2/operations/123").mock(
            return_value=httpx.Response(200, json={"state": "finished"})
        )
        result = await client.patch("/operations/123", json={"state": "finished"})
        assert result["state"] == "finished"

    async def test_close(self, client):
        await client.close()
