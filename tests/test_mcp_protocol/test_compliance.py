"""MCP protocol-level compliance tests.

These tests verify that both servers are valid MCP servers:
- They start and respond to initialization
- They list the correct tools with correct annotations
- They list the correct resources

These tests spawn the server as a subprocess via stdio_client,
exactly as Claude Code/Desktop would.

Note: Each test spawns its own server process to avoid anyio
cancel scope issues with shared fixtures.
"""

import os

import pytest
from mcp import ClientSession, StdioServerParameters, stdio_client


def _make_env(**extra) -> dict[str, str]:
    """Create a minimal env for subprocess, inheriting PATH and adding extras."""
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
    }
    # Include VIRTUAL_ENV if set
    venv = os.environ.get("VIRTUAL_ENV")
    if venv:
        env["VIRTUAL_ENV"] = venv
    env.update(extra)
    return env


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

VT_SERVER = StdioServerParameters(
    command="uv",
    args=["run", "--project", PROJECT_ROOT, "python", "-m", "secmcp_virustotal"],
    env=_make_env(SECMCP_VT_VT_API_KEY="test-key-for-compliance-test"),
    cwd=PROJECT_ROOT,
)

CALDERA_SERVER = StdioServerParameters(
    command="uv",
    args=["run", "--project", PROJECT_ROOT, "python", "-m", "secmcp_caldera"],
    env=_make_env(
        SECMCP_CALDERA_CALDERA_API_KEY="test-key-for-compliance-test",
        SECMCP_CALDERA_CALDERA_URL="http://localhost:8888",
    ),
    cwd=PROJECT_ROOT,
)

LC_SERVER = StdioServerParameters(
    command="uv",
    args=["run", "--project", PROJECT_ROOT, "python", "-m", "secmcp_limacharlie"],
    env=_make_env(
        SECMCP_LC_LC_OID="test-org",
        SECMCP_LC_LC_API_KEY="test-key-for-compliance-test",
    ),
    cwd=PROJECT_ROOT,
)


# ============================================================
# VirusTotal server compliance
# ============================================================


class TestVirusTotalCompliance:
    async def test_lists_correct_tools(self):
        """Server lists exactly 6 tools with correct names."""
        async with stdio_client(VT_SERVER) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                tool_names = {t.name for t in tools.tools}
                assert tool_names == {
                    "lookup_hash",
                    "lookup_url",
                    "lookup_ip",
                    "lookup_domain",
                    "submit_file",
                    "get_analysis_report",
                }

    async def test_read_tools_annotated_correctly(self):
        """Read-only tools have readOnlyHint=True, submit_file is write."""
        async with stdio_client(VT_SERVER) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                tool_map = {t.name: t for t in tools.tools}

                read_tools = ["lookup_hash", "lookup_url", "lookup_ip", "lookup_domain", "get_analysis_report"]
                for name in read_tools:
                    assert tool_map[name].annotations is not None, f"{name} missing annotations"
                    assert tool_map[name].annotations.readOnlyHint is True, f"{name} should be readOnlyHint=True"

                # submit_file is write, not read-only
                assert tool_map["submit_file"].annotations.readOnlyHint is False

    async def test_all_tools_have_descriptions(self):
        """Every tool has a meaningful description."""
        async with stdio_client(VT_SERVER) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                for tool in tools.tools:
                    assert tool.description, f"Tool {tool.name} has no description"
                    assert len(tool.description) > 20, f"Tool {tool.name} description too short"

    async def test_tools_have_input_schemas(self):
        """Tools that take parameters have input schemas defined."""
        async with stdio_client(VT_SERVER) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                tool_map = {t.name: t for t in tools.tools}

                # Tools that require input
                assert "hash" in str(tool_map["lookup_hash"].inputSchema)
                assert "ip" in str(tool_map["lookup_ip"].inputSchema)
                assert "domain" in str(tool_map["lookup_domain"].inputSchema)
                assert "url" in str(tool_map["lookup_url"].inputSchema)
                assert "file_path" in str(tool_map["submit_file"].inputSchema)
                assert "analysis_id" in str(tool_map["get_analysis_report"].inputSchema)


# ============================================================
# Caldera server compliance
# ============================================================


class TestCalderaCompliance:
    async def test_lists_correct_tools(self):
        """Server lists exactly 7 tools with correct names."""
        async with stdio_client(CALDERA_SERVER) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                tool_names = {t.name for t in tools.tools}
                assert tool_names == {
                    "list_agents",
                    "list_abilities",
                    "list_adversaries",
                    "list_operations",
                    "get_operation_status",
                    "create_operation",
                    "execute_ability",
                }

    async def test_safety_annotations_correct(self):
        """Destructive tools have destructiveHint=True, read tools readOnlyHint=True."""
        async with stdio_client(CALDERA_SERVER) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                tool_map = {t.name: t for t in tools.tools}

                # Read-only tools
                for name in ["list_agents", "list_abilities", "list_adversaries", "list_operations",
                             "get_operation_status"]:
                    assert tool_map[name].annotations.readOnlyHint is True, f"{name} should be readOnlyHint=True"

                # execute_ability is destructive
                assert tool_map["execute_ability"].annotations.destructiveHint is True

                # create_operation is write, not destructive
                assert tool_map["create_operation"].annotations.readOnlyHint is False
                assert tool_map["create_operation"].annotations.destructiveHint is not True

    async def test_all_tools_have_descriptions(self):
        """Every tool has a meaningful description."""
        async with stdio_client(CALDERA_SERVER) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                for tool in tools.tools:
                    assert tool.description, f"Tool {tool.name} has no description"
                    assert len(tool.description) > 20, f"Tool {tool.name} description too short"

    async def test_destructive_tool_descriptions_mention_safety(self):
        """Write/destructive tool descriptions mention safety controls."""
        async with stdio_client(CALDERA_SERVER) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                tool_map = {t.name: t for t in tools.tools}

                assert "SAFETY" in tool_map["create_operation"].description
                assert "SAFETY" in tool_map["execute_ability"].description

    async def test_all_resources_registered(self):
        """Server registers all 3 resources (FastMCP exposes them as templates)."""
        async with stdio_client(CALDERA_SERVER) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                templates = await session.list_resource_templates()
                template_uris = {str(t.uriTemplate) for t in templates.resourceTemplates}
                assert "caldera://abilities" in template_uris
                assert "caldera://agents" in template_uris
                assert "caldera://operations/{operation_id}/results" in template_uris


# ============================================================
# LimaCharlie server compliance
# ============================================================


class TestLimaCharlieCompliance:
    async def test_lists_correct_tools(self):
        """Server lists exactly 7 tools with correct names."""
        async with stdio_client(LC_SERVER) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                tool_names = {t.name for t in tools.tools}
                assert tool_names == {
                    "query_sensors",
                    "get_sensor_info",
                    "list_detection_rules",
                    "search_events",
                    "deploy_detection_rule",
                    "delete_detection_rule",
                    "run_yara_scan",
                }

    async def test_safety_annotations_correct(self):
        """Read tools have readOnlyHint=True, delete is destructive."""
        async with stdio_client(LC_SERVER) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                tool_map = {t.name: t for t in tools.tools}

                for name in ["query_sensors", "get_sensor_info", "list_detection_rules", "search_events"]:
                    assert tool_map[name].annotations.readOnlyHint is True, f"{name} should be readOnlyHint=True"

                assert tool_map["delete_detection_rule"].annotations.destructiveHint is True
                assert tool_map["deploy_detection_rule"].annotations.readOnlyHint is False

    async def test_all_tools_have_descriptions(self):
        """Every tool has a meaningful description."""
        async with stdio_client(LC_SERVER) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                for tool in tools.tools:
                    assert tool.description, f"Tool {tool.name} has no description"
                    assert len(tool.description) > 20, f"Tool {tool.name} description too short"

    async def test_write_tool_descriptions_mention_safety(self):
        """Write/destructive tool descriptions mention safety."""
        async with stdio_client(LC_SERVER) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                tool_map = {t.name: t for t in tools.tools}
                assert "SAFETY" in tool_map["deploy_detection_rule"].description
                assert "SAFETY" in tool_map["delete_detection_rule"].description
                assert "SAFETY" in tool_map["run_yara_scan"].description

    async def test_all_resources_registered(self):
        """Server registers all 3 resources."""
        async with stdio_client(LC_SERVER) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                templates = await session.list_resource_templates()
                template_uris = {str(t.uriTemplate) for t in templates.resourceTemplates}
                assert "limacharlie://sensors" in template_uris
                assert "limacharlie://rules" in template_uris
                assert "limacharlie://detections/recent" in template_uris
