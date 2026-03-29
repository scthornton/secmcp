"""Caldera MCP server — FastMCP instance, lifespan, tool/resource registration."""

from contextlib import asynccontextmanager

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from secmcp_shared.audit import AuditLogger

from .client import CalderaAPIClient
from .config import CalderaConfig
from .resources import get_abilities_catalog, get_agents_status, get_operation_results
from .safety import CalderaSafetyGuard
from .tools import (
    create_operation,
    execute_ability,
    get_operation_status,
    list_abilities,
    list_adversaries,
    list_agents,
    list_operations,
)


@asynccontextmanager
async def lifespan(server: FastMCP):
    config = CalderaConfig()
    client = CalderaAPIClient(
        caldera_url=config.caldera_url,
        api_key=config.caldera_api_key.get_secret_value(),
    )
    safety = CalderaSafetyGuard(config)
    audit = AuditLogger(server_name="secmcp-caldera", log_file=config.audit_file)
    try:
        yield {
            "config": config,
            "client": client,
            "safety": safety,
            "audit": audit,
        }
    finally:
        await client.close()


mcp = FastMCP(
    name="secmcp-caldera",
    instructions=(
        "MCP server for MITRE Caldera adversary emulation platform. "
        "Provides tools to list agents, abilities, adversaries, and operations, "
        "create operations, and execute abilities on agents. "
        "SAFETY: Write and destructive tools require explicit enablement. "
        "Dry-run mode is ON by default. Operations can only target allowed agent groups."
    ),
    lifespan=lifespan,
)

# Read-only tools
mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))(list_agents)
mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))(list_abilities)
mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))(list_adversaries)
mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))(list_operations)
mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))(get_operation_status)

# Write tools (safety-controlled)
mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=True),
)(create_operation)

# Destructive tools (safety-controlled)
mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True),
)(execute_ability)

# Resources
mcp.resource("caldera://abilities")(get_abilities_catalog)
mcp.resource("caldera://agents")(get_agents_status)
mcp.resource("caldera://operations/{operation_id}/results")(get_operation_results)
