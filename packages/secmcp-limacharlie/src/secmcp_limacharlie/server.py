"""LimaCharlie MCP server — FastMCP instance, lifespan, tool/resource registration."""

from contextlib import asynccontextmanager

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from secmcp_shared.audit import AuditLogger

from .client import LimaCharlieAPIClient
from .config import LimaCharlieConfig
from .resources import get_recent_detections, get_rules, get_sensors
from .safety import LimaCharlieSafetyGuard
from .tools import (
    delete_detection_rule,
    deploy_detection_rule,
    get_sensor_info,
    list_detection_rules,
    query_sensors,
    run_yara_scan,
    search_events,
)


@asynccontextmanager
async def lifespan(server: FastMCP):
    config = LimaCharlieConfig()
    client = LimaCharlieAPIClient(
        oid=config.lc_oid,
        api_key=config.lc_api_key.get_secret_value(),
        api_url=config.lc_api_url,
        jwt_url=config.lc_jwt_url,
    )
    safety = LimaCharlieSafetyGuard(config)
    audit = AuditLogger(server_name="secmcp-limacharlie", log_file=config.audit_file)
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
    name="secmcp-limacharlie",
    instructions=(
        "MCP server for LimaCharlie EDR and detection platform. "
        "Provides tools to query sensors, search events, manage D&R rules, "
        "and run YARA scans. "
        "SAFETY: Write and destructive tools require explicit enablement. "
        "Dry-run mode is ON by default."
    ),
    lifespan=lifespan,
)

# Read-only tools
mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))(query_sensors)
mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))(get_sensor_info)
mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))(list_detection_rules)
mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))(search_events)

# Write tools (safety-controlled)
mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=True),
)(deploy_detection_rule)

# Destructive tools (safety-controlled)
mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True),
)(delete_detection_rule)

# Write tool (safety-controlled)
mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=True),
)(run_yara_scan)

# Resources
mcp.resource("limacharlie://sensors")(get_sensors)
mcp.resource("limacharlie://rules")(get_rules)
mcp.resource("limacharlie://detections/recent")(get_recent_detections)
