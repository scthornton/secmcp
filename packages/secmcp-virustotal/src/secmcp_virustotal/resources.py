"""VirusTotal MCP resource implementations."""

import json

from mcp.server.fastmcp import Context


async def get_recent_lookups(ctx: Context) -> str:
    """Last 20 lookups from this session."""
    recent = ctx.request_context.lifespan_context["recent_lookups"]
    return json.dumps(recent, indent=2)
