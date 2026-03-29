"""VirusTotal MCP server — FastMCP instance, lifespan, tool/resource registration."""

from contextlib import asynccontextmanager

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from secmcp_shared.audit import AuditLogger

from .client import VirusTotalAPIClient
from .config import VirusTotalConfig
from .rate_limit import TokenBucketRateLimiter
from .resources import get_recent_lookups
from .tools import (
    get_analysis_report,
    lookup_domain,
    lookup_hash,
    lookup_ip,
    lookup_url,
    submit_file,
)


@asynccontextmanager
async def lifespan(server: FastMCP):
    config = VirusTotalConfig()
    client = VirusTotalAPIClient(
        api_url=config.vt_api_url,
        api_key=config.vt_api_key.get_secret_value(),
    )
    audit = AuditLogger(server_name="secmcp-virustotal", log_file=config.audit_file)
    rate_limiter = TokenBucketRateLimiter(
        max_calls=config.rate_limit_max_calls,
        period_seconds=config.rate_limit_period_seconds,
    )
    recent_lookups: list[dict] = []
    try:
        yield {
            "config": config,
            "client": client,
            "audit": audit,
            "rate_limiter": rate_limiter,
            "recent_lookups": recent_lookups,
        }
    finally:
        await client.close()


mcp = FastMCP(
    name="secmcp-virustotal",
    instructions=(
        "MCP server for VirusTotal threat intelligence. "
        "Provides tools to look up file hashes, URLs, IPs, and domains, "
        "submit files for analysis, and retrieve analysis reports. "
        "All lookups count against the VirusTotal API rate limit "
        "(4 requests/minute on the free tier)."
    ),
    lifespan=lifespan,
)

# Register tools with annotations
mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True),
)(lookup_hash)

mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True),
)(lookup_url)

mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True),
)(lookup_ip)

mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True),
)(lookup_domain)

mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=True),
)(submit_file)

mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True),
)(get_analysis_report)

# Register resources
mcp.resource("virustotal://recent")(get_recent_lookups)
