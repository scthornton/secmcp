"""VirusTotal MCP tool implementations.

All tools are registered on the FastMCP instance in server.py.
Validation is inline per the plan — no shared validation module.
"""

import base64
import ipaddress
import json
import re
import time
from pathlib import Path

from mcp.server.fastmcp import Context
from mcp.server.fastmcp.exceptions import ToolError
from secmcp_shared.errors import InputValidationError, handle_tool_error

HASH_PATTERN = re.compile(r"^[0-9a-fA-F]+$")
DOMAIN_PATTERN = re.compile(
    r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*"
    r"\.[a-zA-Z]{2,}$"
)

MAX_FILE_SIZE = 32 * 1024 * 1024  # 32 MB


def validate_hash(hash_value: str) -> str:
    """Validate a file hash. Returns the hash if valid."""
    if len(hash_value) not in (32, 40, 64):
        raise InputValidationError(
            f"Invalid hash length: {len(hash_value)}. "
            "Expected 32 (MD5), 40 (SHA1), or 64 (SHA256) hex characters."
        )
    if not HASH_PATTERN.fullmatch(hash_value):
        raise InputValidationError("Hash contains non-hexadecimal characters.")
    return hash_value


def validate_ip(ip: str) -> str:
    """Validate an IP address. Returns the IP if valid."""
    try:
        ipaddress.ip_address(ip)
    except ValueError as e:
        raise InputValidationError(f"Invalid IP address: {ip}. {e}") from e
    return ip


def validate_domain(domain: str) -> str:
    """Validate a domain name. Returns the domain if valid."""
    if not DOMAIN_PATTERN.fullmatch(domain):
        raise InputValidationError(
            f"Invalid domain format: '{domain}'. "
            "Expected a valid domain name (e.g., 'example.com')."
        )
    return domain


def validate_url(url: str) -> str:
    """Validate a URL. Returns the URL if valid."""
    if not url.startswith(("http://", "https://")):
        raise InputValidationError("URL must start with http:// or https://")
    return url


async def lookup_hash(hash: str, ctx: Context) -> str:
    """Look up a file hash (MD5, SHA1, or SHA256) on VirusTotal and return the analysis report
    including detection stats, file type, reputation score, and tags."""
    start = time.monotonic()
    try:
        validated = validate_hash(hash)
        rate_limiter = ctx.request_context.lifespan_context["rate_limiter"]
        client = ctx.request_context.lifespan_context["client"]
        recent = ctx.request_context.lifespan_context["recent_lookups"]
        audit = ctx.request_context.lifespan_context["audit"]

        await rate_limiter.acquire()
        data = await client.get(f"/files/{validated}")
        attrs = data["data"]["attributes"]

        result = {
            "sha256": attrs.get("sha256", ""),
            "sha1": attrs.get("sha1", ""),
            "md5": attrs.get("md5", ""),
            "meaningful_name": attrs.get("meaningful_name"),
            "type_description": attrs.get("type_description"),
            "reputation": attrs.get("reputation", 0),
            "last_analysis_stats": attrs.get("last_analysis_stats", {}),
            "last_analysis_date": attrs.get("last_analysis_date"),
            "tags": attrs.get("tags", []),
        }
        result_str = json.dumps(result, indent=2)

        recent.append({"tool": "lookup_hash", "input": hash, "timestamp": time.time(), "summary": result_str[:200]})
        if len(recent) > 20:
            recent.pop(0)

        audit.log_tool_call(
            tool_name="lookup_hash",
            parameters={"hash": hash},
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str[:500],
        )
        return result_str
    except Exception as e:
        audit = ctx.request_context.lifespan_context.get("audit")
        if audit:
            audit.log_tool_call(
                tool_name="lookup_hash",
                parameters={"hash": hash},
                success=False,
                duration_ms=(time.monotonic() - start) * 1000,
                error=str(e),
            )
        raise ToolError(handle_tool_error(e)) from e


async def lookup_url(url: str, ctx: Context) -> str:
    """Look up a URL on VirusTotal. Submits the URL for scanning if not already analyzed,
    then returns the analysis report with detection stats, categories, and reputation."""
    start = time.monotonic()
    try:
        validated = validate_url(url)
        rate_limiter = ctx.request_context.lifespan_context["rate_limiter"]
        client = ctx.request_context.lifespan_context["client"]
        recent = ctx.request_context.lifespan_context["recent_lookups"]
        audit = ctx.request_context.lifespan_context["audit"]

        # Submit URL for scanning
        await rate_limiter.acquire()
        scan_data = await client.post("/urls", data={"url": validated})
        analysis_id = scan_data["data"]["id"]

        # Wait for analysis to complete
        await rate_limiter.acquire()
        await client.get(f"/analyses/{analysis_id}")

        # Get URL report using URL ID (base64 of URL without padding)
        url_id = base64.urlsafe_b64encode(validated.encode()).decode().rstrip("=")
        await rate_limiter.acquire()
        url_data = await client.get(f"/urls/{url_id}")
        attrs = url_data["data"]["attributes"]

        result = {
            "url": validated,
            "last_final_url": attrs.get("last_final_url"),
            "last_analysis_stats": attrs.get("last_analysis_stats", {}),
            "reputation": attrs.get("reputation", 0),
            "categories": attrs.get("categories", {}),
        }
        result_str = json.dumps(result, indent=2)

        recent.append({"tool": "lookup_url", "input": url, "timestamp": time.time(), "summary": result_str[:200]})
        if len(recent) > 20:
            recent.pop(0)

        audit.log_tool_call(
            tool_name="lookup_url",
            parameters={"url": url},
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str[:500],
        )
        return result_str
    except Exception as e:
        audit = ctx.request_context.lifespan_context.get("audit")
        if audit:
            audit.log_tool_call(
                tool_name="lookup_url",
                parameters={"url": url},
                success=False,
                duration_ms=(time.monotonic() - start) * 1000,
                error=str(e),
            )
        raise ToolError(handle_tool_error(e)) from e


async def lookup_ip(ip: str, ctx: Context) -> str:
    """Look up an IP address on VirusTotal and return reputation data including
    country, ASN owner, detection stats, and reputation score."""
    start = time.monotonic()
    try:
        validated = validate_ip(ip)
        rate_limiter = ctx.request_context.lifespan_context["rate_limiter"]
        client = ctx.request_context.lifespan_context["client"]
        recent = ctx.request_context.lifespan_context["recent_lookups"]
        audit = ctx.request_context.lifespan_context["audit"]

        await rate_limiter.acquire()
        data = await client.get(f"/ip_addresses/{validated}")
        attrs = data["data"]["attributes"]

        result = {
            "ip": validated,
            "country": attrs.get("country"),
            "as_owner": attrs.get("as_owner"),
            "last_analysis_stats": attrs.get("last_analysis_stats", {}),
            "reputation": attrs.get("reputation", 0),
        }
        result_str = json.dumps(result, indent=2)

        recent.append({"tool": "lookup_ip", "input": ip, "timestamp": time.time(), "summary": result_str[:200]})
        if len(recent) > 20:
            recent.pop(0)

        audit.log_tool_call(
            tool_name="lookup_ip",
            parameters={"ip": ip},
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str[:500],
        )
        return result_str
    except Exception as e:
        audit = ctx.request_context.lifespan_context.get("audit")
        if audit:
            audit.log_tool_call(
                tool_name="lookup_ip",
                parameters={"ip": ip},
                success=False,
                duration_ms=(time.monotonic() - start) * 1000,
                error=str(e),
            )
        raise ToolError(handle_tool_error(e)) from e


async def lookup_domain(domain: str, ctx: Context) -> str:
    """Look up a domain on VirusTotal and return reputation data including
    registrar, creation date, detection stats, and categories."""
    start = time.monotonic()
    try:
        validated = validate_domain(domain)
        rate_limiter = ctx.request_context.lifespan_context["rate_limiter"]
        client = ctx.request_context.lifespan_context["client"]
        recent = ctx.request_context.lifespan_context["recent_lookups"]
        audit = ctx.request_context.lifespan_context["audit"]

        await rate_limiter.acquire()
        data = await client.get(f"/domains/{validated}")
        attrs = data["data"]["attributes"]

        result = {
            "domain": validated,
            "registrar": attrs.get("registrar"),
            "creation_date": attrs.get("creation_date"),
            "last_analysis_stats": attrs.get("last_analysis_stats", {}),
            "reputation": attrs.get("reputation", 0),
            "categories": attrs.get("categories", {}),
        }
        result_str = json.dumps(result, indent=2)

        recent.append(
            {"tool": "lookup_domain", "input": domain, "timestamp": time.time(), "summary": result_str[:200]}
        )
        if len(recent) > 20:
            recent.pop(0)

        audit.log_tool_call(
            tool_name="lookup_domain",
            parameters={"domain": domain},
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str[:500],
        )
        return result_str
    except Exception as e:
        audit = ctx.request_context.lifespan_context.get("audit")
        if audit:
            audit.log_tool_call(
                tool_name="lookup_domain",
                parameters={"domain": domain},
                success=False,
                duration_ms=(time.monotonic() - start) * 1000,
                error=str(e),
            )
        raise ToolError(handle_tool_error(e)) from e


async def submit_file(file_path: str, ctx: Context) -> str:
    """Submit a file to VirusTotal for analysis. Returns an analysis ID that can be used
    with get_analysis_report to retrieve results. File must exist and be under 32MB."""
    start = time.monotonic()
    try:
        path = Path(file_path)
        if not path.is_file():
            raise InputValidationError(f"File not found: {file_path}")
        if path.stat().st_size > MAX_FILE_SIZE:
            raise InputValidationError(f"File too large: {path.stat().st_size} bytes (max {MAX_FILE_SIZE})")

        rate_limiter = ctx.request_context.lifespan_context["rate_limiter"]
        client = ctx.request_context.lifespan_context["client"]
        audit = ctx.request_context.lifespan_context["audit"]

        await rate_limiter.acquire()
        with open(path, "rb") as f:
            data = await client.post("/files", files={"file": (path.name, f)})

        analysis_id = data["data"]["id"]
        result = {"analysis_id": analysis_id}
        result_str = json.dumps(result, indent=2)

        audit.log_tool_call(
            tool_name="submit_file",
            parameters={"file_path": file_path},
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str,
        )
        return result_str
    except Exception as e:
        audit = ctx.request_context.lifespan_context.get("audit")
        if audit:
            audit.log_tool_call(
                tool_name="submit_file",
                parameters={"file_path": file_path},
                success=False,
                duration_ms=(time.monotonic() - start) * 1000,
                error=str(e),
            )
        raise ToolError(handle_tool_error(e)) from e


async def get_analysis_report(analysis_id: str, ctx: Context) -> str:
    """Get the status and results of a VirusTotal file analysis by its analysis ID.
    Use this to check results after submitting a file with submit_file."""
    start = time.monotonic()
    try:
        if not analysis_id.strip():
            raise InputValidationError("Analysis ID cannot be empty.")

        rate_limiter = ctx.request_context.lifespan_context["rate_limiter"]
        client = ctx.request_context.lifespan_context["client"]
        audit = ctx.request_context.lifespan_context["audit"]

        await rate_limiter.acquire()
        data = await client.get(f"/analyses/{analysis_id}")
        attrs = data["data"]["attributes"]

        result = {
            "analysis_id": analysis_id,
            "status": attrs.get("status", "unknown"),
            "stats": attrs.get("stats", {}),
            "results": attrs.get("results", {}),
        }
        result_str = json.dumps(result, indent=2)

        audit.log_tool_call(
            tool_name="get_analysis_report",
            parameters={"analysis_id": analysis_id},
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str[:500],
        )
        return result_str
    except Exception as e:
        audit = ctx.request_context.lifespan_context.get("audit")
        if audit:
            audit.log_tool_call(
                tool_name="get_analysis_report",
                parameters={"analysis_id": analysis_id},
                success=False,
                duration_ms=(time.monotonic() - start) * 1000,
                error=str(e),
            )
        raise ToolError(handle_tool_error(e)) from e
