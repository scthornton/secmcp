"""LimaCharlie MCP tool implementations.

Write/destructive tools follow the same execution order as Caldera:
1. Input validation
2. Safety guard: check tool enabled
3. Safety guard: check dry-run
4. Execute API call
5. Audit log
6. Return result
"""

import json
import time

from mcp.server.fastmcp import Context
from mcp.server.fastmcp.exceptions import ToolError
from secmcp_shared.errors import handle_tool_error


async def query_sensors(tag: str | None = None, hostname: str | None = None, *, ctx: Context) -> str:
    """List sensors in the organization, optionally filtered by tag or hostname."""
    start = time.monotonic()
    audit = ctx.request_context.lifespan_context["audit"]
    params = {"tag": tag, "hostname": hostname}
    try:
        client = ctx.request_context.lifespan_context["client"]
        oid = ctx.request_context.lifespan_context["config"].lc_oid
        data = await client.get(f"/v1/sensors/{oid}")
        sensors = data.get("sensors", data) if isinstance(data, dict) else data

        results = []
        for s in sensors if isinstance(sensors, list) else []:
            info = s if isinstance(s, dict) else {}
            if tag and tag not in info.get("tags", []):
                continue
            if hostname and hostname.lower() not in info.get("hostname", "").lower():
                continue
            results.append(
                {
                    "sid": info.get("sid", ""),
                    "hostname": info.get("hostname", ""),
                    "platform": info.get("platform", ""),
                    "architecture": info.get("architecture", ""),
                    "is_online": info.get("is_online", False),
                    "last_seen": info.get("last_seen", 0),
                    "tags": info.get("tags", []),
                }
            )

        result_str = json.dumps(results, indent=2)
        audit.log_tool_call(
            tool_name="query_sensors",
            parameters=params,
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str[:500],
        )
        return result_str
    except Exception as e:
        audit.log_tool_call(
            tool_name="query_sensors",
            parameters=params,
            success=False,
            duration_ms=(time.monotonic() - start) * 1000,
            error=str(e),
        )
        raise ToolError(handle_tool_error(e)) from e


async def get_sensor_info(sensor_id: str, ctx: Context) -> str:
    """Get detailed information about a specific sensor by its SID."""
    start = time.monotonic()
    audit = ctx.request_context.lifespan_context["audit"]
    params = {"sensor_id": sensor_id}
    try:
        safety = ctx.request_context.lifespan_context["safety"]
        safety.validate_sensor_id(sensor_id)

        client = ctx.request_context.lifespan_context["client"]
        oid = ctx.request_context.lifespan_context["config"].lc_oid
        data = await client.get(f"/v1/sensors/{oid}/{sensor_id}")

        result_str = json.dumps(data, indent=2, default=str)
        audit.log_tool_call(
            tool_name="get_sensor_info",
            parameters=params,
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str[:500],
        )
        return result_str
    except Exception as e:
        audit.log_tool_call(
            tool_name="get_sensor_info",
            parameters=params,
            success=False,
            duration_ms=(time.monotonic() - start) * 1000,
            error=str(e),
        )
        raise ToolError(handle_tool_error(e)) from e


async def list_detection_rules(namespace: str = "general", *, ctx: Context) -> str:
    """List all D&R (Detection and Response) rules in the organization."""
    start = time.monotonic()
    audit = ctx.request_context.lifespan_context["audit"]
    params = {"namespace": namespace}
    try:
        safety = ctx.request_context.lifespan_context["safety"]
        safety.validate_namespace(namespace)

        client = ctx.request_context.lifespan_context["client"]
        oid = ctx.request_context.lifespan_context["config"].lc_oid
        data = await client.get(f"/v1/rules/d-r/{oid}", params={"namespace": namespace})

        rules = data.get("rules", data) if isinstance(data, dict) else data
        result_str = json.dumps(rules, indent=2, default=str)
        audit.log_tool_call(
            tool_name="list_detection_rules",
            parameters=params,
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str[:500],
        )
        return result_str
    except Exception as e:
        audit.log_tool_call(
            tool_name="list_detection_rules",
            parameters=params,
            success=False,
            duration_ms=(time.monotonic() - start) * 1000,
            error=str(e),
        )
        raise ToolError(handle_tool_error(e)) from e


async def search_events(
    event_type: str | None = None,
    hostname: str | None = None,
    indicator: str | None = None,
    hours_back: int = 24,
    *,
    ctx: Context,
) -> str:
    """Search LimaCharlie telemetry events by event type, hostname, indicator, or time range."""
    start = time.monotonic()
    audit = ctx.request_context.lifespan_context["audit"]
    params = {"event_type": event_type, "hostname": hostname, "indicator": indicator, "hours_back": hours_back}
    try:
        client = ctx.request_context.lifespan_context["client"]
        oid = ctx.request_context.lifespan_context["config"].lc_oid

        query: dict = {}
        if event_type:
            query["event_type"] = event_type
        if hostname:
            query["hostname"] = hostname
        if indicator:
            query["indicator"] = indicator
        query["hours_back"] = hours_back

        data = await client.post(f"/v1/insight/{oid}/events", json=query)
        events = data.get("events", data) if isinstance(data, dict) else data

        result_str = json.dumps(events, indent=2, default=str)
        audit.log_tool_call(
            tool_name="search_events",
            parameters=params,
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str[:500],
        )
        return result_str
    except Exception as e:
        audit.log_tool_call(
            tool_name="search_events",
            parameters=params,
            success=False,
            duration_ms=(time.monotonic() - start) * 1000,
            error=str(e),
        )
        raise ToolError(handle_tool_error(e)) from e


async def deploy_detection_rule(
    name: str, detect: dict, respond: list[dict], namespace: str = "general", *, ctx: Context
) -> str:
    """Deploy a new D&R rule. SAFETY: Requires enablement and dry-run is default."""
    start = time.monotonic()
    audit = ctx.request_context.lifespan_context["audit"]
    safety = ctx.request_context.lifespan_context["safety"]
    params = {"name": name, "namespace": namespace, "detect": detect, "respond": respond}
    try:
        safety.validate_rule_name(name)
        safety.validate_namespace(namespace)
        safety.check_tool_enabled("deploy_detection_rule")

        dry_run_result = safety.check_dry_run("deploy_detection_rule", {"name": name, "namespace": namespace})
        if dry_run_result:
            audit.log_tool_call(
                tool_name="deploy_detection_rule",
                parameters=params,
                success=True,
                duration_ms=(time.monotonic() - start) * 1000,
                result_summary=dry_run_result,
            )
            return dry_run_result

        client = ctx.request_context.lifespan_context["client"]
        oid = ctx.request_context.lifespan_context["config"].lc_oid
        body = {"name": name, "detect": detect, "respond": respond, "namespace": namespace}
        data = await client.post(f"/v1/rules/d-r/{oid}", json=body)

        result_str = json.dumps(data, indent=2, default=str)
        audit.log_tool_call(
            tool_name="deploy_detection_rule",
            parameters=params,
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str[:500],
            result_full=result_str,
        )
        return result_str
    except Exception as e:
        audit.log_tool_call(
            tool_name="deploy_detection_rule",
            parameters=params,
            success=False,
            duration_ms=(time.monotonic() - start) * 1000,
            error=str(e),
        )
        raise ToolError(handle_tool_error(e)) from e


async def delete_detection_rule(rule_name: str, namespace: str = "general", *, ctx: Context) -> str:
    """Delete a D&R rule by name. SAFETY: Requires enablement. This is a destructive operation."""
    start = time.monotonic()
    audit = ctx.request_context.lifespan_context["audit"]
    safety = ctx.request_context.lifespan_context["safety"]
    params = {"rule_name": rule_name, "namespace": namespace}
    try:
        safety.validate_rule_name(rule_name)
        safety.validate_namespace(namespace)
        safety.check_tool_enabled("delete_detection_rule")

        dry_run_result = safety.check_dry_run("delete_detection_rule", params)
        if dry_run_result:
            audit.log_tool_call(
                tool_name="delete_detection_rule",
                parameters=params,
                success=True,
                duration_ms=(time.monotonic() - start) * 1000,
                result_summary=dry_run_result,
            )
            return dry_run_result

        client = ctx.request_context.lifespan_context["client"]
        oid = ctx.request_context.lifespan_context["config"].lc_oid
        data = await client.delete(f"/v1/rules/d-r/{oid}/{rule_name}?namespace={namespace}")

        result_str = json.dumps({"deleted": rule_name, "response": data}, indent=2, default=str)
        audit.log_tool_call(
            tool_name="delete_detection_rule",
            parameters=params,
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str[:500],
            result_full=result_str,
        )
        return result_str
    except Exception as e:
        audit.log_tool_call(
            tool_name="delete_detection_rule",
            parameters=params,
            success=False,
            duration_ms=(time.monotonic() - start) * 1000,
            error=str(e),
        )
        raise ToolError(handle_tool_error(e)) from e


async def run_yara_scan(sensor_id: str, yara_rule: str, file_path: str = "/", *, ctx: Context) -> str:
    """Run a YARA scan on a specific sensor. SAFETY: Requires enablement."""
    start = time.monotonic()
    audit = ctx.request_context.lifespan_context["audit"]
    safety = ctx.request_context.lifespan_context["safety"]
    params = {"sensor_id": sensor_id, "yara_rule": yara_rule, "file_path": file_path}
    try:
        safety.validate_sensor_id(sensor_id)
        safety.check_tool_enabled("run_yara_scan")

        dry_run_result = safety.check_dry_run("run_yara_scan", params)
        if dry_run_result:
            audit.log_tool_call(
                tool_name="run_yara_scan",
                parameters=params,
                success=True,
                duration_ms=(time.monotonic() - start) * 1000,
                result_summary=dry_run_result,
            )
            return dry_run_result

        client = ctx.request_context.lifespan_context["client"]
        task = {"yara_scan": {"rules": yara_rule, "file_path": file_path}}
        data = await client.post(f"/v1/sensors/{sensor_id}/task", json=task)

        result_str = json.dumps(data, indent=2, default=str)
        audit.log_tool_call(
            tool_name="run_yara_scan",
            parameters=params,
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str[:500],
            result_full=result_str,
        )
        return result_str
    except Exception as e:
        audit.log_tool_call(
            tool_name="run_yara_scan",
            parameters=params,
            success=False,
            duration_ms=(time.monotonic() - start) * 1000,
            error=str(e),
        )
        raise ToolError(handle_tool_error(e)) from e
