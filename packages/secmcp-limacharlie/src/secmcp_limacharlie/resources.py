"""LimaCharlie MCP resource implementations."""

import json

from mcp.server.fastmcp import Context


async def get_sensors(ctx: Context) -> str:
    """Sensor inventory with online/offline status."""
    client = ctx.request_context.lifespan_context["client"]
    oid = ctx.request_context.lifespan_context["config"].lc_oid
    data = await client.get(f"/v1/sensors/{oid}")
    sensors = data.get("sensors", data) if isinstance(data, dict) else data
    results = []
    for s in sensors if isinstance(sensors, list) else []:
        results.append(
            {
                "sid": s.get("sid", ""),
                "hostname": s.get("hostname", ""),
                "platform": s.get("platform", ""),
                "is_online": s.get("is_online", False),
                "last_seen": s.get("last_seen", 0),
            }
        )
    return json.dumps(results, indent=2)


async def get_rules(ctx: Context) -> str:
    """Current D&R rule catalog."""
    client = ctx.request_context.lifespan_context["client"]
    oid = ctx.request_context.lifespan_context["config"].lc_oid
    data = await client.get(f"/v1/rules/d-r/{oid}")
    rules = data.get("rules", data) if isinstance(data, dict) else data
    return json.dumps(rules, indent=2, default=str)


async def get_recent_detections(ctx: Context) -> str:
    """Recent 100 detections."""
    client = ctx.request_context.lifespan_context["client"]
    oid = ctx.request_context.lifespan_context["config"].lc_oid
    data = await client.get(f"/v1/detects/{oid}", params={"limit": 100})
    detections = data.get("detects", data) if isinstance(data, dict) else data
    return json.dumps(detections, indent=2, default=str)
