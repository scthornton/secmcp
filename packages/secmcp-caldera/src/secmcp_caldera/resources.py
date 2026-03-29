"""Caldera MCP resource implementations."""

import json
import time

from mcp.server.fastmcp import Context

# In-memory cache for abilities
_abilities_cache: list[dict] | None = None
_abilities_cache_time: float = 0.0
_ABILITIES_CACHE_TTL = 300.0  # 5 minutes


async def get_abilities_catalog(ctx: Context) -> str:
    """Full abilities catalog with technique mappings. Cached for 5 minutes."""
    global _abilities_cache, _abilities_cache_time

    now = time.monotonic()
    if _abilities_cache is not None and (now - _abilities_cache_time) < _ABILITIES_CACHE_TTL:
        return json.dumps(_abilities_cache, indent=2)

    client = ctx.request_context.lifespan_context["client"]
    data = await client.get("/abilities")
    _abilities_cache = [
        {
            "ability_id": a.get("ability_id", ""),
            "name": a.get("name", ""),
            "technique_id": a.get("technique_id", ""),
            "technique_name": a.get("technique_name", ""),
            "tactic": a.get("tactic", ""),
            "description": a.get("description", ""),
        }
        for a in data
    ]
    _abilities_cache_time = now
    return json.dumps(_abilities_cache, indent=2)


async def get_agents_status(ctx: Context) -> str:
    """Current agent status and connectivity."""
    client = ctx.request_context.lifespan_context["client"]
    data = await client.get("/agents")
    agents = [
        {
            "paw": a.get("paw", ""),
            "host": a.get("host", ""),
            "platform": a.get("platform", ""),
            "group": a.get("group", ""),
            "last_seen": a.get("last_seen", ""),
        }
        for a in data
    ]
    return json.dumps(agents, indent=2)


async def get_operation_results(operation_id: str, ctx: Context) -> str:
    """Results for a specific operation including executed abilities and output."""
    safety = ctx.request_context.lifespan_context["safety"]
    safety.validate_operation_id(operation_id)

    client = ctx.request_context.lifespan_context["client"]
    data = await client.get(f"/operations/{operation_id}")

    chain = data.get("chain", [])
    results = []
    for link in chain:
        results.append(
            {
                "paw": link.get("paw", ""),
                "ability": link.get("ability", {}).get("name", ""),
                "status": link.get("status", -1),
                "output": str(link.get("output", ""))[:1000],
            }
        )
    return json.dumps(results, indent=2)
