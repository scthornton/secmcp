"""Caldera MCP tool implementations.

Every write/destructive tool follows this execution order:
1. Input validation (format checks)
2. Safety guard: check tool enabled
3. Safety guard: check group allowlist (if applicable)
4. Safety guard: check dry-run (return early if dry-run)
5. Execute API call
6. Audit log (full parameters + response for write/destructive)
7. Return result
"""

import json
import time

from mcp.server.fastmcp import Context
from mcp.server.fastmcp.exceptions import ToolError
from secmcp_shared.errors import handle_tool_error


async def list_agents(ctx: Context) -> str:
    """List all Caldera agents with their connection status, platform,
    executors, and group membership."""
    start = time.monotonic()
    audit = ctx.request_context.lifespan_context["audit"]
    try:
        client = ctx.request_context.lifespan_context["client"]
        data = await client.get("/agents")
        agents = [
            {
                "paw": a.get("paw", ""),
                "host": a.get("host", ""),
                "platform": a.get("platform", ""),
                "executors": [e.get("name", "") for e in a.get("executors", [])],
                "last_seen": a.get("last_seen", ""),
                "group": a.get("group", ""),
            }
            for a in data
        ]
        result_str = json.dumps(agents, indent=2)
        audit.log_tool_call(
            tool_name="list_agents",
            parameters={},
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str[:500],
        )
        return result_str
    except Exception as e:
        audit.log_tool_call(
            tool_name="list_agents",
            parameters={},
            success=False,
            duration_ms=(time.monotonic() - start) * 1000,
            error=str(e),
        )
        raise ToolError(handle_tool_error(e)) from e


async def list_abilities(tactic: str | None = None, technique_id: str | None = None, *, ctx: Context) -> str:
    """List available Caldera abilities (attack techniques). Optionally filter by tactic
    (e.g., 'discovery', 'lateral-movement') or MITRE ATT&CK technique ID (e.g., 'T1059.001')."""
    start = time.monotonic()
    audit = ctx.request_context.lifespan_context["audit"]
    params = {"tactic": tactic, "technique_id": technique_id}
    try:
        safety = ctx.request_context.lifespan_context["safety"]
        if technique_id:
            safety.validate_technique_id(technique_id)

        client = ctx.request_context.lifespan_context["client"]
        data = await client.get("/abilities")

        abilities = []
        for a in data:
            if tactic and a.get("tactic", "").lower() != tactic.lower():
                continue
            if technique_id and a.get("technique_id", "") != technique_id:
                continue
            abilities.append(
                {
                    "ability_id": a.get("ability_id", ""),
                    "name": a.get("name", ""),
                    "technique_id": a.get("technique_id", ""),
                    "technique_name": a.get("technique_name", ""),
                    "tactic": a.get("tactic", ""),
                    "description": a.get("description", ""),
                }
            )
        result_str = json.dumps(abilities, indent=2)
        audit.log_tool_call(
            tool_name="list_abilities",
            parameters=params,
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str[:500],
        )
        return result_str
    except Exception as e:
        audit.log_tool_call(
            tool_name="list_abilities",
            parameters=params,
            success=False,
            duration_ms=(time.monotonic() - start) * 1000,
            error=str(e),
        )
        raise ToolError(handle_tool_error(e)) from e


async def list_adversaries(ctx: Context) -> str:
    """List all Caldera adversary profiles, showing their name, description,
    and the ordered list of ability IDs they execute."""
    start = time.monotonic()
    audit = ctx.request_context.lifespan_context["audit"]
    try:
        client = ctx.request_context.lifespan_context["client"]
        data = await client.get("/adversaries")
        adversaries = [
            {
                "adversary_id": a.get("adversary_id", ""),
                "name": a.get("name", ""),
                "description": a.get("description", ""),
                "atomic_ordering": a.get("atomic_ordering", []),
            }
            for a in data
        ]
        result_str = json.dumps(adversaries, indent=2)
        audit.log_tool_call(
            tool_name="list_adversaries",
            parameters={},
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str[:500],
        )
        return result_str
    except Exception as e:
        audit.log_tool_call(
            tool_name="list_adversaries",
            parameters={},
            success=False,
            duration_ms=(time.monotonic() - start) * 1000,
            error=str(e),
        )
        raise ToolError(handle_tool_error(e)) from e


async def list_operations(ctx: Context) -> str:
    """List all Caldera operations with their current state (running, finished,
    paused, cleanup), adversary profile, and timing information."""
    start = time.monotonic()
    audit = ctx.request_context.lifespan_context["audit"]
    try:
        client = ctx.request_context.lifespan_context["client"]
        data = await client.get("/operations")
        operations = [
            {
                "id": o.get("id", ""),
                "name": o.get("name", ""),
                "state": o.get("state", ""),
                "adversary": o.get("adversary", {}).get("name", "") if o.get("adversary") else None,
                "start": o.get("start"),
                "finish": o.get("finish"),
            }
            for o in data
        ]
        result_str = json.dumps(operations, indent=2)
        audit.log_tool_call(
            tool_name="list_operations",
            parameters={},
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str[:500],
        )
        return result_str
    except Exception as e:
        audit.log_tool_call(
            tool_name="list_operations",
            parameters={},
            success=False,
            duration_ms=(time.monotonic() - start) * 1000,
            error=str(e),
        )
        raise ToolError(handle_tool_error(e)) from e


async def get_operation_status(operation_id: str, ctx: Context) -> str:
    """Get detailed status of a specific Caldera operation including its state,
    the agents involved, and results of executed abilities."""
    start = time.monotonic()
    audit = ctx.request_context.lifespan_context["audit"]
    params = {"operation_id": operation_id}
    try:
        safety = ctx.request_context.lifespan_context["safety"]
        safety.validate_operation_id(operation_id)

        client = ctx.request_context.lifespan_context["client"]
        data = await client.get(f"/operations/{operation_id}")

        # Truncate chain results for readability
        chain = data.get("chain", [])
        truncated_chain = []
        for link in chain:
            truncated_chain.append(
                {
                    "id": link.get("id", ""),
                    "paw": link.get("paw", ""),
                    "ability": {
                        "ability_id": link.get("ability", {}).get("ability_id", ""),
                        "name": link.get("ability", {}).get("name", ""),
                    },
                    "status": link.get("status", -1),
                    "output": str(link.get("output", ""))[:1000],
                }
            )

        result = {
            "id": data.get("id", ""),
            "name": data.get("name", ""),
            "state": data.get("state", ""),
            "start": data.get("start"),
            "finish": data.get("finish"),
            "chain": truncated_chain,
        }
        result_str = json.dumps(result, indent=2)
        audit.log_tool_call(
            tool_name="get_operation_status",
            parameters=params,
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str[:500],
        )
        return result_str
    except Exception as e:
        audit.log_tool_call(
            tool_name="get_operation_status",
            parameters=params,
            success=False,
            duration_ms=(time.monotonic() - start) * 1000,
            error=str(e),
        )
        raise ToolError(handle_tool_error(e)) from e


async def create_operation(
    name: str, adversary_id: str, group: str, planner_id: str = "atomic", *, ctx: Context
) -> str:
    """Create a new Caldera adversary emulation operation.
    SAFETY: Requires explicit enablement via SECMCP_CALDERA_ENABLE_CREATE_OPERATION=true.
    The target group must be in the allowed groups list. Dry-run is enabled by default."""
    start = time.monotonic()
    audit = ctx.request_context.lifespan_context["audit"]
    safety = ctx.request_context.lifespan_context["safety"]
    params = {"name": name, "adversary_id": adversary_id, "group": group, "planner_id": planner_id}
    try:
        # 1. Input validation
        safety.validate_ability_id(adversary_id)
        safety.validate_group_name(group)

        # 2. Check tool enabled
        safety.check_tool_enabled("create_operation")

        # 3. Check group allowlist
        safety.check_group_allowed(group)

        # 4. Enforce naming
        enforced_name = safety.enforce_operation_name(name)

        # 5. Check dry-run
        dry_run_result = safety.check_dry_run("create_operation", {**params, "enforced_name": enforced_name})
        if dry_run_result:
            audit.log_tool_call(
                tool_name="create_operation",
                parameters=params,
                success=True,
                duration_ms=(time.monotonic() - start) * 1000,
                result_summary=dry_run_result,
            )
            return dry_run_result

        # 6. Execute
        client = ctx.request_context.lifespan_context["client"]
        body = {
            "name": enforced_name,
            "adversary": {"adversary_id": adversary_id},
            "group": group,
            "planner": {"id": planner_id},
            "auto_close": False,
        }
        data = await client.post("/operations", json=body)

        result = {
            "id": data.get("id", ""),
            "name": data.get("name", enforced_name),
            "state": data.get("state", ""),
            "group": group,
        }
        result_str = json.dumps(result, indent=2)

        # 7. Audit with full details
        audit.log_tool_call(
            tool_name="create_operation",
            parameters=params,
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=result_str[:500],
            result_full=result_str,
        )
        return result_str
    except Exception as e:
        audit.log_tool_call(
            tool_name="create_operation",
            parameters=params,
            success=False,
            duration_ms=(time.monotonic() - start) * 1000,
            error=str(e),
        )
        raise ToolError(handle_tool_error(e)) from e


async def execute_ability(operation_id: str, ability_id: str, agent_paw: str, ctx: Context) -> str:
    """Execute a specific ability on a specific agent within an existing operation.
    SAFETY: This is the most powerful tool. Requires explicit enablement, the operation
    must already exist, and all three IDs must be explicitly provided. No defaults,
    no wildcards. Dry-run is enabled by default."""
    start = time.monotonic()
    audit = ctx.request_context.lifespan_context["audit"]
    safety = ctx.request_context.lifespan_context["safety"]
    params = {"operation_id": operation_id, "ability_id": ability_id, "agent_paw": agent_paw}
    try:
        # 1. Check tool enabled
        safety.check_tool_enabled("execute_ability")

        # 2. Input validation
        safety.validate_operation_id(operation_id)
        safety.validate_ability_id(ability_id)
        safety.validate_agent_paw(agent_paw)

        # 3. Check dry-run
        dry_run_result = safety.check_dry_run("execute_ability", params)
        if dry_run_result:
            audit.log_tool_call(
                tool_name="execute_ability",
                parameters=params,
                success=True,
                duration_ms=(time.monotonic() - start) * 1000,
                result_summary=dry_run_result,
            )
            return dry_run_result

        # 4. Execute
        client = ctx.request_context.lifespan_context["client"]
        data = await client.post(
            f"/operations/{operation_id}/potential-links",
            json={"paw": agent_paw, "ability_id": ability_id},
        )

        result_str = json.dumps(data, indent=2, default=str)
        # Truncate for display
        display = result_str[:2000]

        # 5. Audit with full details
        audit.log_tool_call(
            tool_name="execute_ability",
            parameters=params,
            success=True,
            duration_ms=(time.monotonic() - start) * 1000,
            result_summary=display[:500],
            result_full=result_str,
        )
        return display
    except Exception as e:
        audit.log_tool_call(
            tool_name="execute_ability",
            parameters=params,
            success=False,
            duration_ms=(time.monotonic() - start) * 1000,
            error=str(e),
        )
        raise ToolError(handle_tool_error(e)) from e
