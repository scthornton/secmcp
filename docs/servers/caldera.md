# secmcp-caldera

MCP server for MITRE Caldera adversary emulation platform.

## Tools

| Tool | Type | Description |
|------|------|-------------|
| `list_agents` | Read | List connected agents with status |
| `list_abilities` | Read | List available ATT&CK techniques |
| `list_adversaries` | Read | List adversary profiles |
| `list_operations` | Read | List all operations |
| `get_operation_status` | Read | Get operation details and results |
| `create_operation` | Write | Create a new adversary emulation operation |
| `execute_ability` | Destructive | Execute a technique on a specific agent |

## Resources

| URI | Description |
|-----|-------------|
| `caldera://abilities` | Full abilities catalog (cached 5 min) |
| `caldera://agents` | Current agent status |
| `caldera://operations/{id}/results` | Operation results |

## Safety Controls

All 6 layers are active for this server:

1. `SECMCP_CALDERA_ENABLE_CREATE_OPERATION=false` (must enable explicitly)
2. `SECMCP_CALDERA_ENABLE_EXECUTE_ABILITY=false` (must enable explicitly)
3. `SECMCP_CALDERA_ALLOWED_GROUPS_STR=` (empty = all operations blocked)
4. `SECMCP_CALDERA_DRY_RUN=true` (write tools describe, don't execute)
5. Input validation on all UUIDs, paws, group names
6. MCP `destructiveHint=True` on `execute_ability`

## Configuration

```bash
SECMCP_CALDERA_CALDERA_URL=http://localhost:8888
SECMCP_CALDERA_CALDERA_API_KEY=          # Required
SECMCP_CALDERA_DRY_RUN=true
SECMCP_CALDERA_ENABLE_CREATE_OPERATION=false
SECMCP_CALDERA_ENABLE_EXECUTE_ABILITY=false
SECMCP_CALDERA_ALLOWED_GROUPS_STR=       # Comma-separated: purple_team,test
SECMCP_CALDERA_OPERATION_NAME_PREFIX=secmcp
```

## Usage

```bash
# Claude Code (safe defaults)
claude mcp add caldera -- uv run python -m secmcp_caldera

# Then ask:
# "List all Caldera agents"
# "What abilities are available for lateral movement?"
# "Create an operation targeting the purple_team group"  # dry-run output
```

## Enabling Live Execution

```bash
# Step 1: Enable the tools you need
export SECMCP_CALDERA_ENABLE_CREATE_OPERATION=true
export SECMCP_CALDERA_ENABLE_EXECUTE_ABILITY=true

# Step 2: Allow specific groups
export SECMCP_CALDERA_ALLOWED_GROUPS_STR=purple_team

# Step 3: Disable dry-run
export SECMCP_CALDERA_DRY_RUN=false
```
