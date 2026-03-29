# SecMCP

MCP servers for security operations tools. Built for SANS SEC598 by [perfecXion.ai](https://perfecxion.ai).

SecMCP exposes security platforms to AI agents via the [Model Context Protocol](https://modelcontextprotocol.io/), with defense-in-depth safety controls for destructive operations.

## Servers

| Server | Platform | Tools | Status |
|--------|----------|-------|--------|
| `secmcp-virustotal` | VirusTotal API v3 | 6 (5 read, 1 write) | Shipping |
| `secmcp-caldera` | MITRE Caldera | 7 (5 read, 1 write, 1 destructive) | Shipping |
| `secmcp-limacharlie` | LimaCharlie EDR | 7 (4 read, 2 write, 1 destructive) | Shipping |

## Quickstart

```bash
# Clone and install
git clone https://github.com/scthornton/secmcp.git
cd secmcp
uv sync --all-packages

# Configure (copy and edit)
cp .env.example .env
# Edit .env with your API keys

# Run tests
uv run pytest tests/ -v
```

### Add to Claude Code

```bash
# VirusTotal server
export SECMCP_VT_VT_API_KEY="your-key"
claude mcp add virustotal -- uv run python -m secmcp_virustotal

# Caldera server (safe defaults: dry-run on, all write tools disabled)
export SECMCP_CALDERA_CALDERA_API_KEY="your-key"
claude mcp add caldera -- uv run python -m secmcp_caldera

# LimaCharlie server (safe defaults: dry-run on, all write tools disabled)
export SECMCP_LC_LC_OID="your-org-id"
export SECMCP_LC_LC_API_KEY="your-key"
claude mcp add limacharlie -- uv run python -m secmcp_limacharlie
```

### Add to Claude Desktop

Add to `~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "secmcp-virustotal": {
      "command": "uv",
      "args": ["run", "--project", "/path/to/secmcp", "python", "-m", "secmcp_virustotal"],
      "env": {
        "SECMCP_VT_VT_API_KEY": "your-key"
      }
    },
    "secmcp-caldera": {
      "command": "uv",
      "args": ["run", "--project", "/path/to/secmcp", "python", "-m", "secmcp_caldera"],
      "env": {
        "SECMCP_CALDERA_CALDERA_URL": "http://localhost:8888",
        "SECMCP_CALDERA_CALDERA_API_KEY": "your-key",
        "SECMCP_CALDERA_DRY_RUN": "true",
        "SECMCP_CALDERA_ENABLE_CREATE_OPERATION": "false",
        "SECMCP_CALDERA_ENABLE_EXECUTE_ABILITY": "false",
        "SECMCP_CALDERA_ALLOWED_GROUPS_STR": ""
      }
    }
  }
}
```

## Safety Controls (Caldera)

The Caldera server implements 6 independent safety layers:

1. **Per-tool enable flags** -- each write/destructive tool must be explicitly enabled
2. **Group allowlist** -- operations can only target listed groups (empty = all blocked)
3. **Dry-run default** -- write tools describe what they *would* do without executing
4. **Input validation** -- UUIDs, paw IDs, technique IDs, group names all validated
5. **Audit logging** -- JSON lines with redacted parameters, full output for destructive tools
6. **MCP ToolAnnotations** -- `destructiveHint=True` triggers human confirmation in AI clients

All safety defaults are fail-closed. An unconfigured server blocks all write operations.

## Architecture

```
AI Host (Claude Code / Claude Desktop)
    |
    | MCP (stdio)
    v
SecMCP Server Layer
    |
    +-- secmcp-shared (config, errors, audit)
    +-- secmcp-virustotal --> VirusTotal API v3
    +-- secmcp-caldera --> Caldera REST API (localhost:8888)
    +-- secmcp-limacharlie --> LimaCharlie API (JWT auth)
```

## Tech Stack

- Python 3.12+, uv workspaces
- MCP SDK (`mcp` 1.16+) with FastMCP
- httpx (async HTTP), Pydantic v2 (models + config)
- pytest + respx (async testing with mocked HTTP)

## License

MIT
