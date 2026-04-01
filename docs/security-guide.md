# SecMCP Security Guide

## Threat Model

SecMCP exposes security operations platforms to AI agents. The primary threats are:

1. **Unintended execution**: AI agent triggers a destructive operation without human approval
2. **Scope escalation**: Operation targets systems outside the intended group/scope
3. **Credential exposure**: API keys leaked via logs, error messages, or tool output
4. **Input injection**: Malformed input causes unintended API behavior

## Defense-in-Depth Controls

### Layer 1: Per-Tool Enable Flags

Each write/destructive tool has an independent boolean flag. Default: `false`.

```bash
# Caldera
SECMCP_CALDERA_ENABLE_CREATE_OPERATION=false  # must explicitly enable
SECMCP_CALDERA_ENABLE_EXECUTE_ABILITY=false

# LimaCharlie
SECMCP_LC_ENABLE_DEPLOY_RULE=false
SECMCP_LC_ENABLE_DELETE_RULE=false
SECMCP_LC_ENABLE_YARA_SCAN=false
```

### Layer 2: Group Allowlist (Caldera)

Operations can only target agent groups in the allowlist. Empty list = all operations blocked.

```bash
SECMCP_CALDERA_ALLOWED_GROUPS_STR=purple_team,test
# Empty = fail-closed: no operations can run
```

### Layer 3: Dry-Run Default

All write/destructive tools default to dry-run mode. In dry-run, tools return a description of what they *would* do without executing.

```bash
SECMCP_CALDERA_DRY_RUN=true   # default
SECMCP_LC_DRY_RUN=true        # default
```

### Layer 4: Input Validation

All inputs are validated before any API call:

| Input | Validation |
|-------|-----------|
| File hashes | MD5 (32), SHA1 (40), SHA256 (64) hex chars |
| IP addresses | `ipaddress.ip_address()` |
| Domains | Regex: valid labels + TLD |
| URLs | Must start with http:// or https:// |
| UUIDs (ability, operation) | Strict UUID regex |
| Agent paws | Alphanumeric, max 64 chars |
| Group names | Alphanumeric + underscore/hyphen, max 64 chars |
| Technique IDs | `T####` or `T####.###` format |
| Sensor IDs | 36-char lowercase hex UUID regex |
| Rule names | Alphanumeric + dots/underscores/hyphens, max 256 chars |

### Layer 5: Audit Logging

All tool calls are logged as structured JSON lines:

```json
{
  "timestamp": "2026-03-29T...",
  "server_name": "secmcp-caldera",
  "tool_name": "execute_ability",
  "parameters": {"api_key": "***REDACTED***", "ability_id": "..."},
  "success": true,
  "duration_ms": 42.0,
  "result_summary": "..."
}
```

Sensitive values (`api_key`, `password`, `token`, `secret`, `authorization`) are automatically redacted with `***REDACTED***`.

Destructive tool outputs are written to a separate `.details.jsonl` file, capped at 10k characters.

### Layer 6: MCP ToolAnnotations

Each tool declares its nature via MCP protocol annotations:

- `readOnlyHint=True`: Tool only reads data
- `destructiveHint=True`: Tool can cause irreversible changes
- `openWorldHint=True`: Tool communicates with external services

AI clients that respect annotations (Claude) will require human confirmation for destructive tools.

## MCP Protocol Security

### Tool Poisoning Prevention

All tool descriptions are fixed in source code. No description is dynamically generated or sourced from external input.

### Schema Poisoning Prevention

Input schemas are derived from Python type annotations with Pydantic validation. All inputs are validated before any API call.

### Rug Pull Prevention

The project is open-source with pinned dependencies (`uv.lock`). All behavior is deterministic and auditable.

## Transport Security

### v1 (stdio)

No additional transport auth needed. The MCP host runs the server as a child process with access to the user's environment. API keys are stored in environment variables.

### v2 (HTTP, planned)

Will require OAuth 2.1 with:
- Issuer trust configuration
- Audience validation
- Scope mapping (e.g., `caldera:read`, `caldera:execute`)
- Token expiry and refresh
- Development fallback

## Known Gaps (v1)

| Gap | Risk | Mitigation |
|-----|------|-----------|
| No confirmation tokens | AI could chain destructive calls | Dry-run default prevents execution |
| No per-user audit identity | Can't trace who approved an operation | stdio is single-user by design |
| No operation timeout | Stuck operations run indefinitely | Manual monitoring needed |
| No output sanitization | Results may contain sensitive data | Audit log truncation limits exposure |
