# Security Policy

## Reporting Vulnerabilities

If you discover a security vulnerability in SecMCP, please report it responsibly:

1. **Email:** scott@perfecxion.ai
2. **Do not** open a public GitHub issue for security vulnerabilities.
3. Include steps to reproduce, impact assessment, and any suggested fixes.

## Security Architecture

SecMCP uses defense-in-depth controls for write and destructive operations:

- **Per-tool enable flags** (default: disabled)
- **Group allowlists** (default: empty = fail-closed)
- **Dry-run mode** (default: enabled)
- **Input validation** on all parameters
- **Audit logging** with sensitive value redaction
- **MCP ToolAnnotations** declaring tool safety levels

See `docs/security-guide.md` for the full security design.

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes       |

## Transport Security

v1 uses stdio transport only (local, single-user). HTTP transport with OAuth 2.1 is planned for v2.
