# Security Policy

## Reporting Vulnerabilities

If you discover a security vulnerability in SecMCP, please report it responsibly.

**Email:** scott@perfecxion.ai

**Please include:**
- Steps to reproduce the vulnerability
- Impact assessment (what can an attacker do?)
- Affected server(s) and version
- Any suggested fixes

**Do not** open a public GitHub issue for security vulnerabilities.

## Response Timeline

- **48 hours** — Initial acknowledgment of your report
- **7 days** — Status update with assessment and remediation plan
- **90 days** — Coordinated disclosure window (we ask you to wait before public disclosure)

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

## Ethical Use

SecMCP is built for authorized security testing, defensive research, and educational purposes. All adversary emulation capabilities (Caldera, LimaCharlie) require explicit enablement with fail-closed defaults. Users are responsible for ensuring they have authorization to test target systems.
