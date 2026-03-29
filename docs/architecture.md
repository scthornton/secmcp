# SecMCP Architecture

## Overview

SecMCP is a monorepo of Model Context Protocol (MCP) servers that expose security operations tools to AI agents. Each server wraps a specific security platform's REST API and exposes it as MCP tools with safety controls.

## System Diagram

```
AI Host (Claude Code / Claude Desktop / Cursor)
    |
    | MCP Protocol (stdio transport, v1)
    |
    +-- secmcp-virustotal  --> VirusTotal API v3 (HTTPS)
    +-- secmcp-caldera     --> Caldera REST API (localhost:8888)
    +-- secmcp-limacharlie --> LimaCharlie API (HTTPS + JWT)
    |
    +-- secmcp-shared (config, errors, audit)
```

## Package Structure

```
secmcp/                          # uv workspace root
├── packages/
│   ├── secmcp-shared/           # Thin shared library
│   │   └── config.py            # BaseServerConfig (pydantic-settings)
│   │   └── errors.py            # SecMCPError hierarchy + handle_tool_error
│   │   └── audit.py             # AuditLogger, JSON lines, redaction
│   ├── secmcp-virustotal/       # 6 tools, 1 resource, rate limiter
│   ├── secmcp-caldera/          # 7 tools, 3 resources, safety guard
│   └── secmcp-limacharlie/      # 7 tools, 3 resources, JWT auth, safety guard
└── tests/
    ├── test_shared/
    ├── test_virustotal/
    ├── test_caldera/
    ├── test_limacharlie/
    └── test_mcp_protocol/       # Protocol compliance (spawns real servers)
```

## Design Principles

### 1. Ship Quality Over Quantity

Two well-built servers with proven safety controls are more valuable than five half-built ones. Each server is complete: tools, resources, safety, tests, docs.

### 2. Thin Shared Layer

`secmcp-shared` contains only what every server needs: config base class, error hierarchy, audit logger. Server-specific concerns (rate limiting, safety guards, JWT auth) live in the server that owns them.

Extraction triggers: only move code to shared when a second server needs the exact same pattern.

### 3. Defense-in-Depth Safety

Write/destructive tools pass through multiple independent safety layers:
1. Per-tool enable flags (default: disabled)
2. Group allowlists (Caldera: default empty = fail-closed)
3. Dry-run mode (default: enabled)
4. Input validation (regex, type checks)
5. Audit logging (structured JSON, redacted parameters)
6. MCP ToolAnnotations (readOnlyHint, destructiveHint)

### 4. Fail-Closed Defaults

An unconfigured server blocks all write operations. Every safety control defaults to the most restrictive setting.

### 5. No Premature Abstraction

Each server creates its own FastMCP instance directly. No server factory, no base API client class, no shared safety module. These abstractions will be extracted when 3+ servers prove the pattern.

## Authentication Patterns

| Server | Auth Method | Details |
|--------|------------|---------|
| VirusTotal | API Key Header | `x-apikey: {key}` on every request |
| Caldera | API Key Header | `KEY: {key}` on every request |
| LimaCharlie | JWT Exchange | API key -> JWT at `jwt.limacharlie.io` -> `Bearer {jwt}` |

## Transport

v1 uses stdio transport only. The MCP host (Claude Code, Claude Desktop) runs each server as a child process. This is inherently single-user and local-only.

HTTP transport with OAuth 2.1 is planned for v2 and requires a complete specification before implementation.
