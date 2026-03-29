# secmcp-virustotal

MCP server for VirusTotal threat intelligence API v3.

## Tools

| Tool | Type | Description |
|------|------|-------------|
| `lookup_hash` | Read | Look up a file hash (MD5/SHA1/SHA256) |
| `lookup_url` | Read | Look up and scan a URL |
| `lookup_ip` | Read | Look up an IP address reputation |
| `lookup_domain` | Read | Look up a domain reputation |
| `submit_file` | Write | Submit a file for analysis (max 32MB) |
| `get_analysis_report` | Read | Get analysis results by ID |

## Resources

| URI | Description |
|-----|-------------|
| `virustotal://recent` | Last 20 lookups from this session |

## Configuration

```bash
SECMCP_VT_VT_API_KEY=         # Required: VirusTotal API key
SECMCP_VT_VT_API_URL=https://www.virustotal.com/api/v3
SECMCP_VT_RATE_LIMIT_MAX_CALLS=4        # Free tier: 4/min
SECMCP_VT_RATE_LIMIT_PERIOD_SECONDS=60.0
```

## Rate Limiting

The free VT API tier allows 4 requests per minute. The server enforces this with a token bucket rate limiter. If the limit is exceeded, the server waits up to 30 seconds for a token. If the wait would exceed 30 seconds, a `RateLimitExceededError` is raised.

## Usage

```bash
# Claude Code
claude mcp add virustotal -- uv run python -m secmcp_virustotal

# Then ask:
# "Check the reputation of 8.8.8.8"
# "Look up the hash d41d8cd98f00b204e9800998ecf8427e"
# "Is example.com malicious?"
```
