# secmcp-limacharlie

MCP server for LimaCharlie EDR and detection platform.

## Tools

| Tool | Type | Description |
|------|------|-------------|
| `query_sensors` | Read | List sensors, filter by tag/hostname |
| `get_sensor_info` | Read | Get sensor details by SID |
| `list_detection_rules` | Read | List D&R rules |
| `search_events` | Read | Search telemetry events |
| `deploy_detection_rule` | Write | Deploy a new D&R rule |
| `delete_detection_rule` | Destructive | Delete a D&R rule |
| `run_yara_scan` | Write | Run YARA scan on a sensor |

## Resources

| URI | Description |
|-----|-------------|
| `limacharlie://sensors` | Sensor inventory |
| `limacharlie://rules` | D&R rule catalog |
| `limacharlie://detections/recent` | Recent 100 detections |

## Authentication

LimaCharlie uses JWT exchange:
1. Client sends API key to `jwt.limacharlie.io`
2. Gets back a short-lived JWT (~1 hour)
3. Uses `Authorization: Bearer {jwt}` for all API calls
4. JWT is cached and refreshed automatically

## Safety Controls

```bash
SECMCP_LC_ENABLE_DEPLOY_RULE=false    # Must enable to deploy rules
SECMCP_LC_ENABLE_DELETE_RULE=false    # Must enable to delete rules
SECMCP_LC_ENABLE_YARA_SCAN=false     # Must enable to run scans
SECMCP_LC_DRY_RUN=true               # Write tools describe, don't execute
```

## Configuration

```bash
SECMCP_LC_LC_OID=                    # Required: organization ID
SECMCP_LC_LC_API_KEY=                # Required: API key
SECMCP_LC_LC_API_URL=https://api.limacharlie.io
SECMCP_LC_LC_JWT_URL=https://jwt.limacharlie.io
SECMCP_LC_DRY_RUN=true
SECMCP_LC_ENABLE_DEPLOY_RULE=false
SECMCP_LC_ENABLE_DELETE_RULE=false
SECMCP_LC_ENABLE_YARA_SCAN=false
```

## Purple Team Workflow

Use LimaCharlie with Caldera for purple team exercises:

1. Run a Caldera operation against test agents
2. Query LimaCharlie for detections: "Search for events in the last hour"
3. Check if D&R rules triggered: "List recent detections"
4. Deploy new detection rules based on findings
