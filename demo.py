#!/usr/bin/env python3
"""SecMCP terminal demo — run `python demo.py` for a README-worthy screenshot."""

import sys

# ANSI color codes
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
WHITE = "\033[97m"
DIM = "\033[2m"
BOLD = "\033[1m"
RESET = "\033[0m"

BANNER = rf"""{RED}
  ____            __  __  ____  ____
 / ___|  ___  ___|  \/  |/ ___||  _ \
 \___ \ / _ \/ __| |\/| | |    | |_) |
  ___) |  __/ (__| |  | | |___ |  __/
 |____/ \___|\___|_|  |_|\____||_|
{RESET}"""

VERSION = "0.1.0"


def header(text: str) -> str:
    return f"\n  {BOLD}{WHITE}{text}{RESET}\n  {'─' * 60}"


def status_badge(label: str, color: str) -> str:
    return f"  {color}[{label}]{RESET}"


def tool_line(name: str, level: str, enabled: bool | None = None) -> str:
    if level == "READ":
        badge = f"{GREEN}[READ]{RESET}"
    elif level == "WRITE":
        badge = f"{YELLOW}[WRITE]{RESET}"
    else:
        badge = f"{RED}[DESTRUCTIVE]{RESET}"

    enable_str = ""
    if enabled is not None:
        if enabled:
            enable_str = f"  {GREEN}● enabled{RESET}"
        else:
            enable_str = f"  {RED}● disabled{RESET}"

    return f"    {badge:<30s} {WHITE}{name}{RESET}{enable_str}"


def safety_line(label: str, value: str, safe: bool) -> str:
    color = GREEN if safe else RED
    indicator = "●" if safe else "○"
    return f"    {color}{indicator}{RESET}  {WHITE}{label:<28s}{RESET} {color}{value}{RESET}"


def main() -> None:
    print(BANNER)
    print(f"  {DIM}v{VERSION} | Security Operations MCP Servers{RESET}")
    print(f"  {DIM}{'═' * 60}{RESET}")

    # --- Server Overview ---
    print(header("Server Overview"))
    servers = [
        ("secmcp-virustotal", "VirusTotal API v3", "6 tools", "1 resource", CYAN),
        ("secmcp-caldera", "MITRE Caldera", "7 tools", "3 resources", CYAN),
        ("secmcp-limacharlie", "LimaCharlie EDR", "7 tools", "3 resources", CYAN),
    ]
    for name, platform, tools, resources, color in servers:
        print(f"    {color}{name:<24s}{RESET} {DIM}→{RESET} {WHITE}{platform:<20s}{RESET} {DIM}({tools}, {resources}){RESET}")

    # --- VirusTotal Tools ---
    print(header("secmcp-virustotal — Threat Intelligence"))
    vt_tools = [
        ("lookup_hash", "READ"),
        ("lookup_ip", "READ"),
        ("lookup_domain", "READ"),
        ("lookup_url", "READ"),
        ("get_file_behavior", "READ"),
        ("submit_file_rescan", "WRITE"),
    ]
    for name, level in vt_tools:
        print(tool_line(name, level))
    print(f"\n    {DIM}Rate limit: 4 req/min (free tier, token bucket){RESET}")

    # --- Caldera Tools ---
    print(header("secmcp-caldera — Adversary Emulation"))
    caldera_tools = [
        ("list_agents", "READ", None),
        ("list_abilities", "READ", None),
        ("list_adversaries", "READ", None),
        ("list_operations", "READ", None),
        ("get_operation_report", "READ", None),
        ("create_operation", "WRITE", False),
        ("execute_ability", "DESTRUCTIVE", False),
    ]
    for name, level, enabled in caldera_tools:
        print(tool_line(name, level, enabled))

    # --- LimaCharlie Tools ---
    print(header("secmcp-limacharlie — EDR & Detection"))
    lc_tools = [
        ("query_sensors", "READ", None),
        ("get_sensor_info", "READ", None),
        ("list_detection_rules", "READ", None),
        ("search_events", "READ", None),
        ("deploy_detection_rule", "WRITE", False),
        ("run_yara_scan", "WRITE", False),
        ("delete_detection_rule", "DESTRUCTIVE", False),
    ]
    for name, level, enabled in lc_tools:
        print(tool_line(name, level, enabled))

    # --- Safety Controls ---
    print(header("Defense-in-Depth Safety Controls"))
    controls = [
        ("Per-tool enable flags", "all disabled", True),
        ("Dry-run mode", "enabled", True),
        ("Group allowlist (Caldera)", "empty = blocked", True),
        ("Input validation", "always on", True),
        ("Audit logging + redaction", "always on", True),
        ("MCP ToolAnnotations", "always on", True),
    ]
    for label, value, safe in controls:
        print(safety_line(label, value, safe))

    # --- Summary ---
    print(f"\n  {DIM}{'═' * 60}{RESET}")
    print(f"  {WHITE}Servers: {CYAN}3{RESET}    {WHITE}Tools: {CYAN}20{RESET}    {WHITE}Resources: {CYAN}7{RESET}    {WHITE}Tests: {GREEN}153{RESET}")
    print(f"  {WHITE}Transport: {DIM}stdio (v1){RESET}    {WHITE}Safety default: {GREEN}fail-closed{RESET}")
    print(f"  {DIM}{'═' * 60}{RESET}")
    print()


if __name__ == "__main__":
    # Disable color if output is not a terminal
    if not sys.stdout.isatty():
        RED = GREEN = YELLOW = CYAN = WHITE = DIM = BOLD = RESET = ""
    main()
