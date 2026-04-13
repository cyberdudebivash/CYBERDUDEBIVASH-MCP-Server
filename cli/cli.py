#!/usr/bin/env python3
# cli/cli.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# Production CLI – MCP Server Operations Interface

import click
import httpx
import os
import json
import sys
from typing import Optional

MCP_BASE_URL = os.getenv("MCP_SERVER_URL", "http://localhost:8000")
_token_cache: Optional[str] = None


def get_token(username: str = None, password: str = None) -> str:
    """Authenticate and retrieve JWT token."""
    global _token_cache
    if _token_cache:
        return _token_cache

    username = username or os.getenv("MCP_USER", "admin")
    password = password or os.getenv("MCP_PASS", "CyberSecure@2026!")

    try:
        resp = httpx.post(
            f"{MCP_BASE_URL}/api/v1/token",
            data={"username": username, "password": password},
            timeout=10.0,
        )
        resp.raise_for_status()
        _token_cache = resp.json()["access_token"]
        return _token_cache
    except httpx.ConnectError:
        click.echo(click.style(f"[ERROR] Cannot connect to MCP server at {MCP_BASE_URL}", fg="red"))
        sys.exit(1)
    except httpx.HTTPStatusError as e:
        click.echo(click.style(f"[ERROR] Authentication failed: {e.response.text}", fg="red"))
        sys.exit(1)


def api_post(endpoint: str, payload: dict) -> dict:
    """Make an authenticated POST request to the MCP API."""
    token = get_token()
    try:
        resp = httpx.post(
            f"{MCP_BASE_URL}{endpoint}",
            json=payload,
            headers={"Authorization": f"Bearer {token}"},
            timeout=30.0,
        )
        resp.raise_for_status()
        return resp.json()
    except httpx.HTTPStatusError as e:
        click.echo(click.style(f"[ERROR] API call failed [{e.response.status_code}]: {e.response.text}", fg="red"))
        sys.exit(1)
    except httpx.ConnectError:
        click.echo(click.style(f"[ERROR] Cannot reach MCP server: {MCP_BASE_URL}", fg="red"))
        sys.exit(1)


def print_json(data: dict):
    click.echo(json.dumps(data, indent=2, default=str))


# ─── CLI Group ─────────────────────────────────────────────────────────────────
@click.group()
@click.option("--server", default=None, envvar="MCP_SERVER_URL", help="MCP server URL")
@click.pass_context
def cli(ctx, server):
    """CYBERDUDEBIVASH MCP Server CLI – Zero-Trust Operations"""
    if server:
        global MCP_BASE_URL
        MCP_BASE_URL = server


@cli.command()
@click.option("--logs", required=True, help="Comma-separated log strings or @filepath")
def analyze(logs):
    """Run ML anomaly detection on log data."""
    if logs.startswith("@"):
        with open(logs[1:], "r") as f:
            log_list = [line.strip() for line in f if line.strip()]
    else:
        log_list = [l.strip() for l in logs.split(",")]

    click.echo(click.style(f"[*] Analyzing {len(log_list)} log entries...", fg="cyan"))
    result = api_post("/api/v1/analyze", {"logs": log_list})
    print_json(result)


@cli.command()
@click.option("--indicator", required=True, help="IP, domain, URL, or hash to look up")
@click.option("--type", "itype", default="ip", type=click.Choice(["ip", "domain", "url", "hash"]), show_default=True)
def threat(indicator, itype):
    """Threat intelligence lookup for an indicator."""
    click.echo(click.style(f"[*] Looking up {itype}: {indicator}", fg="cyan"))
    result = api_post("/api/v1/threats", {"indicator": indicator, "indicator_type": itype})
    print_json(result)


@cli.command()
@click.option("--file", "file_path", required=True, help="Path to file to scan")
@click.option("--rules", "rules_path", default="rules/default.yar", show_default=True, help="YARA rules file path")
def yara(file_path, rules_path):
    """YARA rule-based file scan."""
    click.echo(click.style(f"[*] YARA scanning: {file_path}", fg="cyan"))
    result = api_post("/api/v1/yara", {"file_path": file_path, "rules_path": rules_path})
    print_json(result)


@cli.command("run")
@click.argument("tool")
@click.option("--args", default="{}", help="JSON-encoded arguments for the tool")
def run_tool(tool, args):
    """Execute any registered MCP tool directly.\n\nTOOL: anomaly_detection | yara_scan | threat_intel | soc_triage | pentest"""
    try:
        parsed_args = json.loads(args)
    except json.JSONDecodeError:
        click.echo(click.style("[ERROR] --args must be valid JSON", fg="red"))
        sys.exit(1)
    click.echo(click.style(f"[*] Running MCP tool: {tool}", fg="cyan"))
    result = api_post("/api/v1/mcp/run", {"tool": tool, "args": parsed_args})
    print_json(result)


@cli.command()
def health():
    """Check MCP server health."""
    try:
        resp = httpx.get(f"{MCP_BASE_URL}/api/v1/health", timeout=5.0)
        data = resp.json()
        status = data.get("status", "unknown")
        color = "green" if status == "operational" else "red"
        click.echo(click.style(f"[{status.upper()}] {data.get('service')} | v{data.get('version')}", fg=color))
    except Exception as e:
        click.echo(click.style(f"[DOWN] Server unreachable: {e}", fg="red"))


@cli.command()
@click.option("--type", "task_type", required=True, help="Task type: soc_triage | pentest | malware_scan")
@click.option("--target", required=True, help="Target host, domain, or file path")
def deploy(task_type, target):
    """Deploy an async task via Celery queue."""
    click.echo(click.style(f"[*] Deploying task '{task_type}' on target: {target}", fg="cyan"))
    result = api_post("/api/v1/deploy-task", {"task_type": task_type, "target": target, "params": {}})
    click.echo(click.style(f"[+] Task queued | ID: {result.get('task_id')}", fg="green"))
    print_json(result)


@cli.command()
@click.argument("task_id")
def status(task_id):
    """Check the status of a queued task."""
    token = get_token()
    try:
        resp = httpx.get(
            f"{MCP_BASE_URL}/api/v1/task-status/{task_id}",
            headers={"Authorization": f"Bearer {token}"},
            timeout=10.0,
        )
        resp.raise_for_status()
        print_json(resp.json())
    except Exception as e:
        click.echo(click.style(f"[ERROR] {e}", fg="red"))


if __name__ == "__main__":
    cli()
