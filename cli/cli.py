#!/usr/bin/env python3
# cli/cli.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# Production CLI v4.0 – MCP Server Full Operations Interface

import click
import httpx
import os
import json
import sys
import configparser
from pathlib import Path
from typing import Optional
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.syntax import Syntax

console = Console()

# ─── Configuration ────────────────────────────────────────────────────────────
CONFIG_DIR  = Path.home() / ".config" / "cyberdudebivash"
CONFIG_FILE = CONFIG_DIR / "mcp.ini"


def _load_config() -> configparser.ConfigParser:
    cfg = configparser.ConfigParser()
    if CONFIG_FILE.exists():
        cfg.read(CONFIG_FILE)
    return cfg


def _save_config(cfg: configparser.ConfigParser):
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    with open(CONFIG_FILE, "w") as f:
        cfg.write(f)


def _get_server_url() -> str:
    cfg = _load_config()
    return (
        os.getenv("MCP_SERVER_URL")
        or cfg.get("server", "url", fallback=None)
        or "http://localhost:8000"
    )


def _get_api_key() -> Optional[str]:
    cfg = _load_config()
    return os.getenv("MCP_API_KEY") or cfg.get("auth", "api_key", fallback=None)


def _get_token() -> Optional[str]:
    cfg = _load_config()
    return os.getenv("MCP_TOKEN") or cfg.get("auth", "token", fallback=None)


def _auth_headers() -> dict:
    token   = _get_token()
    api_key = _get_api_key()
    if token:
        return {"Authorization": f"Bearer {token}"}
    elif api_key:
        return {"X-API-Key": api_key}
    return {}


def _api_call(method: str, endpoint: str, **kwargs) -> dict:
    base_url = _get_server_url()
    url      = f"{base_url}{endpoint}"
    headers  = {**_auth_headers(), **kwargs.pop("headers", {})}
    try:
        resp = httpx.request(method, url, headers=headers, timeout=30.0, **kwargs)
        resp.raise_for_status()
        return resp.json()
    except httpx.ConnectError:
        console.print(f"[red][ERROR][/red] Cannot connect to MCP server: [cyan]{base_url}[/cyan]")
        console.print("[yellow]Tip:[/yellow] Run: [bold]mcp config set-server <url>[/bold]")
        sys.exit(1)
    except httpx.HTTPStatusError as e:
        try:
            detail = e.response.json().get("detail", e.response.text)
        except Exception:
            detail = e.response.text
        console.print(f"[red][ERROR {e.response.status_code}][/red] {detail}")
        sys.exit(1)


def _print_json(data: dict, title: str = "Result"):
    console.print(Panel(
        Syntax(json.dumps(data, indent=2, default=str), "json", theme="monokai"),
        title=f"[bold cyan]{title}[/bold cyan]",
        border_style="cyan",
    ))


# ═══════════════════════════════════════════════════════════════════════════════
# ROOT CLI GROUP
# ═══════════════════════════════════════════════════════════════════════════════

@click.group()
@click.version_option(version="4.0.0", prog_name="CYBERDUDEBIVASH MCP CLI")
@click.option("--server", envvar="MCP_SERVER_URL", help="Override MCP server URL for this call")
@click.pass_context
def cli(ctx, server):
    """CYBERDUDEBIVASH MCP Server CLI v4.0 — AI Cyber Brain Operations"""
    ctx.ensure_object(dict)
    if server:
        ctx.obj["server_override"] = server


# ─── CONFIG ───────────────────────────────────────────────────────────────────
@cli.group()
def config():
    """Manage CLI configuration (server, API key, token)."""
    pass


@config.command("set-server")
@click.argument("url")
def config_set_server(url: str):
    """Set the MCP server URL."""
    cfg = _load_config()
    if not cfg.has_section("server"):
        cfg.add_section("server")
    cfg.set("server", "url", url)
    _save_config(cfg)
    console.print(f"[green]Server URL set:[/green] {url}")


@config.command("set-apikey")
@click.argument("api_key")
def config_set_apikey(api_key: str):
    """Store tenant API key for authentication."""
    cfg = _load_config()
    if not cfg.has_section("auth"):
        cfg.add_section("auth")
    cfg.set("auth", "api_key", api_key)
    _save_config(cfg)
    console.print(f"[green]API key stored (prefix: {api_key[:8]}...)[/green]")


@config.command("show")
def config_show():
    """Display current CLI configuration."""
    table = Table(title="MCP CLI Configuration", border_style="cyan")
    table.add_column("Setting", style="bold")
    table.add_column("Value")
    api_key = _get_api_key()
    table.add_row("Server URL",  _get_server_url())
    table.add_row("API Key",     (api_key[:8] + "...") if api_key else "[dim]not set[/dim]")
    table.add_row("JWT Token",   "cached" if _get_token() else "[dim]not set[/dim]")
    table.add_row("Config file", str(CONFIG_FILE))
    console.print(table)


# ─── AUTH ─────────────────────────────────────────────────────────────────────
@cli.command()
@click.option("--username", "-u", prompt="Username", default="admin")
@click.option("--password", "-p", prompt="Password", hide_input=True)
def login(username: str, password: str):
    """Authenticate and cache JWT token."""
    base_url = _get_server_url()
    console.print(f"[cyan]Authenticating with:[/cyan] {base_url}")
    try:
        resp = httpx.post(
            f"{base_url}/api/v1/token",
            data={"username": username, "password": password},
            timeout=10.0,
        )
        resp.raise_for_status()
        data  = resp.json()
        token = data["access_token"]
        cfg   = _load_config()
        if not cfg.has_section("auth"):
            cfg.add_section("auth")
        cfg.set("auth", "token",    token)
        cfg.set("auth", "username", username)
        cfg.set("auth", "role",     data.get("role", "unknown"))
        _save_config(cfg)
        console.print(f"[green]Logged in as [bold]{username}[/bold] (role: {data.get('role')})[/green]")
    except httpx.ConnectError:
        console.print(f"[red]Cannot connect to: {base_url}[/red]")
        sys.exit(1)
    except httpx.HTTPStatusError as e:
        console.print(f"[red]Login failed [{e.response.status_code}]: {e.response.text}[/red]")
        sys.exit(1)


@cli.command()
def logout():
    """Clear cached JWT token."""
    cfg = _load_config()
    if cfg.has_section("auth"):
        cfg.remove_option("auth", "token")
        _save_config(cfg)
    console.print("[yellow]Logged out — token cleared.[/yellow]")


@cli.command()
def whoami():
    """Show current authenticated user info."""
    data = _api_call("GET", "/api/v1/me")
    console.print(Panel(
        f"Username: [bold]{data.get('username')}[/bold]\n"
        f"Role:     {data.get('role')}\n"
        f"Scopes:   {', '.join(data.get('scopes', []))}",
        title="[bold cyan]Current User[/bold cyan]", border_style="green",
    ))


# ─── HEALTH ───────────────────────────────────────────────────────────────────
@cli.command()
def health():
    """Check MCP server health."""
    data   = _api_call("GET", "/api/v1/health")
    status = data.get("status", "unknown")
    color  = "green" if status == "operational" else "yellow"
    console.print(Panel(
        f"Status:   [{color}]{status.upper()}[/{color}]\n"
        f"Database: {data.get('checks', {}).get('database', '?')}\n"
        f"Redis:    {data.get('checks', {}).get('redis', '?')}\n"
        f"Tools:    {data.get('tools_available', '?')}\n"
        f"Version:  {data.get('version', '?')}",
        title="[bold cyan]MCP Server Health[/bold cyan]", border_style=color,
    ))


# ─── TOOLS ────────────────────────────────────────────────────────────────────
@cli.command()
def tools():
    """List all available MCP tools."""
    data  = _api_call("GET", "/api/v1/tools")
    table = Table(title="Available MCP Tools", border_style="cyan")
    table.add_column("Tool",        style="bold cyan", no_wrap=True)
    table.add_column("Category",    style="yellow")
    table.add_column("Description")
    for name, info in data.get("tools", {}).items():
        table.add_row(name, info.get("category", "-"), info.get("description", "-"))
    console.print(table)


# ─── RUN ──────────────────────────────────────────────────────────────────────
@cli.command()
@click.option("--tool", "-t", required=True, help="MCP tool name")
@click.option("--args", "-a", "args_json", default="{}", help="JSON arguments")
@click.option("--raw", is_flag=True, help="Output raw JSON")
def run(tool: str, args_json: str, raw: bool):
    """Execute any MCP tool directly."""
    try:
        args = json.loads(args_json)
    except json.JSONDecodeError as e:
        console.print(f"[red]Invalid JSON args: {e}[/red]")
        sys.exit(1)
    console.print(f"[cyan]Executing:[/cyan] [bold]{tool}[/bold]")
    data = _api_call("POST", "/api/v1/mcp/run", json={"tool": tool, "args": args})
    if raw:
        print(json.dumps(data, indent=2, default=str))
    else:
        _print_json(data, title=f"Tool: {tool}")


# ─── ANALYZE ──────────────────────────────────────────────────────────────────
@cli.command()
@click.option("--logs", "-l", required=True, help="Comma-separated logs or @filepath")
@click.option("--raw", is_flag=True)
def analyze(logs: str, raw: bool):
    """ML anomaly detection on log data."""
    if logs.startswith("@"):
        fp = logs[1:]
        if not os.path.isfile(fp):
            console.print(f"[red]File not found: {fp}[/red]")
            sys.exit(1)
        with open(fp) as f:
            log_list = [l.strip() for l in f if l.strip()]
    else:
        log_list = [l.strip() for l in logs.split(",") if l.strip()]
    console.print(f"[cyan]Analyzing[/cyan] {len(log_list)} log entries...")
    data = _api_call("POST", "/api/v1/analyze", json={"logs": log_list})
    if raw:
        print(json.dumps(data, indent=2, default=str))
    else:
        result = data.get("result", {})
        ac = result.get("anomaly_count", 0)
        color = "red" if ac > 0 else "green"
        console.print(Panel(
            f"Total logs:   {result.get('total_logs', 0)}\n"
            f"[{color}]Anomalies:    {ac}[/{color}]\n"
            f"Risk level:   {result.get('risk_level', 'low')}\n"
            f"Indices:      {result.get('anomaly_indices', [])}",
            title="[bold cyan]Anomaly Detection[/bold cyan]", border_style=color,
        ))


# ─── THREAT ───────────────────────────────────────────────────────────────────
@cli.command()
@click.option("--indicator", "-i", required=True)
@click.option("--type", "itype", default="domain",
              type=click.Choice(["ip", "domain", "url", "hash"]), show_default=True)
@click.option("--raw", is_flag=True)
def threat(indicator: str, itype: str, raw: bool):
    """Threat intelligence lookup for an IOC."""
    console.print(f"[cyan]Threat Intel:[/cyan] [bold]{indicator}[/bold] ({itype})")
    data   = _api_call("POST", "/api/v1/threats", json={"indicator": indicator, "indicator_type": itype})
    result = data.get("result", {})
    if raw:
        print(json.dumps(data, indent=2, default=str))
    else:
        verdict = result.get("verdict", "unknown")
        cmap    = {"malicious": "red", "suspicious": "yellow", "clean": "green", "internal": "blue"}
        color   = cmap.get(verdict, "white")
        console.print(Panel(
            f"Verdict:    [{color}]{verdict.upper()}[/{color}]\n"
            f"Risk Score: {result.get('risk_score', 0)}/100\n"
            f"Tags:       {', '.join(result.get('tags', []))}\n"
            f"DGA:        {result.get('dga_probability', 0):.2%}",
            title=f"[bold cyan]Threat Intel: {indicator}[/bold cyan]", border_style=color,
        ))


# ─── YARA ─────────────────────────────────────────────────────────────────────
@cli.command()
@click.option("--file", "-f", "file_path", default="", help="File path to scan")
@click.option("--string", "-s", "scan_string", default=None, help="String to scan")
@click.option("--rules", "-r", "rules_path", default="rules/default.yar", show_default=True)
@click.option("--raw", is_flag=True)
def yara(file_path: str, scan_string: Optional[str], rules_path: str, raw: bool):
    """YARA signature scan on file or string content."""
    if not file_path and not scan_string:
        console.print("[red]Provide --file or --string.[/red]")
        sys.exit(1)
    target = file_path or "<string input>"
    console.print(f"[cyan]YARA scanning:[/cyan] [bold]{target}[/bold]")
    data   = _api_call("POST", "/api/v1/yara", json={
        "file_path": file_path, "rules_path": rules_path, "scan_string": scan_string,
    })
    result = data.get("result", {})
    if raw:
        print(json.dumps(data, indent=2, default=str))
    else:
        mc    = result.get("match_count", 0)
        color = "red" if mc > 0 else "green"
        console.print(Panel(
            f"Target:   [bold]{target}[/bold]\n"
            f"Rules:    {rules_path}\n"
            f"[{color}]Matches:  {mc}[/{color}]\n"
            f"Rules hit: {', '.join(result.get('matches', [])) or 'None'}",
            title="[bold cyan]YARA Scan[/bold cyan]", border_style=color,
        ))


# ─── AI SECURITY HUB ──────────────────────────────────────────────────────────
@cli.group()
def ai():
    """AI Security Hub — natural language security operations."""
    pass


@ai.command("analyze")
@click.option("--message", "-m", required=True, help="Natural language security query")
@click.option("--raw", is_flag=True)
def ai_analyze_cmd(message: str, raw: bool):
    """AI-powered analysis from natural language input."""
    console.print(f"[cyan]AI Analyzing:[/cyan] {message}")
    data = _api_call("POST", "/api/v1/ai/analyze", json={"message": message, "context": {}})
    if raw:
        print(json.dumps(data, indent=2, default=str))
    else:
        risk  = data.get("risk_level", "info")
        cmap  = {"critical": "red", "high": "yellow", "medium": "blue", "low": "green", "info": "white"}
        color = cmap.get(risk, "white")
        actions = "\n".join(f"  • {a}" for a in data.get("recommended_actions", []))
        console.print(Panel(
            f"{data.get('summary', '')}\n\n"
            f"[bold]Tool:[/bold] {data.get('tool_selected')} | "
            f"[bold]Risk:[/bold] [{color}]{risk.upper()}[/{color}]\n\n"
            f"[bold]Actions:[/bold]\n{actions}",
            title="[bold cyan]AI Security Analysis[/bold cyan]", border_style=color,
        ))


@ai.command("workflow")
@click.option("--type", "-t", "workflow_type", required=True,
              type=click.Choice(["ioc_hunt", "full_triage", "malware_analysis", "network_investigation"]))
@click.option("--target", required=True, help="Target for the workflow")
@click.option("--raw", is_flag=True)
def ai_workflow_cmd(workflow_type: str, target: str, raw: bool):
    """Multi-step security workflow execution."""
    console.print(f"[cyan]Workflow:[/cyan] [bold]{workflow_type}[/bold] → [bold]{target}[/bold]")
    data = _api_call("POST", "/api/v1/ai/workflow", json={
        "workflow_type": workflow_type, "target": target, "params": {},
    })
    if raw:
        print(json.dumps(data, indent=2, default=str))
    else:
        for step in data.get("steps", []):
            icon  = "OK" if step.get("status") == "success" else "ERR"
            rl    = step.get("risk_level", "info")
            color = {"critical": "red", "high": "yellow", "medium": "blue", "low": "green"}.get(rl, "white")
            console.print(f"  [{icon}] Step {step['step']}: [bold]{step['tool']}[/bold] "
                          f"[{color}]risk={rl}[/{color}] ({step.get('duration_ms', 0)}ms)")
        console.print(f"\n[bold]Overall Risk:[/bold] {data.get('overall_risk', 'info').upper()}")
        console.print("[bold]Actions:[/bold]")
        for a in data.get("recommended_actions", []):
            console.print(f"  • {a}")


# ─── REPORTS ──────────────────────────────────────────────────────────────────
@cli.command()
@click.option("--limit", default=20, show_default=True)
@click.option("--risk", default=None)
def reports(limit: int, risk: Optional[str]):
    """View threat reports from the database."""
    params = f"?limit={limit}"
    if risk:
        params += f"&risk={risk}"
    data  = _api_call("GET", f"/api/v1/reports{params}")
    table = Table(title=f"Threat Reports (total: {data.get('total', 0)})", border_style="cyan")
    table.add_column("ID",       style="dim")
    table.add_column("Risk",     style="bold")
    table.add_column("Category")
    table.add_column("Source IP")
    table.add_column("Resolved")
    table.add_column("Timestamp")
    cmap = {"High": "red", "Critical": "bright_red", "Medium": "yellow", "Low": "green"}
    for r in data.get("results", []):
        rk    = r.get("risk", "?")
        color = cmap.get(rk, "white")
        table.add_row(
            str(r.get("id")), f"[{color}]{rk}[/{color}]",
            r.get("category", "-"), r.get("source_ip", "-"),
            "Y" if r.get("resolved") else "N",
            str(r.get("timestamp", ""))[:19],
        )
    console.print(table)


if __name__ == "__main__":
    cli()
