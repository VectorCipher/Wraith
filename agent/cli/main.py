if __name__ == "__main__":
    from privacy import protect_cli

    protect_cli()

import asyncio
from pathlib import Path
from cli.help_text import COMMANDS, DESCRIPTION
from cli.knowledge import register
from cli.outcome import finish_run

import typer
from rich.console import Console

from cli.display import LiveDashboard
from core.orchestrator import Orchestrator
from models.scan import ScanConfig, ScanMode
from llm.model_manager import ModelManager

app = typer.Typer(
    name="wraith",
    help=DESCRIPTION,
    no_args_is_help=True,
    add_completion=False,
)
console = Console()
register(app)


def require_live():
    from privacy import live_block

    reason = live_block()
    if reason:
        typer.echo(reason, err=True)
        raise typer.Exit(1)
    typer.echo("Local Lock OFF")


@app.command(help=COMMANDS["scan"])
def scan(
    url: str = typer.Argument(..., help="Target URL to scan"),
    mode: ScanMode = typer.Option(
        ScanMode.FULL, 
        "--mode", "-m", 
        help="Blackbox or full. Full currently excludes source analysis."
    ),
    max_duration: int = typer.Option(
        60,
        "--max-duration", "-d",
        min=1, help="Agent time budget in minutes"
    ),
):
    require_live()
    if mode == ScanMode.WHITEBOX:
        raise typer.BadParameter("Whitebox source analysis is not implemented.")
    from config import settings
    
    console.print("\n[cyan]WRAITH requires an LLM to act as its reasoning engine.[/cyan]")
    console.print("Please select your LLM provider:")
    console.print("  [1] Ollama (Local, requires 'ollama serve' running)")
    console.print("  [2] OpenRouter (Cloud, requires API key)")
    
    choice = typer.prompt("Enter your choice (1 or 2)", default="1")
    
    if choice == "2":
        typer.confirm("Allow sending prompts and scan data to OpenRouter and its remote "
                      "model providers for this run?", default=False, abort=True)
        settings.llm_provider = "openrouter"
        api_key = typer.prompt("Enter your OpenRouter API Key", hide_input=True)
        if not api_key.strip():
            console.print("[red]API Key is required for OpenRouter.[/red]")
            raise typer.Abort()
        settings.openrouter_api_key = api_key.strip()
        
        model_name = typer.prompt("Enter the OpenRouter model name (e.g. anthropic/claude-3-sonnet)", default="anthropic/claude-3-sonnet")
        if model_name.strip():
            settings.model = model_name.strip()
    else:
        settings.llm_provider = "ollama"
        # Optional: We could do a quick health check here for Ollama,
        # but the client initialization will catch connection errors anyway.

    config = ScanConfig(
        target_url=url,
        mode=mode,
        max_duration_minutes=max_duration
    )
    
    from databases.db import DatabaseManager
    db_path = getattr(settings, "db_full_path", None) or getattr(settings, "db_path", None)
    db = DatabaseManager(db_path=db_path)
    
    dashboard = LiveDashboard(target_url=url, db_manager=db)
    orchestrator = Orchestrator(config=config, callbacks=dashboard)
    dashboard.scan_id = orchestrator.scan_id
    
    dashboard.start()
    try:
        db.save_scan(scan_id=orchestrator.scan_id, target_url=url, status="running", config=config.model_dump())
        status, code = finish_run(orchestrator, db, max_duration * 60)
    finally:
        dashboard.stop()
        
    console.print(f"Scan {orchestrator.scan_id} ended with status {status}.")
    if code:
        raise typer.Exit(code)

@app.command(help=COMMANDS["models"])
def models():
    require_live()
    console.print("[cyan]Checking Ollama models...[/cyan]")
    from llm.client import LLMClient
    
    async def check_models():
        client = LLMClient()
        manager = ModelManager(client=client)
        
        try:
            status = await manager.get_status_display()
            for model in status:
                color = "green" if model["status"] == "ready" else "red" if model["status"] == "unhealthy" else "yellow"
                console.print(f"- {model['model']}: [{color}]{model['status']}[/{color}] (Role: {model['role']})")
        finally:
            await client.close()
            
    asyncio.run(check_models())

@app.command(help=COMMANDS["report"])
def report(scan_id: str):
    try:
        from config import settings
    except ImportError:
        settings = None
    from databases.db import DatabaseManager
    from reporters.html_reporter import HtmlReporter
    
    console.print(f"[cyan]Generating report for {scan_id}...[/cyan]")
    try:
        db_path = getattr(settings, "db_full_path", None) or getattr(settings, "db_path", None)
        db = DatabaseManager(db_path=db_path)
        report_dir = getattr(settings, "report_full_path", None) or getattr(settings, "report_output_dir", None)
        reporter = HtmlReporter(db, Path(report_dir) if report_dir else None)
        report_path = reporter.generate_report(scan_id)
        console.print(f"[green]✔ Report generated successfully![/green]")
        console.print(f"Path: {report_path}")
    except Exception:
        console.print("[red]Report export failed. Check the scan ID and output directory.[/red]")
        raise typer.Exit(1)

if __name__ == "__main__":
    app()
