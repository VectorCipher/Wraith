"""Offline commands. No model, network client or application settings imports."""
import json
import os
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Optional

import typer

from cli.help_text import OFFLINE_COMMANDS
from cli.credentials import credentials
from cli.privacy import privacy
from cli.diagnostics import diagnose
from cli.profiles import profiles, providers
from knowledge.catalog import CatalogError, open_catalog, status
from privacy import policy
from provider_profiles import (PROVIDERS, ProfileError, preview_profile, profiles as inventory,
                               provider_info, save_preference)


def _inspect(path, command):
    with open_catalog(path, setup=command in ("setup", "demo")) as db:
        if command == "demo":
            db.execute("INSERT INTO sources VALUES ('demo','Synthetic example','CC0')")
            db.executemany(
                """INSERT INTO records(record_id,revision,scope,project_id,source_id,summary)
                   VALUES (?, '1', ?, ?, 'demo', ?)""",
                [
                    ("R1", "reference", "", "Redact sensitive fields in exported reports."),
                    ("A1", "advisory", "", "Example policy revision published."),
                    ("L1", "lesson", "sample", "Review redaction before sharing reports."),
                ],
            )
        return status(db, check=command in ("doctor", "demo"))


def _catalog(command):
    try:
        if command == "demo":
            with TemporaryDirectory() as folder:
                result = _inspect(Path(folder) / "demo.db", command)
            result["catalog"] = "temporary demo (discarded)"
        else:
            path = Path(os.getenv("WRAITH_CATALOG_PATH") or Path.home() / ".wraith" / "knowledge.db")
            result = _inspect(path, command)
            result["catalog"] = str(path.resolve())
    except (sqlite3.Error, OSError) as error:
        raise CatalogError("Check catalog format and file permissions.") from error
    if command in ("doctor", "demo"):
        result["integrity"] = "ok"
    return result


def _fail(message, as_json):
    typer.echo(json.dumps({"error": message}) if as_json else message, err=True)
    raise typer.Exit(1)


def _run(command, as_json):
    try:
        result = _catalog(command)
    except CatalogError as error:
        _fail(str(error), as_json)
    if as_json:
        typer.echo(json.dumps(result))
        return
    typer.echo(f"Knowledge Core  |  {result['catalog']}")
    typer.echo(f"Schema {result['schema']}  |  Sources {result['sources']}")
    typer.echo("  |  ".join(f"{scope.title()} {count}" for scope, count in result["records"].items()))
    if "integrity" in result:
        typer.echo("SQLite and source checks passed.")


def setup(
    interactive: bool = typer.Option(False, "--interactive", help="Guide me through offline setup."),
    profile: Optional[str] = typer.Option(None, "--profile", help="New or existing preference."),
    provider: Optional[str] = typer.Option(None, "--provider", help="Provider ID for a new profile."),
    model: Optional[str] = typer.Option(None, "--model", help="Public model ID only."),
    destination: Optional[str] = typer.Option(None, "--destination", help="Declared local or remote."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview profile settings without writing."),
    as_json: bool = typer.Option(False, "--json"),
):
    supplied = any(v is not None for v in (profile, provider, model, destination))
    if not (interactive or supplied or dry_run):
        return _run("setup", as_json)
    try:
        state = policy()
        if interactive:
            if supplied or as_json or state["headless"]:
                raise ProfileError("Use --interactive without profile flags, --json or headless mode.")
            saved = [p["name"] for p in inventory("list")]
            typer.echo("Offline setup. Enter public identifiers only. Never paste API keys.")
            if saved:
                typer.echo("Saved profiles: " + ", ".join(saved))
            profile = typer.prompt("Profile name")
            if profile not in saved:
                typer.echo("Providers: " + ", ".join(PROVIDERS))
                provider = typer.prompt("Provider", default="ollama")
                default = provider_info(provider)["default_destination"]
                model = typer.prompt("Public model ID")
                if default != "remote":
                    destination = typer.prompt("Destination (local or remote)",
                                               default="local" if default == "local" else None)
        item = preview_profile(profile, provider, model, destination)
        if not as_json:
            info = item["provider"]
            typer.echo(f"{item['name']}  |  {info['id']}  |  {item['model']}  |  Adapter {info['adapter']}")
            typer.echo(f"Declared destination: {item['destination']}  |  Local Lock: {state['local_lock']}")
            typer.echo("Offline preference only. Connectivity unchecked. Runtime unchanged.")
        result = {"offline": True, "dry_run": dry_run, "local_lock": state["local_lock"],
                  "connectivity": "unchecked", "runtime_changed": False}
        if not dry_run:
            if interactive:
                typer.confirm("Initialize catalog and save this preference?", default=False, abort=True)
            result.update(_catalog("setup"))
            item = save_preference(item, allow_create=provider is not None)
        result["profile"] = item
    except (ProfileError, CatalogError) as error:
        _fail(str(error), as_json)
    except (sqlite3.Error, OSError, RuntimeError, ValueError):
        _fail("Check privacy flags, profile database and permissions.", as_json)
    if as_json:
        typer.echo(json.dumps(result))
    elif dry_run:
        typer.echo("Preview only. No changes saved.")
    else:
        typer.echo("Catalog ready. Preference saved. Review with doctor --selected.")


def doctor(
    profile: Optional[str] = typer.Option(None, "--profile", help="Inspect one saved profile."),
    selected: bool = typer.Option(False, "--selected", help="Inspect the preferred profile."),
    all_profiles: bool = typer.Option(False, "--all-profiles", help="Inspect every saved profile."),
    check_vault: bool = typer.Option(False, "--check-vault", help="Check linked OS vault entries."),
    as_json: bool = typer.Option(False, "--json"),
):
    if profile is None and not (selected or all_profiles or check_vault):
        _run("doctor", as_json)
        return
    diagnose(profile, selected, all_profiles, check_vault, as_json)


def demo(as_json: bool = typer.Option(False, "--json")):
    _run("demo", as_json)


def knowledge(action: str, as_json: bool = typer.Option(False, "--json")):
    if action != "status":
        raise typer.BadParameter("Expected 'status'.")
    _run("status", as_json)


def register(app):
    for command in (setup, doctor, demo, knowledge, providers, profiles, credentials, privacy):
        app.command(help=OFFLINE_COMMANDS[command.__name__])(command)


offline_app = typer.Typer(name="wraith", add_completion=False)
register(offline_app)
