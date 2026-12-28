"""Offline commands. No model, network client or application settings imports."""
import json
import os
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory

import typer

from cli.help_text import OFFLINE_COMMANDS
from cli.credentials import credentials
from cli.profiles import profiles, providers
from knowledge.catalog import CatalogError, open_catalog, status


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


def _run(command, as_json):
    try:
        if command == "demo":
            with TemporaryDirectory() as folder:
                result = _inspect(Path(folder) / "demo.db", command)
            result["catalog"] = "temporary demo (discarded)"
        else:
            path = Path(os.getenv("WRAITH_CATALOG_PATH") or Path.home() / ".wraith" / "knowledge.db")
            result = _inspect(path, command)
            result["catalog"] = str(path.resolve())
    except (CatalogError, sqlite3.Error, OSError) as error:
        message = str(error) if isinstance(error, CatalogError) else "Check catalog format and file permissions."
        typer.echo(json.dumps({"error": message}) if as_json else message, err=True)
        raise typer.Exit(1) from None
    if command in ("doctor", "demo"):
        result["integrity"] = "ok"
    if as_json:
        typer.echo(json.dumps(result))
        return
    typer.echo(f"Knowledge Core  |  {result['catalog']}")
    typer.echo(f"Schema {result['schema']}  |  Sources {result['sources']}")
    typer.echo("  |  ".join(f"{scope.title()} {count}" for scope, count in result["records"].items()))
    if "integrity" in result:
        typer.echo("SQLite and source checks passed.")


def setup(as_json: bool = typer.Option(False, "--json")):
    _run("setup", as_json)


def doctor(as_json: bool = typer.Option(False, "--json")):
    _run("doctor", as_json)


def demo(as_json: bool = typer.Option(False, "--json")):
    _run("demo", as_json)


def knowledge(action: str, as_json: bool = typer.Option(False, "--json")):
    if action != "status":
        raise typer.BadParameter("Expected 'status'.")
    _run("status", as_json)


def register(app):
    for command in (setup, doctor, demo, knowledge, providers, profiles, credentials):
        app.command(help=OFFLINE_COMMANDS[command.__name__])(command)


offline_app = typer.Typer(name="wraith", add_completion=False)
register(offline_app)
