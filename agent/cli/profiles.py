"""Profile management without loading provider SDKs or reading credentials."""
import json
import sqlite3
from typing import Optional

import typer

from provider_profiles import PROVIDERS, ProfileError, profiles as manage_profiles, provider_info


def _display(value, as_json):
    if as_json:
        typer.echo(json.dumps(value))
        return
    if not value:
        typer.echo("No saved profiles.")
        return
    if isinstance(value, dict) and "removed" in value:
        typer.echo(f"Removed {value['removed']}")
        return
    for item in value if isinstance(value, list) else [value]:
        provider = item.get("provider", item)
        if "name" in item:
            marker = "*" if item["selected"] else "-"
            typer.echo(f"{marker} {item['name']}  {item['model']}  {item['destination']} (declared)")
        else:
            typer.echo(f"{provider['id']}  {provider['label']}  {provider['default_destination']} (default)")
        typer.echo(f"  {provider['id']} adapter: {provider['adapter']}  |  Wave {provider['wave']}")
        if isinstance(value, dict):
            for key, state in provider["capabilities"].items():
                typer.echo(f"  {key}: {state}")


def _fail(message, as_json):
    typer.echo(json.dumps({"error": message}) if as_json else message, err=True)
    raise typer.Exit(1)


def providers(provider: Optional[str] = typer.Argument(None),
              as_json: bool = typer.Option(False, "--json")):
    try:
        result = provider_info(provider) if provider else [provider_info(key) for key in PROVIDERS]
    except ProfileError as error:
        _fail(str(error), as_json)
    _display(result, as_json)


def profiles(
    action: str = typer.Argument(..., help="list, add, show, update, use or remove"),
    name: Optional[str] = typer.Argument(None),
    provider: Optional[str] = typer.Option(None, "--provider"),
    model: Optional[str] = typer.Option(None, "--model"),
    destination: Optional[str] = typer.Option(None, "--destination", help="Declared local or remote location"),
    as_json: bool = typer.Option(False, "--json"),
):
    try:
        result = manage_profiles(action, name, provider, model, destination)
    except ProfileError as error:
        _fail(str(error), as_json)
    except (sqlite3.Error, OSError):
        _fail("Cannot access the profile database. Check its format and permissions.", as_json)
    _display(result, as_json)
    if action == "use" and not as_json:
        typer.echo("Saved as the preferred inventory entry. Runtime settings are separate.")
