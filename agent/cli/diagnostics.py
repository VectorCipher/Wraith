"""Read-only profile diagnostics, independent of provider clients."""
import json
import sqlite3

import typer

from cli.credentials import credential_status
from privacy import policy
from provider_profiles import ProfileError, profiles


def _inspect(profile, check_vault, locked):
    provider = profile["provider"]
    credential = credential_status(profile, check_vault=check_vault)
    issues = []
    if provider["adapter"] == "planned":
        issues.append("Provider adapter is planned.")
    if profile["destination"] == "remote":
        issues.append("Remote destination declared. Review data-sharing permissions.")
        if locked:
            issues.append("Local Lock blocks remote access.")
    elif provider["default_destination"] == "custom":
        issues.append("Custom endpoint locality has not been verified.")
    if credential == "unlinked" and provider["default_destination"] == "remote":
        issues.append("Hosted profile has no linked desktop credential.")
    if credential == "missing":
        issues.append("The linked credential is missing from this OS account.")
    if credential == "unavailable":
        issues.append("Vault check failed. Check desktop vault access and dependencies.")
    return {
        "profile": profile["name"],
        "selected": profile["selected"],
        "provider": provider["id"],
        "model": profile["model"],
        "declared_destination": profile["destination"],
        "adapter": provider["adapter"],
        "client_capabilities": provider["capabilities"],
        "model_compatibility": "unchecked",
        "destination_verified": False,
        "credential": credential,
        "connectivity": "unchecked",
        "issues": issues,
    }


def diagnose(name, selected, all_profiles, check_vault, as_json):
    try:
        if sum((name is not None, selected, all_profiles)) != 1:
            raise ProfileError("Choose one of --profile NAME, --selected or --all-profiles.")
        if name is not None:
            entries = [profiles("show", name)]
        else:
            entries = profiles("list")
            if selected:
                entries = [item for item in entries if item["selected"]]
                if len(entries) != 1:
                    raise ProfileError("Expected one preferred profile. Check profiles list.")
            if not entries:
                raise ProfileError("No saved profiles.")
        try:
            locked = policy()["local_lock"]
        except (OSError, RuntimeError, ValueError):
            raise ProfileError("Cannot verify Local Lock. Check privacy status.") from None
        results = [_inspect(entry, check_vault, locked) for entry in entries]
    except (ProfileError, sqlite3.Error, OSError, TypeError) as error:
        message = str(error) if isinstance(error, ProfileError) else "Cannot read profile data."
        typer.echo(json.dumps({"error": message}) if as_json else message, err=True)
        raise typer.Exit(1) from None

    failed = any(item["credential"] in ("missing", "unavailable") for item in results)
    if as_json:
        typer.echo(json.dumps({"offline": True, "local_lock": locked, "profiles": results}))
    else:
        typer.echo("Offline profile review  |  Connectivity and API key validity unchecked")
        typer.echo("Local Lock ON (live commands blocked)" if locked else "Local Lock OFF")
        typer.echo("Model compatibility and destination unverified.")
        for item in results:
            label = " (preferred)" if item["selected"] else ""
            typer.echo(f"{item['profile']}{label}  |  {item['provider']}  |  {item['model']}")
            typer.echo(f"  Declared destination: {item['declared_destination']}  |  "
                       f"Adapter: {item['adapter']}  |  Credential: {item['credential']}")
            typer.echo("  Client capabilities: " + ", ".join(
                f"{key}={value}" for key, value in item["client_capabilities"].items()))
            for issue in item["issues"]:
                typer.echo(f"  - {issue}")
    if failed:
        raise typer.Exit(1)
