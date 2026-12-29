import json

import typer

from privacy import marker, policy


def privacy(action: str = typer.Argument("status"), confirm: bool = typer.Option(False, "--confirm"),
            as_json: bool = typer.Option(False, "--json")):
    try:
        state = policy()
        if action == "lock":
            path = marker()
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                path.touch(mode=0o600, exist_ok=False)
            except FileExistsError:
                pass
        elif action == "unlock":
            if not confirm or state["environment_lock"] or state["headless"]:
                raise ValueError("Unlock requires --confirm and no environment lock or headless mode.")
            marker().unlink(missing_ok=True)
        elif action != "status":
            raise ValueError("Choose status, lock or unlock.")
        state = policy()
    except (ValueError, RuntimeError, OSError) as exc:
        message = str(exc) if type(exc) is ValueError else "Cannot access privacy settings."
        typer.echo(json.dumps({"error": message}) if as_json else message, err=True)
        raise typer.Exit(1) from None
    if as_json:
        typer.echo(json.dumps(state))
    else:
        typer.echo("Local Lock " + ("ON" if state["local_lock"] else "OFF"))
        typer.echo(f"Saved {state['saved_lock']} | Environment {state['environment_lock']} | "
                   f"Headless {state['headless']}")
