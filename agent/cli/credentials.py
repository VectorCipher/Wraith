"""Desktop credential management for the offline profile inventory."""
import getpass
import json
import os
import sys
import warnings

import typer

from provider_profiles import ProfileError, credential_ref, profiles


def _vault():
    # Explicit native backends only. Never select a plaintext fallback.
    if sys.platform == "win32":
        from keyring.backends.Windows import WinVaultKeyring
        return WinVaultKeyring()
    if sys.platform == "darwin":
        from keyring.backends.macOS import Keyring
        return Keyring()
    if sys.platform.startswith("linux"):
        from keyring.backends.SecretService import Keyring
        return Keyring()
    raise ProfileError("No supported desktop vault on this platform.")


def _prompt():
    if not sys.stdin.isatty():
        raise ProfileError("Setting a credential requires an interactive terminal.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        value = getpass.getpass("API key (hidden, replaces existing value): ")
    if not value.strip() or any(char in value for char in "\r\n\0"):
        raise ProfileError("Enter a nonempty single-line credential.")
    return value


def credential_status(profile, *, check_vault):
    """Only open the desktop vault when explicitly requested and a link exists."""
    with credential_ref(profile, "status") as ref:
        if not ref:
            return "unlinked"
        if not check_vault:
            return "linked_unchecked"
        try:
            return "present" if _vault().get_password(f"Wraith.profile.{ref}", "api-key") else "missing"
        except Exception:
            # Keyring errors can contain private backend details.
            return "unavailable"


def _change(action, name):
    if action not in ("set", "status", "remove"):
        raise ProfileError("Choose set, status or remove.")
    profile = profiles("show", name)
    vault = _vault()
    value = _prompt() if action == "set" else None
    with credential_ref(profile, action) as ref:
        if not ref:
            return "absent"
        service = f"Wraith.profile.{ref}"
        if action == "set":
            vault.set_password(service, "api-key", value)
            return "stored"
        if vault.get_password(service, "api-key") is None:
            return "absent"
        if action == "remove":
            vault.delete_password(service, "api-key")
            return "removed"
        return "present"


def credentials(action: str, name: str, as_json: bool = typer.Option(False, "--json")):
    if action == "set" and os.getenv("WRAITH_HEADLESS", "0") != "0":
        message = "Credential entry requires an interactive session."
        typer.echo(json.dumps({"error": message}) if as_json else message, err=True)
        raise typer.Exit(1)
    try:
        state = _change(action, name)
    except ProfileError as error:
        message = str(error)
    except ImportError:
        message = "Desktop vault unavailable. Check agent/requirements-credentials.txt."
    except (getpass.GetPassWarning, EOFError):
        message = "Hidden input unavailable. Use an interactive terminal."
    except Exception:
        # Backend exception messages may contain the supplied credential.
        message = "Credential operation failed. Check the profile database and OS vault."
    else:
        typer.echo(json.dumps({"credential": state}) if as_json else f"Credential {state}")
        return
    typer.echo(json.dumps({"error": message}) if as_json else message, err=True)
    raise typer.Exit(1)
