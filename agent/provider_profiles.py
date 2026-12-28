"""Offline inventory of provider metadata. No credentials or network clients."""
from contextlib import closing, contextmanager
from uuid import uuid4
import os
from pathlib import Path
import re
import sqlite3

from utils.redaction import redact


# These describe Wraith client code, not the capabilities of every hosted model.
PROVIDERS = {
    "ollama": ("Ollama", "A", "local"),
    "openrouter": ("OpenRouter", "A", "remote"),
    "openai": ("OpenAI", "B", "remote"),
    "anthropic": ("Anthropic", "B", "remote"),
    "gemini": ("Gemini", "B", "remote"),
    "lm-studio": ("LM Studio", "B", "local"),
    "vllm": ("vLLM", "B", "local"),
    "openai-compatible": ("OpenAI-compatible", "B", "custom"),
}


class ProfileError(ValueError):
    pass


def provider_info(provider_id):
    if provider_id not in PROVIDERS:
        raise ProfileError("Unknown provider. Run wraith providers to list IDs.")
    label, wave, destination = PROVIDERS[provider_id]
    existing = wave == "A"
    return {
        "id": provider_id,
        "label": label,
        "wave": wave,
        "default_destination": destination,
        "adapter": "existing" if existing else "planned",
        "capabilities": {
            "chat": "implemented" if existing else "unknown",
            "streaming": "implemented" if existing else "unknown",
            "structured_output": "unknown",
            "context_limit": "unknown",
            "cost": "unknown",
        },
    }


def _validate(name, provider, model, destination):
    info = provider_info(provider)
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", name):
        raise ProfileError("Use a short profile name with letters, digits, dots, underscores or hyphens.")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_./:+-]{0,159}", model) or "://" in model:
        raise ProfileError("Expected a model ID without a URL or credentials.")
    if any(redact(value) != value or re.search(r"(?i)(?:^|/)(?:sk-|AIza|ghp_|github_pat_|Bearer)", value)
           for value in (name, model)):
        raise ProfileError("Credential-like values are prohibited.")
    if destination not in ("local", "remote"):
        raise ProfileError("Declare --destination local or remote for a custom provider.")
    if info["default_destination"] == "remote" and destination != "remote":
        raise ProfileError("Hosted providers require a remote destination.")


def preview_profile(name, provider, model, destination):
    """Resolve a preference without silently replacing existing profile metadata."""
    creating = any(value is not None for value in (provider, model, destination))
    if not name:
        raise ProfileError("Supply --profile NAME.")
    if creating:
        if not provider or not model:
            raise ProfileError("Supply both --provider and --model for a new profile.")
        if destination is None:
            destination = provider_info(provider)["default_destination"]
        _validate(name, provider, model, destination)
    current = next((p for p in profiles("list") if p["name"] == name), None)
    if current is None and not creating:
        raise ProfileError("Profile does not exist.")
    if current is None:
        return {"name": name, "model": model, "destination": destination,
                "provider": provider_info(provider), "selected": False}
    if creating:
        _check_match(current, provider, model, destination)
    return current


def save_preference(item, *, allow_create):
    """Recheck reviewed metadata and select within one write transaction."""
    name, provider = item["name"], item["provider"]["id"]
    model, destination = item["model"], item["destination"]
    _validate(name, provider, model, destination)
    with _database("add" if allow_create else "use") as db:
        row = db.execute("SELECT * FROM profiles WHERE name=?", (name,)).fetchone()
        if row is not None:
            _check_match(_record(row), provider, model, destination)
        elif allow_create:
            _manage(db, "add", name, provider, model, destination)
        return _manage(db, "use", name, None, None, None)


def _check_match(current, provider, model, destination):
    if (current["provider"]["id"], current["model"], current["destination"]) != (
            provider, model, destination):
        raise ProfileError("Profile differs. Use profiles update or choose another name.")


def profiles(action, name=None, provider=None, model=None, destination=None):
    if action not in ("list", "show", "add", "update", "use", "remove"):
        raise ProfileError("Choose list, show, add, update, use or remove.")
    if action == "list" and name is not None:
        raise ProfileError("List takes no profile name.")
    if action != "list" and not name:
        raise ProfileError("A profile name is required.")
    if action in ("add", "update"):
        if not provider or not model:
            raise ProfileError("Supply both --provider and --model.")
        destination = destination or provider_info(provider)["default_destination"]
        _validate(name, provider, model, destination)
    elif any(value is not None for value in (provider, model, destination)):
        raise ProfileError("Profile options apply only to add and update.")

    if action == "list" and not _path().exists():
        return []
    with _database(action) as db:
        return _manage(db, action, name, provider, model, destination)


def _path():
    return Path(os.getenv("WRAITH_PROFILES_PATH") or Path.home() / ".wraith" / "profiles.db")


@contextmanager
def _database(action):
    path = _path()
    if action == "add":
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    elif not path.exists():
        raise ProfileError("Profile does not exist.")

    mode = "ro" if action in ("show", "list") else ("rwc" if action == "add" else "rw")
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=" + mode, uri=True)) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema = OFF")
        db.execute("BEGIN" if mode == "ro" else "BEGIN IMMEDIATE")
        app_id = db.execute("PRAGMA application_id").fetchone()[0]
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if (action == "add" and app_id == version == 0
                and not db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()):
            db.execute("""CREATE TABLE profiles (
                name TEXT PRIMARY KEY, provider TEXT NOT NULL, model TEXT NOT NULL,
                destination TEXT NOT NULL, selected INTEGER NOT NULL DEFAULT 0
            )""")
            db.execute("CREATE UNIQUE INDEX one_selected ON profiles(selected) WHERE selected=1")
            db.execute("PRAGMA application_id = 0x57525046")
            db.execute("PRAGMA user_version = 1")
        elif app_id != 0x57525046 or version != 1:
            raise ProfileError("Unrecognized profile database or unsupported schema.")
        if mode != "ro":
            db.execute("""CREATE TABLE IF NOT EXISTS credential_refs (
                name TEXT PRIMARY KEY, ref TEXT UNIQUE NOT NULL
            )""")
        yield db


@contextmanager
def credential_ref(profile, action):
    name = profile["name"]
    # Reserve a durable identifier before modifying the external vault so a
    # failed write can be retried or cleared using the same identifier.
    if action == "set":
        with _database("credential") as db:
            row = db.execute("SELECT * FROM profiles WHERE name=?", (name,)).fetchone()
            if not row or _record(row) != profile:
                raise ProfileError("Profile changed. Try again.")
            db.execute("INSERT OR IGNORE INTO credential_refs VALUES (?,?)", (name, uuid4().hex))
            reserved = db.execute("SELECT ref FROM credential_refs WHERE name=?", (name,)).fetchone()[0]
    with _database("show" if action == "status" else "credential") as db:
        if action == "status" and not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='credential_refs'"
        ).fetchone():
            yield None
            return
        row = db.execute("""SELECT ref FROM profiles LEFT JOIN credential_refs USING(name)
                            WHERE name=?""", (name,)).fetchone()
        if not row or (action == "set" and row["ref"] != reserved):
            raise ProfileError("Profile missing or changed. Try again.")
        yield row["ref"]
        if action == "remove":
            db.execute("DELETE FROM credential_refs WHERE name=?", (name,))


def _manage(db, action, name, provider, model, destination):
    if action == "list":
        return [_record(row) for row in db.execute("SELECT * FROM profiles ORDER BY name")]
    row = db.execute("SELECT * FROM profiles WHERE name=?", (name,)).fetchone()
    if action == "add":
        if row:
            raise ProfileError("Profile exists. Use update to replace its metadata.")
        db.execute("INSERT INTO profiles(name,provider,model,destination) VALUES (?,?,?,?)",
                   (name, provider, model, destination))
    elif not row:
        raise ProfileError("Profile does not exist.")
    changes_destination = action == "update" and (
        provider != row["provider"] or destination != row["destination"]
    )
    if action == "remove" or changes_destination:
        if db.execute("SELECT 1 FROM credential_refs WHERE name=?", (name,)).fetchone():
            raise ProfileError("Remove the profile credential first with credentials remove.")
    if action == "remove":
        db.execute("DELETE FROM profiles WHERE name=?", (name,))
        return {"removed": name}
    elif action == "update":
        db.execute("UPDATE profiles SET provider=?,model=?,destination=? WHERE name=?",
                   (provider, model, destination, name))
    elif action == "use":
        db.execute("UPDATE profiles SET selected=0 WHERE selected=1")
        db.execute("UPDATE profiles SET selected=1 WHERE name=?", (name,))
    return _record(db.execute("SELECT * FROM profiles WHERE name=?", (name,)).fetchone())


def _record(row):
    _validate(row["name"], row["provider"], row["model"], row["destination"])
    return {"name": row["name"], "model": row["model"], "destination": row["destination"],
            "selected": bool(row["selected"]), "provider": provider_info(row["provider"])}
