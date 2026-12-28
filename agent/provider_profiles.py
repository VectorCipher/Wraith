"""Offline inventory of provider metadata. No credentials or network clients."""
from contextlib import closing
import os
from pathlib import Path
import re
import sqlite3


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
    if any(re.search(r"(?i)(?:^|/)(?:sk-|AIza|ghp_|github_pat_|Bearer)", value)
           for value in (name, model)):
        raise ProfileError("Credential-like values are prohibited.")
    if destination not in ("local", "remote"):
        raise ProfileError("Declare --destination local or remote for a custom provider.")
    if info["default_destination"] == "remote" and destination != "remote":
        raise ProfileError("Hosted providers require a remote destination.")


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

    path = Path(os.getenv("WRAITH_PROFILES_PATH") or Path.home() / ".wraith" / "profiles.db")
    if action == "add":
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    elif not path.exists():
        if action == "list":
            return []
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
        elif action == "remove":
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
