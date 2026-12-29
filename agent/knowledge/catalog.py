"""Versioned SQLite storage for cited reference material."""
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path


SCHEMA_VERSION = 1
APPLICATION_ID = 0x57524B43  # WRKC
SCOPES = ("reference", "advisory", "lesson")


class CatalogError(Exception):
    """An actionable catalog error safe to show to the operator."""


def _initialize(db):
    db.execute("""CREATE TABLE sources (
        source_id TEXT PRIMARY KEY NOT NULL CHECK(length(trim(source_id)) > 0),
        origin TEXT NOT NULL CHECK(length(trim(origin)) > 0),
        license TEXT NOT NULL CHECK(length(trim(license)) > 0)
    )""")
    db.execute("""CREATE TABLE records (
        record_id TEXT NOT NULL CHECK(length(trim(record_id)) > 0),
        revision TEXT NOT NULL CHECK(length(trim(revision)) > 0),
        scope TEXT NOT NULL CHECK(scope IN ('reference','advisory','lesson')),
        project_id TEXT NOT NULL DEFAULT '',
        source_id TEXT NOT NULL REFERENCES sources(source_id),
        summary TEXT NOT NULL CHECK(length(trim(summary)) > 0),
        review_state TEXT NOT NULL DEFAULT 'pending'
            CHECK(review_state IN ('pending','approved','rejected','revoked')),
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        expires_at TEXT,
        CHECK((scope = 'lesson' AND length(trim(project_id)) > 0)
            OR (scope <> 'lesson' AND project_id = '')),
        PRIMARY KEY(scope, project_id, record_id, revision)
    )""")
    db.execute(f"PRAGMA application_id = {APPLICATION_ID}")
    db.execute("PRAGMA user_version = 1")


@contextmanager
def open_catalog(path: Path, *, setup=False):
    if setup:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    elif not path.is_file():
        raise CatalogError("Catalog missing. Run wraith setup first.")
    mode = "rwc" if setup else "ro"
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=" + mode, uri=True)) as db:
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA trusted_schema = OFF")
        with db:
            db.execute("BEGIN IMMEDIATE" if setup else "BEGIN")
            app_id = db.execute("PRAGMA application_id").fetchone()[0]
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if setup and app_id == version == 0 and not db.execute(
                "SELECT 1 FROM sqlite_master LIMIT 1"
            ).fetchone():
                _initialize(db)
            elif app_id != APPLICATION_ID:
                raise CatalogError("Unrecognized database. Choose a separate catalog file.")
            elif version != SCHEMA_VERSION:
                raise CatalogError(f"Unsupported catalog schema {version}. Expected {SCHEMA_VERSION}.")
            yield db


def status(db, *, check=False):
    if check:
        if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise CatalogError("SQLite integrity check failed.")
        if db.execute("PRAGMA foreign_key_check").fetchone():
            raise CatalogError("Catalog contains a broken source reference.")
    counts = dict.fromkeys(SCOPES, 0)
    counts.update(db.execute("SELECT scope, count(*) FROM records GROUP BY scope"))
    return {
        "schema": SCHEMA_VERSION,
        "sources": db.execute("SELECT count(*) FROM sources").fetchone()[0],
        "records": counts,
    }
