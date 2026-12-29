"""
WRAITH Persistence Database.

Handles saving and loading scan state to a local SQLite database.
This ensures findings survive terminal restarts and can be used for reporting.
"""

import sqlite3
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
from typing import Any, List, Optional
from datetime import datetime
from urllib.parse import urlsplit

from utils.logger import get_logger
from utils.redaction import redact
from models.vulnerability import Vulnerability
from models.target import Endpoint

logger = get_logger("databases.db")


def _public_target(url):
    if url is None:
        return None  # Preserve the database NOT NULL constraint.
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        if parsed.scheme in ("http", "https") and host and redact(host) == host:
            return f"{parsed.scheme}://{host if ':' not in host else '[' + host + ']'}"
    except ValueError:
        pass
    return ""


def _protected_record(value):
    """Mask before serializing so escaping cannot conceal credential fields."""
    if isinstance(value, list):
        return [_protected_record(item) for item in value]
    if isinstance(value, dict):
        return {key: None if key == "example_value" else _protected_record(item)
                for key, item in value.items()}
    return redact(value) if isinstance(value, str) else value


class DatabaseManager:
    """Manages SQLite database connections and operations."""

    def __init__(self, db_path: Optional[str] = None):
        # Default to ~/.wraith/wraith.db if not provided
        if not db_path:
            path = Path.home() / ".wraith" / "wraith.db"
        else:
            path = Path(db_path)
            if path.parts and path.parts[0] == "~":
                path = Path.home().joinpath(*path.parts[1:])
            else:
                path = path.expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db_path = str(path)

        self._init_db()

    def _get_conn(self) -> sqlite3.Connection:
        """Get a configured database connection."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    @contextmanager
    def _transaction(self):
        # SQLite's context manager commits or rolls back but leaves the file open.
        with closing(self._get_conn()) as conn, conn:
            yield conn

    def _init_db(self):
        """Initialize database schema if it doesn't exist."""
        try:
            with self._transaction() as conn:
                conn.executescript('''
                    CREATE TABLE IF NOT EXISTS scans (
                        scan_id TEXT PRIMARY KEY,
                        target_url TEXT NOT NULL,
                        start_time TIMESTAMP,
                        end_time TIMESTAMP,
                        status TEXT,
                        config_json TEXT
                    );

                    CREATE TABLE IF NOT EXISTS endpoints (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        scan_id TEXT,
                        method TEXT,
                        path TEXT,
                        data_json TEXT,
                        FOREIGN KEY (scan_id) REFERENCES scans (scan_id)
                    );

                    CREATE TABLE IF NOT EXISTS vulnerabilities (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        scan_id TEXT,
                        severity TEXT,
                        vuln_type TEXT,
                        title TEXT,
                        endpoint TEXT,
                        data_json TEXT,
                        FOREIGN KEY (scan_id) REFERENCES scans (scan_id)
                    );

                    -- v2: Episodic memory — per-target scan history
                    CREATE TABLE IF NOT EXISTS episodes (
                        id          INTEGER PRIMARY KEY AUTOINCREMENT,
                        target_host TEXT NOT NULL,
                        scan_id     TEXT NOT NULL,
                        tech_stack  TEXT,
                        endpoints   TEXT,
                        summary     TEXT,
                        created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
                    );

                    -- v2: Payload mutation results
                    CREATE TABLE IF NOT EXISTS payload_results (
                        id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                        scan_id             TEXT NOT NULL,
                        target_url          TEXT NOT NULL,
                        payload_raw         TEXT NOT NULL,
                        attack_class        TEXT,
                        response_code       INTEGER,
                        response_body_hash  TEXT,
                        waf_detected        BOOLEAN DEFAULT 0,
                        waf_signature       TEXT,
                        failure_reason      TEXT,
                        mutation_applied    TEXT,
                        mutation_succeeded  BOOLEAN,
                        created_at          DATETIME DEFAULT CURRENT_TIMESTAMP
                    );

                    -- v2: Skill document index
                    CREATE TABLE IF NOT EXISTS skills (
                        skill_id        TEXT PRIMARY KEY,
                        scan_id         TEXT,
                        attack_class    TEXT,
                        target_profile  TEXT,
                        confidence      TEXT,
                        reuse_score     REAL,
                        tags            TEXT,
                        file_path       TEXT NOT NULL,
                        created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
                    );
                ''')
            logger.debug(f"Database initialized at {self.db_path}")
        except Exception as e:
            logger.error(f"Failed to initialize database: {e}")

    # ===================================================================
    # Scan Management
    # ===================================================================
    def save_scan(self, scan_id: str, target_url: str, status: str, config: dict = None):
        """Save or update a scan record."""
        # Persist only public summary fields. Nested settings may include credentials.
        summary = {}
        if config:
            if config.get("mode") in ("full", "blackbox", "whitebox"):
                summary["mode"] = config["mode"]
            if type(config.get("max_duration_minutes")) is int:
                summary["max_duration_minutes"] = config["max_duration_minutes"]
        config_str = json.dumps(summary)
        target_url = _public_target(target_url)
        
        with self._transaction() as conn:
            # Upsert
            conn.execute('''
                INSERT INTO scans (scan_id, target_url, start_time, status, config_json)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    target_url = excluded.target_url,
                    status = excluded.status,
                    config_json = excluded.config_json
            ''', (scan_id, target_url, datetime.now().isoformat(), status, config_str))
            
    def update_scan_status(self, scan_id: str, status: str, complete: bool = False):
        """Update scan status and optionally set end_time."""
        with self._transaction() as conn:
            if complete:
                conn.execute('''
                    UPDATE scans SET status = ?, end_time = ? WHERE scan_id = ?
                ''', (status, datetime.now().isoformat(), scan_id))
            else:
                conn.execute('''
                    UPDATE scans SET status = ? WHERE scan_id = ?
                ''', (status, scan_id))

    def get_scan(self, scan_id: str) -> Optional[dict]:
        """Retrieve a scan record."""
        with self._transaction() as conn:
            row = conn.execute('SELECT * FROM scans WHERE scan_id = ?', (scan_id,)).fetchone()
            return dict(row) if row else None

    # ===================================================================
    # Data Persistence (Endpoints & Vulnerabilities)
    # ===================================================================
    def save_endpoint(self, scan_id: str, endpoint: Endpoint):
        """Save a discovered endpoint."""
        data = _protected_record(endpoint.model_dump(mode="json"))
        data["path"] = data["path"].split("?", 1)[0].split("#", 1)[0]
        with self._transaction() as conn:
            conn.execute('''
                INSERT INTO endpoints (scan_id, method, path, data_json)
                VALUES (?, ?, ?, ?)
            ''', (scan_id, data["method"], data["path"], json.dumps(data)))

    def get_endpoints(self, scan_id: str) -> List[Endpoint]:
        """Retrieve all endpoints for a scan."""
        with self._transaction() as conn:
            rows = conn.execute('SELECT data_json FROM endpoints WHERE scan_id = ?', (scan_id,)).fetchall()
            return [Endpoint.model_validate_json(row['data_json']) for row in rows]

    def save_vulnerability(self, scan_id: str, vuln: Vulnerability):
        """Save a confirmed vulnerability."""
        data = _protected_record(vuln.model_dump(mode="json"))
        data["endpoint"] = data["endpoint"].split("?", 1)[0].split("#", 1)[0]
        with self._transaction() as conn:
            conn.execute('''
                INSERT INTO vulnerabilities (scan_id, severity, vuln_type, title, endpoint, data_json)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (scan_id, vuln.severity.value, vuln.vuln_type.value, data["title"],
                  data["endpoint"], json.dumps(data)))

    def get_vulnerabilities(self, scan_id: str) -> List[Vulnerability]:
        """Retrieve all vulnerabilities for a scan."""
        with self._transaction() as conn:
            rows = conn.execute('SELECT data_json FROM vulnerabilities WHERE scan_id = ? ORDER BY severity', (scan_id,)).fetchall()
            return [Vulnerability.model_validate_json(row['data_json']) for row in rows]
