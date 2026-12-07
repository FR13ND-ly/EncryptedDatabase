"""Create the vault layout and open its SQLite database."""

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

SCHEMA = """
BEGIN;

CREATE TABLE IF NOT EXISTS keys (
    id TEXT PRIMARY KEY NOT NULL,
    algorithm TEXT NOT NULL,
    public_key_path TEXT NOT NULL UNIQUE,
    private_key_path TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY NOT NULL,
    original_name TEXT NOT NULL,
    storage_path TEXT NOT NULL UNIQUE,
    algorithm TEXT NOT NULL,
    key_id TEXT NOT NULL REFERENCES keys(id)
);

COMMIT;
"""


@contextmanager
def open_database(
    vault: Path, *, create: bool = False
) -> Iterator[sqlite3.Connection]:
    """Open the vault database with foreign keys enabled."""
    database = (vault / "vault.sqlite3").absolute().as_uri()
    mode = "rwc" if create else "rw"
    with closing(sqlite3.connect(f"{database}?mode={mode}", uri=True)) as connection:
        connection.execute("PRAGMA foreign_keys = ON")
        yield connection


def initialize_vault(vault: Path) -> None:
    """Create the vault without overwriting existing files or metadata."""
    (vault / "files").mkdir(parents=True, exist_ok=True)
    (vault / "keys").mkdir(exist_ok=True)

    with open_database(vault, create=True) as connection:
        connection.executescript(SCHEMA)
