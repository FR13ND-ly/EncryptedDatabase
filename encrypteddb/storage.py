"""Create the vault layout and open its SQLite database.

This module defines the SQLite schema for storing cryptographic key
metadata and encrypted file entries, along with helpers for vault
initialization and database connections.
"""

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
    """Open the vault SQLite database with foreign keys enabled.

    Args:
        vault: Path to the vault directory containing ``vault.sqlite3``.
        create: Whether to create the database file if it does not
            exist yet.

    Yields:
        An open ``sqlite3.Connection`` with ``PRAGMA foreign_keys = ON``
        applied.

    Raises:
        sqlite3.OperationalError: If the database cannot be opened.
    """
    database = (vault / "vault.sqlite3").absolute().as_uri()
    mode = "rwc" if create else "rw"
    uri = f"{database}?mode={mode}"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        connection.execute("PRAGMA foreign_keys = ON")
        yield connection


def initialize_vault(vault: Path) -> None:
    """Create the vault layout without overwriting existing data.

    Creates the ``files`` and ``keys`` directories together with the
    SQLite database schema if they do not already exist.

    Args:
        vault: Path to the target vault directory.

    Raises:
        OSError: If the vault directories cannot be created.
        sqlite3.Error: If the schema cannot be initialized.
    """
    (vault / "files").mkdir(parents=True, exist_ok=True)
    (vault / "keys").mkdir(exist_ok=True)

    with open_database(vault, create=True) as connection:
        connection.executescript(SCHEMA)
