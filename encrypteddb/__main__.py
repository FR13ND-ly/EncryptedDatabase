"""Command-line interface for EncryptedDatabase."""

import argparse
import sqlite3
from pathlib import Path

from .storage import initialize_vault


def main() -> None:
    """Run the selected command."""
    parser = argparse.ArgumentParser(prog="python -m encrypteddb")
    commands = parser.add_subparsers(required=True)
    init = commands.add_parser("init", help="Create or open a vault.")
    init.add_argument("--vault", required=True, type=Path, help="Vault directory.")
    args = parser.parse_args()

    try:
        vault = args.vault.expanduser().absolute()
        initialize_vault(vault)
    except (OSError, sqlite3.Error) as error:
        parser.exit(1, f"Could not initialize vault: {error}\n")

    print(f"Vault ready: {vault}")


if __name__ == "__main__":
    main()
