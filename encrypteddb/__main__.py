"""Command-line interface for EncryptedDatabase."""

import argparse
import sqlite3
import warnings
from getpass import GetPassWarning, getpass
from pathlib import Path

from .storage import initialize_vault


def init_vault(vault: Path) -> None:
    """Initialize a vault from the command line."""
    initialize_vault(vault)
    print(f"Vault ready: {vault}")


def keygen(vault: Path) -> None:
    """Prompt for a password and generate a key pair."""
    if not (vault / "vault.sqlite3").is_file() or not (vault / "keys").is_dir():
        raise FileNotFoundError("Run init first to create the vault.")

    try:
        from .keys import generate_key_pair
    except ImportError as error:
        raise RuntimeError(
            "Install the dependencies with python -m pip install -r requirements.txt."
        ) from error

    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        password = getpass("Private key password: ")
        if not password:
            raise ValueError("The password cannot be empty.")
        if password != getpass("Confirm password: "):
            raise ValueError("The passwords do not match.")

    key_id = generate_key_pair(vault, password.encode("utf-8"))
    print(f"Key pair created: {key_id}")


def main() -> None:
    """Run the selected command."""
    parser = argparse.ArgumentParser(prog="python -m encrypteddb")
    commands = parser.add_subparsers(required=True)
    init = commands.add_parser("init", help="Create or open a vault.")
    init.add_argument("--vault", required=True, type=Path, help="Vault directory.")
    init.set_defaults(run=init_vault, action="initialize vault")

    keys = commands.add_parser("keygen", help="Generate an ML-KEM-768 key pair.")
    keys.add_argument("--vault", required=True, type=Path, help="Vault directory.")
    keys.set_defaults(run=keygen, action="generate key pair")
    args = parser.parse_args()

    try:
        vault = args.vault.expanduser().absolute()
        args.run(vault)
    except (EOFError, GetPassWarning):
        parser.exit(1, "A terminal is required to enter the key password.\n")
    except (OSError, sqlite3.Error, RuntimeError, ValueError) as error:
        parser.exit(1, f"Could not {args.action}: {error}\n")


if __name__ == "__main__":
    main()
