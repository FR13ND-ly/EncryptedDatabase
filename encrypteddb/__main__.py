"""Command-line interface for EncryptedDatabase."""

import argparse
import sqlite3
import warnings
from getpass import GetPassWarning, getpass
from pathlib import Path

from .storage import initialize_vault


def init_vault(args: argparse.Namespace) -> None:
    """Initialize a vault from the command line."""
    initialize_vault(args.vault)
    print(f"Vault ready: {args.vault}")


def keygen(args: argparse.Namespace) -> None:
    """Prompt for a password and generate a key pair."""
    vault = args.vault
    if not (vault / "vault.sqlite3").is_file() or not (vault / "keys").is_dir():
        raise FileNotFoundError("Run init first to create the vault.")

    from .keys import generate_key_pair

    key_id = generate_key_pair(vault, ask_key_password(confirm=True))
    print(f"Key pair created: {key_id}")


def ask_key_password(*, confirm: bool = False) -> bytes:
    """Read the private key password from the terminal."""
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        password = getpass("Private key password: ")
        if not password:
            raise ValueError("The password cannot be empty.")
        if confirm and password != getpass("Confirm password: "):
            raise ValueError("The passwords do not match.")

    return password.encode("utf-8")


def upload_file(args: argparse.Namespace) -> None:
    """Encrypt and register a file from the command line."""
    from .files import add_file

    file_id = add_file(args.vault, args.source.expanduser(), args.key_id)
    print(f"File added: {file_id}")


def restore_file(args: argparse.Namespace) -> None:
    """Decrypt a file to the requested output path."""
    from .files import read_file

    destination = args.output.expanduser()
    read_file(args.vault, args.file_id, destination, ask_key_password())
    print(f"File saved: {destination}")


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

    add = commands.add_parser("add", help="Encrypt a file and add it to the vault.")
    add.add_argument("--vault", required=True, type=Path, help="Vault directory.")
    add.add_argument("--key-id", required=True, help="ID of the vault's public key.")
    add.add_argument("source", type=Path, help="File to encrypt.")
    add.set_defaults(run=upload_file, action="add file")

    read = commands.add_parser("read", help="Decrypt a file and export it.")
    read.add_argument("--vault", required=True, type=Path, help="Vault directory.")
    read.add_argument("file_id", help="ID of the encrypted file.")
    read.add_argument("--output", required=True, type=Path, help="Output file path.")
    read.set_defaults(run=restore_file, action="read file")
    args = parser.parse_args()

    try:
        args.vault = args.vault.expanduser().absolute()
        args.run(args)
    except (EOFError, GetPassWarning):
        parser.exit(1, "A terminal is required to enter the key password.\n")
    except ImportError:
        parser.exit(
            1, "Install the dependencies with python -m pip install -r requirements.txt.\n"
        )
    except (OSError, sqlite3.Error, RuntimeError, ValueError) as error:
        parser.exit(1, f"Could not {args.action}: {error}\n")


if __name__ == "__main__":
    main()
