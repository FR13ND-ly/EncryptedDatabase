"""Command-line interface for EncryptedDatabase.

Provides subcommands to initialize a vault, generate ML-KEM-768 key
pairs, encrypt and add files, decrypt and export files, and delete
stored entries with structured error reporting and logging.
"""

import argparse
import logging
import sqlite3
import warnings
from getpass import GetPassWarning, getpass
from pathlib import Path

from .storage import initialize_vault

logger = logging.getLogger(__name__)


def init_vault(args: argparse.Namespace) -> None:
    """Initialize a vault directory from parsed CLI arguments.

    Args:
        args: Parsed command-line arguments containing ``vault``.
    """
    initialize_vault(args.vault)
    print(f"Vault ready: {args.vault}")


def keygen(args: argparse.Namespace) -> None:
    """Prompt for a password and generate a new ML-KEM-768 key pair.

    Args:
        args: Parsed command-line arguments containing ``vault``.

    Raises:
        FileNotFoundError: If the vault has not been initialized yet.
    """
    vault = args.vault
    has_db = (vault / "vault.sqlite3").is_file()
    has_keys = (vault / "keys").is_dir()
    if not has_db or not has_keys:
        raise FileNotFoundError("Run init first to create the vault.")

    from .keys import generate_key_pair

    key_id = generate_key_pair(vault, ask_key_password(confirm=True))
    print(f"Key pair created: {key_id}")


def ask_key_password(*, confirm: bool = False) -> bytes:
    """Read a non-empty private key password from the terminal.

    Args:
        confirm: Whether to prompt a second time and verify that both
            entered passwords match.

    Returns:
        UTF-8 encoded password bytes.

    Raises:
        ValueError: If the password is empty or confirmation does not
            match.
        GetPassWarning: If the terminal cannot disable echo safely.
    """
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        password = getpass("Private key password: ")
        if not password:
            raise ValueError("The password cannot be empty.")
        if confirm and password != getpass("Confirm password: "):
            raise ValueError("The passwords do not match.")

    return password.encode("utf-8")


def upload_file(args: argparse.Namespace) -> None:
    """Encrypt and register a file from parsed CLI arguments.

    Args:
        args: Parsed command-line arguments containing ``vault``,
            ``source``, and ``key_id``.
    """
    from .files import add_file

    file_id = add_file(args.vault, args.source.expanduser(), args.key_id)
    print(f"File added: {file_id}")


def restore_file(args: argparse.Namespace) -> None:
    """Decrypt and export a vault file to the requested output path.

    Args:
        args: Parsed command-line arguments containing ``vault``,
            ``file_id``, and ``output``.
    """
    from .files import read_file

    destination = args.output.expanduser()
    read_file(args.vault, args.file_id, destination, ask_key_password())
    print(f"File saved: {destination}")


def remove_file(args: argparse.Namespace) -> None:
    """Delete an encrypted file and its metadata from the vault.

    Args:
        args: Parsed command-line arguments containing ``vault`` and
            ``file_id``.
    """
    from .files import delete_file

    delete_file(args.vault, args.file_id)
    print(f"File deleted: {args.file_id}")


def show_keys(args: argparse.Namespace) -> None:
    """Print all key pairs registered in the vault.

    Args:
        args: Parsed command-line arguments containing ``vault``.
    """
    from .keys import list_keys

    keys = list_keys(args.vault)
    if not keys:
        print("No keys found.")
        return
    for key in keys:
        print(f"{key['id']}  {key['algorithm']}")


def show_files(args: argparse.Namespace) -> None:
    """Print all encrypted file records stored in the vault.

    Args:
        args: Parsed command-line arguments containing ``vault``.
    """
    from .files import list_files

    files = list_files(args.vault)
    if not files:
        print("No files found.")
        return
    for item in files:
        print(
            f"{item['id']}  {item['original_name']}  "
            f"{item['algorithm']}  {item['key_id']}"
        )


def main() -> None:
    """Parse CLI arguments, configure logging, and run the command.

    Exits with status code ``1`` on operational, database, or
    cryptographic errors, and ``130`` if interrupted by the user.
    """
    parser = argparse.ArgumentParser(prog="python -m encrypteddb")
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show command logs.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    init = commands.add_parser("init", help="Create or open a vault.")
    init.add_argument(
        "--vault", required=True, type=Path, help="Vault directory."
    )
    init.set_defaults(run=init_vault, action="initialize vault")

    keys = commands.add_parser(
        "keygen", help="Generate an ML-KEM-768 key pair."
    )
    keys.add_argument(
        "--vault", required=True, type=Path, help="Vault directory."
    )
    keys.set_defaults(run=keygen, action="generate key pair")

    add = commands.add_parser(
        "add", help="Encrypt a file and add it to the vault."
    )
    add.add_argument(
        "--vault", required=True, type=Path, help="Vault directory."
    )
    add.add_argument(
        "--key-id", required=True, help="ID of the vault's public key."
    )
    add.add_argument("source", type=Path, help="File to encrypt.")
    add.set_defaults(run=upload_file, action="add file")

    read = commands.add_parser(
        "read", help="Decrypt a file and export it."
    )
    read.add_argument(
        "--vault", required=True, type=Path, help="Vault directory."
    )
    read.add_argument("file_id", help="ID of the encrypted file.")
    read.add_argument(
        "--output", required=True, type=Path, help="Output file path."
    )
    read.set_defaults(run=restore_file, action="read file")

    delete = commands.add_parser(
        "delete", help="Delete an encrypted file from the vault."
    )
    delete.add_argument(
        "--vault", required=True, type=Path, help="Vault directory."
    )
    delete.add_argument("file_id", help="ID of the encrypted file.")
    delete.set_defaults(run=remove_file, action="delete file")

    keys_list = commands.add_parser(
        "list-keys", help="List key pairs in the vault."
    )
    keys_list.add_argument(
        "--vault", required=True, type=Path, help="Vault directory."
    )
    keys_list.set_defaults(run=show_keys, action="list keys")

    files_list = commands.add_parser(
        "list-files", help="List encrypted files in the vault."
    )
    files_list.add_argument(
        "--vault", required=True, type=Path, help="Vault directory."
    )
    files_list.set_defaults(run=show_files, action="list files")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(message)s",
    )
    if args.verbose:
        logger.info("Running %s.", args.command)
    try:
        args.vault = args.vault.expanduser().absolute()
        args.run(args)
    except (EOFError, GetPassWarning):
        logger.error("A terminal is required to enter the key password.")
        parser.exit(1)
    except ImportError:
        logger.error(
            "Install the dependencies with "
            "python -m pip install -r requirements.txt."
        )
        parser.exit(1)
    except (OSError, sqlite3.Error, RuntimeError, ValueError) as error:
        logger.error("Could not %s: %s", args.action, error)
        parser.exit(1)
    except KeyboardInterrupt:
        logger.error("Command cancelled.")
        parser.exit(130)


if __name__ == "__main__":
    main()
