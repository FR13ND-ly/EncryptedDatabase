"""Generate and store ML-KEM-768 asymmetric key pairs.

Private keys are encrypted at rest in PKCS#8 PEM format using a
user-supplied password, while public keys are stored as SPKI PEM files
and indexed in the vault database.
"""

from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
)

from .storage import open_database

KEY_ALGORITHM = "ML-KEM-768"


def generate_key_pair(vault: Path, password: bytes) -> str:
    """Generate an ML-KEM-768 key pair and register it in the vault.

    Writes the encrypted private key and public key to ``vault/keys``
    and records their relative paths in the ``keys`` table. Any written
    key files are cleaned up if database insertion fails.

    Args:
        vault: Path to the initialized vault directory.
        password: UTF-8 encoded password used to encrypt the private
            key on disk.

    Returns:
        Hexadecimal UUID identifying the newly created key pair.

    Raises:
        RuntimeError: If the cryptography backend does not support
            ML-KEM-768.
        OSError: If writing the key files fails.
        sqlite3.Error: If registering the key pair in SQLite fails.
    """
    try:
        private_key = MLKEM768PrivateKey.generate()
        private_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password),
        )
        public_pem = private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except UnsupportedAlgorithm as error:
        raise RuntimeError(
            "The installed backend does not support ML-KEM-768."
        ) from error

    key_id = uuid4().hex
    public_path = Path("keys") / f"{key_id}.pub.pem"
    private_path = Path("keys") / f"{key_id}.pem"
    key_files = (
        (private_path, private_pem),
        (public_path, public_pem),
    )

    with open_database(vault) as connection, ExitStack() as cleanup:
        with connection:
            for relative_path, data in key_files:
                path = vault / relative_path
                with path.open("xb") as key_file:
                    cleanup.callback(path.unlink, missing_ok=True)
                    key_file.write(data)

            connection.execute(
                "INSERT INTO keys "
                "(id, algorithm, public_key_path, private_key_path) "
                "VALUES (?, ?, ?, ?)",
                (
                    key_id,
                    KEY_ALGORITHM,
                    public_path.as_posix(),
                    private_path.as_posix(),
                ),
            )
        cleanup.pop_all()

    return key_id


def list_keys(vault: Path) -> list[dict[str, str]]:
    """List key pairs registered in the vault.

    Args:
        vault: Path to the initialized vault directory.

    Returns:
        List of dictionaries containing ``id`` and ``algorithm`` for
        each stored key pair.

    Raises:
        FileNotFoundError: If the vault has not been initialized.
        sqlite3.Error: If querying the database fails.
    """
    has_db = (vault / "vault.sqlite3").is_file()
    has_keys = (vault / "keys").is_dir()
    if not has_db or not has_keys:
        raise FileNotFoundError("Run init first to create the vault.")

    with open_database(vault) as connection:
        rows = connection.execute(
            "SELECT id, algorithm FROM keys ORDER BY rowid"
        ).fetchall()

    return [
        {"id": key_id, "algorithm": algorithm}
        for key_id, algorithm in rows
    ]
