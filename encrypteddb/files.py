"""Encrypt files for storage in a vault."""

from contextlib import ExitStack
from os import urandom
from pathlib import Path
from uuid import UUID, uuid4

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .keys import KEY_ALGORITHM
from .storage import open_database

FILE_ALGORITHM = f"{KEY_ALGORITHM}+AES-256-GCM"
FILE_MAGIC = b"EDB\x01"
CHUNK_SIZE = 1024 * 1024


def add_file(vault: Path, source: Path, key_id: str) -> str:
    """Encrypt a local file with a vault public key and return its database ID."""
    if not (vault / "vault.sqlite3").is_file() or not (vault / "files").is_dir():
        raise FileNotFoundError("Run init first to create the vault.")
    if not source.is_file():
        raise ValueError(f"Source is not a regular file: {source}")

    file_id = uuid4()
    relative_path = Path("files") / f"{file_id.hex}.enc"
    destination = vault / relative_path

    with open_database(vault) as connection, ExitStack() as cleanup:
        key = connection.execute(
            "SELECT algorithm, public_key_path FROM keys WHERE id = ?", (key_id,)
        ).fetchone()
        if key is None:
            raise ValueError(f"No key with ID {key_id} exists in this vault.")
        algorithm, public_path = key
        if algorithm != KEY_ALGORITHM:
            raise ValueError(f"Unsupported key algorithm: {algorithm}")

        try:
            public_key = serialization.load_pem_public_key((vault / public_path).read_bytes())
            if not isinstance(public_key, MLKEM768PublicKey):
                raise ValueError("The selected public key is not an ML-KEM-768 key.")
            shared_secret, encapsulated_key = public_key.encapsulate()
        except UnsupportedAlgorithm as error:
            raise RuntimeError("The installed backend does not support ML-KEM-768.") from error

        nonce = urandom(12)
        header = FILE_MAGIC + file_id.bytes + UUID(key_id).bytes + encapsulated_key + nonce
        aes_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"EncryptedDatabase v1 file key",
        ).derive(shared_secret)
        encryptor = Cipher(algorithms.AES256(aes_key), modes.GCM(nonce)).encryptor()
        encryptor.authenticate_additional_data(header)

        with source.open("rb") as plaintext, destination.open("xb") as encrypted:
            cleanup.callback(destination.unlink, missing_ok=True)
            encrypted.write(header)
            while chunk := plaintext.read(CHUNK_SIZE):
                encrypted.write(encryptor.update(chunk))
            encrypted.write(encryptor.finalize())
            encrypted.write(encryptor.tag)

        with connection:
            connection.execute(
                "INSERT INTO files (id, original_name, storage_path, algorithm, key_id) "
                "VALUES (?, ?, ?, ?, ?)",
                (file_id.hex, source.name, relative_path.as_posix(), FILE_ALGORITHM, key_id),
            )
        cleanup.pop_all()

    return file_id.hex
