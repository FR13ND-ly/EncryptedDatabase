"""Store and retrieve encrypted vault files."""

from contextlib import ExitStack
from os import SEEK_END, urandom
from pathlib import Path
from shutil import copyfileobj
from struct import Struct
from tempfile import TemporaryFile
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .keys import KEY_ALGORITHM
from .storage import open_database

FILE_ALGORITHM = f"{KEY_ALGORITHM}+AES-256-GCM"
FILE_MAGIC = b"EDB\x01"
FILE_HEADER = Struct("!4s16s16s1088s12s")
TAG_SIZE = 16
CHUNK_SIZE = 1024 * 1024


def _derive_file_key(shared_secret: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"EncryptedDatabase v1 file key",
    ).derive(shared_secret)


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
        header = FILE_HEADER.pack(
            FILE_MAGIC, file_id.bytes, UUID(key_id).bytes, encapsulated_key, nonce
        )
        aes_key = _derive_file_key(shared_secret)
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


def read_file(vault: Path, file_id: str, destination: Path, password: bytes) -> None:
    """Export an authenticated file using its associated private key."""
    if not (vault / "vault.sqlite3").is_file() or not (vault / "files").is_dir():
        raise FileNotFoundError("Run init first to create the vault.")

    with open_database(vault) as connection:
        entry = connection.execute(
            "SELECT files.storage_path, files.algorithm, files.key_id, keys.private_key_path "
            "FROM files JOIN keys ON keys.id = files.key_id WHERE files.id = ?",
            (file_id,),
        ).fetchone()
    if entry is None:
        raise ValueError(f"No file with ID {file_id} exists in this vault.")
    storage_path, algorithm, key_id, private_path = entry
    if algorithm != FILE_ALGORITHM:
        raise ValueError(f"Unsupported file algorithm: {algorithm}")

    try:
        private_pem = (vault / private_path).read_bytes()
        private_key = serialization.load_pem_private_key(private_pem, password)
    except (TypeError, ValueError) as error:
        raise ValueError("Incorrect password or invalid private key.") from error
    except UnsupportedAlgorithm as error:
        raise RuntimeError("The installed backend cannot load the private key.") from error
    if not isinstance(private_key, MLKEM768PrivateKey):
        raise ValueError("The associated private key is not an ML-KEM-768 key.")

    with (vault / storage_path).open("rb") as encrypted:
        header = encrypted.read(FILE_HEADER.size)
        if len(header) != FILE_HEADER.size:
            raise ValueError("The encrypted file is truncated.")
        magic, stored_file_id, stored_key_id, encapsulated_key, nonce = FILE_HEADER.unpack(header)
        if magic != FILE_MAGIC:
            raise ValueError("Unsupported encrypted file format.")
        if stored_file_id != UUID(file_id).bytes or stored_key_id != UUID(key_id).bytes:
            raise ValueError("The encrypted file header does not match the vault record.")

        data_end = encrypted.seek(-TAG_SIZE, SEEK_END)
        remaining = data_end - FILE_HEADER.size
        tag = encrypted.read(TAG_SIZE)
        if remaining < 0 or len(tag) != TAG_SIZE:
            raise ValueError("The encrypted file is truncated.")
        encrypted.seek(FILE_HEADER.size)

        aes_key = _derive_file_key(private_key.decapsulate(encapsulated_key))
        decryptor = Cipher(algorithms.AES256(aes_key), modes.GCM(nonce, tag)).decryptor()
        decryptor.authenticate_additional_data(header)

        with TemporaryFile(dir=destination.parent) as verified:
            while remaining:
                chunk = encrypted.read(min(CHUNK_SIZE, remaining))
                if not chunk:
                    raise ValueError("The encrypted file is truncated.")
                verified.write(decryptor.update(chunk))
                remaining -= len(chunk)
            try:
                verified.write(decryptor.finalize())
            except InvalidTag as error:
                raise ValueError("Encrypted file authentication failed.") from error

            verified.seek(0)
            with ExitStack() as cleanup:
                with destination.open("xb") as output:
                    cleanup.callback(destination.unlink, missing_ok=True)
                    copyfileobj(verified, output, length=CHUNK_SIZE)
                cleanup.pop_all()
