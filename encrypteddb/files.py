"""Store, retrieve, and delete encrypted vault files.

Files are encrypted with a hybrid post-quantum scheme combining
ML-KEM-768 key encapsulation, HKDF-SHA256 key derivation, and
authenticated AES-256-GCM streaming encryption.
"""

from contextlib import ExitStack
from os import SEEK_END, urandom
from pathlib import Path
from shutil import copyfileobj
from stat import S_ISREG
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


def _require_vault(vault: Path) -> None:
    """Verify that the vault database and files directory exist.

    Args:
        vault: Path to the vault directory to validate.

    Raises:
        FileNotFoundError: If the vault has not been initialized.
    """
    has_db = (vault / "vault.sqlite3").is_file()
    has_files = (vault / "files").is_dir()
    if not has_db or not has_files:
        raise FileNotFoundError("Run init first to create the vault.")


def _checked_path(
    vault: Path, stored_path: object, expected: Path
) -> Path:
    """Validate that a stored relative path resolves inside the vault.

    Args:
        vault: Path to the vault root directory.
        stored_path: Path string retrieved from the SQLite database.
        expected: Expected relative path under ``vault``.

    Returns:
        Validated filesystem path within ``vault``.

    Raises:
        ValueError: If ``stored_path`` does not match ``expected`` or
            resolves outside the vault directory.
    """
    path = vault / expected
    expected_resolved = vault.resolve() / expected
    if (
        stored_path != expected.as_posix()
        or path.resolve() != expected_resolved
    ):
        raise ValueError(f"Invalid stored path for {expected.as_posix()}.")
    return path


def _derive_file_key(shared_secret: bytes) -> bytes:
    """Derive a 256-bit AES key from an ML-KEM shared secret.

    Args:
        shared_secret: Shared secret produced by ML-KEM encapsulation
            or decapsulation.

    Returns:
        32-byte symmetric key suitable for AES-256-GCM.
    """
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"EncryptedDatabase v1 file key",
    ).derive(shared_secret)


def add_file(vault: Path, source: Path, key_id: str) -> str:
    """Encrypt a local file with a vault public key and register it.

    Reads ``source`` in chunks, encapsulates a fresh symmetric key using
    the specified ML-KEM-768 public key, writes the authenticated
    ciphertext into ``vault/files``, and inserts metadata into SQLite.

    Args:
        vault: Path to the initialized vault directory.
        source: Path to the local regular file to encrypt.
        key_id: Database identifier of the ML-KEM-768 key pair.

    Returns:
        Hexadecimal UUID assigned to the stored file record.

    Raises:
        FileNotFoundError: If the vault or public key file is missing.
        ValueError: If ``source`` is not a regular file, ``key_id`` is
            unknown, or the public key is invalid.
        RuntimeError: If the cryptography backend does not support
            ML-KEM-768.
    """
    _require_vault(vault)
    if not source.is_file():
        raise ValueError(f"Source is not a regular file: {source}")

    file_id = uuid4()
    relative_path = Path("files") / f"{file_id.hex}.enc"
    destination = vault / relative_path

    with open_database(vault) as connection, ExitStack() as cleanup:
        key = connection.execute(
            "SELECT algorithm, public_key_path FROM keys WHERE id = ?",
            (key_id,),
        ).fetchone()
        if key is None:
            raise ValueError(
                f"No key with ID {key_id} exists in this vault."
            )
        algorithm, public_path = key
        if algorithm != KEY_ALGORITHM:
            raise ValueError(f"Unsupported key algorithm: {algorithm}")

        key_uuid = UUID(key_id)
        expected_pub = Path("keys") / f"{key_uuid.hex}.pub.pem"
        public_pem = _checked_path(vault, public_path, expected_pub)
        try:
            public_key = serialization.load_pem_public_key(
                public_pem.read_bytes()
            )
            if not isinstance(public_key, MLKEM768PublicKey):
                raise ValueError(
                    "The PEM does not contain an ML-KEM-768 public key."
                )
            shared_secret, encapsulated_key = public_key.encapsulate()
        except ValueError as error:
            raise ValueError("Invalid ML-KEM-768 public key.") from error
        except UnsupportedAlgorithm as error:
            raise RuntimeError(
                "The installed backend does not support ML-KEM-768."
            ) from error

        nonce = urandom(12)
        header = FILE_HEADER.pack(
            FILE_MAGIC,
            file_id.bytes,
            key_uuid.bytes,
            encapsulated_key,
            nonce,
        )
        aes_key = _derive_file_key(shared_secret)
        cipher = Cipher(algorithms.AES256(aes_key), modes.GCM(nonce))
        encryptor = cipher.encryptor()
        encryptor.authenticate_additional_data(header)

        with source.open("rb") as plaintext, destination.open("xb") as enc:
            cleanup.callback(destination.unlink, missing_ok=True)
            enc.write(header)
            while chunk := plaintext.read(CHUNK_SIZE):
                enc.write(encryptor.update(chunk))
            enc.write(encryptor.finalize())
            enc.write(encryptor.tag)

        with connection:
            connection.execute(
                "INSERT INTO files "
                "(id, original_name, storage_path, algorithm, key_id) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    file_id.hex,
                    source.name,
                    relative_path.as_posix(),
                    FILE_ALGORITHM,
                    key_id,
                ),
            )
        cleanup.pop_all()

    return file_id.hex


def read_file(
    vault: Path, file_id: str, destination: Path, password: bytes
) -> None:
    """Decrypt and export an authenticated vault file.

    Verifies the database metadata, file header, and AES-GCM tag in a
    temporary file before writing the plaintext to ``destination``, so
    unauthenticated data is never exposed on disk.

    Args:
        vault: Path to the initialized vault directory.
        file_id: Hexadecimal UUID of the encrypted file record.
        destination: Output path for the decrypted file (must not
            already exist).
        password: UTF-8 encoded password for the associated private key.

    Raises:
        FileNotFoundError: If the vault, private key, or ciphertext file
            is missing.
        FileExistsError: If ``destination`` already exists.
        ValueError: If metadata, password, header, or authentication tag
            validation fails.
        RuntimeError: If the cryptography backend cannot load the key.
    """
    _require_vault(vault)

    with open_database(vault) as connection:
        entry = connection.execute(
            "SELECT files.storage_path, files.algorithm, files.key_id, "
            "keys.algorithm, keys.private_key_path "
            "FROM files LEFT JOIN keys ON keys.id = files.key_id "
            "WHERE files.id = ?",
            (file_id,),
        ).fetchone()
    if entry is None:
        raise ValueError(f"No file with ID {file_id} exists in this vault.")
    storage_path, file_alg, key_id, key_alg, private_path = entry
    if file_alg != FILE_ALGORITHM:
        raise ValueError(f"Unsupported file algorithm: {file_alg}")
    if private_path is None:
        raise ValueError(
            f"The key associated with file {file_id} is missing."
        )
    if key_alg != KEY_ALGORITHM:
        raise ValueError(f"Unsupported key algorithm: {key_alg}")
    if not isinstance(key_id, str):
        raise ValueError("Invalid key ID in vault metadata.")

    file_uuid = UUID(file_id)
    key_uuid = UUID(key_id)
    expected_enc = Path("files") / f"{file_uuid.hex}.enc"
    expected_priv = Path("keys") / f"{key_uuid.hex}.pem"
    encrypted_path = _checked_path(vault, storage_path, expected_enc)
    private_pem = _checked_path(vault, private_path, expected_priv)

    try:
        private_key = serialization.load_pem_private_key(
            private_pem.read_bytes(), password
        )
    except (TypeError, ValueError) as error:
        raise ValueError(
            "Incorrect password or invalid private key."
        ) from error
    except UnsupportedAlgorithm as error:
        raise RuntimeError(
            "The installed backend cannot load the private key."
        ) from error
    if not isinstance(private_key, MLKEM768PrivateKey):
        raise ValueError(
            "The associated private key is not an ML-KEM-768 key."
        )

    try:
        encrypted = encrypted_path.open("rb")
    except FileNotFoundError as error:
        staged = encrypted_path.with_suffix(".deleting")
        if not _stored_file_exists(staged):
            raise FileNotFoundError(
                f"Encrypted file {file_id} is missing from the vault."
            ) from error
        encrypted = staged.open("rb")

    with encrypted:
        header = encrypted.read(FILE_HEADER.size)
        if len(header) != FILE_HEADER.size:
            raise ValueError("The encrypted file is truncated.")
        magic, stored_fid, stored_kid, encap_key, nonce = (
            FILE_HEADER.unpack(header)
        )
        if magic != FILE_MAGIC:
            raise ValueError("Unsupported encrypted file format.")
        if stored_fid != file_uuid.bytes or stored_kid != key_uuid.bytes:
            raise ValueError(
                "The encrypted file header does not match the vault record."
            )

        data_end = encrypted.seek(-TAG_SIZE, SEEK_END)
        remaining = data_end - FILE_HEADER.size
        tag = encrypted.read(TAG_SIZE)
        if remaining < 0 or len(tag) != TAG_SIZE:
            raise ValueError("The encrypted file is truncated.")
        encrypted.seek(FILE_HEADER.size)

        aes_key = _derive_file_key(private_key.decapsulate(encap_key))
        cipher = Cipher(algorithms.AES256(aes_key), modes.GCM(nonce, tag))
        decryptor = cipher.decryptor()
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
                raise ValueError(
                    "Encrypted file authentication failed."
                ) from error

            verified.seek(0)
            with ExitStack() as cleanup:
                with destination.open("xb") as output:
                    cleanup.callback(destination.unlink, missing_ok=True)
                    copyfileobj(verified, output, length=CHUNK_SIZE)
                cleanup.pop_all()


def _stored_file_exists(path: Path) -> bool:
    """Check whether a vault file exists and is a regular file.

    Args:
        path: Filesystem path to inspect using ``lstat``.

    Returns:
        ``True`` if ``path`` exists as a regular file, ``False`` if it
        does not exist.

    Raises:
        ValueError: If ``path`` exists but is not a regular file (for
            example, a symlink or directory).
    """
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return False
    if not S_ISREG(mode):
        raise ValueError(f"Expected a regular vault file: {path}")
    return True


def delete_file(vault: Path, file_id: str) -> None:
    """Remove an encrypted file and its vault database record.

    Stages the ciphertext file under a ``.deleting`` suffix before
    committing the SQLite deletion with ``PRAGMA secure_delete = ON``.
    If the database transaction fails, the staged file is restored.

    Args:
        vault: Path to the initialized vault directory.
        file_id: Hexadecimal UUID of the encrypted file to remove.

    Raises:
        FileNotFoundError: If the vault has not been initialized.
        ValueError: If ``file_id`` is invalid, missing, or inconsistent
            with the stored file state.
        RuntimeError: If the database row cannot be deleted.
        OSError: If unlinking the staged ciphertext file fails after
            removing the database record.
    """
    _require_vault(vault)
    file_id = UUID(file_id).hex
    relative_path = Path("files") / f"{file_id}.enc"
    encrypted = vault / relative_path
    staged = encrypted.with_suffix(".deleting")
    if encrypted.parent.resolve() != vault.resolve() / "files":
        raise ValueError("The vault's files directory has been redirected.")

    with (
        open_database(vault) as connection,
        connection,
        ExitStack() as rollback,
    ):
        connection.execute("PRAGMA secure_delete = ON")
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT storage_path FROM files WHERE id = ?", (file_id,)
        ).fetchone()
        has_staged_file = _stored_file_exists(staged)
        if row is None:
            if not has_staged_file:
                raise ValueError(
                    f"No file with ID {file_id} exists in this vault."
                )
        else:
            if row[0] != relative_path.as_posix():
                raise ValueError(
                    "The stored file path does not match the vault record."
                )
            if _stored_file_exists(encrypted):
                if has_staged_file:
                    raise ValueError(
                        "Two copies of the encrypted file exist in the vault."
                    )
                encrypted.rename(staged)
                has_staged_file = True
            if has_staged_file:
                rollback.callback(staged.rename, encrypted)
            deleted = connection.execute(
                "DELETE FROM files WHERE id = ?", (file_id,)
            )
            if deleted.rowcount != 1:
                raise RuntimeError("The vault record could not be deleted.")
        connection.commit()
        rollback.pop_all()

    try:
        staged.unlink(missing_ok=True)
    except OSError as error:
        raise OSError(
            "Vault record removed. "
            f"Retry delete to remove {staged.name}: {error}"
        ) from error


def list_files(vault: Path) -> list[dict[str, str]]:
    """List encrypted file records stored in the vault.

    Args:
        vault: Path to the initialized vault directory.

    Returns:
        List of dictionaries containing ``id``, ``original_name``,
        ``algorithm``, and ``key_id`` for each stored file.

    Raises:
        FileNotFoundError: If the vault has not been initialized.
        sqlite3.Error: If querying the database fails.
    """
    _require_vault(vault)

    with open_database(vault) as connection:
        rows = connection.execute(
            "SELECT id, original_name, algorithm, key_id "
            "FROM files ORDER BY rowid"
        ).fetchall()

    return [
        {
            "id": file_id,
            "original_name": original_name,
            "algorithm": algorithm,
            "key_id": key_id,
        }
        for file_id, original_name, algorithm, key_id in rows
    ]
