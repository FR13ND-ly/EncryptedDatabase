"""Generate and store ML-KEM key pairs."""

from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

from .storage import open_database

KEY_ALGORITHM = "ML-KEM-768"


def generate_key_pair(vault: Path, password: bytes) -> str:
    """Save a key pair encrypted at rest and return its database ID."""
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
        raise RuntimeError("The installed backend does not support ML-KEM-768.") from error

    key_id = uuid4().hex
    public_path = Path("keys") / f"{key_id}.pub.pem"
    private_path = Path("keys") / f"{key_id}.pem"

    with open_database(vault) as connection, ExitStack() as cleanup:
        with connection:
            for relative_path, data in ((private_path, private_pem), (public_path, public_pem)):
                path = vault / relative_path
                with path.open("xb") as key_file:
                    cleanup.callback(path.unlink, missing_ok=True)
                    key_file.write(data)

            connection.execute(
                "INSERT INTO keys (id, algorithm, public_key_path, private_key_path) "
                "VALUES (?, ?, ?, ?)",
                (key_id, KEY_ALGORITHM, public_path.as_posix(), private_path.as_posix()),
            )
        cleanup.pop_all()

    return key_id
