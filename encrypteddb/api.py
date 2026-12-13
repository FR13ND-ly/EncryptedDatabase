"""FastAPI HTTP interface for EncryptedDatabase.

Exposes REST endpoints for managing ML-KEM-768 key pairs and encrypted
files on top of the local SQLite vault.
"""

import os
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from shutil import copyfileobj, rmtree
from tempfile import TemporaryDirectory, mkdtemp

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel
from starlette.background import BackgroundTask

from .files import add_file, delete_file, list_files, read_file
from .keys import KEY_ALGORITHM, generate_key_pair, list_keys
from .storage import initialize_vault, open_database


class PasswordPayload(BaseModel):
    """Request body carrying a private key password."""

    password: str


def _parse_password(password: str) -> bytes:
    """Validate and encode a private key password as UTF-8.

    Args:
        password: Raw password string from the request body.

    Returns:
        UTF-8 encoded password bytes.

    Raises:
        HTTPException: With status 400 if the password is empty.
    """
    if not password:
        raise HTTPException(
            status_code=400, detail="The password cannot be empty."
        )
    return password.encode("utf-8")


def _file_original_name(vault: Path, file_id: str) -> str:
    """Look up the original filename for a stored file ID.

    Args:
        vault: Path to the initialized vault directory.
        file_id: Hexadecimal UUID of the stored file.

    Returns:
        Original filename recorded when the file was uploaded.

    Raises:
        HTTPException: With status 404 if the file record is missing.
    """
    with open_database(vault) as connection:
        row = connection.execute(
            "SELECT original_name FROM files WHERE id = ?", (file_id,)
        ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=404,
            detail=f"No file with ID {file_id} exists in this vault.",
        )
    return str(row[0])


def create_app(vault: Path | None = None) -> FastAPI:
    """Create and configure the FastAPI application for a vault.

    Args:
        vault: Optional vault directory path. Defaults to the
            ``ENCRYPTEDDB_VAULT`` environment variable or ``./vault``.

    Returns:
        Configured ``FastAPI`` application instance.
    """
    default_vault = Path(os.environ.get("ENCRYPTEDDB_VAULT", "vault"))
    vault_path = (vault or default_vault).expanduser().resolve()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        """Initialize the vault directory when the API starts."""
        initialize_vault(vault_path)
        yield

    api = FastAPI(title="EncryptedDatabase API", lifespan=lifespan)
    api.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:4200", "http://127.0.0.1:4200"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["Content-Disposition"],
    )

    @api.get("/keys")
    def get_keys() -> list[dict[str, str]]:
        """Return all ML-KEM-768 key pairs stored in the vault.

        Returns:
            List of key metadata dictionaries.
        """
        try:
            return list_keys(vault_path)
        except FileNotFoundError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        except sqlite3.Error as error:
            raise HTTPException(status_code=500, detail=str(error)) from error

    @api.post("/keys", status_code=201)
    def post_key(payload: PasswordPayload) -> dict[str, str]:
        """Generate a new password-protected ML-KEM-768 key pair.

        Args:
            payload: Request body containing the private key password.

        Returns:
            Dictionary with the created key ``id`` and ``algorithm``.
        """
        password = _parse_password(payload.password)
        try:
            key_id = generate_key_pair(vault_path, password)
        except (OSError, sqlite3.Error, RuntimeError) as error:
            raise HTTPException(status_code=500, detail=str(error)) from error
        return {"id": key_id, "algorithm": KEY_ALGORITHM}

    @api.get("/files")
    def get_files() -> list[dict[str, str]]:
        """Return metadata for all encrypted files in the vault.

        Returns:
            List of stored file metadata dictionaries.
        """
        try:
            return list_files(vault_path)
        except FileNotFoundError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        except sqlite3.Error as error:
            raise HTTPException(status_code=500, detail=str(error)) from error

    @api.post("/files", status_code=201)
    def post_file(
        key_id: str = Form(...),
        file: UploadFile = File(...),
    ) -> dict[str, str]:
        """Encrypt an uploaded file with a vault public key.

        Args:
            key_id: Identifier of the ML-KEM-768 public key to use.
            file: Multipart file upload to encrypt and store.

        Returns:
            Dictionary with the newly created ``id`` and
            ``original_name``.
        """
        filename = Path(file.filename or "upload.bin").name
        with TemporaryDirectory() as scratch:
            temp_source = Path(scratch) / filename
            with temp_source.open("wb") as handle:
                copyfileobj(file.file, handle)
            try:
                file_id = add_file(vault_path, temp_source, key_id)
            except FileNotFoundError as error:
                raise HTTPException(
                    status_code=404, detail=str(error)
                ) from error
            except ValueError as error:
                raise HTTPException(
                    status_code=400, detail=str(error)
                ) from error
            except (OSError, sqlite3.Error, RuntimeError) as error:
                raise HTTPException(
                    status_code=500, detail=str(error)
                ) from error
        return {"id": file_id, "original_name": filename}

    @api.post("/files/{file_id}/decrypt")
    def post_decrypt_file(
        file_id: str,
        payload: PasswordPayload,
    ) -> FileResponse:
        """Decrypt a vault file and stream it as a download response.

        Args:
            file_id: Hexadecimal UUID of the encrypted file.
            payload: Request body containing the private key password.

        Returns:
            ``FileResponse`` streaming the verified plaintext file.
        """
        password = _parse_password(payload.password)
        original_name = _file_original_name(vault_path, file_id)
        temp_dir = Path(mkdtemp())
        output_path = temp_dir / "decrypted.bin"
        try:
            read_file(vault_path, file_id, output_path, password)
        except FileNotFoundError as error:
            rmtree(temp_dir, ignore_errors=True)
            raise HTTPException(status_code=404, detail=str(error)) from error
        except ValueError as error:
            rmtree(temp_dir, ignore_errors=True)
            raise HTTPException(status_code=400, detail=str(error)) from error
        except (OSError, sqlite3.Error, RuntimeError) as error:
            rmtree(temp_dir, ignore_errors=True)
            raise HTTPException(status_code=500, detail=str(error)) from error

        return FileResponse(
            path=output_path,
            filename=original_name,
            media_type="application/octet-stream",
            background=BackgroundTask(rmtree, temp_dir, True),
        )

    @api.delete("/files/{file_id}", status_code=204)
    def remove_vault_file(file_id: str) -> None:
        """Delete an encrypted file and its metadata from the vault.

        Args:
            file_id: Hexadecimal UUID of the file to delete.
        """
        try:
            delete_file(vault_path, file_id)
        except FileNotFoundError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        except (OSError, sqlite3.Error, RuntimeError) as error:
            raise HTTPException(status_code=500, detail=str(error)) from error

    return api


app = create_app()
