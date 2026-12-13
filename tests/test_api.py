"""Unit tests for the EncryptedDatabase FastAPI endpoints."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient

from encrypteddb.api import create_app


class ApiTests(unittest.TestCase):
    """Test suite for HTTP key and file management endpoints."""

    def setUp(self) -> None:
        """Start a FastAPI TestClient backed by a temporary vault."""
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.vault = Path(temporary.name) / "vault"
        client = TestClient(create_app(self.vault))
        self.client = client.__enter__()
        self.addCleanup(client.__exit__, None, None, None)

    def test_key_and_file_lifecycle(self) -> None:
        """Verify keygen, upload, list, decrypt, and delete over HTTP."""
        self.assertEqual(self.client.get("/keys").json(), [])
        self.assertEqual(self.client.get("/files").json(), [])

        key_res = self.client.post("/keys", json={"password": "secret"})
        self.assertEqual(key_res.status_code, 201)
        key_id = key_res.json()["id"]

        keys = self.client.get("/keys").json()
        self.assertEqual(
            keys, [{"id": key_id, "algorithm": "ML-KEM-768"}]
        )

        payload = b"post-quantum encrypted content"
        upload_res = self.client.post(
            "/files",
            data={"key_id": key_id},
            files={"file": ("report.txt", payload, "text/plain")},
        )
        self.assertEqual(upload_res.status_code, 201)
        file_id = upload_res.json()["id"]

        files = self.client.get("/files").json()
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0]["id"], file_id)
        self.assertEqual(files[0]["original_name"], "report.txt")

        bad_res = self.client.post(
            f"/files/{file_id}/decrypt", json={"password": "wrong"}
        )
        self.assertEqual(bad_res.status_code, 400)

        ok_res = self.client.post(
            f"/files/{file_id}/decrypt", json={"password": "secret"}
        )
        self.assertEqual(ok_res.status_code, 200)
        self.assertEqual(ok_res.content, payload)
        self.assertIn("report.txt", ok_res.headers["content-disposition"])

        del_res = self.client.delete(f"/files/{file_id}")
        self.assertEqual(del_res.status_code, 204)
        self.assertEqual(self.client.get("/files").json(), [])

    def test_empty_password_is_rejected(self) -> None:
        """Reject empty passwords with HTTP 400."""
        response = self.client.post("/keys", json={"password": ""})
        self.assertEqual(response.status_code, 400)

    def test_missing_file_returns_404(self) -> None:
        """Return HTTP 404 when decrypting a non-existent file ID."""
        response = self.client.post(
            "/files/00000000000000000000000000000000/decrypt",
            json={"password": "secret"},
        )
        self.assertEqual(response.status_code, 404)
