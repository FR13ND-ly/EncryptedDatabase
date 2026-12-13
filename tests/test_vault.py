"""Unit tests for EncryptedDatabase vault operations and CLI."""

import sqlite3
import unittest
from contextlib import closing, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from encrypteddb.__main__ import main
from encrypteddb.files import add_file, delete_file, list_files, read_file
from encrypteddb.keys import generate_key_pair, list_keys
from encrypteddb.storage import initialize_vault, open_database


class VaultTests(unittest.TestCase):
    """Test suite covering vault storage, encryption, and deletion."""

    def setUp(self) -> None:
        """Create a temporary initialized vault with one key pair."""
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        scratch = Path(temporary.name)
        self.vault = scratch / "vault # test"
        self.source = scratch / "source.bin"
        self.output = scratch / "output.bin"
        self.password = b"test password"
        initialize_vault(self.vault)
        self.key_id = generate_key_pair(self.vault, self.password)

    def add(self, data: bytes = b"file contents") -> str:
        """Write ``data`` to the source file and add it to the vault.

        Args:
            data: Plaintext bytes to store in the vault.

        Returns:
            Hexadecimal UUID assigned to the stored file.
        """
        self.source.write_bytes(data)
        return add_file(self.vault, self.source, self.key_id)

    def encrypted_path(self, file_id: str) -> Path:
        """Return the expected ciphertext path for ``file_id``.

        Args:
            file_id: Hexadecimal UUID of a stored file.

        Returns:
            Path to the ``.enc`` file inside ``vault/files``.
        """
        return self.vault / "files" / f"{file_id}.enc"

    def file_record(self, file_id: str) -> tuple[str] | None:
        """Fetch the database row ID for ``file_id``, if present.

        Args:
            file_id: Hexadecimal UUID of the file record to query.

        Returns:
            One-element tuple with the file ID, or ``None`` if absent.
        """
        with open_database(self.vault) as database:
            return database.execute(
                "SELECT id FROM files WHERE id = ?", (file_id,)
            ).fetchone()

    def test_round_trip_and_delete(self) -> None:
        """Verify add, read, and delete for empty and multi-chunk data."""
        for data in (b"", bytes(range(256)) * 4200):
            with self.subTest(size=len(data)):
                file_id = self.add(data)
                initialize_vault(self.vault)
                read_file(self.vault, file_id, self.output, self.password)
                self.assertEqual(self.output.read_bytes(), data)

                delete_file(self.vault, file_id)

                self.assertIsNone(self.file_record(file_id))
                self.assertEqual(list((self.vault / "files").iterdir()), [])
                self.assertEqual(self.source.read_bytes(), data)
                self.assertEqual(
                    len(list((self.vault / "keys").iterdir())), 2
                )
                self.output.unlink()

    def test_missing_source_and_public_key(self) -> None:
        """Reject missing source files and missing public key files."""
        with self.assertRaisesRegex(
            ValueError, "Source is not a regular file"
        ):
            add_file(self.vault, self.source, self.key_id)

        public_pem = self.vault / "keys" / f"{self.key_id}.pub.pem"
        public_pem.unlink()

        with self.assertRaises(FileNotFoundError):
            self.add()
        self.assertEqual(list((self.vault / "files").iterdir()), [])

    def test_wrong_password_and_existing_output(self) -> None:
        """Reject wrong passwords and refuse to overwrite output files."""
        file_id = self.add()
        with self.assertRaisesRegex(ValueError, "Incorrect password"):
            read_file(self.vault, file_id, self.output, b"wrong password")
        self.assertFalse(self.output.exists())

        self.output.write_bytes(b"existing contents")
        with self.assertRaises(FileExistsError):
            read_file(self.vault, file_id, self.output, self.password)
        self.assertEqual(self.output.read_bytes(), b"existing contents")

    def test_missing_ciphertext(self) -> None:
        """Raise FileNotFoundError when the encrypted file is absent."""
        file_id = self.add()
        self.encrypted_path(file_id).unlink()

        with self.assertRaisesRegex(
            FileNotFoundError, "missing from the vault"
        ):
            read_file(self.vault, file_id, self.output, self.password)
        self.assertFalse(self.output.exists())

    def test_modified_ciphertext_produces_no_output(self) -> None:
        """Fail GCM authentication without creating an output file."""
        file_id = self.add()
        encrypted = self.encrypted_path(file_id)
        data = bytearray(encrypted.read_bytes())
        data[-1] ^= 1
        encrypted.write_bytes(data)

        with self.assertRaisesRegex(ValueError, "authentication failed"):
            read_file(self.vault, file_id, self.output, self.password)
        self.assertFalse(self.output.exists())

    def test_corrupted_path_is_rejected(self) -> None:
        """Reject tampered storage_path values on read and delete."""
        file_id = self.add()
        with open_database(self.vault) as database, database:
            database.execute(
                "UPDATE files SET storage_path = ?", (str(self.source),)
            )

        with self.assertRaisesRegex(ValueError, "Invalid stored path"):
            read_file(self.vault, file_id, self.output, self.password)
        with self.assertRaisesRegex(
            ValueError, "stored file path does not match"
        ):
            delete_file(self.vault, file_id)
        self.assertFalse(self.output.exists())
        self.assertTrue(self.source.is_file())
        self.assertTrue(self.encrypted_path(file_id).is_file())

    def test_missing_key_record(self) -> None:
        """Report an error if the referenced key row was removed."""
        file_id = self.add()
        db_path = self.vault / "vault.sqlite3"
        with closing(sqlite3.connect(db_path)) as database, database:
            database.execute("PRAGMA foreign_keys = OFF")
            database.execute(
                "DELETE FROM keys WHERE id = ?", (self.key_id,)
            )

        with self.assertRaisesRegex(
            ValueError, "associated with file .* is missing"
        ):
            read_file(self.vault, file_id, self.output, self.password)
        self.assertFalse(self.output.exists())

    def test_failed_delete_restores_file(self) -> None:
        """Restore the staged ciphertext if database deletion fails."""
        file_id = self.add()
        with open_database(self.vault) as database, database:
            database.execute(
                "CREATE TABLE referenced_file (id TEXT REFERENCES files(id) "
                "DEFERRABLE INITIALLY DEFERRED)"
            )
            database.execute(
                "INSERT INTO referenced_file VALUES (?)", (file_id,)
            )

        with self.assertRaises(sqlite3.IntegrityError):
            delete_file(self.vault, file_id)

        self.assertIsNotNone(self.file_record(file_id))
        self.assertTrue(self.encrypted_path(file_id).is_file())
        staged = self.encrypted_path(file_id).with_suffix(".deleting")
        self.assertFalse(staged.exists())

    def test_delete_can_resume_after_cleanup_failure(self) -> None:
        """Allow retrying delete to remove a leftover .deleting file."""
        file_id = self.add()
        with patch.object(
            Path, "unlink", side_effect=PermissionError("test cleanup error")
        ):
            with self.assertRaisesRegex(OSError, "Retry delete"):
                delete_file(self.vault, file_id)
        self.assertIsNone(self.file_record(file_id))

        delete_file(self.vault, file_id)

        self.assertEqual(list((self.vault / "files").iterdir()), [])

    def test_list_keys_and_files(self) -> None:
        """Verify listing keys and files before and after mutations."""
        keys = list_keys(self.vault)
        self.assertEqual(
            keys, [{"id": self.key_id, "algorithm": "ML-KEM-768"}]
        )
        self.assertEqual(list_files(self.vault), [])

        file_id = self.add()
        self.assertEqual(
            list_files(self.vault),
            [
                {
                    "id": file_id,
                    "original_name": "source.bin",
                    "algorithm": "ML-KEM-768+AES-256-GCM",
                    "key_id": self.key_id,
                }
            ],
        )

        delete_file(self.vault, file_id)
        self.assertEqual(list_files(self.vault), [])


class CliTests(unittest.TestCase):
    """Test suite covering CLI logging and error exit handling."""

    def setUp(self) -> None:
        """Create a temporary scratch directory for CLI invocations."""
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.scratch = Path(temporary.name)

    def test_verbose_init_logs_command(self) -> None:
        """Verify that --verbose logs command execution at INFO level."""
        vault = self.scratch / "vault"
        args = ["encrypteddb", "--verbose", "init", "--vault", str(vault)]

        with patch("sys.argv", args), redirect_stdout(StringIO()) as output:
            with self.assertLogs("encrypteddb.__main__", level="INFO") as logs:
                main()

        self.assertIn("Vault ready:", output.getvalue())
        self.assertIn("Running init.", logs.output[0])

    def test_invalid_vault_logs_error(self) -> None:
        """Exit with code 1 and log an error for an uninitialized vault."""
        vault = self.scratch / "missing"
        args = [
            "encrypteddb",
            "add",
            "--vault",
            str(vault),
            "--key-id",
            "key",
            "source",
        ]

        with (
            patch("sys.argv", args),
            self.assertLogs("encrypteddb.__main__") as logs,
        ):
            with self.assertRaises(SystemExit) as error:
                main()

        self.assertEqual(error.exception.code, 1)
        self.assertIn("Run init first", logs.output[0])

    def test_interrupted_password_prompt(self) -> None:
        """Exit with code 130 when the password prompt is cancelled."""
        initialize_vault(self.scratch)
        args = ["encrypteddb", "keygen", "--vault", str(self.scratch)]

        with (
            patch("sys.argv", args),
            patch(
                "encrypteddb.__main__.getpass",
                side_effect=KeyboardInterrupt,
            ),
        ):
            with self.assertLogs("encrypteddb.__main__") as logs:
                with self.assertRaises(SystemExit) as error:
                    main()

        self.assertEqual(error.exception.code, 130)
        self.assertIn("Command cancelled.", logs.output[0])

    def test_list_commands_output(self) -> None:
        """Verify CLI output for list-keys and list-files."""
        vault = self.scratch / "vault"
        initialize_vault(vault)

        with (
            patch(
                "sys.argv",
                ["encrypteddb", "list-keys", "--vault", str(vault)],
            ),
            redirect_stdout(StringIO()) as output,
        ):
            main()
        self.assertIn("No keys found.", output.getvalue())

        key_id = generate_key_pair(vault, b"secret")
        source = self.scratch / "note.txt"
        source.write_bytes(b"hello")
        file_id = add_file(vault, source, key_id)

        with (
            patch(
                "sys.argv",
                ["encrypteddb", "list-keys", "--vault", str(vault)],
            ),
            redirect_stdout(StringIO()) as output,
        ):
            main()
        self.assertIn(key_id, output.getvalue())

        with (
            patch(
                "sys.argv",
                ["encrypteddb", "list-files", "--vault", str(vault)],
            ),
            redirect_stdout(StringIO()) as output,
        ):
            main()
        text = output.getvalue()
        self.assertIn(file_id, text)
        self.assertIn("note.txt", text)
