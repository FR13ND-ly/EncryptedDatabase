# EncryptedDatabase

Local encrypted file vault using ML-KEM-768 key encapsulation, AES-256-GCM
authenticated encryption, and SQLite metadata storage.

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

## CLI Usage

```bash
python -m encrypteddb init --vault ./vault
python -m encrypteddb keygen --vault ./vault
python -m encrypteddb list-keys --vault ./vault
python -m encrypteddb add --vault ./vault --key-id <KEY_ID> path/to/file
python -m encrypteddb list-files --vault ./vault
python -m encrypteddb read --vault ./vault <FILE_ID> --output restored.bin
python -m encrypteddb delete --vault ./vault <FILE_ID>
```

Pass `-v` / `--verbose` before the subcommand to enable command logging.

## Web API (FastAPI)

```bash
uvicorn encrypteddb.api:app --reload
```

Uses `./vault` by default (override with `ENCRYPTEDDB_VAULT`).

## Frontend (Angular + Tailwind)

```bash
cd frontend
npm install
ng serve
```

Opens at `http://localhost:4200` and connects to `http://127.0.0.1:8000`.

## Tests

```bash
python -m unittest discover -s tests -v
```
