# FileLock

A simple local web app for encrypting and decrypting files using **AES-256-GCM**. Built with Python, Flask, and SQLite.

This project demonstrates symmetric encryption, password-based key derivation, and basic secure file handling. You pick a file, set a password, and get back an encrypted `.enc` file that can only be restored with the same password.

## What it does

- Encrypts common file types (`.txt`, `.pdf`, images, Office docs, `.csv`, `.json`, `.zip`, audio/video, etc.) into `.enc` files.
- Decrypts `.enc` files back to the original bytes after checking the authentication tag.
- Generates a fresh 16-byte random salt and 12-byte nonce on every encryption using **PBKDF2-HMAC-SHA256** (200,000 iterations).
- Refuses to write a partial file if the password is wrong or the `.enc` file was modified.
- Logs basic operation history in SQLite (filename, type, size, status, timestamp).

## Tech Stack

Python, Flask, `cryptography`, SQLite, HTML/CSS/JS, `pytest`

## Setup

```bash
python -m venv venv
venv\Scripts\activate      # macOS/Linux: source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`.

## Running Tests

```bash
pytest -v
```

## Screenshots

### Dashboard
![Dashboard](screenshots/dashboard.png)

### Encrypt a File
![Encrypt Page](screenshots/encrypt.png)

### Decrypt a File
![Decrypt Page](screenshots/decrypt.png)

### Activity History
![History Page](screenshots/history.png)

## Project Layout

- `app.py` — Flask routes and upload handling
- `config.py` — paths, allowed extensions, size limit (25 MB)
- `encryption/` — `encrypt.py` and `decrypt.py` (AES-256-GCM + PBKDF2)
- `database/` — SQLite tables (`users`, `file_operations`, `application_settings`)
- `templates/` & `static/` — UI pages, CSS, and small JS helpers
- `tests/` — encryption, decryption, validation, and roundtrip tests

## Security Notes

- Passwords, derived keys, and file contents are never saved to SQLite.
- Each `.enc` file stores `[FENC1][16-byte salt][12-byte nonce][ciphertext + GCM tag]`, with the header authenticated as associated data.
- Uploaded files are staged temporarily in `uploads/` and deleted right after processing.
