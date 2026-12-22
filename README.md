# FileLock — File Encryption and Decryption Tool

A local web application built with Python, Flask, and SQLite to protect confidential files using **AES-256-GCM** authenticated encryption and **PBKDF2-HMAC-SHA256** key derivation.

## Problem Statement

Storing or sharing sensitive documents (personal records, financial statements, academic certificates, or business files) without encryption exposes them to unauthorized access if a device is lost, stolen, or accessed by unintended recipients. FileLock addresses this by converting readable files into authenticated ciphertext that can only be restored with the original password.

## Features

- Encrypt common file types (`.txt`, `.pdf`, images, Office docs, `.csv`, `.json`, `.zip`, etc.) into `.enc` files.
- Decrypt `.enc` files back to their exact original contents using the matching password.
- Uses **AES-256-GCM** with a fresh 16-byte random salt and 12-byte random nonce per encryption (200,000 PBKDF2-HMAC-SHA256 iterations).
- Verifies ciphertext and header integrity before writing any decrypted output (no partial files on failure).
- Dashboard with operation counts, recent activity, and a filterable history log backed by SQLite.

## Tech Stack

| Component | Technology |
|---|---|
| Programming Language | Python 3 |
| Backend | Flask |
| Encryption Algorithm | AES-256-GCM |
| Key Derivation | PBKDF2-HMAC-SHA256 |
| Cryptography Library | `cryptography` |
| Database | SQLite (`sqlite3`) |
| Frontend | HTML (Jinja2), CSS, vanilla JavaScript |
| Testing | `pytest` |

## Project Layout

| Path | Description |
|---|---|
| `app.py` | Main Flask application and HTTP routes |
| `config.py` | Application configuration, upload limits, and allowed extensions |
| `requirements.txt` | Python dependencies |
| `encryption/__init__.py` | File format constants and PBKDF2-HMAC-SHA256 key derivation |
| `encryption/encrypt.py` | AES-256-GCM file encryption logic |
| `encryption/decrypt.py` | AES-256-GCM file decryption and authentication verification |
| `database/__init__.py` | Database package exports |
| `database/models.py` | SQLite schema (`users`, `file_operations`, `application_settings`) and helpers |
| `templates/` | Jinja2 templates (`base.html`, `index.html`, `encrypt.html`, `decrypt.html`, `history.html`) |
| `static/css/style.css` | Application stylesheet |
| `static/js/script.js` | Password toggle, file info display, and form checks |
| `uploads/` | Temporary per-request upload staging (auto-cleaned) |
| `encrypted_files/` | Generated `.enc` encrypted files |
| `decrypted_files/` | Restored decrypted files |
| `instance/database.db` | SQLite database (auto-created on startup) |
| `tests/test_encryption.py` | Unit and web tests for encryption and multi-format roundtrips |
| `tests/test_decryption.py` | Unit and web tests for decryption, tampering, and history |
| `screenshots/` | Application screenshots used in this README |
| `README.md` | Project documentation |

## Installation & Setup

```bash
python -m venv venv
venv\Scripts\activate        # On Linux/macOS: source venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

## Screenshots

### Dashboard
![Dashboard](screenshots/dashboard.png)

### Encrypt a File
![Encrypt Page](screenshots/encrypt.png)

### Decrypt a File
![Decrypt Page](screenshots/decrypt.png)

### Activity History
![History Page](screenshots/history.png)

## How to Use

1. **Dashboard (`/`)**: View total encrypted/decrypted counts, failed attempts, and recent activity.
2. **Encrypt (`/encrypt`)**: Select a supported file, enter a password (and optional confirmation), and click **Encrypt File** to generate and download a `.enc` file.
3. **Decrypt (`/decrypt`)**: Select a `.enc` file, enter the original password, and click **Decrypt File** to verify and download the restored file.
4. **History (`/history`)**: Review past operations, filter by `All`, `Encrypt`, `Decrypt`, or `Failed`, download available outputs, or clear the log.

## Running Tests

```bash
python -m pytest -v
```

## Security Considerations

- Passwords, raw encryption keys, and plaintext file contents are never stored in SQLite.
- Uploaded files are staged in a temporary directory inside `uploads/` and deleted immediately after each operation.
- Download routes validate that requested files stay inside their intended output folder (`encrypted_files/` or `decrypted_files/`).
- File uploads are capped at 25 MB (`MAX_CONTENT_LENGTH`).

## Future Scope

- Chunked authenticated encryption for very large files (> 25 MB)
- Multi-user login and per-user history using the `users` table
- Built-in strong password generator
- Asymmetric (RSA) key exchange for secure file sharing
- Cloud storage integration for encrypted backups
- QR-based key sharing and mobile companion app

## Author
Sanjana S
