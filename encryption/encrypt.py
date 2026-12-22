"""File encryption module using AES-256-GCM and PBKDF2-HMAC-SHA256."""

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from encryption import (
    DEFAULT_ITERATIONS,
    MAGIC,
    NONCE_SIZE,
    SALT_SIZE,
    derive_key,
)


def encrypt_file(
    input_path: str,
    output_path: str,
    password: str,
    iterations: int = DEFAULT_ITERATIONS,
) -> int:
    """Encrypt input_path into output_path. Returns original file size in bytes."""
    if not password:
        raise ValueError("Password cannot be empty.")

    if not os.path.isfile(input_path):
        raise FileNotFoundError(f"Input file not found: {input_path}")

    with open(input_path, "rb") as f:
        plaintext = f.read()

    # Use a fresh random salt and 12-byte nonce for every encryption
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt, iterations=iterations)

    header = MAGIC + salt + nonce
    # Bind the header as associated data so tampering with it also fails verification
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, associated_data=header)

    with open(output_path, "wb") as f:
        f.write(header)
        f.write(ciphertext)

    return len(plaintext)
