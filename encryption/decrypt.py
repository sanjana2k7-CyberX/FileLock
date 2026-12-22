"""File decryption module using AES-256-GCM and PBKDF2-HMAC-SHA256."""

import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from encryption import (
    DEFAULT_ITERATIONS,
    HEADER_SIZE,
    MAGIC,
    MIN_ENCRYPTED_SIZE,
    SALT_SIZE,
    derive_key,
)


def decrypt_file(
    input_path: str,
    output_path: str,
    password: str,
    iterations: int = DEFAULT_ITERATIONS,
) -> int:
    """Decrypt a .enc file into output_path after verifying its authentication tag.

    If decryption or authentication fails, no output file is created.
    Returns the restored file size in bytes.
    """
    if not password:
        raise ValueError("Password cannot be empty.")

    if not os.path.isfile(input_path):
        raise FileNotFoundError(f"Encrypted file not found: {input_path}")

    with open(input_path, "rb") as f:
        blob = f.read()

    if len(blob) < MIN_ENCRYPTED_SIZE or not blob.startswith(MAGIC):
        raise ValueError("Invalid or corrupted encrypted file.")

    magic_len = len(MAGIC)
    salt = blob[magic_len : magic_len + SALT_SIZE]
    nonce = blob[magic_len + SALT_SIZE : HEADER_SIZE]
    header = blob[:HEADER_SIZE]
    ciphertext = blob[HEADER_SIZE:]

    key = derive_key(password, salt, iterations=iterations)

    # Verify and decrypt in memory before writing anything to disk
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, associated_data=header)
    except InvalidTag:
        raise ValueError("Incorrect password or the encrypted file has been modified.")

    with open(output_path, "wb") as f:
        f.write(plaintext)

    return len(plaintext)
