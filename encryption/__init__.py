"""AES-256-GCM file encryption and decryption package.

Encrypted file layout (.enc):
    [5 bytes: magic header b"FENC1"]
    [16 bytes: random salt]
    [12 bytes: random nonce]
    [remaining bytes: AES-GCM ciphertext + 16-byte authentication tag]
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"FENC1"
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32  # 256 bits
TAG_SIZE = 16
HEADER_SIZE = len(MAGIC) + SALT_SIZE + NONCE_SIZE
MIN_ENCRYPTED_SIZE = HEADER_SIZE + TAG_SIZE
DEFAULT_ITERATIONS = 200_000


def derive_key(password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    """Derive a 256-bit AES key from a password and random salt using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


from encryption.encrypt import encrypt_file  # noqa: E402
from encryption.decrypt import decrypt_file  # noqa: E402

__all__ = [
    "MAGIC",
    "SALT_SIZE",
    "NONCE_SIZE",
    "KEY_SIZE",
    "TAG_SIZE",
    "HEADER_SIZE",
    "MIN_ENCRYPTED_SIZE",
    "DEFAULT_ITERATIONS",
    "derive_key",
    "encrypt_file",
    "decrypt_file",
]
