"""Application configuration for the File Encryption and Decryption Tool."""

import os


BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY") or os.urandom(32).hex()

    INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
    DATABASE_PATH = os.path.join(INSTANCE_DIR, "database.db")

    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
    ENCRYPTED_FOLDER = os.path.join(BASE_DIR, "encrypted_files")
    DECRYPTED_FOLDER = os.path.join(BASE_DIR, "decrypted_files")

    MAX_CONTENT_LENGTH = 25 * 1024 * 1024  # 25 MB upload limit
    ALLOWED_EXTENSIONS = {
        "txt", "pdf", "png", "jpg", "jpeg", "gif", "bmp", "webp", "svg",
        "csv", "tsv", "json", "xml", "yaml", "yml", "md", "rtf", "log", "html", "diff",
        "doc", "docx", "xls", "xlsx", "ppt", "pptx",
        "zip", "tar", "gz", "7z",
        "mp3", "mp4", "wav",
    }

    ALGORITHM_NAME = "AES-256-GCM"
    PBKDF2_ITERATIONS = 200_000
