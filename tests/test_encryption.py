import io
import os
import sqlite3
import pytest

from app import create_app
from encryption import MAGIC, decrypt_file, encrypt_file


@pytest.fixture
def test_app(tmp_path):
    return create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret",
            "DATABASE_PATH": str(tmp_path / "test.db"),
            "UPLOAD_FOLDER": str(tmp_path / "uploads"),
            "ENCRYPTED_FOLDER": str(tmp_path / "encrypted"),
            "DECRYPTED_FOLDER": str(tmp_path / "decrypted"),
            "PBKDF2_ITERATIONS": 1000,  # Faster key derivation for unit tests
        }
    )


def test_encrypt_txt_file(tmp_path):
    src = tmp_path / "notes.txt"
    enc = tmp_path / "notes.txt.enc"
    src.write_text("Student Name: Rahul\nRoll Number: 101\n", encoding="utf-8")

    size = encrypt_file(str(src), str(enc), "strongPass123", iterations=1000)

    assert size == src.stat().st_size
    blob = enc.read_bytes()
    assert blob.startswith(MAGIC)
    assert b"Rahul" not in blob


def test_encrypt_pdf_and_image_bytes(tmp_path):
    pdf = tmp_path / "sample.pdf"
    pdf_enc = tmp_path / "sample.pdf.enc"
    pdf.write_bytes(b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF")
    encrypt_file(str(pdf), str(pdf_enc), "pdfPass99", iterations=1000)
    assert pdf_enc.exists()
    assert b"%PDF-1.4" not in pdf_enc.read_bytes()

    png = tmp_path / "photo.png"
    png_enc = tmp_path / "photo.png.enc"
    png_header = b"\x89PNG\r\n\x1a\n" + os.urandom(128)
    png.write_bytes(png_header)
    encrypt_file(str(png), str(png_enc), "imgPass99", iterations=1000)
    assert png_enc.exists()
    assert png_header not in png_enc.read_bytes()


def test_encrypt_same_file_twice_differs(tmp_path):
    src = tmp_path / "secret.txt"
    enc1 = tmp_path / "secret1.enc"
    enc2 = tmp_path / "secret2.enc"
    src.write_bytes(b"same content every time")

    encrypt_file(str(src), str(enc1), "samePassword", iterations=1000)
    encrypt_file(str(src), str(enc2), "samePassword", iterations=1000)

    assert enc1.read_bytes() != enc2.read_bytes()


def test_empty_file_roundtrip(tmp_path):
    src = tmp_path / "empty.txt"
    enc = tmp_path / "empty.txt.enc"
    out = tmp_path / "restored.txt"
    src.write_bytes(b"")

    assert encrypt_file(str(src), str(enc), "emptyPass", iterations=1000) == 0
    assert decrypt_file(str(enc), str(out), "emptyPass", iterations=1000) == 0
    assert out.read_bytes() == b""


def test_empty_password_rejected(tmp_path):
    src = tmp_path / "file.txt"
    enc = tmp_path / "file.txt.enc"
    src.write_bytes(b"data")

    with pytest.raises(ValueError):
        encrypt_file(str(src), str(enc), "", iterations=1000)
    assert not enc.exists()


def test_large_file_roundtrip(tmp_path):
    src = tmp_path / "large.txt"
    enc = tmp_path / "large.txt.enc"
    out = tmp_path / "large_restored.txt"
    payload = os.urandom(2 * 1024 * 1024)  # 2 MB
    src.write_bytes(payload)

    assert encrypt_file(str(src), str(enc), "LargeFilePass!", iterations=1000) == len(payload)
    assert decrypt_file(str(enc), str(out), "LargeFilePass!", iterations=1000) == len(payload)
    assert out.read_bytes() == payload


def test_web_encrypt_validation_and_privacy(test_app):
    client = test_app.test_client()

    res = client.post(
        "/encrypt",
        data={"file": (io.BytesIO(b"MZ..."), "script.exe"), "password": "secret"},
        content_type="multipart/form-data",
    )
    assert res.status_code == 400
    assert b"not supported" in res.data

    res = client.post(
        "/encrypt",
        data={"file": (io.BytesIO(b"hello"), "hello.txt"), "password": ""},
        content_type="multipart/form-data",
    )
    assert res.status_code == 400
    assert b"enter a password" in res.data

    secret_pw = "SuperSecretDoNotStore!"
    res = client.post(
        "/encrypt",
        data={
            "file": (io.BytesIO(b"top secret text"), "report.txt"),
            "password": secret_pw,
            "confirm_password": secret_pw,
        },
        content_type="multipart/form-data",
    )
    assert res.status_code == 200
    assert b"report.txt.enc" in res.data

    db_bytes = open(test_app.config["DATABASE_PATH"], "rb").read()
    assert secret_pw.encode("utf-8") not in db_bytes
    assert b"top secret text" not in db_bytes

    with sqlite3.connect(test_app.config["DATABASE_PATH"]) as conn:
        row = conn.execute(
            "SELECT original_filename, operation_type, operation_status FROM file_operations ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert row == ("report.txt", "Encrypt", "Success")


def test_web_oversized_file_handled_safely(tmp_path):
    small_limit_app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret",
            "DATABASE_PATH": str(tmp_path / "limit.db"),
            "UPLOAD_FOLDER": str(tmp_path / "uploads"),
            "ENCRYPTED_FOLDER": str(tmp_path / "encrypted"),
            "DECRYPTED_FOLDER": str(tmp_path / "decrypted"),
            "MAX_CONTENT_LENGTH": 1024,  # 1 KB limit for test
            "PBKDF2_ITERATIONS": 1000,
        }
    )
    client = small_limit_app.test_client()
    res = client.post(
        "/encrypt",
        data={"file": (io.BytesIO(b"x" * 2048), "big.txt"), "password": "pass123"},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert res.status_code == 200
    assert b"too large" in res.data


@pytest.mark.parametrize(
    "filename,payload",
    [
        ("notes.txt", b"Plain text notes\nLine 2"),
        ("readme.md", b"# Heading\n\n- item 1\n- item 2\n"),
        ("data.csv", b"id,name,score\n1,Alice,95\n2,Bob,88\n"),
        ("config.json", b'{"app": "FileLock", "aes": 256}'),
        ("layout.xml", b"<root><item id='1'>ok</item></root>"),
        ("settings.yaml", b"theme: light\nmax_mb: 25\n"),
        ("changes.diff", b"--- a/file.txt\n+++ b/file.txt\n@@ -1 +1 @@\n-old\n+new\n"),
        ("report.pdf", b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"),
        ("photo.jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01" + os.urandom(64)),
        ("icon.svg", b'<svg xmlns="http://www.w3.org/2000/svg"><circle r="5"/></svg>'),
        ("sheet.xlsx", b"PK\x03\x04" + os.urandom(64)),
        ("archive.zip", b"PK\x03\x04\x14\x00\x00\x00" + os.urandom(64)),
        ("audio.mp3", b"ID3\x03\x00" + os.urandom(64)),
        ("clip.mp4", b"\x00\x00\x00\x18ftypmp42" + os.urandom(64)),
        ("sound.wav", b"RIFF\x24\x00\x00\x00WAVEfmt " + os.urandom(64)),
    ],
)
def test_web_roundtrip_multiple_file_formats(test_app, filename, payload):
    client = test_app.test_client()
    password = "FormatTestPassword!1"

    enc_res = client.post(
        "/encrypt",
        data={
            "file": (io.BytesIO(payload), filename),
            "password": password,
            "confirm_password": password,
        },
        content_type="multipart/form-data",
    )
    assert enc_res.status_code == 200
    assert f"{filename}.enc".encode("utf-8") in enc_res.data

    dl_enc = client.get("/download/1")
    assert dl_enc.status_code == 200
    assert dl_enc.data.startswith(MAGIC)
    assert payload not in dl_enc.data

    dec_res = client.post(
        "/decrypt",
        data={
            "file": (io.BytesIO(dl_enc.data), f"{filename}.enc"),
            "password": password,
        },
        content_type="multipart/form-data",
    )
    assert dec_res.status_code == 200

    dl_dec = client.get("/download/2")
    assert dl_dec.status_code == 200
    assert dl_dec.data == payload

