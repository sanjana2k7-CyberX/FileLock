import io
import os
import pytest

from app import create_app
from encryption import decrypt_file, encrypt_file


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


def test_decrypt_with_correct_password(tmp_path):
    src = tmp_path / "doc.txt"
    enc = tmp_path / "doc.txt.enc"
    out = tmp_path / "doc_restored.txt"
    original = b"Confidential internship report 2026"
    src.write_bytes(original)

    encrypt_file(str(src), str(enc), "CorrectHorse42", iterations=1000)
    decrypt_file(str(enc), str(out), "CorrectHorse42", iterations=1000)

    assert out.read_bytes() == original


def test_decrypt_wrong_password_writes_no_output(tmp_path):
    src = tmp_path / "doc.txt"
    enc = tmp_path / "doc.txt.enc"
    out = tmp_path / "should_not_exist.txt"
    src.write_bytes(b"Private record")

    encrypt_file(str(src), str(enc), "RightPass", iterations=1000)

    with pytest.raises(ValueError, match="Incorrect password"):
        decrypt_file(str(enc), str(out), "WrongPass", iterations=1000)
    assert not out.exists()


def test_decrypt_tampered_ciphertext_fails(tmp_path):
    src = tmp_path / "data.txt"
    enc = tmp_path / "data.txt.enc"
    out = tmp_path / "tampered_out.txt"
    src.write_bytes(b"Authentic message")

    encrypt_file(str(src), str(enc), "Pass1234", iterations=1000)
    data = bytearray(enc.read_bytes())
    data[-1] ^= 0xFF
    enc.write_bytes(bytes(data))

    with pytest.raises(ValueError):
        decrypt_file(str(enc), str(out), "Pass1234", iterations=1000)
    assert not out.exists()


def test_decrypt_tampered_header_fails(tmp_path):
    src = tmp_path / "data.txt"
    enc = tmp_path / "data.txt.enc"
    out = tmp_path / "header_out.txt"
    src.write_bytes(b"Header bound message")

    encrypt_file(str(src), str(enc), "Pass1234", iterations=1000)
    data = bytearray(enc.read_bytes())
    data[10] ^= 0x01
    enc.write_bytes(bytes(data))

    with pytest.raises(ValueError):
        decrypt_file(str(enc), str(out), "Pass1234", iterations=1000)
    assert not out.exists()


def test_decrypt_invalid_file_format(tmp_path):
    fake = tmp_path / "fake.enc"
    out = tmp_path / "out.txt"
    fake.write_bytes(b"not really encrypted")

    with pytest.raises(ValueError, match="Invalid or corrupted"):
        decrypt_file(str(fake), str(out), "AnyPass", iterations=1000)
    assert not out.exists()


def test_web_full_roundtrip_and_history(test_app):
    client = test_app.test_client()
    original = b"Hello from Flask integration test!\nLine 2."

    enc_res = client.post(
        "/encrypt",
        data={
            "file": (io.BytesIO(original), "notes.txt"),
            "password": "myPassword!",
            "confirm_password": "myPassword!",
        },
        content_type="multipart/form-data",
    )
    assert enc_res.status_code == 200

    dl_enc = client.get("/download/1")
    assert dl_enc.status_code == 200
    assert original not in dl_enc.data

    bad_dec = client.post(
        "/decrypt",
        data={"file": (io.BytesIO(dl_enc.data), "notes.txt.enc"), "password": "wrong"},
        content_type="multipart/form-data",
    )
    assert bad_dec.status_code == 400
    assert b"Incorrect password" in bad_dec.data
    assert len(os.listdir(test_app.config["DECRYPTED_FOLDER"])) == 0

    ok_dec = client.post(
        "/decrypt",
        data={"file": (io.BytesIO(dl_enc.data), "notes.txt.enc"), "password": "myPassword!"},
        content_type="multipart/form-data",
    )
    assert ok_dec.status_code == 200

    dl_dec = client.get("/download/3")
    assert dl_dec.status_code == 200
    assert dl_dec.data == original

    assert client.get("/").status_code == 200
    hist = client.get("/history?filter=Failed")
    assert hist.status_code == 200
    assert b"Failed" in hist.data
    assert client.get("/download/2").status_code == 404


def test_web_decrypt_rejects_non_enc_extension(test_app):
    client = test_app.test_client()
    res = client.post(
        "/decrypt",
        data={"file": (io.BytesIO(b"abc"), "plain.txt"), "password": "pass"},
        content_type="multipart/form-data",
    )
    assert res.status_code == 400
    assert b".enc" in res.data
