import base64
import json

import pytest
from fastapi.testclient import TestClient

from keepalive import vault as vault_module
from keepalive.app import create_app
from keepalive.vault import VAULT_NAME, Vault, backup_path

TOKEN = "test-token"
GUARD = {"X-Keepalive": TOKEN}


class Idle:
    def login(self, email, password):
        raise AssertionError("no login expected")

    def logout(self):
        pass


@pytest.fixture
def client(tmp_path):
    app = create_app(tmp_path, Idle(), kdf_n=2**14, token=TOKEN)
    return TestClient(app, base_url="http://127.0.0.1", headers=GUARD)


@pytest.fixture
def lost_vault(tmp_path):
    """A vault whose file went missing while its .bak stayed: master is 'long enough'."""
    path = tmp_path / VAULT_NAME
    Vault.create(path, "long enough", n=2**14)
    path.rename(backup_path(path))
    return path


def test_status_reports_backup(client, lost_vault):
    body = client.get("/api/status").json()

    assert body["vault_exists"] is False
    assert body["backup_exists"] is True


def test_create_refused_when_backup_exists(client, lost_vault):
    response = client.post("/api/create", json={"master": "another master"})

    assert response.status_code == 409
    assert "restaurez-la" in response.json()["detail"]
    assert response.headers["x-frame-options"] == "DENY"
    assert not lost_vault.exists()


def test_restore_then_unlock(client, lost_vault):
    assert client.post("/api/restore").json() == {"ok": True}

    assert lost_vault.exists() and backup_path(lost_vault).exists()
    assert client.post("/api/unlock", json={"master": "long enough"}).status_code == 200


def test_restore_refused_when_vault_exists(client, lost_vault):
    client.post("/api/restore")

    response = client.post("/api/restore")

    assert response.status_code == 409
    assert response.json() == {"detail": "un coffre existe déjà"}


def test_restore_without_backup_is_404(client):
    response = client.post("/api/restore")

    assert response.status_code == 404
    assert response.json() == {"detail": "aucune sauvegarde"}


def test_restore_corrupt_backup_is_500_with_detail(client, lost_vault):
    backup_path(lost_vault).write_bytes(b"garbage")

    response = client.post("/api/restore")

    assert response.status_code == 500
    assert response.json()["detail"]
    assert not lost_vault.exists()


def test_restore_needs_the_token(client, lost_vault):
    response = client.post("/api/restore", headers={"X-Keepalive": "wrong"})

    assert response.status_code == 403


def test_restore_then_create_is_refused(client, lost_vault):
    client.post("/api/restore")

    response = client.post("/api/create", json={"master": "another master"})

    assert response.status_code == 409
    assert response.json() == {"detail": "un coffre existe déjà"}
    assert client.post("/api/unlock", json={"master": "long enough"}).status_code == 200


def test_restore_ignores_a_backup_set_aside(client, tmp_path):
    (tmp_path / f"{VAULT_NAME}.bak-20260101-120000").write_bytes(b"whatever")

    assert client.get("/api/status").json()["backup_exists"] is False
    assert client.post("/api/restore").status_code == 404
    assert not (tmp_path / VAULT_NAME).exists()


def test_restore_prefers_the_current_backup_over_one_set_aside(client, lost_vault):
    aside = lost_vault.with_name(f"{VAULT_NAME}.bak-20260101-120000")
    aside.write_bytes(b"other vault")

    assert client.post("/api/restore").status_code == 200

    assert aside.read_bytes() == b"other vault"
    assert client.post("/api/unlock", json={"master": "long enough"}).status_code == 200


def test_unlock_after_restore_with_another_master_is_401(client, lost_vault):
    client.post("/api/restore")

    response = client.post("/api/unlock", json={"master": "not the master"})

    assert response.status_code == 401
    assert response.json() == {"detail": "mot de passe maître incorrect"}
    assert client.get("/api/status").json()["unlocked"] is False


def test_restore_twice_in_a_row_keeps_the_vault_intact(client, lost_vault):
    first = client.post("/api/restore")
    second = client.post("/api/restore")

    assert (first.status_code, second.status_code) == (200, 409)
    assert client.post("/api/unlock", json={"master": "long enough"}).status_code == 200


def test_restore_while_the_vault_is_open_in_memory_is_409_when_file_exists(client, tmp_path):
    client.post("/api/create", json={"master": "long enough"})
    client.post("/api/accounts", json={"email": "a@x.com", "password": "pw"})
    assert backup_path(tmp_path / VAULT_NAME).exists()

    response = client.post("/api/restore")

    assert response.status_code == 409
    assert response.json()["detail"] == "le coffre est déjà ouvert"
    assert [a["email"] for a in client.get("/api/accounts").json()["accounts"]] == ["a@x.com"]


@pytest.mark.parametrize("content", [b"", b"{", b'{"version": 1}', "é".encode()])
def test_restore_unusable_backup_is_500_and_leaves_no_vault(client, lost_vault, content):
    backup_path(lost_vault).write_bytes(content)

    response = client.post("/api/restore")

    assert response.status_code == 500
    assert response.json()["detail"]
    assert not lost_vault.exists()
    assert backup_path(lost_vault).read_bytes() == content


def test_restore_unreadable_backup_is_500_with_advice(client, tmp_path):
    backup_path(tmp_path / VAULT_NAME).mkdir()

    response = client.post("/api/restore")

    assert response.status_code == 500
    assert "réessayez" in response.json()["detail"]
    assert response.headers["x-frame-options"] == "DENY"


def test_restore_write_failure_keeps_backup_and_can_be_retried(client, lost_vault, monkeypatch):
    original = vault_module._swap

    def refuse(source, target):
        raise PermissionError("locked")

    monkeypatch.setattr(vault_module, "_swap", refuse)
    failed = client.post("/api/restore")
    monkeypatch.setattr(vault_module, "_swap", original)

    assert failed.status_code == 500
    assert "accès refusé" in failed.json()["detail"]
    assert not lost_vault.exists() and backup_path(lost_vault).exists()
    assert client.post("/api/restore").status_code == 200


def test_restore_backup_with_valid_header_and_damaged_content_fails_cleanly_on_unlock(
    client, lost_vault
):
    stored = json.loads(backup_path(lost_vault).read_bytes())
    cipher = bytearray(base64.b64decode(stored["ciphertext"]))
    cipher[0] ^= 0xFF
    stored["ciphertext"] = base64.b64encode(bytes(cipher)).decode()
    backup_path(lost_vault).write_bytes(json.dumps(stored).encode())
    assert client.post("/api/restore").status_code == 200

    response = client.post("/api/unlock", json={"master": "long enough"})

    assert response.status_code in (401, 500)
    assert response.json()["detail"]


def test_damaged_backup_message_says_what_to_do_and_create_stays_refused(client, lost_vault):
    backup_path(lost_vault).write_bytes(b"garbage")

    detail = client.post("/api/restore").json()["detail"]

    assert "abîmée" in detail and "ne créez pas de nouveau coffre" in detail
    assert client.post("/api/create", json={"master": "another master"}).status_code == 409


def test_restore_refused_while_a_vault_is_open(client, tmp_path):
    client.post("/api/create", json={"master": "long enough"})
    backup_path(tmp_path / VAULT_NAME).write_bytes(b"x")

    assert client.post("/api/restore").status_code == 409


def test_unreadable_vault_with_sound_backup_says_to_close_and_call(client, lost_vault):
    lost_vault.write_text("{", encoding="utf-8")

    response = client.post("/api/unlock", json={"master": "long enough"})

    assert response.status_code == 500
    assert "fermez keepalive" in response.json()["detail"]
    assert lost_vault.read_text(encoding="utf-8") == "{"  # nothing was touched


def test_unreadable_vault_with_unreadable_backup_keeps_the_plain_message(client, lost_vault):
    lost_vault.write_text("{", encoding="utf-8")
    backup_path(lost_vault).write_text("{", encoding="utf-8")

    response = client.post("/api/unlock", json={"master": "long enough"})

    assert response.status_code == 500
    assert "illisible" in response.json()["detail"]


def _damage(path, content=b"{"):
    path.write_bytes(content)


def test_unreadable_vault_with_missing_backup_keeps_the_plain_message(client, tmp_path):
    client.post("/api/create", json={"master": "long enough"})
    _damage(tmp_path / VAULT_NAME)
    assert not backup_path(tmp_path / VAULT_NAME).exists()

    response = client.post("/api/unlock", json={"master": "long enough"})

    assert response.status_code == 500
    assert "fermez keepalive" not in response.json()["detail"]
    assert "illisible" in response.json()["detail"]


def test_unreadable_vault_with_backup_of_another_master_still_calls_the_installer(client, tmp_path):
    path = tmp_path / VAULT_NAME
    Vault.create(path, "other master", n=2**14)
    path.rename(backup_path(path))
    _damage(path)

    response = client.post("/api/unlock", json={"master": "long enough"})

    assert response.status_code == 500
    assert "fermez keepalive" in response.json()["detail"]


def test_unreadable_vault_with_truncated_backup_keeps_the_plain_message(client, tmp_path):
    path = tmp_path / VAULT_NAME
    Vault.create(path, "long enough", n=2**14)
    raw = path.read_bytes()
    _damage(path)
    backup_path(path).write_bytes(raw[: len(raw) // 2])

    response = client.post("/api/unlock", json={"master": "long enough"})

    assert response.status_code == 500
    assert "fermez keepalive" not in response.json()["detail"]


def test_unreadable_vault_with_binary_garbage_backup_keeps_the_plain_message(client, tmp_path):
    path = tmp_path / VAULT_NAME
    _damage(path)
    backup_path(path).write_bytes(b"\xff\xfe\x00garbage")

    response = client.post("/api/unlock", json={"master": "long enough"})

    assert response.status_code == 500
    assert "fermez keepalive" not in response.json()["detail"]


def test_unreadable_vault_check_leaves_both_files_and_their_mtimes_untouched(client, tmp_path):
    import os

    path = tmp_path / VAULT_NAME
    Vault.create(path, "long enough", n=2**14)
    backup_path(path).write_bytes(path.read_bytes())
    _damage(path)
    for p in (path, backup_path(path)):
        os.utime(p, ns=(1_000_000_000, 1_000_000_000))
    before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in tmp_path.iterdir()}

    for _ in range(2):
        assert client.post("/api/unlock", json={"master": "long enough"}).status_code == 500

    after = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in tmp_path.iterdir()}
    assert after == before


def test_unreadable_vault_with_unreadable_backup_file_is_not_called_sound(
    client, tmp_path, monkeypatch
):
    from pathlib import Path

    path = tmp_path / VAULT_NAME
    Vault.create(path, "long enough", n=2**14)
    backup_path(path).write_bytes(path.read_bytes())
    _damage(path)
    real = Path.read_text

    def deny_backup(self, *a, **k):
        if self.suffix == ".bak":
            raise PermissionError(13, "denied")
        return real(self, *a, **k)

    monkeypatch.setattr(Path, "read_text", deny_backup)

    response = client.post("/api/unlock", json={"master": "long enough"})

    assert response.status_code == 500
    assert "fermez keepalive" not in response.json()["detail"]


def test_restore_while_open_says_already_open_and_changes_no_file(client, tmp_path):
    path = tmp_path / VAULT_NAME
    client.post("/api/create", json={"master": "long enough"})
    backup_path(path).write_bytes(b"x")
    before = (path.read_bytes(), backup_path(path).read_bytes())

    response = client.post("/api/restore")

    assert response.status_code == 409
    assert response.json()["detail"] == "le coffre est déjà ouvert"
    assert (path.read_bytes(), backup_path(path).read_bytes()) == before


def test_restore_after_quit_stays_refused_and_touches_nothing(tmp_path):
    quits = []
    app = create_app(tmp_path, Idle(), kdf_n=2**14, token=TOKEN, on_quit=lambda: quits.append(1))
    client = TestClient(app, base_url="http://127.0.0.1", headers=GUARD)
    path = tmp_path / VAULT_NAME
    client.post("/api/create", json={"master": "long enough"})
    backup_path(path).write_bytes(b"x")

    assert client.post("/api/quit").status_code == 200
    response = client.post("/api/restore")

    assert quits == [1]
    assert response.status_code == 409
    assert backup_path(path).read_bytes() == b"x"


def test_restore_in_a_second_app_after_quit_works_when_the_vault_file_is_gone(tmp_path):
    first = create_app(tmp_path, Idle(), kdf_n=2**14, token=TOKEN, on_quit=lambda: None)
    c1 = TestClient(first, base_url="http://127.0.0.1", headers=GUARD)
    c1.post("/api/create", json={"master": "long enough"})
    path = tmp_path / VAULT_NAME
    backup_path(path).write_bytes(path.read_bytes())
    c1.post("/api/quit")
    path.unlink()
    second = create_app(tmp_path, Idle(), kdf_n=2**14, token=TOKEN)
    c2 = TestClient(second, base_url="http://127.0.0.1", headers=GUARD)

    assert c2.post("/api/restore").status_code == 200
    assert c2.post("/api/unlock", json={"master": "long enough"}).status_code == 200


def test_binary_garbage_vault_file_gives_the_unreadable_message(client, tmp_path):
    (tmp_path / VAULT_NAME).write_bytes(b"\xff\xfe\x00garbage")

    response = client.post("/api/unlock", json={"master": "long enough"})

    assert response.status_code == 500
    assert "illisible" in response.json()["detail"]


def test_unreadable_vault_from_a_read_error_keeps_the_retry_message(
    client, lost_vault, monkeypatch
):
    from pathlib import Path

    real = Path.read_text

    def denied(self, encoding=None):
        if self.name == VAULT_NAME:
            raise PermissionError(13, "Permission denied")
        return real(self, encoding=encoding)

    lost_vault.write_text("{", encoding="utf-8")  # a sound .bak sits next to it
    monkeypatch.setattr(Path, "read_text", denied)

    response = client.post("/api/unlock", json={"master": "long enough"})

    assert response.status_code == 500
    assert "réessayez" in response.json()["detail"]
    assert "fermez keepalive" not in response.json()["detail"]
