import errno
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from keepalive import vault as vault_module
from keepalive.app import create_app
from keepalive.mega import LoginResult, MegaCmdMissing
from keepalive.tour import Tour
from keepalive.vault import VAULT_NAME, Account, Vault, VaultWriteError

TOKEN = "test-token"
GUARD = {"X-Keepalive": TOKEN}
WRITE_MESSAGE = "impossible d'enregistrer coffre.kv : accès refusé. Réessayez dans un moment."


class OkClient:
    def login(self, email, password):
        return LoginResult("ok", "")

    def logout(self):
        pass


def refuse_save(self):
    raise VaultWriteError(WRITE_MESSAGE)


@pytest.fixture
def client(tmp_path):
    app = create_app(tmp_path, OkClient(), kdf_n=2**14, token=TOKEN)
    return TestClient(
        app, base_url="http://127.0.0.1", headers=GUARD, raise_server_exceptions=False
    )


def test_route_save_error_returns_french_detail(client, monkeypatch):
    client.post("/api/create", json={"master": "long enough"})
    monkeypatch.setattr(Vault, "save", refuse_save)

    response = client.post("/api/accounts", json={"email": "a@x.com", "password": "pw"})

    assert response.status_code == 500
    assert response.json() == {"detail": WRITE_MESSAGE}
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["content-security-policy"] == "frame-ancestors 'none'"


def test_save_error_does_not_leave_the_vault_locked_for_writing(client, monkeypatch):
    client.post("/api/create", json={"master": "long enough"})
    with monkeypatch.context() as patch:
        patch.setattr(Vault, "save", refuse_save)
        client.post("/api/accounts", json={"email": "a@x.com", "password": "pw"})

    # The lock was released: the next change goes through.
    response = client.post("/api/accounts", json={"email": "b@x.com", "password": "pw"})

    assert response.status_code == 200


def test_tour_save_error_ends_with_message(tmp_path, monkeypatch):
    vault = Vault.create(tmp_path / VAULT_NAME, "master", n=2**14)
    vault.accounts = [Account("a@x.com", "pw")]
    tour = Tour(vault, OkClient(), threading.Lock())
    monkeypatch.setattr(Vault, "save", refuse_save)

    tour.run(tour.select())

    assert tour.progress.state == "finished"
    assert tour.progress.end_reason == WRITE_MESSAGE


def test_unexpected_error_is_json(client, monkeypatch):
    client.post("/api/create", json={"master": "long enough"})

    def boom(self):
        raise RuntimeError("boom")

    monkeypatch.setattr(Vault, "save", boom)

    response = client.post("/api/accounts", json={"email": "a@x.com", "password": "pw"})

    assert response.status_code == 500
    assert response.json() == {
        "detail": "erreur inattendue (RuntimeError), "
        "le détail est dans la fenêtre noire de keepalive"
    }
    assert response.headers["x-frame-options"] == "DENY"


class CountingClient(OkClient):
    def __init__(self):
        self.logins = []

    def login(self, email, password):
        self.logins.append(email)
        return LoginResult("ok", "")


def three_accounts_vault(tmp_path):
    vault = Vault.create(tmp_path / VAULT_NAME, "master", n=2**14)
    vault.accounts = [Account(f"{n}@x.com", "pw") for n in "abc"]
    return vault


def test_tour_save_error_does_not_try_the_next_account(tmp_path, monkeypatch):
    vault = three_accounts_vault(tmp_path)
    mega = CountingClient()
    tour = Tour(vault, mega, threading.Lock())
    monkeypatch.setattr(Vault, "save", refuse_save)

    tour.run(tour.select())

    assert mega.logins == ["a@x.com"]
    assert tour.progress.done == 0


def test_tour_save_error_releases_the_lock_and_stops_the_tour(tmp_path, monkeypatch):
    vault = three_accounts_vault(tmp_path)
    lock = threading.Lock()
    tour = Tour(vault, OkClient(), lock)
    monkeypatch.setattr(Vault, "save", refuse_save)

    tour.run(tour.select())

    assert lock.acquire(blocking=False)
    lock.release()
    assert tour.running is False
    assert tour.snapshot()["current"] is None


def test_tour_save_error_logs_out_of_mega(tmp_path, monkeypatch):
    events = []

    class Recording(OkClient):
        def login(self, email, password):
            events.append("login")
            return LoginResult("ok", "")

        def logout(self):
            events.append("logout")

    vault = three_accounts_vault(tmp_path)
    tour = Tour(vault, Recording(), threading.Lock())
    monkeypatch.setattr(Vault, "save", refuse_save)

    tour.run(tour.select())

    assert events[-1] == "logout"


def test_tour_started_from_the_api_reports_save_error(client, monkeypatch):
    client.post("/api/create", json={"master": "long enough"})
    client.post("/api/accounts", json={"email": "a@x.com", "password": "pw"})
    monkeypatch.setattr(Vault, "save", refuse_save)

    client.post("/api/tour/start", json={})
    deadline = time.monotonic() + 5
    while client.get("/api/tour").json()["state"] != "finished":
        assert time.monotonic() < deadline
        time.sleep(0.02)

    assert client.get("/api/tour").json()["end_reason"] == WRITE_MESSAGE
    monkeypatch.undo()
    assert (
        client.put(
            "/api/settings", json={"due_after_days": 5, "pause_min": 0, "pause_max": 0}
        ).status_code
        == 200
    )


def test_tour_missing_megacmd_ends_with_its_message(tmp_path):
    class Missing(OkClient):
        def logout(self):
            raise MegaCmdMissing("MEGAcmd est introuvable")

    vault = three_accounts_vault(tmp_path)
    tour = Tour(vault, Missing(), threading.Lock())

    tour.run(tour.select())

    assert tour.progress.state == "finished"
    assert tour.progress.end_reason == "MEGAcmd est introuvable"


@pytest.mark.parametrize(
    ("method", "url", "body"),
    [
        ("post", "/api/import/commit", {"text": "n@x.com:pw"}),
        ("put", "/api/accounts/a@x.com", {"password": "new"}),
        ("delete", "/api/accounts/a@x.com", None),
        ("put", "/api/settings", {"due_after_days": 9, "pause_min": 1, "pause_max": 2}),
    ],
)
def test_every_editing_route_answers_save_error_in_french(client, monkeypatch, method, url, body):
    client.post("/api/create", json={"master": "long enough"})
    client.post("/api/accounts", json={"email": "a@x.com", "password": "pw"})
    monkeypatch.setattr(Vault, "save", refuse_save)

    response = client.request(method, url, json=body)

    assert response.status_code == 500
    assert response.json() == {"detail": WRITE_MESSAGE}


def test_disk_full_while_saving_names_the_cause(client, monkeypatch, tmp_path):
    client.post("/api/create", json={"master": "long enough"})

    def full(source, target):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(vault_module, "_swap", full)

    response = client.post("/api/accounts", json={"email": "a@x.com", "password": "pw"})

    assert response.status_code == 500
    assert "disque plein" in response.json()["detail"]


def test_failed_add_leaves_no_ghost_account_and_can_be_retried(client, monkeypatch):
    client.post("/api/create", json={"master": "long enough"})
    with monkeypatch.context() as patch:
        patch.setattr(Vault, "save", refuse_save)
        client.post("/api/accounts", json={"email": "a@x.com", "password": "pw"})

    assert client.get("/api/accounts").json()["accounts"] == []
    assert (
        client.post("/api/accounts", json={"email": "a@x.com", "password": "pw"}).status_code == 200
    )


def test_failed_import_adds_nothing_in_memory(client, monkeypatch):
    client.post("/api/create", json={"master": "long enough"})
    monkeypatch.setattr(Vault, "save", refuse_save)

    client.post("/api/import/commit", json={"text": "n@x.com:pw"})

    assert client.get("/api/accounts").json()["accounts"] == []


def test_unexpected_error_never_echoes_the_password(client, monkeypatch):
    client.post("/api/create", json={"master": "long enough"})
    secret = "s3cret-pässword"

    def boom(self):
        raise RuntimeError(f"cannot store {secret}")

    monkeypatch.setattr(Vault, "save", boom)

    response = client.post("/api/accounts", json={"email": "a@x.com", "password": secret})

    assert response.status_code == 500
    assert secret not in response.text
    assert set(response.json()) == {"detail"}


def test_unexpected_error_on_unlock_does_not_echo_the_master(client, monkeypatch):
    client.post("/api/create", json={"master": "long enough"})

    def boom(path, master):
        raise ValueError(master)

    monkeypatch.setattr(Vault, "open", staticmethod(boom))

    response = client.post("/api/unlock", json={"master": "long enough"})

    assert response.status_code == 500
    assert "long enough" not in response.text


def test_failed_delete_keeps_the_account_in_memory(client, monkeypatch):
    client.post("/api/create", json={"master": "long enough"})
    client.post("/api/accounts", json={"email": "a@x.com", "password": "pw"})
    with monkeypatch.context() as patch:
        patch.setattr(Vault, "save", refuse_save)
        assert client.delete("/api/accounts/a@x.com").status_code == 500

    emails = [a["email"] for a in client.get("/api/accounts").json()["accounts"]]
    assert emails == ["a@x.com"]


def test_failed_settings_change_keeps_the_old_settings(client, monkeypatch):
    client.post("/api/create", json={"master": "long enough"})
    before = client.get("/api/accounts").json()["settings"]
    with monkeypatch.context() as patch:
        patch.setattr(Vault, "save", refuse_save)
        body = {"due_after_days": 7, "pause_min": 1, "pause_max": 2}
        assert client.put("/api/settings", json=body).status_code == 500

    assert client.get("/api/accounts").json()["settings"] == before


def test_failed_password_change_keeps_the_old_password(client, monkeypatch, tmp_path):
    client.post("/api/create", json={"master": "long enough"})
    client.post("/api/accounts", json={"email": "a@x.com", "password": "old"})
    with monkeypatch.context() as patch:
        patch.setattr(Vault, "save", refuse_save)
        client.put("/api/accounts/a@x.com", json={"password": "new"})

    reopened = Vault.open(tmp_path / VAULT_NAME, "long enough")
    assert reopened.accounts[0].password == "old"


def test_unreadable_vault_on_unlock_names_the_file(client, monkeypatch, tmp_path):
    client.post("/api/create", json={"master": "long enough"})

    def denied(self, encoding=None):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "read_text", denied)

    response = client.post("/api/unlock", json={"master": "long enough"})

    assert response.status_code == 500
    assert VAULT_NAME in response.json()["detail"]
    assert "accès refusé" in response.json()["detail"]
