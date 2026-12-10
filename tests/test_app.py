import time

import pytest
from fastapi.testclient import TestClient

from keepalive.app import create_app
from keepalive.mega import LoginResult
from keepalive.vault import VAULT_NAME, Vault

GUARD = {"X-Keepalive": "1"}


class FakeClient:
    def __init__(self, status="ok"):
        self.status = status

    def login(self, email, password):
        return LoginResult(self.status, "refusé")

    def logout(self):
        pass


@pytest.fixture
def make_client(tmp_path):
    def make(fake=None):
        app = create_app(tmp_path, fake or FakeClient(), kdf_n=2**10)
        return TestClient(app, base_url="http://127.0.0.1", headers=GUARD)

    return make


@pytest.fixture
def unlocked(make_client):
    client = make_client()
    assert client.post("/api/create", json={"master": "long enough"}).status_code == 200
    return client


def test_first_launch_creates_then_unlocks(make_client, tmp_path):
    client = make_client()
    assert client.get("/api/status").json() == {"vault_exists": False, "unlocked": False}
    assert client.post("/api/create", json={"master": "short"}).status_code == 422
    assert client.post("/api/create", json={"master": "long enough"}).status_code == 200

    again = make_client()
    assert again.post("/api/unlock", json={"master": "wrong one"}).status_code == 401
    assert again.post("/api/unlock", json={"master": "long enough"}).status_code == 200
    assert (tmp_path / VAULT_NAME).exists()


def test_requests_without_the_guard_header_are_refused(make_client):
    client = make_client()

    response = client.post(
        "/api/create", json={"master": "long enough"}, headers={"X-Keepalive": ""}
    )

    assert response.status_code == 403


def test_foreign_host_header_is_refused(tmp_path):
    client = TestClient(create_app(tmp_path, FakeClient()), base_url="http://evil.example")

    assert client.get("/api/status").status_code == 400


def test_accounts_need_an_unlocked_vault(make_client):
    assert make_client().get("/api/accounts").status_code == 401


def test_import_preview_then_commit(unlocked, tmp_path):
    text = "a@x.com:pw1\nb@x.com;pw2\na@x.com:pw3\nbroken line"

    preview = unlocked.post("/api/import/preview", json={"text": text}).json()
    assert preview["valid"] == ["a@x.com", "b@x.com"]
    assert preview["duplicates"] == ["a@x.com"]
    assert preview["rejected"] == [{"line_number": 4, "reason": "séparateur manquant"}]

    assert unlocked.post("/api/import/commit", json={"text": text}).json() == {"added": 2}
    assert unlocked.post("/api/import/commit", json={"text": text}).json() == {"added": 0}
    vault = Vault.open(tmp_path / VAULT_NAME, "long enough")
    assert [(a.email, a.password) for a in vault.accounts] == [
        ("a@x.com", "pw1"),
        ("b@x.com", "pw2"),
    ]


def test_account_list_never_exposes_passwords(unlocked):
    unlocked.post("/api/accounts", json={"email": "a@x.com", "password": "S3cr3t"})

    body = unlocked.get("/api/accounts").text

    assert "a@x.com" in body
    assert "S3cr3t" not in body


def test_add_validates_and_rejects_duplicates(unlocked):
    add = unlocked.post
    assert add("/api/accounts", json={"email": "nope", "password": "pw"}).status_code == 422
    assert add("/api/accounts", json={"email": "a@x.com", "password": ""}).status_code == 422
    assert add("/api/accounts", json={"email": "a@x.com", "password": "pw"}).status_code == 200
    assert add("/api/accounts", json={"email": "A@X.com", "password": "pw"}).status_code == 409


def test_add_with_a_failed_login_test_is_not_saved(make_client):
    client = make_client(FakeClient("bad_password"))
    client.post("/api/create", json={"master": "long enough"})

    response = client.post(
        "/api/accounts", json={"email": "a@x.com", "password": "pw", "test": True}
    )

    assert response.status_code == 422
    assert "bad_password" in response.json()["detail"]
    assert client.get("/api/accounts").json()["accounts"] == []


def test_add_with_a_successful_test_counts_as_a_login(unlocked):
    unlocked.post("/api/accounts", json={"email": "a@x.com", "password": "pw", "test": True})

    account = unlocked.get("/api/accounts").json()["accounts"][0]

    assert account["last_status"] == "ok"
    assert account["due"] is False


def test_delete_account(unlocked):
    unlocked.post("/api/accounts", json={"email": "a@x.com", "password": "pw"})

    assert unlocked.delete("/api/accounts/A@x.com").status_code == 200
    assert unlocked.delete("/api/accounts/a@x.com").status_code == 404


def test_settings_are_validated(unlocked):
    put = unlocked.put
    ok = {"due_after_days": 20, "pause_min": 5, "pause_max": 10}
    assert put("/api/settings", json=ok).status_code == 200
    assert put("/api/settings", json=ok | {"pause_min": 20}).status_code == 422
    assert put("/api/settings", json=ok | {"due_after_days": 0}).status_code == 422
    assert unlocked.get("/api/accounts").json()["settings"] == ok


def test_tour_runs_to_the_end(unlocked):
    unlocked.put("/api/settings", json={"due_after_days": 30, "pause_min": 0, "pause_max": 0})
    unlocked.post("/api/import/commit", json={"text": "a@x.com:pw\nb@x.com:pw"})

    assert unlocked.post("/api/tour/start", json={}).json() == {"queued": 2}
    for _ in range(100):
        state = unlocked.get("/api/tour").json()
        if state["state"] == "finished":
            break
        time.sleep(0.02)
    assert state["done"] == 2
    assert state["counts"] == {"ok": 2}


def test_unlocking_again_keeps_the_running_tour(unlocked):
    unlocked.put("/api/settings", json={"due_after_days": 30, "pause_min": 5, "pause_max": 5})
    unlocked.post("/api/import/commit", json={"text": "a@x.com:pw\nb@x.com:pw"})
    unlocked.post("/api/tour/start", json={})

    assert unlocked.post("/api/unlock", json={"master": "wrong one"}).status_code == 401
    assert unlocked.post("/api/unlock", json={"master": "long enough"}).status_code == 200

    assert unlocked.get("/api/tour").json()["state"] in ("running", "stopping")
    assert unlocked.post("/api/tour/start", json={}).status_code == 409
    unlocked.post("/api/tour/stop")


def test_changes_are_refused_while_a_tour_runs(unlocked):
    unlocked.put("/api/settings", json={"due_after_days": 30, "pause_min": 5, "pause_max": 5})
    unlocked.post("/api/import/commit", json={"text": "a@x.com:pw\nb@x.com:pw"})
    unlocked.post("/api/tour/start", json={})

    new = {"email": "c@x.com", "password": "pw"}
    assert unlocked.post("/api/accounts", json=new).status_code == 409
    assert unlocked.delete("/api/accounts/a@x.com").status_code == 409
    assert unlocked.post("/api/import/commit", json={"text": "d@x.com:pw"}).status_code == 409
    unlocked.post("/api/tour/stop")


def test_changing_a_refused_password_puts_the_account_back_in_rounds(unlocked):
    unlocked.post("/api/import/commit", json={"text": "a@x.com:old"})
    vault_account = unlocked.get("/api/accounts").json()["accounts"][0]
    assert vault_account["due"] is True

    response = unlocked.put("/api/accounts/a@x.com", json={"password": "new", "test": True})

    assert response.status_code == 200
    account = unlocked.get("/api/accounts").json()["accounts"][0]
    assert account["last_status"] == "ok"
    assert account["due"] is False


def test_change_password_rejects_bad_input_and_unknown_accounts(unlocked):
    unlocked.post("/api/import/commit", json={"text": "a@x.com:old"})

    assert unlocked.put("/api/accounts/a@x.com", json={"password": "-x"}).status_code == 422
    assert unlocked.put("/api/accounts/z@x.com", json={"password": "pw"}).status_code == 404


def test_failed_test_keeps_the_old_password(make_client, tmp_path):
    client = make_client(FakeClient("bad_password"))
    client.post("/api/create", json={"master": "long enough"})
    client.post("/api/import/commit", json={"text": "a@x.com:old"})

    response = client.put("/api/accounts/a@x.com", json={"password": "new", "test": True})

    assert response.status_code == 422
    vault = Vault.open(tmp_path / VAULT_NAME, "long enough")
    assert vault.accounts[0].password == "old"
