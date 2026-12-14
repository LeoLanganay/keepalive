import re
import time

import pytest
from fastapi.testclient import TestClient

from keepalive.app import create_app
from keepalive.mega import LoginResult
from keepalive.vault import VAULT_NAME, Vault, WrongPassword

TOKEN = "test-token"
GUARD = {"X-Keepalive": TOKEN}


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
        app = create_app(tmp_path, fake or FakeClient(), kdf_n=2**14, token=TOKEN)
        return TestClient(app, base_url="http://127.0.0.1", headers=GUARD)

    return make


@pytest.fixture
def unlocked(make_client):
    client = make_client()
    assert client.post("/api/create", json={"master": "long enough"}).status_code == 200
    return client


def test_first_launch_creates_then_unlocks(make_client, tmp_path):
    client = make_client()
    assert client.get("/api/status").json() == {
        "app": "keepalive",
        "vault_exists": False,
        "backup_exists": False,
        "unlocked": False,
    }
    assert client.post("/api/create", json={"master": "short"}).status_code == 422
    assert client.post("/api/create", json={"master": "long enough"}).status_code == 200

    again = make_client()
    assert again.post("/api/unlock", json={"master": "wrong one"}).status_code == 401
    assert again.post("/api/unlock", json={"master": "long enough"}).status_code == 200
    assert (tmp_path / VAULT_NAME).exists()


def test_change_without_token_is_refused(make_client):
    client = make_client()

    response = client.post(
        "/api/create", json={"master": "long enough"}, headers={"X-Keepalive": ""}
    )

    assert response.status_code == 403
    assert "rechargez la page" in response.json()["detail"]


def test_old_guard_value_is_refused(make_client):
    client = make_client()

    response = client.post("/api/quit", headers={"X-Keepalive": "1"})

    assert response.status_code == 403


def test_page_embeds_token_and_is_not_cached(make_client):
    response = make_client().get("/")

    assert 'name="keepalive-token" content="test-token"' in response.text
    assert "__KEEPALIVE_TOKEN__" not in response.text
    assert response.headers["cache-control"] == "no-store"


def test_each_app_gets_its_own_token(tmp_path):
    def page_token():
        client = TestClient(create_app(tmp_path, FakeClient()), base_url="http://127.0.0.1")
        return re.search(r'keepalive-token" content="([^"]+)"', client.get("/").text).group(1)

    first, second = page_token(), page_token()

    assert first != second
    assert len(first) >= 32


def test_responses_forbid_framing(make_client):
    client = make_client()
    refused = client.post("/api/quit", headers={"X-Keepalive": ""})

    for response in (client.get("/"), client.get("/api/status"), refused):
        assert response.headers["content-security-policy"] == "frame-ancestors 'none'"
        assert response.headers["x-frame-options"] == "DENY"


def test_status_identifies_keepalive(make_client):
    assert make_client().get("/api/status").json()["app"] == "keepalive"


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


MUTATING_ROUTES = [
    ("POST", "/api/create", {"master": "long enough"}),
    ("POST", "/api/unlock", {"master": "long enough"}),
    ("POST", "/api/accounts", {"email": "a@x.com", "password": "pw"}),
    ("PUT", "/api/accounts/a@x.com", {"password": "pw"}),
    ("DELETE", "/api/accounts/a@x.com", None),
    ("POST", "/api/import/preview", {"text": "a@x.com:pw"}),
    ("POST", "/api/import/commit", {"text": "a@x.com:pw"}),
    ("PUT", "/api/settings", {"due_after_days": 20, "pause_min": 1, "pause_max": 2}),
    ("POST", "/api/tour/start", {}),
    ("POST", "/api/tour/pause", None),
    ("POST", "/api/tour/resume", None),
    ("POST", "/api/tour/stop", None),
    ("POST", "/api/quit", None),
]


@pytest.mark.parametrize(("method", "path", "body"), MUTATING_ROUTES)
@pytest.mark.parametrize("sent", [None, "", "wrong", "test-token ", " test-token", "TEST-TOKEN"])
def test_every_mutating_route_refuses_a_bad_token(unlocked, method, path, body, sent):
    headers = {} if sent is None else {"X-Keepalive": sent}
    client = unlocked
    if sent is None:
        client.headers.pop("X-Keepalive")

    response = client.request(method, path, json=body, headers=headers)

    assert response.status_code == 403
    assert response.json() == {
        "detail": "keepalive a redémarré ou la page est trop ancienne : rechargez la page."
    }


def test_refused_requests_change_nothing(unlocked, tmp_path):
    client = unlocked
    client.headers.pop("X-Keepalive")

    client.post("/api/accounts", json={"email": "a@x.com", "password": "pw"})
    client.post("/api/import/commit", json={"text": "b@x.com:pw"})
    client.put("/api/settings", json={"due_after_days": 1, "pause_min": 0, "pause_max": 0})

    client.headers["X-Keepalive"] = TOKEN
    body = client.get("/api/accounts").json()
    assert body["accounts"] == []
    assert body["settings"]["due_after_days"] != 1


def test_quit_callback_is_not_called_without_the_token(tmp_path):
    quits = []
    app = create_app(tmp_path, FakeClient(), on_quit=lambda: quits.append(1), token=TOKEN)
    client = TestClient(app, base_url="http://127.0.0.1")

    assert client.post("/api/quit").status_code == 403
    assert quits == []
    assert client.post("/api/quit", headers=GUARD).status_code == 200
    assert quits == [1]


def test_token_from_another_start_is_refused(tmp_path):
    old = create_app(tmp_path, FakeClient(), kdf_n=2**14)
    new = create_app(tmp_path, FakeClient(), kdf_n=2**14)
    old_client = TestClient(old, base_url="http://127.0.0.1")
    new_client = TestClient(new, base_url="http://127.0.0.1")
    old_token = re.search(r'keepalive-token" content="([^"]+)"', old_client.get("/").text)[1]

    response = new_client.post("/api/quit", headers={"X-Keepalive": old_token})

    assert response.status_code == 403


def test_non_ascii_token_header_is_refused_not_a_server_error(make_client):
    response = make_client().post("/api/quit", headers={"X-Keepalive": "été".encode()})

    assert response.status_code == 403


def test_empty_token_never_matches_an_empty_header(tmp_path):
    app = create_app(tmp_path, FakeClient(), kdf_n=2**14, token="")
    client = TestClient(app, base_url="http://127.0.0.1")

    assert client.post("/api/quit", headers={"X-Keepalive": ""}).status_code == 403


def test_reads_need_no_token(tmp_path):
    client = TestClient(create_app(tmp_path, FakeClient()), base_url="http://127.0.0.1")

    assert client.get("/api/status").status_code == 200
    assert client.head("/api/status").status_code != 403


def test_page_served_twice_keeps_its_token(make_client):
    client = make_client()

    first, second = client.get("/").text, client.get("/").text

    assert first == second
    assert "__KEEPALIVE_TOKEN__" not in second
    assert second.count("test-token") == 1


def test_token_is_embedded_once_and_nowhere_else_in_the_page(make_client):
    page = make_client().get("/").text

    assert page.count('content="test-token"') == 1
    assert TOKEN in page and page.count(TOKEN) == 1


def test_token_never_appears_in_json_responses(unlocked):
    responses = [
        unlocked.get("/api/status"),
        unlocked.get("/api/accounts"),
        unlocked.get("/api/tour"),
        unlocked.post("/api/accounts", json={"email": "nope", "password": "pw"}),
        unlocked.post("/api/unlock", json={"master": "wrong one"}),
        unlocked.post("/api/quit", headers={"X-Keepalive": "bad"}),
        unlocked.get("/api/nothing"),
    ]

    for response in responses:
        assert TOKEN not in response.text
        assert TOKEN not in str(dict(response.headers))


@pytest.mark.parametrize(
    "request_args",
    [
        ("GET", "/api/nothing", {}),
        ("GET", "/api/accounts", {}),
        ("GET", "/api/tour", {}),
        ("POST", "/api/unlock", {"json": {"master": "x" * 20}}),
        ("POST", "/api/create", {"json": {"master": "short"}}),
        ("POST", "/api/create", {"json": {}}),
        ("POST", "/api/create", {"content": b"{not json"}),
        ("DELETE", "/api/status", {}),
        ("PATCH", "/api/status", {}),
        ("PUT", "/", {}),
        ("OPTIONS", "/api/accounts", {}),
        ("POST", "/api/quit", {"headers": {"X-Keepalive": "bad"}}),
    ],
)
def test_error_responses_forbid_framing(make_client, request_args):
    method, path, kwargs = request_args

    response = make_client().request(method, path, **kwargs)

    assert response.status_code >= 400
    assert response.headers["content-security-policy"] == "frame-ancestors 'none'"
    assert response.headers["x-frame-options"] == "DENY"


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_foreign_host_error_forbids_framing(tmp_path, method):
    client = TestClient(create_app(tmp_path, FakeClient()), base_url="http://evil.example")

    response = client.request(method, "/api/status", headers=GUARD)

    assert response.status_code in (400, 403)
    assert response.headers["content-security-policy"] == "frame-ancestors 'none'"
    assert response.headers["x-frame-options"] == "DENY"


def test_foreign_host_cannot_read_the_page_token(tmp_path):
    client = TestClient(create_app(tmp_path, FakeClient()), base_url="http://evil.example")

    response = client.get("/")

    assert response.status_code == 400
    assert "keepalive-token" not in response.text


def test_corrupt_vault_error_forbids_framing(make_client, tmp_path):
    (tmp_path / VAULT_NAME).write_bytes(b"garbage")

    response = make_client().post("/api/unlock", json={"master": "long enough"})

    assert response.status_code == 500
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["content-security-policy"] == "frame-ancestors 'none'"


def test_unhandled_error_forbids_framing(tmp_path):
    class Exploding(FakeClient):
        def login(self, email, password):
            raise RuntimeError("boom")

    app = create_app(tmp_path, Exploding(), kdf_n=2**14, token=TOKEN)
    client = TestClient(
        app, base_url="http://127.0.0.1", headers=GUARD, raise_server_exceptions=False
    )
    client.post("/api/create", json={"master": "long enough"})

    response = client.post(
        "/api/accounts", json={"email": "a@x.com", "password": "pw", "test": True}
    )

    assert response.status_code == 500
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["content-security-policy"] == "frame-ancestors 'none'"


def test_status_keeps_its_fields_with_app(unlocked):
    body = unlocked.get("/api/status").json()

    assert body["app"] == "keepalive"
    assert body["vault_exists"] is True
    assert body["unlocked"] is True


def test_head_on_page_has_the_same_headers(make_client):
    response = make_client().head("/")

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-frame-options"] == "DENY"


def test_two_creates_at_once_give_one_200_and_one_409(make_client):
    import threading

    client = make_client()
    codes = []

    def create():
        codes.append(client.post("/api/create", json={"master": "long enough"}).status_code)

    threads = [threading.Thread(target=create) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert sorted(codes) == [200, 409]


def _post_concurrently(client, bodies):
    import threading

    results = [None] * len(bodies)

    def run(i, body):
        results[i] = client.post("/api/create", json=body)

    threads = [threading.Thread(target=run, args=(i, b)) for i, b in enumerate(bodies)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


def test_many_creates_with_different_masters_leave_one_vault_matching_memory(make_client, tmp_path):
    from keepalive.vault import Vault

    client = make_client()
    masters = [f"master number {i}" for i in range(8)]

    responses = _post_concurrently(client, [{"master": m} for m in masters])

    codes = sorted(r.status_code for r in responses)
    assert codes == [200] + [409] * 7
    winner = masters[[r.status_code for r in responses].index(200)]
    assert (
        client.post("/api/accounts", json={"email": "a@x.com", "password": "p"}).status_code == 200
    )
    on_disk = Vault.open(tmp_path / VAULT_NAME, winner)
    assert [a.email for a in on_disk.accounts] == ["a@x.com"]
    for loser in masters:
        if loser != winner:
            with pytest.raises(WrongPassword):
                Vault.open(tmp_path / VAULT_NAME, loser)
    assert not list(tmp_path.glob("*.bak-*"))


def test_concurrent_creates_with_a_backup_present_all_get_409_and_write_nothing(
    make_client, tmp_path
):
    from keepalive.vault import backup_path

    Vault.create(tmp_path / VAULT_NAME, "long enough", n=2**14)
    (tmp_path / VAULT_NAME).rename(backup_path(tmp_path / VAULT_NAME))
    before = backup_path(tmp_path / VAULT_NAME).read_bytes()
    client = make_client()

    responses = _post_concurrently(client, [{"master": f"master number {i}"} for i in range(6)])

    assert {r.status_code for r in responses} == {409}
    assert not (tmp_path / VAULT_NAME).exists()
    assert backup_path(tmp_path / VAULT_NAME).read_bytes() == before


def test_create_with_short_master_is_422_before_touching_the_lock_or_disk(make_client, tmp_path):
    client = make_client()

    response = client.post("/api/create", json={"master": "é" * 3})

    assert response.status_code == 422
    assert not (tmp_path / VAULT_NAME).exists()


def test_create_when_a_vault_is_already_open_is_409_and_keeps_it(unlocked, tmp_path):
    before = (tmp_path / VAULT_NAME).read_bytes()

    response = unlocked.post("/api/create", json={"master": "another master"})

    assert response.status_code == 409
    assert (tmp_path / VAULT_NAME).read_bytes() == before
