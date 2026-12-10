import threading
from datetime import UTC, datetime, timedelta

import pytest

from keepalive.mega import LoginResult, MegaCmdMissing
from keepalive.tour import STREAK_LIMIT, AlreadyRunning, Tour
from keepalive.vault import Account, Vault

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


class FakeClient:
    def __init__(self, statuses=None, on_login=None):
        self.statuses = statuses or {}
        self.on_login = on_login
        self.logins = []
        self.logouts = 0

    def login(self, email, password):
        self.logins.append(email)
        if self.on_login:
            self.on_login(email)
        return LoginResult(self.statuses.get(email, "ok"), "boom")

    def logout(self):
        self.logouts += 1


@pytest.fixture
def vault(tmp_path):
    v = Vault.create(tmp_path / "t.vault", "master", n=2**10)
    v.settings.pause_min = v.settings.pause_max = 0
    return v


def ago(days):
    return (NOW - timedelta(days=days)).isoformat(timespec="seconds")


def make_tour(vault, client):
    return Tour(vault, client, threading.Lock(), now=lambda: NOW)


def test_only_due_accounts_are_visited(vault):
    vault.accounts = [
        Account("never@x.com", "pw"),
        Account("old@x.com", "pw", last_ok=ago(31)),
        Account("fresh@x.com", "pw", last_ok=ago(3)),
    ]
    client = FakeClient()
    tour = make_tour(vault, client)

    tour.run(tour.select())

    assert client.logins == ["never@x.com", "old@x.com"]
    assert tour.progress.state == "finished"
    assert tour.progress.end_reason == "terminée"


def test_date_moves_only_on_success_and_each_account_is_saved(vault):
    vault.accounts = [Account("ok@x.com", "pw"), Account("bad@x.com", "pw", last_ok=ago(40))]
    tour = make_tour(vault, FakeClient({"bad@x.com": "bad_password"}))

    tour.run(tour.select())

    reopened = Vault.open(vault.path, "master")
    ok, bad = reopened.accounts
    assert ok.last_ok == NOW.isoformat(timespec="seconds") and ok.last_status == "ok"
    assert bad.last_ok == ago(40) and bad.last_status == "bad_password"
    assert bad.last_error == "boom"
    assert dict(tour.progress.counts) == {"ok": 1, "bad_password": 1}


def test_retry_takes_only_failed_accounts(vault):
    vault.accounts = [
        Account("ok@x.com", "pw", last_status="ok", last_ok=ago(40)),
        Account("net@x.com", "pw", last_status="network"),
        Account("new@x.com", "pw"),
    ]
    tour = make_tour(vault, FakeClient())

    assert [a.email for a in tour.select(retry_failed=True)] == ["net@x.com"]


def test_network_failure_streak_stops_the_round(vault):
    vault.accounts = [Account(f"a{i}@x.com", "pw") for i in range(STREAK_LIMIT + 3)]
    client = FakeClient({a.email: "network" for a in vault.accounts})
    tour = make_tour(vault, client)

    tour.run(tour.select())

    assert len(client.logins) == STREAK_LIMIT
    assert "d'affilée" in tour.progress.end_reason


def test_bad_passwords_do_not_count_in_the_streak(vault):
    vault.accounts = [Account(f"a{i}@x.com", "pw") for i in range(STREAK_LIMIT + 3)]
    client = FakeClient({a.email: "bad_password" for a in vault.accounts})
    tour = make_tour(vault, client)

    tour.run(tour.select())

    assert len(client.logins) == STREAK_LIMIT + 3


def test_stop_is_honoured_between_accounts(vault):
    vault.accounts = [Account(f"a{i}@x.com", "pw") for i in range(5)]
    tour = make_tour(vault, None)
    tour.client = FakeClient(on_login=lambda email: email == "a1@x.com" and tour.stop())

    tour.run(tour.select())

    assert tour.client.logins == ["a0@x.com", "a1@x.com"]
    assert tour.progress.end_reason == "arrêtée"


def test_logout_runs_even_when_login_raises(vault):
    vault.accounts = [Account("a@x.com", "pw")]

    def explode(email):
        raise RuntimeError

    client = FakeClient(on_login=explode)
    tour = make_tour(vault, client)

    with pytest.raises(RuntimeError):
        tour.run(tour.select())
    assert client.logouts == 2  # defensive logout at start, then the one in finally


def test_missing_megacmd_ends_the_round_with_a_reason(vault):
    vault.accounts = [Account("a@x.com", "pw")]

    def missing(email):
        raise MegaCmdMissing("MEGAcmd introuvable")

    tour = make_tour(vault, FakeClient(on_login=missing))

    tour.run(tour.select())

    assert tour.progress.end_reason == "MEGAcmd introuvable"


def test_background_start_pause_resume(vault):
    vault.accounts = [Account(f"a{i}@x.com", "pw") for i in range(3)]
    first_login = threading.Event()
    release = threading.Event()

    def hold(email):
        first_login.set()
        release.wait(2)

    tour = make_tour(vault, FakeClient(on_login=hold))

    assert tour.start() == 3
    assert first_login.wait(2)
    tour.pause()
    with pytest.raises(AlreadyRunning):
        tour.start()
    release.set()
    assert tour.snapshot()["state"] == "paused"
    tour.resume()
    tour._thread.join(2)

    assert tour.snapshot()["state"] == "finished"
    assert tour.snapshot()["done"] == 3


def test_stop_is_visible_while_the_current_login_finishes(vault):
    vault.accounts = [Account(f"a{i}@x.com", "pw") for i in range(3)]
    in_login = threading.Event()
    release = threading.Event()

    def hold(email):
        in_login.set()
        release.wait(2)

    tour = make_tour(vault, FakeClient(on_login=hold))
    tour.start()
    assert in_login.wait(2)

    tour.stop()
    assert tour.snapshot()["state"] == "stopping"
    with pytest.raises(AlreadyRunning):
        tour.start()

    release.set()
    tour._thread.join(2)
    assert tour.snapshot()["state"] == "finished"
    assert tour.snapshot()["done"] == 1


def test_refused_or_blocked_accounts_are_never_retried_automatically(vault):
    # MEGA locks an account after a few wrong passwords: retrying would make it worse.
    vault.accounts = [
        Account("bad@x.com", "pw", last_status="bad_password"),
        Account("blocked@x.com", "pw", last_status="blocked", last_ok=ago(90)),
        Account("net@x.com", "pw", last_status="network"),
    ]
    tour = make_tour(vault, FakeClient())

    assert [a.email for a in tour.select()] == ["net@x.com"]
    assert [a.email for a in tour.select(retry_failed=True)] == ["net@x.com"]
