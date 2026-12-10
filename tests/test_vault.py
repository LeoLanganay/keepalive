import json

import pytest

from keepalive.vault import Account, CorruptVault, Vault, WrongPassword

FAST_N = 2**10  # keeps scrypt quick in tests


@pytest.fixture
def path(tmp_path):
    return tmp_path / "test.vault"


def test_round_trip_keeps_accounts_and_settings(path):
    vault = Vault.create(path, "master", n=FAST_N)
    vault.accounts.append(Account("a@example.com", 'p:a;s"s^&%!'))
    vault.settings.due_after_days = 20
    vault.save()

    reopened = Vault.open(path, "master")

    assert reopened.accounts == [Account("a@example.com", 'p:a;s"s^&%!')]
    assert reopened.settings.due_after_days == 20


def test_wrong_master_password_is_rejected(path):
    Vault.create(path, "master", n=FAST_N)

    with pytest.raises(WrongPassword):
        Vault.open(path, "not the master")


def test_tampered_ciphertext_is_rejected(path):
    Vault.create(path, "master", n=FAST_N)
    stored = json.loads(path.read_text())
    stored["ciphertext"] = stored["ciphertext"][::-1]
    path.write_text(json.dumps(stored))

    with pytest.raises((WrongPassword, CorruptVault)):
        Vault.open(path, "master")


def test_garbage_file_is_reported_as_corrupt(path):
    path.write_text("not json")

    with pytest.raises(CorruptVault):
        Vault.open(path, "master")


def test_passwords_are_not_stored_in_clear(path):
    vault = Vault.create(path, "master", n=FAST_N)
    vault.accounts.append(Account("a@example.com", "VerySecret123"))
    vault.save()

    raw = path.read_text()
    assert "VerySecret123" not in raw
    assert "a@example.com" not in raw


def test_each_save_uses_a_new_nonce_and_keeps_a_backup(path):
    vault = Vault.create(path, "master", n=FAST_N)
    first = json.loads(path.read_text())["nonce"]
    vault.save()

    assert json.loads(path.read_text())["nonce"] != first
    assert json.loads((path.parent / "test.vault.bak").read_text())["nonce"] == first
    assert not list(path.parent.glob("*.tmp"))


def test_account_repr_hides_the_password():
    assert "S3cr3t" not in repr(Account("a@example.com", "S3cr3t"))
