import json
import os

import pytest

from keepalive.vault import (
    Account,
    CorruptVault,
    Vault,
    VaultWriteError,
    WrongPassword,
    backup_path,
    restore_backup,
)

FAST_N = 2**14  # the lowest n a vault may use: about 16 MiB, a few tens of ms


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


@pytest.mark.parametrize("n", [2**10, 2**21, 3 * 2**14, "16384", True, None])
def test_open_rejects_invalid_n(path, n):
    Vault.create(path, "master", n=FAST_N)
    stored = json.loads(path.read_text())
    stored["n"] = n
    path.write_text(json.dumps(stored))

    with pytest.raises(CorruptVault):
        Vault.open(path, "master")


def test_restore_backup_copies_bak(path):
    vault = Vault.create(path, "master", n=FAST_N)
    vault.accounts.append(Account("a@example.com", "pw"))
    vault.save()
    vault.save()  # the .bak now holds the account
    path.unlink()

    restore_backup(path)

    assert Vault.open(path, "master").accounts == [Account("a@example.com", "pw")]
    assert backup_path(path).exists()


def test_restore_backup_refuses_existing_vault(path):
    Vault.create(path, "master", n=FAST_N).save()

    with pytest.raises(FileExistsError):
        restore_backup(path)


def test_restore_backup_without_bak(path):
    with pytest.raises(FileNotFoundError):
        restore_backup(path)


def test_restore_backup_rejects_unreadable_bak(path):
    backup_path(path).write_text("not json")

    with pytest.raises(CorruptVault):
        restore_backup(path)
    assert not path.exists()


def test_save_keeps_foreign_backup(path):
    Vault.create(path, "master", n=FAST_N).save()
    foreign = backup_path(path).read_bytes()
    path.unlink()
    other = Vault.create(path, "other", n=FAST_N)  # new salt, the old .bak is still there

    other.save()  # must not erase it

    kept = list(path.parent.glob("test.vault.bak-*"))
    assert [p.read_bytes() for p in kept] == [foreign]


def test_save_permission_error_names_the_file(path, monkeypatch):
    vault = Vault.create(path, "master", n=FAST_N)

    def refuse(src, dst):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(os, "replace", refuse)
    monkeypatch.setattr("keepalive.vault.time.sleep", lambda _: None)

    with pytest.raises(VaultWriteError) as info:
        vault.save()

    assert str(path) in str(info.value)
    assert ".tmp" not in str(info.value)
    assert "accès refusé" in str(info.value)


def test_open_rejects_float_n(path):
    Vault.create(path, "master", n=FAST_N)
    stored = json.loads(path.read_text())
    stored["n"] = 16384.0
    path.write_text(json.dumps(stored))

    with pytest.raises(CorruptVault):
        Vault.open(path, "master")


@pytest.mark.parametrize("n", [2**14, 2**15])
def test_open_accepts_the_bounds_it_documents(path, n):
    Vault.create(path, "master", n=n)

    assert Vault.open(path, "master").n == n


def test_open_refuses_a_vault_created_below_the_minimum_scrypt_cost(path):
    vault = Vault.create(path, "master", n=2**10)

    with pytest.raises(CorruptVault):
        Vault.open(path, "master")
    assert vault.n == 2**10


def test_restore_backup_with_a_corrupt_bak_leaves_no_tmp_file(path):
    backup_path(path).write_text('{"salt": "!!"}')

    with pytest.raises(CorruptVault):
        restore_backup(path)
    assert not list(path.parent.glob("*.tmp"))


def test_restore_backup_refuses_when_the_vault_is_unreadable_but_present(path):
    Vault.create(path, "master", n=FAST_N).save()
    bak = backup_path(path).read_bytes()
    path.write_text("garbage")

    with pytest.raises(FileExistsError):
        restore_backup(path)
    assert path.read_text() == "garbage"
    assert backup_path(path).read_bytes() == bak


def test_restore_backup_then_save_keeps_working(path):
    vault = Vault.create(path, "master", n=FAST_N)
    vault.accounts.append(Account("a@example.com", "pw"))
    vault.save()
    vault.save()
    path.unlink()
    restore_backup(path)

    reopened = Vault.open(path, "master")
    reopened.accounts.append(Account("b@example.com", "pw2"))
    reopened.save()

    assert [a.email for a in Vault.open(path, "master").accounts] == [
        "a@example.com",
        "b@example.com",
    ]
    assert not list(path.parent.glob("test.vault.bak-*"))


def test_two_foreign_backups_in_the_same_second_are_both_kept(path, monkeypatch):
    class FrozenDatetime:
        @staticmethod
        def now(tz=None):
            from datetime import datetime

            return datetime(2026, 1, 2, 3, 4, 5, tzinfo=tz)

    monkeypatch.setattr("keepalive.vault.datetime", FrozenDatetime)
    contents = []
    for master in ("one", "two", "three"):
        Vault.create(path, master, n=FAST_N).save()
        contents.append(backup_path(path).read_bytes())
        path.unlink()

    aside = list(path.parent.glob("test.vault.bak-20260102-030405*"))
    assert len(aside) == 2
    assert {p.read_bytes() for p in aside} | {backup_path(path).read_bytes()} == set(contents)


def test_unreadable_vault_file_does_not_overwrite_a_good_backup(path):
    vault = Vault.create(path, "master", n=FAST_N)
    vault.accounts.append(Account("a@example.com", "pw"))
    vault.save()
    vault.save()
    good = backup_path(path).read_bytes()
    path.write_text("garbage")

    vault.save()

    assert good in {p.read_bytes() for p in path.parent.glob("test.vault.bak*")}
    assert Vault.open(path, "master").accounts == [Account("a@example.com", "pw")]


def test_unicode_master_and_account_round_trip(path):
    vault = Vault.create(path, "mäster日本\U0001f600", n=FAST_N)
    vault.accounts.append(Account("é@b.fr", "pässwörd\U0001f600"))
    vault.save()

    assert Vault.open(path, "mäster日本\U0001f600").accounts == vault.accounts


def test_empty_master_password_round_trip(path):
    Vault.create(path, "", n=FAST_N)

    assert Vault.open(path, "").accounts == []
    with pytest.raises(WrongPassword):
        Vault.open(path, " ")


def test_save_disk_full_reports_it_and_keeps_the_previous_vault(path, monkeypatch):
    import errno

    vault = Vault.create(path, "master", n=FAST_N)
    vault.accounts.append(Account("a@example.com", "pw"))
    vault.save()
    before = path.read_bytes()
    vault.accounts.append(Account("b@example.com", "pw"))

    def full(src, dst):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(os, "replace", full)

    with pytest.raises(VaultWriteError, match="disque plein"):
        vault.save()
    assert path.read_bytes() == before


def test_setting_aside_a_foreign_backup_retries_a_blocked_rename(path, monkeypatch):
    Vault.create(path, "master", n=FAST_N).save()
    path.unlink()
    other = Vault.create(path, "other", n=FAST_N)
    real_replace, calls = os.replace, []

    def flaky(src, dst):
        calls.append(src)
        if len(calls) == 1:
            raise PermissionError(13, "busy")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", flaky)
    monkeypatch.setattr("keepalive.vault.time.sleep", lambda _: None)

    other.save()

    assert list(path.parent.glob("test.vault.bak-*"))


def test_unreadable_backup_error_names_the_backup(path, monkeypatch):
    Vault.create(path, "master", n=FAST_N).save()
    path.unlink()
    real_read = type(path).read_bytes

    def refuse(self):
        if self.name.endswith(".bak"):
            raise PermissionError(13, "busy")
        return real_read(self)

    monkeypatch.setattr(type(path), "read_bytes", refuse)

    with pytest.raises(VaultWriteError) as info:
        restore_backup(path)

    assert str(backup_path(path)) in str(info.value)
