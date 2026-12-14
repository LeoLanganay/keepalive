import errno
import subprocess
import sys
import tempfile

import pytest

from keepalive.mega import MegaCmd, MegaCmdMissing, classify, clean_message


@pytest.mark.parametrize(
    ("code", "output", "expected"),
    [
        (0, "", "ok"),
        (-9, "", "bad_password"),
        (1, "[err: ] Login failed: Invalid email or incorrect password", "bad_password"),
        (2**32 - 9, "", "bad_password"),  # -9 reported as unsigned by Windows
        (2**31, "", "other"),  # lowest negative value once wrapped
        (-16, "", "blocked"),
        (1, "Account suspended", "blocked"),
        (-3, "", "network"),
        (1, "Request failed: Too many requests", "network"),
        (1, "something unexpected", "other"),
    ],
)
def test_classify(code, output, expected):
    assert classify(code, output) == expected


def test_clean_message_hides_the_password_and_flattens_lines():
    out = clean_message("Login failed\n for pw S3cr3t!\n", "S3cr3t!")

    assert out == "Login failed for pw ***"


def test_clean_message_is_truncated():
    assert len(clean_message("x" * 1000, "pw")) == 200


def fake_exe(tmp_path):
    exe = tmp_path / "MEGAclient.exe"
    exe.write_text("")
    return exe


def test_login_passes_arguments_as_a_list_without_shell(tmp_path, monkeypatch):
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    exe = fake_exe(tmp_path)

    result = MegaCmd(exe).login("a@example.com", 'p&w"d%')

    assert result.status == "ok"
    args, kwargs = calls[0]
    assert args == [str(exe), "login", "a@example.com", 'p&w"d%']
    assert not kwargs.get("shell")


def test_timeout_message_does_not_leak_the_password(tmp_path, monkeypatch):
    def fake_run(args, **kwargs):
        raise subprocess.TimeoutExpired(args, 120)

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = MegaCmd(fake_exe(tmp_path)).login("a@example.com", "S3cr3t!")

    assert result.status == "network"
    assert "S3cr3t!" not in result.message


def test_launch_refused_names_the_exe(tmp_path, monkeypatch):
    def fake_run(args, **kwargs):
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(subprocess, "run", fake_run)
    exe = fake_exe(tmp_path)

    with pytest.raises(MegaCmdMissing, match="impossible de lancer") as caught:
        MegaCmd(exe).login("a@example.com", "S3cr3t!")

    assert str(exe) in str(caught.value)
    assert "accès refusé" in str(caught.value)
    assert "S3cr3t!" not in str(caught.value)


def test_temp_file_failure_is_reported_without_the_launch_wording(tmp_path, monkeypatch):
    def no_space():
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(tempfile, "TemporaryFile", no_space)

    with pytest.raises(MegaCmdMissing, match="fichier temporaire : disque plein") as caught:
        MegaCmd(fake_exe(tmp_path)).login("a@example.com", "S3cr3t!")

    assert "impossible de lancer" not in str(caught.value)
    assert "S3cr3t!" not in str(caught.value)


def test_missing_megacmd_is_reported(tmp_path):
    with pytest.raises(MegaCmdMissing):
        MegaCmd(tmp_path / "absent.exe").login("a@example.com", "pw")


@pytest.mark.skipif(sys.platform == "win32", reason="the stand-in is a shell script")
def test_login_reads_the_output_of_a_real_process(tmp_path):
    script = tmp_path / "MEGAclient.exe"
    script.write_text(
        "#!/bin/sh\necho 'Login failed: Invalid email or incorrect password' >&2\nexit 9\n"
    )
    script.chmod(0o755)

    result = MegaCmd(script).login("a@example.com", "pw")

    assert result.status == "bad_password"
    assert "incorrect password" in result.message


def test_clean_message_drops_megacmd_log_prefixes():
    raw = "[2026-12-10_20-08-13.611866 cmd ERR Login failed: invalid email or password]\n"

    assert clean_message(raw, "pw") == "Login failed: invalid email or password"


def test_real_megacmd_wording_for_a_wrong_password():
    raw = "[2026-12-10_20-08-13.611866 cmd ERR Login failed: invalid email or password]"

    assert classify(1, raw) == "bad_password"


def _refuse_with(monkeypatch, exc):
    def fake_run(args, **kwargs):
        raise exc

    monkeypatch.setattr(subprocess, "run", fake_run)


def test_disk_full_is_named_in_the_message(tmp_path, monkeypatch):
    _refuse_with(monkeypatch, OSError(errno.ENOSPC, "No space left on device"))

    with pytest.raises(MegaCmdMissing, match="disque plein"):
        MegaCmd(fake_exe(tmp_path)).login("a@example.com", "S3cr3t!")


def test_generic_oserror_uses_its_system_reason(tmp_path, monkeypatch):
    _refuse_with(monkeypatch, OSError(5, "Input/output error"))

    with pytest.raises(MegaCmdMissing, match="Input/output error"):
        MegaCmd(fake_exe(tmp_path)).login("a@example.com", "pw")


def test_oserror_without_reason_falls_back_to_its_type(tmp_path, monkeypatch):
    _refuse_with(monkeypatch, OSError())

    with pytest.raises(MegaCmdMissing, match="OSError"):
        MegaCmd(fake_exe(tmp_path)).login("a@example.com", "pw")


@pytest.mark.parametrize("password", ["S3cr3t!", 'p&w"d%^', "é€ü字 secret"])
def test_password_never_appears_when_exe_path_has_spaces(tmp_path, monkeypatch, password):
    folder = tmp_path / "Program Files" / "MEGA cmd"
    folder.mkdir(parents=True)
    exe = folder / "MEGAclient.exe"
    exe.write_text("")
    _refuse_with(monkeypatch, PermissionError(13, f"denied for {password}"))

    with pytest.raises(MegaCmdMissing) as caught:
        MegaCmd(exe).login("a@example.com", password)

    assert str(exe) in str(caught.value)
    assert password not in str(caught.value)


def test_oserror_message_keeps_the_original_error_as_cause(tmp_path, monkeypatch):
    original = PermissionError(13, "Access is denied")
    _refuse_with(monkeypatch, original)

    with pytest.raises(MegaCmdMissing) as caught:
        MegaCmd(fake_exe(tmp_path)).logout()

    assert caught.value.__cause__ is original
