import subprocess
import sys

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
