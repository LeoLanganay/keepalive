"""Log in and out of MEGA accounts through MEGAcmd.

MEGAclient.exe is called directly with an argument list and no shell. The mega-*.bat
wrappers go through cmd.exe, which rewrites passwords containing ^ & % ! < > | or quotes.
"""

import contextlib
import errno
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

LOGIN_TIMEOUT = 120  # seconds; MEGAcmd loads the whole file tree on login
MESSAGE_LIMIT = 200

# MEGA SDK error codes (negative). Windows may report them as unsigned 32-bit values.
API_EAGAIN, API_ERATELIMIT, API_ETOOMANY = -3, -4, -6
API_ENOENT, API_EBLOCKED = -9, -16

BAD_PASSWORD_WORDS = ("incorrect password", "invalid email", "wrong password", "incorrect email")
BLOCKED_WORDS = ("blocked", "suspended", "terminated")
NETWORK_WORDS = ("eagain", "too many", "rate limit", "timeout", "timed out", "network", "connect")


class MegaCmdMissing(Exception):
    pass


@dataclass
class LoginResult:
    status: str  # "ok", "bad_password", "blocked", "network" or "other"
    message: str = ""


def default_exe() -> Path:
    base = os.environ.get("LOCALAPPDATA", "")
    return Path(base) / "MEGAcmd" / "MEGAclient.exe"


def classify(returncode: int, output: str) -> str:
    if returncode >= 2**31:
        returncode -= 2**32
    if returncode == 0:
        return "ok"
    text = output.lower()
    if returncode == API_EBLOCKED or any(w in text for w in BLOCKED_WORDS):
        return "blocked"
    if returncode == API_ENOENT or any(w in text for w in BAD_PASSWORD_WORDS):
        return "bad_password"
    if returncode in (API_EAGAIN, API_ERATELIMIT, API_ETOOMANY) or any(
        w in text for w in NETWORK_WORDS
    ):
        return "network"
    return "other"


# MEGAcmd wraps each line as "[2026-12-10_20-08-13.611866 cmd ERR Login failed: ...]".
LOG_PREFIX = re.compile(r"\[\d{4}-\d{2}-\d{2}_\S+ cmd \w+ ([^\]]*)\]")


def clean_message(output: str, password: str) -> str:
    """Short, single-line message that never contains the password."""
    text = " ".join(LOG_PREFIX.sub(r"\1", output).split())
    if password:
        text = text.replace(password, "***")
    return text[:MESSAGE_LIMIT]


def _reason(exc: OSError) -> str:
    if isinstance(exc, PermissionError):
        return "accès refusé"
    if exc.errno == errno.ENOSPC:
        return "disque plein"
    return exc.strerror or type(exc).__name__


class MegaCmd:
    def __init__(self, exe: Path | None = None):
        self.exe = exe or default_exe()

    def login(self, email: str, password: str) -> LoginResult:
        try:
            returncode, output = self._run("login", email, password)
        except subprocess.TimeoutExpired:
            # Never use str(exc) here: it contains the full command line, password included.
            return LoginResult("network", f"pas de réponse après {LOGIN_TIMEOUT} s")
        return LoginResult(classify(returncode, output), clean_message(output, password))

    def logout(self) -> None:
        # On timeout, the next login reports the stuck session on its own.
        with contextlib.suppress(subprocess.TimeoutExpired):
            self._run("logout")

    def _run(self, *args: str) -> tuple[int, str]:
        if not self.exe.exists():
            raise MegaCmdMissing(f"MEGAcmd introuvable : {self.exe}")
        # Output goes to a file, not a pipe: MEGAclient may start MEGAcmdServer, which would
        # inherit a pipe and keep it open, so reading it after a timeout would never end.
        try:
            out = tempfile.TemporaryFile()  # noqa: SIM115 (closed by the with below)
        except OSError as exc:
            raise MegaCmdMissing(
                f"impossible de créer un fichier temporaire : {_reason(exc)}. "
                "Libérez de la place ou vérifiez le dossier temporaire."
            ) from exc
        with out:
            try:
                done = subprocess.run(
                    [str(self.exe), *args],
                    stdin=subprocess.DEVNULL,
                    stdout=out,
                    stderr=subprocess.STDOUT,
                    timeout=LOGIN_TIMEOUT,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except OSError as exc:
                raise MegaCmdMissing(
                    f"impossible de lancer {self.exe} : {_reason(exc)}. "
                    "Un antivirus le bloque peut-être."
                ) from exc
            out.seek(0)
            return done.returncode, out.read().decode("utf-8", errors="replace")
