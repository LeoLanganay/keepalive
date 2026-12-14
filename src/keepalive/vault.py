"""Encrypted storage for the accounts, unlocked by a master password.

File layout (JSON): a clear header {version, n, salt} used as associated data, plus the
AES-GCM nonce and ciphertext. The key is derived from the master password with scrypt.
"""

import base64
import errno
import json
import os
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

FORMAT_VERSION = 1
SCRYPT_N = 2**17
VAULT_NAME = "keepalive.vault"
SWAP_ATTEMPTS = 5
# scrypt cost accepted when opening: a damaged or hostile file must not make us allocate
# gigabytes (memory is about 128 * n * r bytes). 2**14 is the floor, 2**20 (1 GiB) the ceiling.
MIN_N = 2**14
MAX_N = 2**20


class WrongPassword(Exception):
    pass


class CorruptVault(Exception):
    pass


class VaultWriteError(Exception):
    pass


@dataclass
class Account:
    email: str
    password: str = field(repr=False)  # keeps it out of logs and test failure output
    last_ok: str | None = None  # ISO timestamp of the last successful login
    last_status: str | None = None  # "ok", "bad_password", "network", "other"
    last_error: str | None = None


@dataclass
class Settings:
    due_after_days: int = 30
    pause_min: int = 10
    pause_max: int = 30


@dataclass
class Vault:
    path: Path
    key: bytes = field(repr=False)
    salt: bytes
    n: int
    accounts: list[Account] = field(default_factory=list)
    settings: Settings = field(default_factory=Settings)

    @classmethod
    def create(cls, path: Path, master: str, n: int = SCRYPT_N) -> Vault:
        salt = os.urandom(16)
        vault = cls(path=path, key=_derive(master, salt, n), salt=salt, n=n)
        vault.save()
        return vault

    @classmethod
    def open(cls, path: Path, master: str) -> Vault:
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise
        except OSError as exc:
            raise CorruptVault(
                f"impossible de lire {path} : {_reason(exc)}. Un antivirus ou un logiciel de "
                "sauvegarde bloque peut-être le fichier ; réessayez dans un moment."
            ) from exc
        except UnicodeDecodeError as exc:
            raise CorruptVault(f"fichier du coffre illisible : {path}") from exc
        try:
            stored = json.loads(text)
            salt = _b64d(stored["salt"])
            n = stored["n"]
            nonce, ciphertext = _b64d(stored["nonce"]), _b64d(stored["ciphertext"])
            if not _valid_n(n):
                raise ValueError(f"invalid n: {n!r}")
        except (ValueError, KeyError, TypeError) as exc:
            raise CorruptVault(f"fichier du coffre illisible : {path}") from exc
        if stored.get("version") != FORMAT_VERSION:
            raise CorruptVault(f"version de coffre inconnue : {stored.get('version')}")
        key = _derive(master, salt, n)
        try:
            plain = AESGCM(key).decrypt(nonce, ciphertext, _header(salt, n))
        except InvalidTag:
            # Same error for a wrong password and a tampered file: GCM cannot tell them apart.
            raise WrongPassword from None
        content = json.loads(plain)
        return cls(
            path=path,
            key=key,
            salt=salt,
            n=n,
            accounts=[Account(**a) for a in content["accounts"]],
            settings=Settings(**content["settings"]),
        )

    def save(self) -> None:
        content = {
            "accounts": [asdict(a) for a in self.accounts],
            "settings": asdict(self.settings),
        }
        nonce = os.urandom(12)
        ciphertext = AESGCM(self.key).encrypt(
            nonce, json.dumps(content).encode(), _header(self.salt, self.n)
        )
        stored = {
            "version": FORMAT_VERSION,
            "n": self.n,
            "salt": _b64e(self.salt),
            "nonce": _b64e(nonce),
            "ciphertext": _b64e(ciphertext),
        }
        try:
            _write_atomic(self.path, json.dumps(stored).encode())
        except OSError as exc:
            raise _write_error(self.path, exc) from exc


def backup_path(path: Path) -> Path:
    return path.with_name(path.name + ".bak")


def restore_backup(path: Path) -> None:
    """Put the .bak back as the vault. The .bak stays in place."""
    backup = backup_path(path)
    if path.exists():
        raise FileExistsError(path)
    if not backup.exists():
        raise FileNotFoundError(backup)
    try:
        raw = backup.read_bytes()
    except OSError as exc:
        raise VaultWriteError(
            f"impossible de lire la sauvegarde {backup} : {_reason(exc)}. "
            "Un antivirus ou un logiciel de sauvegarde bloque peut-être le fichier ; "
            "réessayez dans un moment."
        ) from exc
    _parse_header(raw, backup)
    try:
        _write_then_swap(path, raw)
    except OSError as exc:
        raise _write_error(path, exc) from exc


def default_home() -> Path:
    if override := os.environ.get("KEEPALIVE_HOME"):
        return Path(override)
    if appdata := os.environ.get("APPDATA"):
        return Path(appdata) / "keepalive"
    return Path.home() / ".keepalive"


def _valid_n(n: object) -> bool:
    # bool is an int subclass: `true` in the file must not pass as n = 1.
    return (
        isinstance(n, int) and not isinstance(n, bool) and MIN_N <= n <= MAX_N and n & (n - 1) == 0
    )


def _read_header(path: Path) -> tuple[bytes, int]:
    """Return (salt, n) of a vault file, or raise CorruptVault."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise CorruptVault(f"fichier du coffre illisible : {path}") from exc
    return _parse_header(raw, path)


def _parse_header(raw: bytes, path: Path) -> tuple[bytes, int]:
    try:
        stored = json.loads(raw.decode("utf-8"))
        salt, n = _b64d(stored["salt"]), stored["n"]
        _b64d(stored["nonce"]), _b64d(stored["ciphertext"])
        if not _valid_n(n):
            raise ValueError(f"invalid n: {n!r}")
    except (ValueError, KeyError, TypeError) as exc:
        raise CorruptVault(f"fichier du coffre illisible : {path}") from exc
    return salt, n


def _reason(exc: OSError) -> str:
    if isinstance(exc, PermissionError):
        return "accès refusé"
    if exc.errno == errno.ENOSPC:
        return "disque plein"
    return exc.strerror or type(exc).__name__


def _write_error(path: Path, exc: OSError) -> VaultWriteError:
    return VaultWriteError(
        f"impossible d'enregistrer {path} : {_reason(exc)}. Un antivirus ou un logiciel de "
        "sauvegarde bloque peut-être le fichier ; réessayez dans un moment."
    )


def _derive(master: str, salt: bytes, n: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=8, p=1).derive(master.encode())


def _header(salt: bytes, n: int) -> bytes:
    return json.dumps({"version": FORMAT_VERSION, "n": n, "salt": _b64e(salt)}).encode()


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _b64d(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def _write_atomic(path: Path, payload: bytes) -> None:
    """Replace path with payload, keeping the previous version as <name>.bak."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        backup = backup_path(path)
        if backup.exists() and not _same_salt(path, backup):
            _set_aside(backup)
        _write_then_swap(backup, path.read_bytes())
    _write_then_swap(path, payload)


def _same_salt(a: Path, b: Path) -> bool:
    try:
        return _read_header(a)[0] == _read_header(b)[0]
    except CorruptVault:
        return False


def _set_aside(backup: Path) -> None:
    """Rename a .bak that belongs to another vault, so it is never overwritten."""
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    target = backup.with_name(f"{backup.name}-{stamp}")
    counter = 1
    while target.exists():
        target = backup.with_name(f"{backup.name}-{stamp}-{counter}")
        counter += 1
    _swap(backup, target)


def _write_then_swap(target: Path, payload: bytes) -> None:
    """Write a temporary file next to target, then swap: target is never half written."""
    tmp = target.with_name(target.name + ".tmp")
    with open(tmp, "wb") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())
    _swap(tmp, target)


def _swap(source: Path, target: Path) -> None:
    # On Windows an antivirus or the indexer can hold the file for a moment.
    for attempt in range(SWAP_ATTEMPTS):
        try:
            os.replace(source, target)
            return
        except PermissionError:
            if attempt == SWAP_ATTEMPTS - 1:
                raise
            time.sleep(0.25 * 2**attempt)
