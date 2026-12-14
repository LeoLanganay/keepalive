"""The login round: visit every due account once, slowly, and record the outcome."""

import random
import threading
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from keepalive.mega import LoginResult, MegaCmdMissing
from keepalive.power import keep_awake
from keepalive.vault import Account, Vault, VaultWriteError

# Consecutive network or unknown failures before giving up: MEGA is probably rate limiting
# or the connection is down, and insisting would make it worse.
STREAK_LIMIT = 5
STREAK_STATUSES = {"network", "other"}
# Each retry of a refused password is a failed attempt for MEGA, which locks the account
# after a few. These accounts wait until the password is changed in the app.
NEEDS_USER = {"bad_password", "blocked"}


class AlreadyRunning(Exception):
    pass


@dataclass
class Progress:
    state: str = "idle"  # idle, running, paused, stopping, finished
    done: int = 0
    total: int = 0
    current: str | None = None
    counts: Counter[str] = field(default_factory=Counter)
    end_reason: str | None = None


def is_due(account: Account, now: datetime, days: int) -> bool:
    if account.last_status in NEEDS_USER:
        return False
    if account.last_ok is None:
        return True
    return now - datetime.fromisoformat(account.last_ok) >= timedelta(days=days)


class Tour:
    def __init__(
        self,
        vault: Vault,
        client,
        lock: threading.Lock,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        rng: random.Random | None = None,
    ):
        self.vault = vault
        self.client = client
        self.lock = lock
        self.now = now
        self.rng = rng or random.Random()
        self.progress = Progress()
        self._stop = threading.Event()
        self._paused = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def running(self) -> bool:
        return self.progress.state in ("running", "paused", "stopping")

    def select(self, retry_failed: bool = False) -> list[Account]:
        if retry_failed:
            return [a for a in self.vault.accounts if a.last_status in STREAK_STATUSES]
        days = self.vault.settings.due_after_days
        return [a for a in self.vault.accounts if is_due(a, self.now(), days)]

    def start(self, retry_failed: bool = False) -> int:
        """Start in a background thread; returns the number of accounts queued."""
        with self.lock:
            if self.running:
                raise AlreadyRunning
            queue = self.select(retry_failed)
            self._prepare(len(queue))
        self._thread = threading.Thread(target=self._run_guarded, args=(queue,), daemon=True)
        self._thread.start()
        return len(queue)

    def pause(self) -> None:
        with self.lock:
            if self.progress.state == "running":
                self._paused.set()
                self.progress.state = "paused"

    def resume(self) -> None:
        with self.lock:
            if self.progress.state == "paused":
                self._paused.clear()
                self.progress.state = "running"

    def stop(self) -> None:
        with self.lock:
            # Shown at once: the login in progress may still take up to two minutes.
            if self.progress.state in ("running", "paused"):
                self.progress.state = "stopping"
        self._stop.set()

    def snapshot(self) -> dict:
        with self.lock:
            p = self.progress
            return {
                "state": p.state,
                "done": p.done,
                "total": p.total,
                "current": p.current,
                "counts": dict(p.counts),
                "end_reason": p.end_reason,
            }

    def run(self, queue: list[Account]) -> None:
        """Synchronous round over queue. start() runs it in a thread; tests call it directly."""
        if self.progress.state != "running":
            with self.lock:
                self._prepare(len(queue))
        try:
            with keep_awake():
                self.client.logout()  # a session left open by a crash would block the first login
                reason = self._loop(queue)
        except (MegaCmdMissing, VaultWriteError) as exc:
            reason = str(exc)
        with self.lock:
            self.progress.state = "finished"
            self.progress.current = None
            self.progress.end_reason = reason

    def _prepare(self, total: int) -> None:
        self._stop.clear()
        self._paused.clear()
        self.progress = Progress(state="running", total=total)

    def _loop(self, queue: list[Account]) -> str:
        streak = 0
        for index, account in enumerate(queue):
            if self._wait_while_paused():
                return "arrêtée"
            with self.lock:
                self.progress.current = account.email
            try:
                result = self.client.login(account.email, account.password)
            finally:
                self.client.logout()
            self._record(account, result)

            streak = streak + 1 if result.status in STREAK_STATUSES else 0
            if streak >= STREAK_LIMIT:
                return f"{STREAK_LIMIT} échecs de connexion d'affilée, réessayer plus tard"
            if index < len(queue) - 1 and self._stop.wait(self._pause_seconds()):
                return "arrêtée"
        return "terminée"

    def _record(self, account: Account, result: LoginResult) -> None:
        with self.lock:
            account.last_status = result.status
            account.last_error = None if result.status == "ok" else result.message
            if result.status == "ok":
                account.last_ok = self.now().isoformat(timespec="seconds")
            self.vault.save()  # one save per account: a crash loses at most the current one
            self.progress.done += 1
            self.progress.counts[result.status] += 1

    def _wait_while_paused(self) -> bool:
        """Block while paused; True when the round must stop."""
        while self._paused.is_set():
            if self._stop.wait(0.5):
                return True
        return self._stop.is_set()

    def _pause_seconds(self) -> float:
        s = self.vault.settings
        return self.rng.uniform(s.pause_min, s.pause_max)

    def _run_guarded(self, queue: list[Account]) -> None:
        try:
            self.run(queue)
        except Exception as exc:
            # A dead thread would leave the interface stuck on "running".
            with self.lock:
                self.progress.state = "finished"
                self.progress.end_reason = f"erreur inattendue ({type(exc).__name__})"
            raise
