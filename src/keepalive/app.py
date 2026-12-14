"""Local HTTP API and page. Served on 127.0.0.1 only, for one user on one machine."""

import copy
import secrets
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from keepalive.importer import check_email, check_password, parse
from keepalive.mega import MegaCmd, MegaCmdMissing
from keepalive.tour import AlreadyRunning, Tour, is_due
from keepalive.vault import (
    SCRYPT_N,
    VAULT_NAME,
    Account,
    CorruptVault,
    Settings,
    Vault,
    VaultWriteError,
    WrongPassword,
    backup_path,
    restore_backup,
)

# Every request that changes something must carry this header with the session token.
# The token keeps out pages left open from an earlier start, and, with the CORS preflight
# this server never answers, pages from other sites. It does not stop a program running on
# this machine: that program can read the page and the token with it.
GUARD_HEADER = "x-keepalive"
TOKEN_PLACEHOLDER = "__KEEPALIVE_TOKEN__"
STALE_PAGE = "keepalive a redémarré ou la page est trop ancienne : rechargez la page."
MASTER_MIN_LENGTH = 8
BACKUP_DAMAGED = (
    "la sauvegarde du coffre est abîmée : ne créez pas de nouveau coffre et contactez "
    "la personne qui a installé keepalive."
)
VAULT_UNREADABLE_BACKUP_OK = (
    "le fichier du coffre est abîmé, mais une sauvegarde existe : fermez keepalive "
    "et contactez la personne qui l'a installé. Ne faites rien d'autre."
)
FRAMING_HEADERS = {"Content-Security-Policy": "frame-ancestors 'none'", "X-Frame-Options": "DENY"}


class Master(BaseModel):
    master: str


class NewAccount(BaseModel):
    email: str
    password: str
    test: bool = False


class NewPassword(BaseModel):
    password: str
    test: bool = False


class ImportText(BaseModel):
    text: str


class SettingsIn(BaseModel):
    due_after_days: int = Field(ge=1, le=365)
    pause_min: int = Field(ge=0, le=600)
    pause_max: int = Field(ge=0, le=600)


class TourStart(BaseModel):
    retry_failed: bool = False


class Session:
    """Everything the routes share. Every read or write of the accounts holds self.lock."""

    def __init__(self, home: Path, client):
        self.path = home / VAULT_NAME
        self.client = client
        self.lock = threading.Lock()
        self.megacmd_busy = threading.Lock()  # one MEGAcmd login at a time, tour or test
        self.vault: Vault | None = None
        self.tour: Tour | None = None

    def open(self, vault: Vault) -> None:
        self.vault = vault
        self.tour = Tour(vault, self.client, self.lock)

    def require_vault(self) -> Vault:
        if self.vault is None:
            raise HTTPException(401, "coffre verrouillé")
        return self.vault

    @contextmanager
    def editing(self) -> Iterator[Vault]:
        """Hold the lock for a change to the accounts, refused while a tour runs.

        The check and the write happen under the same lock, so a tour cannot start between.
        Any failure puts the accounts and settings back as they were: a refused write must
        not leave a change in memory that the file does not have.
        """
        vault = self.require_vault()
        with self.lock:
            if self.tour.running:
                raise HTTPException(409, "une tournée est en cours")
            accounts, settings = copy.deepcopy(vault.accounts), copy.deepcopy(vault.settings)
            try:
                yield vault
            except BaseException:
                vault.accounts, vault.settings = accounts, settings
                raise


def create_app(
    home: Path,
    client=None,
    on_quit: Callable[[], None] | None = None,
    kdf_n: int = SCRYPT_N,
    token: str | None = None,
) -> FastAPI:
    token = token or secrets.token_urlsafe(32)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
    session = Session(home, client or MegaCmd())

    @app.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception):
        # An unhandled error is answered outside the http middleware below: add the
        # anti-framing headers here too. The trace still goes to the console.
        return JSONResponse(
            {
                "detail": f"erreur inattendue ({type(exc).__name__}), "
                "le détail est dans la fenêtre noire de keepalive"
            },
            status_code=500,
            headers=FRAMING_HEADERS,
        )

    @app.exception_handler(VaultWriteError)
    async def vault_write_error(request: Request, exc: VaultWriteError):
        # The message already says what to do (antivirus, retry): show it as is.
        return JSONResponse({"detail": str(exc)}, status_code=500, headers=FRAMING_HEADERS)

    @app.middleware("http")
    async def require_guard_header(request: Request, call_next):
        if request.method not in ("GET", "HEAD") and not secrets.compare_digest(
            request.headers.get(GUARD_HEADER, "").encode(), token.encode()
        ):
            response = JSONResponse({"detail": STALE_PAGE}, status_code=403)
        else:
            response = await call_next(request)
        # No page of keepalive may be shown inside a frame of another site (clickjacking).
        response.headers.update(FRAMING_HEADERS)
        return response

    @app.api_route("/", methods=["GET", "HEAD"], response_class=HTMLResponse)
    def index():
        page = files("keepalive").joinpath("static/index.html").read_text(encoding="utf-8")
        # A cached page would keep a token the next start of keepalive no longer knows.
        return HTMLResponse(
            page.replace(TOKEN_PLACEHOLDER, token, 1), headers={"Cache-Control": "no-store"}
        )

    @app.get("/api/status")
    def status():
        return {
            "app": "keepalive",
            "vault_exists": session.path.exists(),
            "backup_exists": backup_path(session.path).exists(),
            "unlocked": session.vault is not None,
        }

    @app.post("/api/create")
    def create(body: Master):
        if len(body.master) < MASTER_MIN_LENGTH:
            raise HTTPException(422, f"au moins {MASTER_MIN_LENGTH} caractères")
        # Check and create under one lock: two requests at once cannot both create.
        with session.lock:
            if session.path.exists():
                raise HTTPException(409, "un coffre existe déjà")
            if backup_path(session.path).exists():
                raise HTTPException(
                    409,
                    "une sauvegarde du coffre existe : restaurez-la au lieu d'en créer un nouveau.",
                )
            session.open(Vault.create(session.path, body.master, n=kdf_n))
        return {"ok": True}

    @app.post("/api/restore")
    def restore():
        with session.lock:
            if session.vault is not None:
                raise HTTPException(409, "le coffre est déjà ouvert")
            try:
                restore_backup(session.path)
            except FileExistsError:
                raise HTTPException(409, "un coffre existe déjà") from None
            except FileNotFoundError:
                raise HTTPException(404, "aucune sauvegarde") from None
            except CorruptVault:
                raise HTTPException(500, BACKUP_DAMAGED) from None
        return {"ok": True}

    @app.post("/api/unlock")
    def unlock(body: Master):
        try:
            vault = Vault.open(session.path, body.master)
        except FileNotFoundError:
            raise HTTPException(404, "aucun coffre") from None
        except WrongPassword:
            raise HTTPException(401, "mot de passe maître incorrect") from None
        except CorruptVault as exc:
            # A read error (antivirus) says "retry": keep that message, it is not damage.
            if not isinstance(exc.__cause__, OSError) and _backup_is_sound(
                session.path, body.master
            ):
                raise HTTPException(500, VAULT_UNREADABLE_BACKUP_OK) from None
            raise HTTPException(500, str(exc)) from None
        with session.lock:
            # A second tab may unlock again: keep the open vault and its running tour,
            # otherwise two tours would write the same file and fight over MEGAcmd.
            if session.vault is None:
                session.open(vault)
        return {"ok": True}

    @app.get("/api/accounts")
    def accounts():
        vault = session.require_vault()
        now = datetime.now(UTC)
        with session.lock:
            days = vault.settings.due_after_days
            return {
                "settings": vars(vault.settings),
                "accounts": [
                    {
                        "email": a.email,
                        "last_ok": a.last_ok,
                        "last_status": a.last_status,
                        "last_error": a.last_error,
                        "due": is_due(a, now, days),
                    }
                    for a in vault.accounts
                ],
            }

    @app.post("/api/accounts")
    def add_account(body: NewAccount):
        email = body.email.strip()
        if reason := check_email(email):
            raise HTTPException(422, reason)
        if reason := check_password(body.password):
            raise HTTPException(422, reason)
        with session.editing() as vault:
            _refuse_duplicate(vault, email)  # fail fast, before a login test of up to 2 min
        account = Account(email, body.password)
        if body.test:
            _require_login(session, email, body.password)
            account.last_ok = datetime.now(UTC).isoformat(timespec="seconds")
            account.last_status = "ok"
        with session.editing() as vault:
            _refuse_duplicate(vault, email)  # another tab may have added it meanwhile
            vault.accounts.append(account)
            vault.save()
        return {"ok": True}

    @app.put("/api/accounts/{email}")
    def change_password(email: str, body: NewPassword):
        if reason := check_password(body.password):
            raise HTTPException(422, reason)
        with session.editing() as vault:
            _find(vault, email)
        if body.test:
            _require_login(session, email, body.password)
        with session.editing() as vault:
            account = _find(vault, email)  # may have been deleted during the test
            account.password = body.password
            account.last_error = None
            # A new password puts a refused account back in the normal rounds.
            account.last_status = "ok" if body.test else None
            if body.test:
                account.last_ok = datetime.now(UTC).isoformat(timespec="seconds")
            vault.save()
        return {"ok": True}

    @app.delete("/api/accounts/{email}")
    def delete_account(email: str):
        with session.editing() as vault:
            kept = [a for a in vault.accounts if a.email.lower() != email.lower()]
            if len(kept) == len(vault.accounts):
                raise HTTPException(404, "compte inconnu")
            vault.accounts = kept
            vault.save()
        return {"ok": True}

    @app.post("/api/import/preview")
    def import_preview(body: ImportText):
        preview = _parse(session, body.text)
        return {
            "valid": [email for email, _ in preview.valid],
            "duplicates": preview.duplicates,
            "rejected": [vars(r) for r in preview.rejected],
        }

    @app.post("/api/import/commit")
    def import_commit(body: ImportText):
        with session.editing() as vault:
            preview = parse(body.text, {a.email.lower() for a in vault.accounts})
            vault.accounts.extend(Account(e, p) for e, p in preview.valid)
            vault.save()
        return {"added": len(preview.valid)}

    @app.put("/api/settings")
    def update_settings(body: SettingsIn):
        if body.pause_min > body.pause_max:
            raise HTTPException(422, "pause minimale supérieure à la maximale")
        with session.editing() as vault:
            vault.settings = Settings(**body.model_dump())
            vault.save()
        return {"ok": True}

    @app.get("/api/tour")
    def tour_state():
        session.require_vault()
        return session.tour.snapshot()

    @app.post("/api/tour/start")
    def tour_start(body: TourStart):
        session.require_vault()
        if not session.megacmd_busy.acquire(blocking=False):
            raise HTTPException(409, "un test de connexion est en cours")
        try:
            queued = session.tour.start(body.retry_failed)
        except AlreadyRunning:
            raise HTTPException(409, "une tournée est en cours") from None
        finally:
            session.megacmd_busy.release()
        return {"queued": queued}

    @app.post("/api/tour/pause")
    def tour_pause():
        session.require_vault()
        session.tour.pause()
        return {"ok": True}

    @app.post("/api/tour/resume")
    def tour_resume():
        session.require_vault()
        session.tour.resume()
        return {"ok": True}

    @app.post("/api/tour/stop")
    def tour_stop():
        session.require_vault()
        session.tour.stop()
        return {"ok": True}

    @app.post("/api/quit")
    def quit_app():
        if session.tour and session.tour.running:
            session.tour.stop()
        if on_quit:
            on_quit()
        return {"ok": True}

    return app


def _backup_is_sound(path: Path, master: str) -> bool:
    """True when the .bak parses; a wrong password still proves the structure is fine."""
    try:
        Vault.open(backup_path(path), master)
    except WrongPassword:
        return True
    except OSError, ValueError, CorruptVault:
        return False
    return True


def _find(vault: Vault, email: str) -> Account:
    for account in vault.accounts:
        if account.email.lower() == email.lower():
            return account
    raise HTTPException(404, "compte inconnu")


def _require_login(session: Session, email: str, password: str) -> None:
    result = _test_login(session, email, password)
    if result.status != "ok":
        raise HTTPException(422, f"connexion refusée ({result.status}) : {result.message}")


def _refuse_duplicate(vault: Vault, email: str) -> None:
    if email.lower() in {a.email.lower() for a in vault.accounts}:
        raise HTTPException(409, "ce compte existe déjà")


def _parse(session: Session, text: str):
    vault = session.require_vault()
    with session.lock:
        existing = {a.email.lower() for a in vault.accounts}
    return parse(text, existing)


def _test_login(session: Session, email: str, password: str):
    if not session.megacmd_busy.acquire(blocking=False):
        raise HTTPException(409, "un test de connexion est déjà en cours")
    try:
        if session.tour.running:  # a tour may have started after the editing() check
            raise HTTPException(409, "une tournée est en cours")
        session.client.logout()
        try:
            return session.client.login(email, password)
        finally:
            session.client.logout()
    except MegaCmdMissing as exc:
        raise HTTPException(503, str(exc)) from None
    finally:
        session.megacmd_busy.release()
