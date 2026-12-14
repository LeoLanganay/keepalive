"""Entry point: serve the interface on 127.0.0.1 and open it in the default browser."""

import argparse
import contextlib
import json
import os
import socket
import sys
import threading
import urllib.request
import webbrowser
from collections.abc import Callable
from http.client import HTTPException

import uvicorn

from keepalive.app import create_app
from keepalive.vault import default_home

HOST = "127.0.0.1"
PORT = 8765
ATTEMPTS = 10
MAX_PORT = 65535


class NoFreePort(Exception):
    """Every candidate port is taken by another program."""


class StartFailed(Exception):
    """The server could not start; the message tells the user what to do."""


def main() -> None:
    parser = argparse.ArgumentParser(prog="keepalive")
    parser.add_argument("--no-browser", action="store_true", help="do not open the browser")
    parser.add_argument(
        "--port",
        type=port_number,
        default=PORT,
        help=f"first local port to try, 1 to {MAX_PORT} (default {PORT})",
    )
    args = parser.parse_args()

    try:
        server, url = prepare(args.port, args.no_browser)
    except NoFreePort as exc:
        fail(str(exc))
    except Exception as exc:
        fail(f"{type(exc).__name__}: {exc}")
    if server is None:
        return
    try:
        serve(server, args.port, url, args.no_browser)
    except StartFailed as exc:
        fail(str(exc))
    # Any other error comes from a server that was running: it keeps its traceback.


def port_number(text: str) -> int:
    """argparse type: a port in 1..65535; 0 would bind a random port."""
    try:
        port = int(text)
    except ValueError:
        port = 0
    if not 1 <= port <= MAX_PORT:
        raise argparse.ArgumentTypeError(f"le port doit être un nombre entre 1 et {MAX_PORT}.")
    return port


def fail(message: str) -> None:
    print(f"keepalive n'a pas pu démarrer : {message}", file=sys.stderr)
    pause_before_exit()
    sys.exit(1)


def prepare(start: int, no_browser: bool) -> tuple[uvicorn.Server | None, str]:
    """Pick the port and build the server; None when keepalive is already open."""
    port, already_running = choose_port(start, ATTEMPTS, can_bind, is_keepalive)
    url = f"http://{HOST}:{port}/"
    if already_running:
        reuse(url, no_browser)
        return None, url
    if port != start:
        print(
            f"Le port {start} est utilisé par un autre programme, keepalive utilise le port {port}."
        )

    server: uvicorn.Server | None = None

    def quit_server() -> None:
        server.should_exit = True

    home = default_home()
    app = create_app(home, on_quit=quit_server)
    server = uvicorn.Server(uvicorn.Config(app, host=HOST, port=port, log_level="warning"))

    print(f"keepalive tourne sur {url}")
    print(f"Données : {home}")
    print("Ne fermez pas cette fenêtre tant que vous utilisez keepalive.")
    return server, url


def reuse(url: str, no_browser: bool) -> None:
    # Two instances would write the same vault, so reuse the first one.
    print(f"keepalive est déjà ouvert : {url}")
    if not no_browser:
        webbrowser.open(url)


def serve(server: uvicorn.Server, start: int, url: str, no_browser: bool) -> None:
    if not no_browser:
        threading.Timer(1.0, webbrowser.open, args=(url,)).start()
    try:
        server.run()
    except BaseException as exc:
        if server.started or (isinstance(exc, SystemExit) and exc.code in (0, None)):
            raise
        if not isinstance(exc, SystemExit | Exception):
            raise
        # The bind failed after our probe succeeded (double click: the other copy won the race).
        port, already_running = choose_port(start, ATTEMPTS, can_bind, is_keepalive)
        if already_running:
            reuse(f"http://{HOST}:{port}/", no_browser)
            return
        detail = "" if isinstance(exc, SystemExit) else f"{type(exc).__name__}: {exc}. "
        raise StartFailed(
            f"{detail}le port {port} n'a pas pu être ouvert. Relancez keepalive."
        ) from exc


def choose_port(
    start: int,
    attempts: int,
    can_bind: Callable[[int], bool],
    is_keepalive: Callable[[int], bool],
) -> tuple[int, bool]:
    """Return (port, already_running): first bindable port, or the port keepalive already holds."""
    last = min(start + attempts - 1, MAX_PORT)
    for port in range(start, last + 1):
        if can_bind(port):
            return port, False
        if is_keepalive(port):
            return port, True
    raise NoFreePort(
        f"les ports {start} à {last} sont occupés. Redémarrez l'ordinateur puis relancez keepalive."
    )


def can_bind(port: int) -> bool:
    """Real bind: also fails on reserved ranges (WinError 10013), invisible to connect()."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        if os.name != "nt":
            # Linux: a recent TIME_WAIT would fake "taken". Never on Windows, where it steals ports.
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((HOST, port))
        except OSError, OverflowError:
            return False
        return True


def is_keepalive(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://{HOST}:{port}/api/status", timeout=2) as resp:
            status = json.load(resp)
    except OSError, ValueError, HTTPException:
        return False
    if not isinstance(status, dict):
        return False
    # v0.2.2 status has no "app" key: still ours, or two copies would share one vault.
    return status.get("app") == "keepalive" or set(status) == {"vault_exists", "unlocked"}


def pause_before_exit() -> None:
    """Keep the console open after a failed start; never block without a console."""
    stdin = sys.stdin
    try:
        if stdin is None or not stdin.isatty():
            return
    except ValueError, OSError:  # closed stdin
        return
    print("Appuyez sur Entrée pour fermer cette fenêtre.")
    with contextlib.suppress(EOFError):
        input()


if __name__ == "__main__":
    main()
