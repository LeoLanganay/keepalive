"""Entry point: serve the interface on 127.0.0.1 and open it in the default browser."""

import argparse
import socket
import threading
import webbrowser

import uvicorn

from keepalive.app import create_app
from keepalive.vault import default_home

HOST = "127.0.0.1"
PORT = 8765


def main() -> None:
    parser = argparse.ArgumentParser(prog="keepalive")
    parser.add_argument("--no-browser", action="store_true", help="do not open the browser")
    parser.add_argument("--port", type=int, default=PORT, help=f"local port (default {PORT})")
    args = parser.parse_args()
    url = f"http://{HOST}:{args.port}/"

    if port_in_use(args.port):
        # Already running: two instances would write the same vault, so reuse the first one.
        print(f"keepalive est déjà ouvert : {url}")
        if not args.no_browser:
            webbrowser.open(url)
        return

    server: uvicorn.Server | None = None

    def quit_server() -> None:
        server.should_exit = True

    home = default_home()
    app = create_app(home, on_quit=quit_server)
    server = uvicorn.Server(uvicorn.Config(app, host=HOST, port=args.port, log_level="warning"))

    print(f"keepalive tourne sur {url}")
    print(f"Données : {home}")
    print("Ne fermez pas cette fenêtre tant que vous utilisez keepalive.")
    if not args.no_browser:
        threading.Timer(1.0, webbrowser.open, args=(url,)).start()
    server.run()


def port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(1)  # some firewalls drop instead of refusing: do not hang
        return probe.connect_ex((HOST, port)) == 0


if __name__ == "__main__":
    main()
