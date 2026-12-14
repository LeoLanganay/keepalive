import http.server
import io
import socket
import sys
import threading
import time

import pytest

from keepalive import __main__ as launcher
from keepalive.__main__ import NoFreePort, can_bind, choose_port, is_keepalive, pause_before_exit


def test_choose_port_free_first():
    assert choose_port(8800, 10, lambda p: True, lambda p: False) == (8800, False)


def test_choose_port_reuses_keepalive():
    assert choose_port(8800, 10, lambda p: False, lambda p: p == 8800) == (8800, True)


def test_choose_port_skips_foreign_program():
    assert choose_port(8800, 10, lambda p: p == 8802, lambda p: False) == (8802, False)


def test_choose_port_none_free():
    with pytest.raises(NoFreePort) as err:
        choose_port(8800, 10, lambda p: False, lambda p: False)
    assert "8800 à 8809" in str(err.value)


class _Resp:
    def __init__(self, body):
        self.body = body

    def read(self, *a):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _status(monkeypatch, body):
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: _Resp(body))


def test_is_keepalive_accepts_v022_status(monkeypatch):
    _status(monkeypatch, b'{"vault_exists": true, "unlocked": false}')
    assert is_keepalive(1)


def test_is_keepalive_accepts_current_status(monkeypatch):
    _status(
        monkeypatch,
        b'{"app": "keepalive", "vault_exists": true, "backup_exists": false, "unlocked": false}',
    )
    assert is_keepalive(1)


def test_is_keepalive_rejects_other_json_and_errors(monkeypatch):
    _status(monkeypatch, b'{"hello": 1}')
    assert not is_keepalive(1)
    _status(monkeypatch, b"not json")
    assert not is_keepalive(1)

    def boom(*a, **k):
        raise OSError

    monkeypatch.setattr("urllib.request.urlopen", boom)
    assert not is_keepalive(1)


def test_can_bind_false_when_taken():
    with socket.socket() as held:
        held.bind(("127.0.0.1", 0))
        held.listen()
        assert not can_bind(held.getsockname()[1])


def test_can_bind_true_when_free():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    assert can_bind(port)


def test_pause_before_exit_never_blocks_without_console(monkeypatch):
    class NoTty:
        def isatty(self):
            return False

    monkeypatch.setattr(sys, "stdin", NoTty())
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("input() called"))
    pause_before_exit()
    monkeypatch.setattr(sys, "stdin", None)
    pause_before_exit()


def test_pause_before_exit_swallows_eof(monkeypatch):
    class Tty:
        def isatty(self):
            return True

    def eof(*a):
        raise EOFError

    monkeypatch.setattr(sys, "stdin", Tty())
    monkeypatch.setattr("builtins.input", eof)
    pause_before_exit()


def _serve(handler_cls):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


@pytest.fixture
def status_server():
    started = []

    def start(status=200, body=b"{}", content_type="application/json", delay=0.0):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                time.sleep(delay)
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", content_type)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass

            def log_message(self, *a):
                pass

        server, thread = _serve(Handler)
        started.append((server, thread))
        return server.server_address[1]

    yield start
    for server, thread in started:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_is_keepalive_true_on_real_v022_server(status_server):
    port = status_server(body=b'{"vault_exists": false, "unlocked": false}')
    assert is_keepalive(port)


def test_is_keepalive_false_on_http_500(status_server):
    port = status_server(status=500, body=b'{"app": "keepalive"}')
    assert not is_keepalive(port)


def test_is_keepalive_false_on_html_page(status_server):
    port = status_server(body=b"<html>router login</html>", content_type="text/html")
    assert not is_keepalive(port)


def test_is_keepalive_false_on_empty_body(status_server):
    assert not is_keepalive(status_server(body=b""))


def test_is_keepalive_false_on_json_list(status_server):
    assert not is_keepalive(status_server(body=b'[{"app": "keepalive"}]'))


def test_is_keepalive_false_on_non_utf8_body(status_server):
    assert not is_keepalive(status_server(body=b"\xff\xfe\x00"))


def test_is_keepalive_false_when_v022_status_has_extra_key(status_server):
    port = status_server(body=b'{"vault_exists": true, "unlocked": false, "extra": 1}')
    assert not is_keepalive(port)


def test_is_keepalive_false_when_app_names_another_program(status_server):
    port = status_server(body=b'{"app": "other", "vault_exists": true}')
    assert not is_keepalive(port)


def test_is_keepalive_false_when_status_answers_too_slowly(status_server):
    port = status_server(body=b'{"app": "keepalive"}', delay=4.0)
    started = time.monotonic()
    assert not is_keepalive(port)
    assert time.monotonic() - started < 3.5


def test_is_keepalive_false_when_connection_refused():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    assert not is_keepalive(port)


def test_is_keepalive_false_when_peer_closes_without_reply():
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen()

        def accept_and_close():
            conn, _ = srv.accept()
            conn.close()

        thread = threading.Thread(target=accept_and_close, daemon=True)
        thread.start()
        assert not is_keepalive(srv.getsockname()[1])
        thread.join(timeout=5)


def test_choose_port_stops_at_first_keepalive_even_if_later_ports_free():
    seen = []

    def can(p):
        seen.append(p)
        return p == 8805

    assert choose_port(8800, 10, can, lambda p: p == 8801) == (8801, True)
    assert seen == [8800, 8801]


def test_choose_port_does_not_probe_status_on_bindable_port():
    assert choose_port(8800, 3, lambda p: True, lambda p: pytest.fail("probed")) == (8800, False)


def test_choose_port_single_attempt_exhausted():
    with pytest.raises(NoFreePort):
        choose_port(8800, 1, lambda p: False, lambda p: False)


def test_choose_port_with_real_ports_skips_one_held_by_foreign_program():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        start = probe.getsockname()[1]
        probe.listen()
        port, running = choose_port(start, 5, launcher.can_bind, lambda p: False)
    assert port > start
    assert running is False


def test_can_bind_false_above_65535():
    assert can_bind(65536) is False


def _run_main(monkeypatch, argv, server_run=None):
    monkeypatch.setattr(sys, "argv", ["keepalive", *argv])
    monkeypatch.setattr(launcher, "pause_before_exit", lambda: paused.append(1))
    if server_run is not None:
        monkeypatch.setattr("uvicorn.Server.run", server_run)
    launcher.main()


paused = []


@pytest.fixture(autouse=True)
def _reset_paused(tmp_path, monkeypatch):
    paused.clear()
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setattr("webbrowser.open", lambda *a, **k: pytest.fail("browser opened"))


def _free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_main_exits_1_and_pauses_when_uvicorn_exits_with_status_1(monkeypatch):
    def fail(self):
        raise SystemExit(1)

    with pytest.raises(SystemExit) as exc:
        _run_main(monkeypatch, ["--no-browser", "--port", str(_free_port())], fail)
    assert exc.value.code == 1
    assert paused == [1]


def test_main_does_not_pause_on_clean_shutdown(monkeypatch):
    _run_main(monkeypatch, ["--no-browser", "--port", str(_free_port())], lambda self: None)
    assert paused == []


def test_main_does_not_pause_when_uvicorn_exits_with_status_0(monkeypatch):
    def exit_zero(self):
        raise SystemExit(0)

    with pytest.raises(SystemExit) as exc:
        _run_main(monkeypatch, ["--no-browser", "--port", str(_free_port())], exit_zero)
    assert exc.value.code == 0
    assert paused == []


def test_main_reports_unexpected_exception_and_pauses(monkeypatch, capsys):
    def boom(self):
        raise RuntimeError("kaboom")

    with pytest.raises(SystemExit) as exc:
        _run_main(monkeypatch, ["--no-browser", "--port", str(_free_port())], boom)
    assert exc.value.code == 1
    assert "kaboom" in capsys.readouterr().err
    assert paused == [1]


def test_main_exits_1_with_message_when_every_port_is_taken(monkeypatch, capsys):
    monkeypatch.setattr(launcher, "can_bind", lambda p: False)
    monkeypatch.setattr(launcher, "is_keepalive", lambda p: False)
    with pytest.raises(SystemExit) as exc:
        _run_main(monkeypatch, ["--no-browser", "--port", "9000"], lambda self: pytest.fail("ran"))
    assert exc.value.code == 1
    assert "9000 à 9009" in capsys.readouterr().err
    assert paused == [1]


def test_main_reuses_running_instance_without_starting_server(monkeypatch, capsys):
    monkeypatch.setattr(launcher, "can_bind", lambda p: False)
    monkeypatch.setattr(launcher, "is_keepalive", lambda p: p == 9001)
    _run_main(
        monkeypatch, ["--no-browser", "--port", "9001"], lambda self: pytest.fail("server started")
    )
    assert "déjà ouvert" in capsys.readouterr().out
    assert paused == []


def test_main_rejects_non_numeric_port_without_pausing_forever(monkeypatch, capsys):
    with pytest.raises(SystemExit) as exc:
        _run_main(monkeypatch, ["--port", "abc"], lambda self: pytest.fail("ran"))
    assert exc.value.code == 2
    assert "--port" in capsys.readouterr().err
    assert paused == []


@pytest.mark.parametrize("value", ["70000", "0", "-5", "abc"])
def test_main_rejects_out_of_range_port_with_french_error(monkeypatch, capsys, value):
    monkeypatch.setattr(
        launcher, "choose_port", lambda *a: pytest.fail("choose_port got a bad port")
    )
    with pytest.raises(SystemExit) as exc:
        _run_main(monkeypatch, ["--no-browser", "--port", value], lambda self: pytest.fail("ran"))
    assert exc.value.code == 2
    assert "le port doit être un nombre entre 1 et 65535" in capsys.readouterr().err
    assert paused == []


def test_main_announces_fallback_port(monkeypatch, capsys):
    start = _free_port()
    monkeypatch.setattr(launcher, "can_bind", lambda p: p == start + 1)
    monkeypatch.setattr(launcher, "is_keepalive", lambda p: False)
    _run_main(monkeypatch, ["--no-browser", "--port", str(start)], lambda self: None)
    out = capsys.readouterr().out
    assert f"port {start + 1}" in out


def test_pause_before_exit_does_not_raise_when_stdin_is_closed(monkeypatch):
    stdin = io.StringIO()
    stdin.close()
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("input() called"))
    pause_before_exit()


def test_pause_before_exit_prompts_once_on_console(monkeypatch, capsys):
    class Tty:
        def isatty(self):
            return True

    calls = []
    monkeypatch.setattr(sys, "stdin", Tty())
    monkeypatch.setattr("builtins.input", lambda *a: calls.append(1) or "")
    pause_before_exit()
    assert calls == [1]
    assert "Entrée" in capsys.readouterr().out


def test_is_keepalive_false_on_non_http_service():
    # A service that answers with a banner instead of HTTP (SSH, for instance).
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen()

        def banner():
            conn, _ = srv.accept()
            with conn:
                conn.recv(1024)
                conn.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")

        threading.Thread(target=banner, daemon=True).start()
        assert is_keepalive(srv.getsockname()[1]) is False


def test_choose_port_never_goes_above_65535():
    seen = []
    with pytest.raises(NoFreePort):
        choose_port(65534, 10, lambda p: seen.append(p) or False, lambda p: False)
    assert seen == [65534, 65535]


def test_start_race_falls_back_to_running_instance(monkeypatch, capsys):
    start = _free_port()
    calls = iter([(start, False), (start + 1, True)])
    monkeypatch.setattr(launcher, "choose_port", lambda *a: next(calls))

    def lost_race(self):
        raise SystemExit(1)

    _run_main(monkeypatch, ["--no-browser", "--port", str(start)], lost_race)
    assert f"déjà ouvert : http://127.0.0.1:{start + 1}/" in capsys.readouterr().out
    assert paused == []


def test_error_after_startup_is_not_reported_as_start_failure(monkeypatch, capsys):
    def late(self):
        self.started = True
        raise RuntimeError("late")

    with pytest.raises(RuntimeError):
        _run_main(monkeypatch, ["--no-browser", "--port", str(_free_port())], late)
    assert "n'a pas pu démarrer" not in capsys.readouterr().err
    assert paused == []
