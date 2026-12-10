# keepalive

[![CI](https://github.com/LeoLanganay/keepalive/actions/workflows/ci.yml/badge.svg)](https://github.com/LeoLanganay/keepalive/actions/workflows/ci.yml)
[![Windows build](https://github.com/LeoLanganay/keepalive/actions/workflows/build.yml/badge.svg)](https://github.com/LeoLanganay/keepalive/actions/workflows/build.yml)

MEGA deletes free accounts that stay inactive for too long. keepalive keeps a list of
accounts in an encrypted file and logs into each one through MEGAcmd, slowly, from a small
interface that runs on one Windows PC and is only reachable from that machine. It replaces
a script that read `email:password` lines from a text file and had to be edited by hand.

![Login round in progress](docs/screenshot.png)

## Quick start (development)

```sh
git clone https://github.com/LeoLanganay/keepalive.git && cd keepalive
uv sync
uv run keepalive
```

The browser opens on `http://127.0.0.1:8765/`. `--port` picks another port: under WSL in
mirrored networking mode, Windows and Linux share 127.0.0.1, so a copy running on Windows
would otherwise answer instead. On Linux, set `LOCALAPPDATA` to a folder containing
`MEGAcmd/MEGAclient.exe` (any executable that mimics it) to try a login round without a
real MEGA account.

## Using it on Windows

1. Install [MEGAcmd](https://mega.io/cmd) with its official installer.
2. Download `keepalive.exe` from the latest release and run it. Windows SmartScreen warns
   about unsigned programs: "More info", then "Run anyway".
3. On first launch, choose a master password and write it down: without it the vault
   cannot be opened, and there is no recovery.
4. "Importer" tab: pick the old `comptes.txt` (or paste lines copied from a spreadsheet),
   check the preview, import. The text file can then be deleted.
5. "Lancer la tournée" logs into every account not seen for 30 days, with a random pause
   of 10 to 30 seconds between two accounts. Keep the black console window open meanwhile.

The vault lives in `%APPDATA%\keepalive\keepalive.vault`, with the previous version kept as
`keepalive.vault.bak`. Copying both to a USB stick is a complete backup: they are
unreadable without the master password.

## Stack and choices

| Choice | Why |
|---|---|
| Python 3.15, uv | Same language as the original script, versions pinned in `uv.lock`. |
| FastAPI + one HTML page | A browser is the interface a non-technical user already knows. No front-end build: the page is plain HTML, CSS and JavaScript. |
| `127.0.0.1` only | Nothing is exposed on the network. The `Host` header is checked against DNS rebinding, and every state-changing request needs an `X-Keepalive` header, which a foreign page cannot send without a CORS preflight. |
| scrypt + AES-GCM (`cryptography`) | The key is derived from the master password, the clear header is authenticated as associated data, a new nonce is drawn on every save, and writes are atomic. |
| `MEGAclient.exe` called without a shell | The `mega-*.bat` wrappers go through `cmd.exe`, which rewrites passwords containing `^ & % ! < > \|` or quotes. An argument list reaches MEGAcmd untouched. |
| PyInstaller, built in CI | One `keepalive.exe`, built and smoke tested on `windows-latest`, attached to a release on each `v*` tag. |

## Architecture

```mermaid
flowchart LR
    browser[Browser page] -- "JSON over 127.0.0.1:8765" --> app[app.py<br/>FastAPI routes]
    app --> vault[vault.py<br/>encrypted file]
    app --> importer[importer.py<br/>text parser]
    app --> tour[tour.py<br/>login round thread]
    tour --> vault
    tour --> mega[mega.py]
    mega -- "login / logout" --> megacmd[MEGAclient.exe]
```

The round runs in a background thread and saves the vault after every account, so a crash
or a stop loses at most the account in progress and the next round resumes naturally. One
lock guards the accounts: the MEGAcmd call itself runs outside it, the update and the save
inside. While a round runs, adding, deleting and importing are refused (HTTP 409) instead
of being merged. After five network or unknown failures in a row the round stops: MEGA is
probably rate limiting, and insisting would make it worse.

## Tests

```sh
uv run pytest
```

The suite covers the vault (round trip, wrong password, tampering, no clear text on disk),
the import parser (separators, passwords with shell characters, duplicates), error
classification and the absence of a shell, the round (due accounts only, stop, failure
streak, logout after an exception) and the API, with a fake MEGAcmd client. CI runs it on
Ubuntu, and again on Windows before building the executable.

## Next steps

- Check what MEGA counts as activity: if a login alone is not enough, list the root folder
  after logging in.
- A scheduled Windows task that starts a round once a week.
- Sign the executable to avoid the SmartScreen warning.
