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

The browser opens on `http://127.0.0.1:8765/`. If another program already uses that port,
keepalive takes the next free one (up to 10 ports) and says so in the console. If it finds
itself already running, it opens that copy instead of starting a second one. `--port` sets
the first port to try: under WSL in mirrored networking mode, Windows and Linux share
127.0.0.1, so a copy running on Windows would otherwise answer instead. On Linux, set
`LOCALAPPDATA` to a folder containing `MEGAcmd/MEGAclient.exe` (any executable that mimics
it) to try a login round without a real MEGA account.

## Using it on Windows

1. Install [MEGAcmd](https://mega.io/cmd) with its official installer.
2. Download `keepalive.exe` and `keepalive.exe.sha256` from the latest release, then check
   the file in PowerShell, from the folder where you saved them:

   ```powershell
   (Get-FileHash .\keepalive.exe -Algorithm SHA256).Hash
   Get-Content .\keepalive.exe.sha256
   ```

   The two hashes must be the same (letter case does not matter). If they differ, delete
   the download. The checksum comes from the same release, so it catches a corrupted
   download, not a tampered release. When the repository is public, releases also carry a
   build provenance attestation: `gh attestation verify keepalive.exe --repo LeoLanganay/keepalive`.
3. Run `keepalive.exe`. Windows SmartScreen warns about unsigned programs: "More info",
   then "Run anyway".
4. On first launch, choose a master password and write it down: without it the vault
   cannot be opened, and there is no recovery.
5. "Importer" tab: pick the old `comptes.txt`, or paste lines copied from a spreadsheet or
   from an Excel CSV export (`;`, `,` or tab separated, quoted passwords accepted), check the
   preview, import. The text file can then be deleted.
6. "Lancer la tournée" logs into every account not seen for 30 days, with a random pause
   of 10 to 30 seconds between two accounts. Windows stays awake during the round (the
   screen may still turn off), also while the round is paused. Keep the black console window
   open meanwhile. If keepalive cannot start, the console stays open with the reason until
   you press Enter.
7. If the console window is closed, the page shows "keepalive est fermé": start the program
   again, then reload the page.

## Backup and restore

Everything lives in one file, `%APPDATA%\keepalive\keepalive.vault`: accounts, passwords,
last login dates, statuses and settings. The executable holds no data and can be downloaded
again from the releases. A backup is that file plus the master password, kept apart: the
file on a USB stick, the password on paper. Without the password the file cannot be opened,
and there is no way to recover it.

Copy the vault after adding accounts and after a round. An older copy still works: it only
lacks the accounts added since, and its older login dates make the next round reconnect
some accounts earlier than needed.

To restore, on the same PC or a new one:

1. Install MEGAcmd and download `keepalive.exe`.
2. Copy `keepalive.vault` into `%APPDATA%\keepalive\` (type that path in the Explorer
   address bar; create the `keepalive` folder if it does not exist).
3. Start `keepalive.exe`. It offers to open the vault instead of creating one: enter the
   master password.

`keepalive.vault.bak` is the version before the last save. If the vault file is missing
but the backup exists, the app does not offer to create a new vault: it shows "Restaurer la
sauvegarde". One click puts the backup back, then the usual unlock form asks for the master
password. At most the last change is lost.

If the backup itself is damaged, the app restores nothing and creates nothing, so the
last good copy is not overwritten. Contact the person who installed keepalive.

If the vault is present but damaged, the app says "fichier du coffre illisible", or refuses
a master password known to be right (encryption cannot tell a damaged file from a wrong
password). Close the app, rename `keepalive.vault.bak` to `keepalive.vault` and start again.

## Stack and choices

| Choice | Why |
|---|---|
| Python 3.15, uv | Same language as the original script, versions pinned in `uv.lock`. |
| FastAPI + one HTML page | A browser is the interface a non-technical user already knows. No front-end build: the page is plain HTML, CSS and JavaScript. |
| `127.0.0.1` only | Nothing is exposed on the network. The `Host` header is checked against DNS rebinding, and every state-changing request needs an `X-Keepalive` header carrying a token drawn at each start and served with the page. It rejects pages left open from an earlier start and, with the CORS preflight the server never answers, pages from other sites. It does not protect against a program running on the same PC, which can read the page and the token. Responses forbid framing. |
| scrypt + AES-GCM (`cryptography`) | The key is derived from the master password, the clear header is authenticated as associated data, a new nonce is drawn on every save, and writes are atomic. |
| `MEGAclient.exe` called without a shell | The `mega-*.bat` wrappers go through `cmd.exe`, which rewrites passwords containing `^ & % ! < > \|` or quotes. An argument list reaches MEGAcmd untouched. |
| PyInstaller, built in CI | One `keepalive.exe`, built and smoke tested on `windows-latest`, attached to a release on each `v*` tag with its SHA-256 file. |
| `SetThreadExecutionState` | The round holds the system awake only while it runs, so Windows does not sleep in the middle of it. The screen can still turn off. |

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
