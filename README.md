# keepalive

[![CI](https://github.com/LeoLanganay/keepalive/actions/workflows/ci.yml/badge.svg)](https://github.com/LeoLanganay/keepalive/actions/workflows/ci.yml)

MEGA deletes free accounts that stay inactive for too long. keepalive keeps a list of
accounts in an encrypted local vault and logs into each one through MEGAcmd, with a small
web interface that runs on a Windows PC and is only reachable from that machine.

Work in progress: the project skeleton is in place, the application is being written.

## Quick start

```sh
git clone https://github.com/LeoLanganay/keepalive.git && cd keepalive
uv sync
uv run pytest
```

## Tests

```sh
uv run pytest
```
