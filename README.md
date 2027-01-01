# zoxot

`zoxot` is the server behind [Zoxot](https://zoxo.app/zoxot/), the iPhone and iPad app for the terminal sessions running on your computers: shells, coding agents like Claude Code and Codex, builds, anything that runs in a terminal. It runs on the computer, starts sessions as [gtach](https://github.com/pkar/gtach) sessions, watches their output for status, and serves them to paired devices over HTTPS and WebSockets. Sessions keep running when a device sleeps or the connection drops, and you can join the same session at the computer. It runs on macOS and Linux.

## Install

```sh
curl -fsSL https://github.com/zoctl/zoxot/releases/latest/download/install.sh | sh
```

Then in the app tap Pair Computer and pick this computer: the first device needs no code. For another device, `zoxot pair` shows a one-time code.

The script checks the release's signature, installs into `~/.local/bin` without sudo and runs `zoxot serve` at login. To build from source instead: `make install && zoxot service install`.

## Docs

- [Install](docs/install.md): what the script does, updates, macOS Local Network privacy
- [Using zoxot](docs/usage.md): pairing, sessions, finding and waking computers, coding agents' sessions
- [Status and approvals](docs/status.md): the terminal sequences zoxot reads, Face ID approvals (OSC 7502) and conversations (OSC 7503)
- [Push alerts](docs/push.md): optional self-hosted notifications through Apple
- [Security model](docs/security.md)
- [Releasing](docs/releasing.md)

## Build

```sh
make build   # bin/zoxot
make test    # gofmt, go vet, the installer's syntax and the Go tests
```

Go 1.26.

## Security

[Report a vulnerability privately](SECURITY.md).

## License

Apache License 2.0 ([LICENSE](LICENSE)), Copyright 2026 Zoxobit LLC. [NOTICE](NOTICE) lists
what's included from others. Contributions are welcome, under the same
license (its section 5).
