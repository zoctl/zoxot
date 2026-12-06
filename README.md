# zoxot

`zoxot` is the server behind [Zoxot](https://zoxo.app/zoxot/), the iPhone and iPad app for the terminal sessions running on your computers: shells, coding agents like Claude Code and Codex, builds, anything that runs in a terminal. It runs on the computer, starts sessions as [gtach](https://github.com/pkar/gtach) sessions, watches their output for status, and serves them to paired devices over HTTPS and WebSockets. Sessions keep running when a device sleeps or the connection drops, and you can join the same session at the computer. It runs on macOS and Linux.

## Install

```sh
curl -fsSL https://zoxo.app/zoxot/install.sh | sh   # or: make install && zoxot service install
zoxot pair                                          # for a second person's device: a one-time code
```

The install script picks the build for macOS or Linux (amd64, arm64, 32-bit ARM, riscv64; Windows through WSL), checks it against `SHA256SUMS.txt` and that file's signature (`ssh-keygen -Y verify` with the release key, so it needs OpenSSH 8.1 or later), puts `zoxot` in `~/.local/bin` (`BINDIR=...` to change) and runs `zoxot service install`: `zoxot serve` at login on port 7703, as a LaunchAgent or a systemd user unit (`zoxot service install -addr HOST:PORT` moves it). Running it again upgrades in place; sessions keep running, and the service keeps the address it had.

A paired device can have the server update itself: it checks zoxo.app's `VERSION.txt` at most once an hour (or when a device asks and the last check is a minute old), and `POST /v1/update` downloads the archive, checks it against `SHA256SUMS.txt` and checks that file is signed by the release key (`ReleaseKeys` in `internal/host/update.go`), renames it over its own binary and execs it. `ZOXOT_UPDATE_BASE` points the check somewhere else, and `off` turns it off. `make dist` builds what it downloads.

On macOS everything a session runs counts as zoxot for Local Network privacy: a LaunchAgent is a program of its own there, not Terminal's. The first thing in a session to reach another machine on the network has macOS ask, on the Mac's screen, whether zoxot may find devices on local networks, and until someone answers there a session gets "no route to host" from addresses that answer everywhere else. macOS keeps the answer by code signature, and Go signs every binary ad hoc as `a.out`, so `make install` signs it again as `com.zoxobit.zoxot.server`. `SIGN_AS` in `local.mk` names a certificate to sign with (one that `security find-identity -p codesigning` lists) instead of ad hoc: only that signature is the same program to macOS from one build to the next.

## Use it

The first device to pair needs no code, first come, first served, like a new router, as long as it asks from the computer's network or a VPN (a loopback, private, link-local or Tailscale address), and only once: revoking every device doesn't open it up again. After that, `zoxot pair` shows a one-time code another device has to type (or the `zoxot://pair?...` link it prints). `zoxot revoke NAME` cuts a device off.

`zoxot new`, `zoxot ls`, `zoxot kill ID`, `zoxot devices` and `zoxot revoke NAME` do what they say, and `zoxot service status` or `uninstall` look after the service. Sessions run your login shell (the account's, so a `chsh` counts from the next one; `ZOXOT_SHELL` in the server's environment overrides it). Join a session at the computer with `gtach -a SOCKET` (`zoxot ls` shows the socket); detach with Ctrl-\\.

`zoxot serve` advertises itself on the local network as `_zoxot._tcp` (through mDNSResponder on macOS, which keeps it registered with the network's Bonjour sleep proxy while the Mac sleeps, and its own responder on Linux, next to avahi), with its certificate fingerprint, addresses and network cards in the TXT record. It also looks for the others every minute and remembers them, so it can wake one: `zoxot peers` lists them and `zoxot wake NAME` wakes one, by Wake-on-LAN and by connecting to it, which makes a sleep proxy wake a sleeping Mac. A Mac stays awake for 15 minutes after a device last used it (`caffeinate`). macOS's Local Network privacy blocks a LaunchAgent's own traffic to the network without asking, so on a Mac zoxot browses through mDNSResponder (`dns-sd`), and an always-on Linux machine is the better one to wake from. Waking a Mac needs Wake for network access on, and on Wi-Fi a sleep proxy (an Apple TV or HomePod).

The device has to reach the computer's port: the same network, a VPN, or anything else that routes to it. The computer reports every address it has (its name, names its addresses resolve to, its Tailscale MagicDNS name when Tailscale runs, and its addresses), looking again every two minutes, so a client can use whichever answers.

Where a coding agent is installed (on `PATH`, `~/.local/bin`, `~/go/bin`, `~/.claude/local` or Homebrew's), the server lists their saved sessions, newest first: Claude Code's from `~/.claude/projects` (not its subagents'), Codex's from `~/.codex/sessions` (interactive ones, not `codex exec` runs) and Pi's from `~/.pi/agent/sessions` (each honouring `CLAUDE_CONFIG_DIR`, `CODEX_HOME` and `PI_CODING_AGENT_DIR`), reading only the start and end of each file and only again once it changes. A session shows by its name or title, else its first prompt. `GET /v1/agents/search` ranks them by every prompt typed in them, with its name and folder (BM25): zoxot reads each file's prompts once, then only what's been added. Continuing one starts it in a session in its folder (`claude --resume ID`, `codex resume ID`, `pi --session ID`).

A picture pasted on a device goes to the computer, which keeps it in a folder of its own for 30 days (`pasted` in its cache folder, or under `ZOXOT_HOME`), and its path is typed into the session, the way a desktop terminal pastes a file dropped on it. A device can also fetch a file from the computer (up to 256 MB, from the session's folder when the name has none).

`make demo` starts a throwaway server on 127.0.0.1:7713 with a few sample sessions and stand-in Claude Code, Codex and Pi sessions, its state in `build/demo`: `ZOXOT_HOME=build/demo bin/zoxot pair -addr 127.0.0.1:7713` pairs a device with it.

## Status and approvals

zoxot doesn't know about any one program. It reads what programs already tell terminals:

- OSC 7501 program status (idle, working, done, blocked on a permission, question or sign-in, error), with a message and progress
- OSC 9;4 progress
- OSC 9, 777 and 99 desktop notifications, and the bell
- OSC 0/2 titles and OSC 7 working folders

A session that's blocked or rang shows as such to the devices, which answer through the program's own input, so nothing is approved behind its back.

A program can also ask the device for Face ID (OSC 7502). The device asks while the session is on screen, then answers through the program's input with a signature from a key that only signs after Face ID or the passcode. The program checks that signature, so bytes typed into the session can't pass for an approval:

```
program: ESC ] 7502 ; approve ; id=ID:exp=UNIX:app=B64:what=B64:nonce=B64 ST
app:     ESC ] 7502 ; seen ; id=ID ST
app:     ESC ] 7502 ; approved ; id=ID:key=B64:sig=B64:name=B64 ST
app:     ESC ] 7502 ; refused ; id=ID ST
program: ESC ] 7502 ; done ; id=ID ST
```

`key` is the device's P-256 public key (X9.63) and `sig` a DER ECDSA signature over SHA-256 of `osc7502-approve-v1`, ID, exp, and the app, what and nonce fields as sent, joined by newlines. A program trusts each device's key the first time it sees it, so it's worth showing the user the key's fingerprint then. It should say `done` once a request is settled, so a reattach's replay doesn't ask again.

## Security

`zoxot serve` makes a self-signed certificate on first run, and clients pin it: a pairing link carries its fingerprint, and a typed code is bound to the certificate the device saw, so a code relayed by someone in the middle doesn't pair. Each device has a P-256 key and signs a fresh challenge to log in. Codes work once, expire in 10 minutes and burn after 5 wrong guesses. `zoxot revoke` cuts a device off at once.

A paired device can run anything as your user. Pair only your own devices, and pair the first one right after installing: until then, anyone who reaches the port from loopback, a private, link-local or Tailscale address can pair without a code, and that includes whatever a tunnel or reverse proxy on the computer forwards to it. [SECURITY.md](SECURITY.md) says how to report a problem.

## Build

Go 1.26.

```sh
make build       # bin/zoxot
make test        # gofmt, go vet, the installer's syntax and the Go tests
make dist        # release archives, install.sh and SHA256SUMS.txt in dist/, signed with RELEASE_KEY
```

Releases are `1.3.<commits>`, so `make dist` refuses a dirty tree.

## License

Apache License 2.0 (`LICENSE`), Copyright 2026 Zoxobit LLC. `NOTICE` lists
what's included from others. Contributions are welcome, under the same
license (its section 5).
