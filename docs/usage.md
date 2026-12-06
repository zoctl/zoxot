# Using zoxot

## Pairing

The first device to pair needs no code, like a new router, as long as it asks from the computer's network or a VPN (a loopback, private, link-local or Tailscale address). That works once: revoking every device doesn't open it up again.

After that, `zoxot pair` shows a one-time code the other device types, or a `zoxot://pair?...` link it opens. `zoxot devices` lists the paired devices and `zoxot revoke NAME` cuts one off.

## Sessions

```sh
zoxot new         # start a session
zoxot ls          # list them, with each one's socket
zoxot kill ID
```

Sessions run the account's login shell, so a `chsh` counts from the next one. `ZOXOT_SHELL` in the server's environment overrides it.

Each session is a [gtach](https://github.com/pkar/gtach) session: join one at the computer with `gtach -a SOCKET` and detach with Ctrl-\\.

## Finding and waking computers

`zoxot serve` advertises itself on the local network as `_zoxot._tcp`, with its certificate fingerprint, addresses and network cards in the TXT record. On macOS that goes through mDNSResponder, which keeps it registered with the network's Bonjour sleep proxy while the Mac sleeps. On Linux zoxot runs its own responder, next to avahi.

It looks for the other servers every minute and remembers them. `zoxot peers` lists them and `zoxot wake NAME` wakes one, by Wake-on-LAN and by connecting to it (which makes a sleep proxy wake a sleeping Mac).

- A Mac stays awake for 15 minutes after a device last used it (`caffeinate`).
- Waking a Mac needs Wake for network access on, and on Wi-Fi a sleep proxy (an Apple TV or HomePod).
- macOS blocks a LaunchAgent's own traffic to the network without asking, so a Mac browses through `dns-sd`, and an always-on Linux machine is the better one to wake from.

## Reaching the computer

The device has to reach the computer's port: the same network, a VPN, or anything else that routes to it. The server reports every address it has, looking again every two minutes: its name, names its addresses resolve to, its Tailscale MagicDNS name when Tailscale runs, and the addresses themselves. The app uses whichever answers.

## Coding agents' sessions

Where a coding agent is installed (on `PATH`, `~/.local/bin`, `~/go/bin`, `~/.claude/local` or Homebrew's), the server lists its saved sessions, newest first:

| Agent | Read from | Override | Continued with |
| --- | --- | --- | --- |
| Claude Code | `~/.claude/projects`, not subagents' | `CLAUDE_CONFIG_DIR` | `claude --resume ID` |
| Codex | `~/.codex/sessions`, interactive ones only | `CODEX_HOME` | `codex resume ID` |
| Pi | `~/.pi/agent/sessions` | `PI_CODING_AGENT_DIR` | `pi --session ID` |

It reads only the start and end of each file, and only again once it changes. A session shows by its name or title, else its first prompt.

`GET /v1/agents/search` ranks them by every prompt typed in them, with the name and folder (BM25). Each file's prompts are read once, then only what's been added.

Continuing one starts it in a session in its folder, or opens the session already running it.

## Pictures and files

A picture pasted on a device goes to the computer, which keeps it for 30 days in a folder of its own (`pasted` in its cache folder, or under `ZOXOT_HOME`). Its path is typed into the session, the way a desktop terminal pastes a dropped file.

A device can also fetch a file from the computer, up to 256 MB, from the session's folder when the name has none.

## Trying it out

`make demo` starts a throwaway server on 127.0.0.1:7713 with a few sample sessions and stand-in agent sessions, its state in `build/demo`. Pair a device with it:

```sh
ZOXOT_HOME=build/demo bin/zoxot pair -addr 127.0.0.1:7713
```
