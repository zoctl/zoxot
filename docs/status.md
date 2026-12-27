# Status and approvals

zoxot doesn't know about any one program. It reads what programs already tell terminals:

- OSC 7501 program status (idle, working, done, blocked on a permission, question or sign-in, error), with a message and progress
- OSC 7503 conversation announcements
- OSC 9;4 progress
- OSC 9, 777 and 99 desktop notifications, and the bell
- OSC 0/2 titles and OSC 7 working folders

A session that's blocked or rang shows as such to the devices. They answer through the program's own input, so nothing is approved behind its back.

## Face ID approvals (OSC 7502)

A program can ask the device for Face ID. The device asks while the session is on screen, then answers through the program's input with a signature from a key that only signs after Face ID or the passcode. The program checks that signature, so bytes typed into the session can't pass for an approval.

```
program: ESC ] 7502 ; approve ; id=ID:exp=UNIX:app=B64:what=B64:nonce=B64 ST
app:     ESC ] 7502 ; seen ; id=ID ST
app:     ESC ] 7502 ; approved ; id=ID:key=B64:sig=B64:name=B64 ST
app:     ESC ] 7502 ; refused ; id=ID ST
program: ESC ] 7502 ; done ; id=ID ST
```

- `key` is the device's P-256 public key (X9.63).
- `sig` is a DER ECDSA signature over SHA-256 of these, joined by newlines: `osc7502-approve-v1`, the ID, exp, and the app, what and nonce fields as sent.
- A program trusts each device's key the first time it sees it, so show the user the key's fingerprint then.
- The program should say `done` once a request is settled, so a reattach's replay doesn't ask again.

## Conversations (OSC 7503)

A program advertises a conversation on tty output. Here `ESC` is byte
`0x1b`, `ST` is `ESC` followed by `\`, and the spaces around them are
for readability only.

```
ESC ]7503;hello;INSTANCE ST
```

`INSTANCE` is 1 to 64 ASCII letters, digits, underscores or hyphens. The
server puts it in the session summary's optional `conversation` string
on both live output and replay. An empty instance (`hello;`), a prompt
start (OSC 133 A) or a root OSC 7501 `state=clear` removes the field.
The server reads only the announcement, not the conversation payloads or
screen text, to discover this capability.

Send a WebSocket text message `{"type":"conversation","request":"BASE64_JSON"}` on an interactive attach. Read-only connections ignore it. The server checks the instance against the watcher before passing it to tty input. Snapshot requests don't clear the bell. The program must still reject stale instances and choices. The tty frame is at most 65536 bytes including framing:

```
ESC ]7503;request;BASE64_JSON ST
```

`BASE64_JSON` is a base64-encoded JSON object. `instance` names the
advertised instance and `request` is a 36-character UUID. `action` is
`snapshot`, `send`, `queue`, `stop` or `answer`. Use `text` for message
text, `id` for the choice ID and `revision` for the last known hash.

The program replies on tty output:

```
ESC ]7503;part;SERIAL;INDEX;FINAL;BASE64CHUNK ST
```

`SERIAL` is a uint64 that increases per instance. `INDEX` starts at 0
and increases by one per part. `FINAL` is `false` except on the last
part, where it is `true`. Encode one JSON object as base64, then split
it into chunks of at most 3072 characters. Join the chunks for that
serial in index order before decoding.

- `instance` and `request` echo the request. `serial` matches `SERIAL`.
- `state` is `idle`, `working`, `blocked` or `following`. `detail` is
  display text, `revision` is the current hash and `queued` is an integer
  count. An optional `error` string describes a failure.
- `choices`, when present, is an array of objects with `id` and `label`.
- `entries`, when present, is an array of recent display entries with
  `id`, `role`, optional `title` and `text`. Roles are `user`, `assistant`,
  `tool`, `diff` and `notice`. Limit the entries to 200 and 384 KiB total.
  Omit `entries` when unchanged or empty.

Do not retry requests. Replay never triggers actions or grants permission.
Face ID approvals use OSC 7502 separately. A conversation answer is not
an approval signature.

## Shell commands

An interactive shell can mark the start of a prompt (OSC 133 A), the
start of input (B), the start of a command's output (C), and its end with
an optional exit status (D). The session list includes `shell.started`
after C and adds `shell.ended` and, when known, `shell.exitCode` after D.
This lets a device show how long the most recent command took and move
between prompts in its scrollback. A program's own OSC 7501 status stays
separate. No command is inferred from the text typed at a prompt.

If your shell already emits these markers, leave that integration in
place. Otherwise these optional examples limit them to interactive
Zoxot terminals. Add one after setting up your prompt.

For Bash 4.4 or later, put this in `~/.bashrc` and make sure the login
shell sources it.

```bash
if [[ $TERM_PROGRAM == zoxot && $- == *i* && -z ${_zoxot_marks-} ]]; then
    _zoxot_marks=1
    _zoxot_done() {
        local rc=$?
        printf '\033]133;D;%d\007' "$rc"
        return "$rc"
    }
    if [[ $(declare -p PROMPT_COMMAND 2>/dev/null) == 'declare -a '* ]]; then
        PROMPT_COMMAND=(_zoxot_done "${PROMPT_COMMAND[@]}")
    else
        PROMPT_COMMAND="_zoxot_done${PROMPT_COMMAND:+; $PROMPT_COMMAND}"
    fi
    PS1='\[\e]133;A\a\]'"$PS1"'\[\e]133;B\a\]'
    PS0=$'\033]133;C\007'"${PS0-}"
fi
```

For zsh, put this in `~/.zshrc`.

```zsh
if [[ $TERM_PROGRAM == zoxot && -o interactive && -z ${_zoxot_marks-} ]]; then
    _zoxot_marks=1
    autoload -Uz add-zsh-hook
    _zoxot_begin() { printf '\033]133;C\007' }
    _zoxot_done() { printf '\033]133;D;%d\007' "$?" }
    add-zsh-hook preexec _zoxot_begin
    add-zsh-hook precmd _zoxot_done
    PS1=$'%{\033]133;A\007%}'"$PS1"$'%{\033]133;B\007%}'
fi
```

Start a new session and run `false`, then `true`. Their exit codes
should be 1 and 0. A prompt theme that rebuilds the prompt on each
command may need the A and B markers in its own prompt definition.

## Finished sessions

Each new Zoxot session on this server saves its result when it ends,
even if no device was connected. A paired device can fetch the newest
results from `GET /v1/finished` or one from `GET /v1/finished/{id}`.
A result has the session ID, original command and starting folder,
creation and end times, and exit code when available. A session stopped
by a signal has no exit code. A shell's individual commands stay out of
this list. Standalone gtach sessions and sessions hosted by an older
version have no results.

Results live under `.finished` in the computer's private session socket
folder. The system may clear this temporary folder, for example on
restart. The server keeps at most 100 results, newest first. It prunes
old ones when saving or reading, and every minute while serving.

Set these in the environment of the server and any `zoxot new` process
starting sessions from the command line.

- `ZOXOT_HISTORY` is the time to keep results, by default `24h`. Use a
  duration such as `30m` or `48h`. Setting `0` or `off` disables history
  and the server removes previously saved results. Command lines may
  contain sensitive data.
- `ZOXOT_HISTORY_LINES` defaults to `0`. Set it to, for example, `200`
  to save a plain-text tail with future results. Output may contain
  secrets, including commands echoed by a shell. The tail comes from
  recent replay, up to 500 nonempty lines and 128 KiB per result. It
  strips terminal controls, truncates long lines and approximates
  full-screen output. Only the individual result includes the text.
