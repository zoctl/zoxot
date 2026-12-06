# Status and approvals

zoxot doesn't know about any one program. It reads what programs already tell terminals:

- OSC 7501 program status (idle, working, done, blocked on a permission, question or sign-in, error), with a message and progress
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
