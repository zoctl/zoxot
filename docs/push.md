# Self-hosted push alerts

Push is off by default. A configured `zoxot serve` sends alerts directly
to Apple over HTTP/2. There's no Zoxot push relay. You need an APNs key
from the Apple Developer team authorized for `com.zoxobit.zoxot` and a
build of the app with push notifications enabled. A key from an unrelated
team won't work.

## Set up the server

Use a dedicated APNs signing key, restricted to this topic and the needed
environment where possible. Don't use an App Store Connect key. Keep the
`.p8` outside the checkout, readable only by the server account (`0600`).
Only do this on a trusted computer: [paired devices](security.md) can run
commands as that account and can read its files, including the key.

Set these variables in the environment of `zoxot serve`, not just in an
interactive shell if a service starts it:

- `ZOXOT_APNS_KEY`: absolute path to the private `.p8` file, not its contents
- `ZOXOT_APNS_KEY_ID`: the 10-character key ID from Apple
- `ZOXOT_APNS_TEAM`: the 10-character Apple Developer team ID

Restart the server after changing the key or environment. If settings are
missing or the key can't be loaded, the rest of the server still works.
Remove the variables and restart to turn push off. Revoke a compromised
key at Apple. Keep HTTP tracing off: APNs uses the device token in the URL
and a signed provider token in the authorization header.

## Register each device

After the user opts in, send `POST /v1/push` over the pinned connection
with the usual bearer authorization and a JSON body. Use the latest APNs
device token as lowercase hex (32 to 128 bytes before encoding), the app's
UUID for this computer, and the environment that issued the token.
Development builds normally use `sandbox: true`; TestFlight and App Store
builds use `false`.

```json
{
  "token": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "computer": "9f2f12d2-cd87-4524-9463-3a13a3a608f8",
  "sandbox": false,
  "enabled": true
}
```

Send this again on each foreground and whenever APNs updates the token.
Send `enabled: false` with the old token to remove it. Phones sharing one
pairing can register independently. Each pairing can have 16 tokens, up to
128 on the server. `{"ok":true}` confirms registration or removal, not
delivery. Invalid requests get `400`, unauthenticated requests `401`, a
full registry `429`, and an unconfigured server `503` after authentication.

Registrations live in memory for seven days from the last renewal. After a
server restart, reopen the app to register again. Revoking a pairing stops
future sends. The server checks pairing again before each delivery and
removes tokens that APNs reports as invalid or unregistered.

## What leaves the computer

The server contacts only `api.push.apple.com` or `api.sandbox.push.apple.com`
on port 443 for alerts. Apple receives the token, app topic and an alert
like this:

```json
{
  "aps": {"alert": {"title": "Zoxot", "body": "A session needs your attention."}, "sound": "default"},
  "computer": "9f2f12d2-cd87-4524-9463-3a13a3a608f8",
  "session": "0123456789"
}
```

The message is fixed for each event. No commands, folders, titles, status
text or output go into the alert. Use `computer` and `session` to look up
current details over the authenticated connection.

With subscribers, the server samples managed sessions every five seconds
for changes to `blocked`, `done` or `error`. It also checks for new
[finished results](status.md#finished-sessions), including jobs that ran
between polls. Turning history off disables those finish alerts. Standalone
gtach sessions don't send alerts.

Delivery is best effort. Brief states between polls may be missed. Events
before registration aren't backfilled. The server drops overflow and events
older than a minute, doesn't retry failures, and asks APNs not to store
alerts for offline devices.
