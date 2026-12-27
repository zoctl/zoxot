# How zoxot is secured

To report a problem, see [SECURITY.md](../SECURITY.md).

- `zoxot serve` makes a self-signed certificate on first run, and clients pin it. A pairing link carries its fingerprint, and a typed code is bound to the certificate the device saw, so a code relayed by someone in the middle doesn't pair.
- Each device has a P-256 key and signs a fresh challenge to log in.
- Codes work once, expire in 10 minutes and burn after 5 wrong guesses.
- `zoxot revoke` cuts a device off at once.
- [Push alerts](push.md) are optional. Only configure them on a trusted machine. Sessions run as the account that can read the APNs signing key.
- Releases are signed (see [releasing.md](releasing.md)): the installer and the self-update install nothing the release key didn't sign.

A paired device can run anything as your user, so pair only your own devices. Pair the first one right after installing: until then, anyone who reaches the port from a loopback, private, link-local or Tailscale address can pair without a code. That includes whatever a tunnel or reverse proxy on the computer forwards to it.
