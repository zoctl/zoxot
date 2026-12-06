# Security

zoxot gives a paired device a shell on the computer, so a way around pairing or login is the worst bug it can have. Report one privately, not in a public issue: on GitHub, this repository's Security tab, then "Report a vulnerability", or email support@zoxobit.com with "zoxot security" in the subject. Say what you found, the version (`zoxot version`) and how to reproduce it.

You get an answer within a week, and a fix or the reason there won't be one before anything is made public. A fix goes out as a new release, which the installer and the self-update pick up. Only the latest release is fixed.

## What isn't a hole

- A paired device can run anything as your user. That's what it's for.
- Before any device has paired, the first one pairs without a code from a loopback, private, link-local or Tailscale address, including whatever a tunnel or reverse proxy on the computer forwards to the port. docs/security.md says so; pair your own device right after installing.
- A program in a session can set what its row shows (status, title, notifications), its own and no other session's: it's the same as the program printing it.
- A computer picked from the app's Nearby list is whatever answered `_zoxot._tcp` on the network, certificate fingerprint included, so anyone on that network can show up there under any name. A pairing link from `zoxot pair` carries the real fingerprint; pair from that on a network you don't trust.
- `curl ... | sh` runs whatever install script the site serves, so a compromised site can serve another one to new installs. The script checks the archive's signature, and an installed server's self-update checks it too: it installs nothing that `SHA256SUMS.txt.sig` doesn't sign with the release key built into it.

What is: anything that lets someone who hasn't paired reach a session, pair without a code once a device has paired, keep access after `zoxot revoke`, reach another user's sessions or files on the same computer, or make the server run or download something it shouldn't.
