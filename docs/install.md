# Install

```sh
curl -fsSL https://github.com/zoctl/zoxot/releases/latest/download/install.sh | sh
```

The script:

1. picks the build for this computer: macOS or Linux on amd64, arm64, 32-bit ARM or riscv64 (Windows runs the Linux one under WSL)
2. downloads it from the newest GitHub release
3. checks it against `SHA256SUMS.txt`, and that file's signature with `ssh-keygen -Y verify` and the release key (OpenSSH 8.1 or later)
4. puts `zoxot` in `~/.local/bin` without sudo (`BINDIR=...` to change it)
5. runs `zoxot service install`: `zoxot serve` at login on port 7703, as a LaunchAgent on macOS or a systemd user unit on Linux (`ZOXOT_NO_SERVICE=1` skips it)

Running it again upgrades in place. Sessions keep running, and the service keeps its address (`zoxot service install -addr HOST:PORT` moves it). `zoxot service status` and `zoxot service uninstall` look after it.

On Linux the service stops when you log out unless lingering is on: `sudo loginctl enable-linger $USER`.

To download by hand, every release has the archives, `install.sh`, `SHA256SUMS.txt` and `SHA256SUMS.txt.sig`. With the archive, `install.sh` and both sums files in one folder:

```sh
file=$(ls zoxot-*.tar.gz)   # the one you downloaded
echo "zoxot namespaces=\"zoxot-release\" $(sed -n "s/^release_key='\(.*\)'$/\1/p" install.sh)" > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I zoxot -n zoxot-release -s SHA256SUMS.txt.sig < SHA256SUMS.txt
grep " $file\$" SHA256SUMS.txt | shasum -a 256 -c
tar -xzf "$file" zoxot
```

## From source

Go 1.26.

```sh
make install              # bin/zoxot, installed into ~/.local/bin
zoxot service install
```

## Updates

A paired device can have the server update itself. It checks the newest release's `VERSION.txt` at most once an hour, or when a device asks and the last check is a minute old. `POST /v1/update` then:

1. downloads `SHA256SUMS.txt` and its signature from that release, and checks the signature against `ReleaseKeys` in `internal/host/update.go`
2. downloads the archive and checks it against the sums
3. renames the new binary over its own and execs it

Nothing is installed when a check fails. `ZOXOT_RELEASES` points the check at another site laid out like GitHub's releases, and `ZOXOT_RELEASES=off` turns it off. Only a plain release can update itself.

A clean build with `EXTRA` (`x.y.z-extra`) checks for newer releases too. `/v1/info` reports one as `manualUpdate` instead of `update`. Rebuild with the same extras and restart the server. `POST /v1/update` refuses to replace it with a release that lacks them. Dirty builds skip the check.

## macOS Local Network privacy

On macOS everything a session runs counts as zoxot for Local Network privacy, since a LaunchAgent is a program of its own there, not Terminal's. The first time something in a session reaches another machine on the network, macOS asks on the Mac's screen whether zoxot may find devices on local networks. Until someone answers there, sessions get "no route to host".

macOS keeps the answer by code signature, and Go signs every binary ad hoc as `a.out`, so `make install` signs it again as `com.zoxobit.zoxot.server`. `SIGN_AS` in `local.mk` names a certificate to sign with instead (one `security find-identity -p codesigning` lists). Only a certificate's signature is the same program to macOS from one build to the next.
