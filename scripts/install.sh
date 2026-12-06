#!/bin/sh
# Installs or upgrades zoxot, the server the Zoxot app talks to, on macOS
# or Linux (and Linux under WSL on Windows):
#
#   curl -fsSL https://github.com/zoctl/zoxot/releases/latest/download/install.sh | sh
#
# It downloads the newest release on GitHub, checks it against
# SHA256SUMS.txt and that file's signature (ssh-keygen -Y verify, with the
# release key below), puts zoxot in ~/.local/bin (BINDIR to change it) without
# sudo, and runs it at login with `zoxot service install` (a LaunchAgent on
# macOS, a systemd user unit on Linux). ZOXOT_NO_SERVICE=1 skips that.
# Your sessions, paired devices and certificate stay as they were.
#
# All the work is in main, called on the last line, so a download cut
# short runs nothing. ZOXOT_RELEASES downloads from somewhere else laid
# out the same way: VERSION.txt of the newest at latest/download/, every
# file of version V under download/vV/.

set -eu

releases=${ZOXOT_RELEASES:-https://github.com/zoctl/zoxot/releases}
# The key every release's SHA256SUMS.txt is signed with, the same one
# zoxot checks before updating itself (ReleaseKeys in internal/host).
release_key='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE4aWL/XQENsi7fDIoZSvMXAlkUiAH4qzUAY6eE9L/RK zoxot release'
bindir=${BINDIR:-$HOME/.local/bin}

say() { printf '%s\n' "$*"; }
die() {
	printf 'zoxot install: %s\n' "$*" >&2
	exit 1
}

main() {
	case $(uname -s) in
	Linux) os=linux ;;
	Darwin) os=macos ;;
	MINGW* | MSYS* | CYGWIN*) die "on Windows, run this inside WSL (wsl --install, then open Ubuntu)" ;;
	*) die "zoxot runs on macOS and Linux; this is $(uname -s)" ;;
	esac
	case $(uname -m) in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	armv6* | armv7* | armv8l) arch=arm ;;
	riscv64) arch=riscv64 ;;
	*) die "there's no zoxot for $(uname -m) yet" ;;
	esac
	# A Mac running an Intel shell under Rosetta still gets the native one.
	if [ "$os" = macos ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = 1 ]; then
		arch=arm64
	fi

	# Under sudo it went into root's home, as root's service.
	if [ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ]; then
		die "run it without sudo: zoxot installs and runs as you"
	fi

	command -v curl >/dev/null 2>&1 || die "it needs curl"
	if command -v sha256sum >/dev/null 2>&1; then
		sum="sha256sum"
	elif command -v shasum >/dev/null 2>&1; then
		sum="shasum -a 256"
	else
		die "it needs sha256sum or shasum to check the download"
	fi
	# -Y verify came with OpenSSH 8.1 (2019).
	command -v ssh-keygen >/dev/null 2>&1 || die "it needs ssh-keygen (OpenSSH, often the openssh-client package) to check the release's signature"

	tmp=$(mktemp -d)
	new=
	trap 'rm -rf "$tmp"; [ -z "$new" ] || rm -f "$new"' EXIT
	trap 'exit 130' INT TERM

	version=$(curl -fsSL "$releases/latest/download/VERSION.txt" | cut -d' ' -f1) || true
	case $version in
	[0-9]*.[0-9]*.[0-9]*) ;;
	*) die "couldn't read the current version from $releases/latest/download/VERSION.txt" ;;
	esac
	# Everything else from that one release, even if a newer one comes out
	# in the meantime.
	base=$releases/download/v$version

	file=zoxot-$version-$os-$arch.tar.gz
	say "Downloading zoxot $version for $os/$arch..."
	curl -fsSL -o "$tmp/$file" "$base/$file" || die "couldn't download $base/$file"
	curl -fsSL -o "$tmp/SHA256SUMS.txt" "$base/SHA256SUMS.txt" || die "couldn't download $base/SHA256SUMS.txt"
	curl -fsSL -o "$tmp/SHA256SUMS.txt.sig" "$base/SHA256SUMS.txt.sig" || die "couldn't download $base/SHA256SUMS.txt.sig"
	printf 'zoxot namespaces="zoxot-release" %s\n' "$release_key" >"$tmp/allowed_signers"
	ssh-keygen -Y verify -f "$tmp/allowed_signers" -I zoxot -n zoxot-release \
		-s "$tmp/SHA256SUMS.txt.sig" <"$tmp/SHA256SUMS.txt" >/dev/null 2>&1 ||
		die "SHA256SUMS.txt isn't signed with zoxot's release key; nothing was installed"
	want=$(grep " $file\$" "$tmp/SHA256SUMS.txt" | cut -d' ' -f1)
	got=$(cd "$tmp" && $sum "$file" | cut -d' ' -f1)
	[ -n "$want" ] && [ "$want" = "$got" ] || die "$file doesn't match SHA256SUMS.txt; nothing was installed"
	tar -xzf "$tmp/$file" -C "$tmp" zoxot || die "couldn't unpack $file"

	old=
	[ -x "$bindir/zoxot" ] && old=$("$bindir/zoxot" version 2>/dev/null || true)
	mkdir -p "$bindir"
	# Replace, don't overwrite: a running zoxot keeps its old file. Its own
	# temporary name, so two installs at once don't swap in each other's
	# half-copied file, and on disk before the rename, so a power cut
	# doesn't leave an empty zoxot the service restarts forever.
	new=$(mktemp "$bindir/.zoxot.new.XXXXXX")
	cp "$tmp/zoxot" "$new"
	chmod 0755 "$new"
	sync
	mv -f "$new" "$bindir/zoxot"
	new=
	if [ -n "$old" ] && [ "$old" != "$version" ]; then
		say "Upgraded zoxot $old to $version in $bindir."
	else
		say "Installed zoxot $version in $bindir."
	fi

	restarted=
	if [ -z "${ZOXOT_NO_SERVICE:-}" ]; then
		service
	fi
	# A server left running is the old one, and the sessions it starts
	# would be the new one's.
	if [ -z "$restarted" ] && [ -n "$old" ] && command -v pgrep >/dev/null 2>&1 &&
		pgrep -u "$(id -u)" -f 'zoxot serve' >/dev/null 2>&1; then
		say "zoxot serve is still running the old version: restart it."
	fi

	case ":$PATH:" in
	*":$bindir:"*) ;;
	*) say "" && say "$bindir isn't on your PATH; add it to your shell's profile to type zoxot." ;;
	esac

	say ""
	say "Next, in the Zoxot app tap Pair Computer and pick this computer: the"
	say "first device needs no code. To pair someone else's device after that, run"
	say ""
	say "  $bindir/zoxot pair"
	say ""
	say "and type the code it shows."
	say "Privacy: https://zoxo.app/zoxot/privacy/"
}

# service runs zoxot serve at login, or says how to run it by hand.
service() {
	if [ "$os" = linux ] && ! systemctl --user show-environment >/dev/null 2>&1; then
		say "There's no systemd user session here, so start the server yourself: $bindir/zoxot serve"
		return
	fi
	# Over SSH to a Mac nobody's logged in to, there's no session for the
	# LaunchAgent to join yet.
	if [ "$os" = macos ] && ! launchctl print "gui/$(id -u)" >/dev/null 2>&1; then
		say "You aren't logged in at this Mac, so there's no login session to run it in."
		say "Log in, then run $bindir/zoxot service install (or start it yourself: $bindir/zoxot serve)."
		return
	fi
	"$bindir/zoxot" service install >/dev/null || die "zoxot service install failed; run it to see why"
	restarted=1
	say "zoxot serve runs at login and restarts if it stops."
	if [ "$os" = linux ] && [ "$(loginctl show-user "$(id -un)" -p Linger --value 2>/dev/null)" != yes ]; then
		say "To keep it running when you're logged out: sudo loginctl enable-linger $(id -un)"
	fi
}

main "$@"
