# Releasing

Versions are `1.4.<commits on main>`, so every commit has a higher one, and releases are tagged `v<version>` on GitHub. (1.3 counted the commits of the repository the server came from, up to 1.3.204.)

```sh
make dist      # dist/: the archives, install.sh, VERSION.txt, SHA256SUMS.txt and its signature
make release   # dist, then tag main and publish dist/ as a GitHub release
```

`make dist` cross-builds every platform in `DIST` and signs `SHA256SUMS.txt` with `ssh-keygen -Y sign -n zoxot-release`, using the key file `RELEASE_KEY` names (set it in `local.mk`). It refuses a dirty tree or a commit other than main's.

`make release` also needs `gh`, signed in with write access to `GH_REPO` (`zoctl/zoxot`), and main pushed there. It never replaces a release: a fix is a new commit, so a new version.

The release key's public half is in two places, which a test keeps the same: `ReleaseKeys` in `internal/host/update.go` and `release_key` in `scripts/install.sh`. To rotate it, add the new key to both, release, and only then drop the old one from a later release, so servers still on the old key can update.

The installer and the self-update read `releases/latest/download/VERSION.txt`, then fetch every other file from `releases/download/v<version>/`, so they never mix two releases.
