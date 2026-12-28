package host

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"zoxobit.com/zoxot/internal/sshsig"
)

// DefaultReleases is where releases come from, the same place install.sh
// downloads them: GitHub's releases, each tagged v<version>. The newest
// one's VERSION.txt is at latest/download/, and every file is under
// download/v<version>/, so one update reads one release even if a newer
// one comes out while it runs.
const DefaultReleases = "https://github.com/zoctl/zoxot/releases"

// ReleaseKeys sign every release: make dist signs SHA256SUMS.txt with one
// (`ssh-keygen -Y sign -n zoxot-release`, SHA256SUMS.txt.sig), and an
// update installs nothing those sums aren't signed by. The release site
// alone can't hand every server a binary of its choosing then.
// scripts/install.sh checks with the same keys.
var ReleaseKeys = []string{
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE4aWL/XQENsi7fDIoZSvMXAlkUiAH4qzUAY6eE9L/RK zoxot release",
}

// releaseNamespace is what a release's signature is for, so no other file
// the key signs passes for one.
const releaseNamespace = "zoxot-release"

// Updater finds a newer zoxot on the release site and installs it over the
// running one, the way install.sh does: the archive for this system, checked
// against SHA256SUMS.txt, put in place with a rename. Then the server starts
// again from the new file; sessions are processes of their own and keep
// running.
type Updater struct {
	// Releases is laid out like DefaultReleases, the default.
	Releases string
	Current  string
	// Exe is the running binary's real path, which the new one replaces.
	Exe    string
	Client *http.Client
	// Restart runs the new binary; the default execs it in this process.
	Restart func() error
	// Keys, if set, are the authorized_keys lines a release has to be
	// signed with in place of ReleaseKeys.
	Keys []string

	mu       sync.Mutex
	latest   string
	checked  time.Time
	fetching bool
	updating bool
}

// How often the release site is asked, at most, and only when a device asks
// for the computer's info. Six hours hid a release all afternoon from a
// server that had checked just before it, so it's an hour, and pulling the
// list down asks again once it's a minute old.
const (
	updateCheckEvery = time.Hour
	updateRecheck    = time.Minute
)

// Available checks for a newer release. An -extra build can report one
// but must be rebuilt, not replaced by the public binary. now asks the site
// again unless it was asked in the last minute: someone pulled the list.
func (u *Updater) Available(ctx context.Context, now bool) string {
	if u == nil {
		return ""
	}
	current := strings.TrimSuffix(u.Current, "-extra")
	if !isRelease(current) {
		return ""
	}
	u.mu.Lock()
	age := time.Since(u.checked)
	stale := (age > updateCheckEvery || now && age > updateRecheck) && !u.fetching
	// One asks the site; the rest answer from what's known rather than
	// each waiting on the same fetch.
	u.fetching = u.fetching || stale
	latest := u.latest
	u.mu.Unlock()
	if stale {
		// Not the request's own end: a device that went away mid-check
		// made it a failure, and nobody heard of an update for ten minutes.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		v, err := u.fetchVersion(ctx)
		cancel()
		u.mu.Lock()
		u.fetching = false
		// A failed check tries again in ten minutes, not on every call.
		u.checked = time.Now()
		if err != nil {
			u.checked = u.checked.Add(10*time.Minute - updateCheckEvery)
		} else {
			u.latest = v
		}
		latest = u.latest
		u.mu.Unlock()
	}
	if newer(latest, current) {
		return latest
	}
	return ""
}

var errUpdating = errors.New("an update is already under way")

// Install downloads, checks and puts the newest release in place of Exe,
// and returns its version. It doesn't restart; Restart does.
func (u *Updater) Install(ctx context.Context) (string, error) {
	if !isRelease(u.Current) {
		return "", errors.New("this build must be updated from source")
	}
	u.mu.Lock()
	if u.updating {
		u.mu.Unlock()
		return "", errUpdating
	}
	u.updating = true
	u.mu.Unlock()
	defer func() { u.mu.Lock(); u.updating = false; u.mu.Unlock() }()

	if u.Exe == "" || strings.Contains(u.Exe, "go-build") {
		return "", errors.New("this zoxot wasn't installed, so it can't update itself")
	}
	dir := filepath.Dir(u.Exe)
	if syscall.Access(dir, 2) != nil { // W_OK
		return "", fmt.Errorf("zoxot can't write to %s; update it with the install script", dir)
	}
	name, err := archiveSystem(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return "", err
	}
	version, err := u.fetchVersion(ctx)
	if err != nil {
		return "", err
	}
	if !newer(version, u.Current) {
		return "", fmt.Errorf("zoxot %s is already the newest", u.Current)
	}
	file := "zoxot-" + version + "-" + name + ".tar.gz"
	// The archive's name, version and all, is in the signed sums, so an
	// older signed release can't pass for a newer one.
	sums, err := u.get(ctx, version, "SHA256SUMS.txt", 1<<20)
	if err != nil {
		return "", err
	}
	sig, err := u.get(ctx, version, "SHA256SUMS.txt.sig", 64<<10)
	if err != nil {
		return "", fmt.Errorf("the release isn't signed (%w); nothing was installed", err)
	}
	if err := u.verify(sums, sig); err != nil {
		return "", fmt.Errorf("SHA256SUMS.txt's signature: %w; nothing was installed", err)
	}
	archive, err := u.get(ctx, version, file, 64<<20)
	if err != nil {
		return "", err
	}
	if want, ok := checksum(sums, file); !ok {
		return "", fmt.Errorf("SHA256SUMS.txt doesn't list %s", file)
	} else if got := sha256.Sum256(archive); hex.EncodeToString(got[:]) != want {
		return "", fmt.Errorf("%s doesn't match SHA256SUMS.txt; nothing was installed", file)
	}
	bin, err := unpack(archive, "zoxot")
	if err != nil {
		return "", fmt.Errorf("couldn't unpack %s: %w", file, err)
	}
	tmp, err := os.CreateTemp(dir, ".zoxot.new-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(bin); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return "", err
	}
	// On disk before the rename: a power cut after it left an empty zoxot
	// that the service restarted in a loop and no device could update.
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	// Replace, don't overwrite: the running server keeps its old file.
	if err := os.Rename(tmp.Name(), u.Exe); err != nil {
		return "", err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	u.mu.Lock()
	u.latest, u.checked = version, time.Now()
	u.mu.Unlock()
	return version, nil
}

// restart starts the installed binary in this process, with the same
// arguments, so launchd, systemd or a shell keeps the same server.
func (u *Updater) restart() error {
	if u.Restart != nil {
		return u.Restart()
	}
	return syscall.Exec(u.Exe, os.Args, os.Environ())
}

// verify checks sig signs sums with one of the release keys.
func (u *Updater) verify(sums, sig []byte) error {
	lines := u.Keys
	if lines == nil {
		lines = ReleaseKeys
	}
	var keys []ed25519.PublicKey
	for _, l := range lines {
		k, err := sshsig.ParseKey(l)
		if err != nil {
			return fmt.Errorf("release key %q: %w", l, err)
		}
		keys = append(keys, k)
	}
	return sshsig.Verify(sig, sums, releaseNamespace, keys)
}

func (u *Updater) client() *http.Client {
	if u.Client != nil {
		return u.Client
	}
	return &http.Client{Timeout: 2 * time.Minute}
}

// get downloads one file of release version, or of the newest with "".
func (u *Updater) get(ctx context.Context, version, name string, limit int64) ([]byte, error) {
	base := DefaultReleases
	if u.Releases != "" {
		base = strings.TrimRight(u.Releases, "/")
	}
	dir := "/latest/download/"
	if version != "" {
		dir = "/download/v" + version + "/"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+dir+name, nil)
	if err != nil {
		return nil, err
	}
	resp, err := u.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("couldn't download %s: %w", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("couldn't download %s: %s", name, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("couldn't download %s: %w", name, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is too big", name)
	}
	return b, nil
}

// fetchVersion reads VERSION.txt: "1.0.14 <commit>".
func (u *Updater) fetchVersion(ctx context.Context) (string, error) {
	b, err := u.get(ctx, "", "VERSION.txt", 4<<10)
	if err != nil {
		return "", err
	}
	v, _, _ := strings.Cut(strings.TrimSpace(string(b)), " ")
	if !isRelease(v) {
		return "", fmt.Errorf("VERSION.txt says %q", v)
	}
	return v, nil
}

// archiveSystem names this system the way the release archives do.
func archiveSystem(goos, goarch string) (string, error) {
	os := map[string]string{"darwin": "macos", "linux": "linux"}[goos]
	switch {
	case os == "":
		return "", fmt.Errorf("there's no zoxot release for %s", goos)
	case goarch != "amd64" && goarch != "arm64" && goarch != "arm" && goarch != "riscv64":
		return "", fmt.Errorf("there's no zoxot release for %s/%s", goos, goarch)
	}
	return os + "-" + goarch, nil
}

func checksum(sums []byte, file string) (string, bool) {
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == file && len(f[0]) == 64 {
			return strings.ToLower(f[0]), true
		}
	}
	return "", false
}

func unpack(archive []byte, name string) ([]byte, error) {
	z, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(z)
	for {
		h, err := tr.Next()
		if err != nil {
			return nil, fmt.Errorf("no %s in it", name)
		}
		if h.Typeflag == tar.TypeReg && filepath.Clean(h.Name) == name {
			return io.ReadAll(io.LimitReader(tr, 256<<20))
		}
	}
}

// isRelease is a plain x.y.z, as releases are; local builds add -dirty.
func isRelease(v string) bool {
	_, ok := versionParts(v)
	return ok
}

func versionParts(v string) ([3]int, bool) {
	var out [3]int
	f := strings.Split(v, ".")
	if len(f) != 3 {
		return out, false
	}
	for i, s := range f {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// newer says whether release a comes after b.
func newer(a, b string) bool {
	x, ok1 := versionParts(a)
	y, ok2 := versionParts(b)
	if !ok1 || !ok2 {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return false
}
