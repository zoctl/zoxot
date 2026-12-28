package host

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"zoxobit.com/zoxot/internal/sshsig"
)

// The key test releases are signed with, and the Keys that trust it.
var (
	testReleasePub, testReleaseKey, _ = ed25519.GenerateKey(nil)
	testKeys                          = []string{sshsig.AuthorizedKey(testReleasePub, "test")}
)

func release(t *testing.T, version string, bin []byte) map[string][]byte {
	t.Helper()
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	tw := tar.NewWriter(z)
	_ = tw.WriteHeader(&tar.Header{Name: "zoxot", Mode: 0o755, Size: int64(len(bin)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(bin)
	_ = tw.Close()
	_ = z.Close()
	sys, err := archiveSystem(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Skip(err)
	}
	file := "zoxot-" + version + "-" + sys + ".tar.gz"
	sum := sha256.Sum256(buf.Bytes())
	sums := []byte(hex.EncodeToString(sum[:]) + "  " + file + "\n")
	return map[string][]byte{
		"VERSION.txt":        []byte(version + " abc1234\n"),
		file:                 buf.Bytes(),
		"SHA256SUMS.txt":     sums,
		"SHA256SUMS.txt.sig": sshsig.Sign(testReleaseKey, sums, releaseNamespace),
	}
}

func site(files map[string][]byte, hits *int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			*hits++
		}
		// Laid out like GitHub's releases: VERSION.txt of the newest at
		// latest/download/, the rest only under its tag.
		v, _, _ := strings.Cut(string(files["VERSION.txt"]), " ")
		name, ok := strings.CutPrefix(r.URL.Path, "/download/v"+v+"/")
		if !ok {
			name, ok = strings.CutPrefix(r.URL.Path, "/latest/download/")
			ok = ok && name == "VERSION.txt"
		}
		b, found := files[name]
		if !ok || !found {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
}

func TestUpdateReplacesTheBinary(t *testing.T) {
	files := release(t, "1.0.20", []byte("new zoxot"))
	srv := site(files, nil)
	defer srv.Close()
	exe := filepath.Join(t.TempDir(), "zoxot")
	if err := os.WriteFile(exe, []byte("old zoxot"), 0o755); err != nil {
		t.Fatal(err)
	}
	u := &Updater{Releases: srv.URL, Current: "1.0.14", Exe: exe, Keys: testKeys}
	if got := u.Available(context.Background(), false); got != "1.0.20" {
		t.Fatalf("available %q", got)
	}
	v, err := u.Install(context.Background())
	if err != nil || v != "1.0.20" {
		t.Fatalf("install %q %v", v, err)
	}
	b, _ := os.ReadFile(exe)
	if string(b) != "new zoxot" {
		t.Errorf("binary is %q", b)
	}
	if fi, _ := os.Stat(exe); fi.Mode().Perm() != 0o755 {
		t.Errorf("mode %v", fi.Mode())
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(exe), ".zoxot.new-*")); len(left) > 0 {
		t.Errorf("left behind %v", left)
	}
}

func TestUpdateRefusesABadChecksum(t *testing.T) {
	files := release(t, "1.0.20", []byte("new zoxot"))
	for name := range files {
		if strings.HasSuffix(name, ".tar.gz") {
			files[name] = append(files[name], 0)
		}
	}
	srv := site(files, nil)
	defer srv.Close()
	exe := filepath.Join(t.TempDir(), "zoxot")
	_ = os.WriteFile(exe, []byte("old zoxot"), 0o755)
	u := &Updater{Releases: srv.URL, Current: "1.0.14", Exe: exe, Keys: testKeys}
	if _, err := u.Install(context.Background()); err == nil || !strings.Contains(err.Error(), "SHA256SUMS") {
		t.Fatalf("err %v", err)
	}
	if b, _ := os.ReadFile(exe); string(b) != "old zoxot" {
		t.Errorf("binary is %q", b)
	}
}

// Sums that match the archive aren't enough: whoever runs the release site
// can make those. They have to be signed by a release key.
func TestUpdateRefusesUnsignedSums(t *testing.T) {
	_, otherKey, _ := ed25519.GenerateKey(nil)
	for name, change := range map[string]func(files map[string][]byte){
		"no signature": func(f map[string][]byte) { delete(f, "SHA256SUMS.txt.sig") },
		"another key": func(f map[string][]byte) {
			f["SHA256SUMS.txt.sig"] = sshsig.Sign(otherKey, f["SHA256SUMS.txt"], releaseNamespace)
		},
		"another namespace": func(f map[string][]byte) {
			f["SHA256SUMS.txt.sig"] = sshsig.Sign(testReleaseKey, f["SHA256SUMS.txt"], "file")
		},
		"sums changed after signing": func(f map[string][]byte) {
			f["SHA256SUMS.txt"] = append(f["SHA256SUMS.txt"], "0000  extra\n"...)
		},
	} {
		files := release(t, "1.0.20", []byte("new zoxot"))
		change(files)
		srv := site(files, nil)
		exe := filepath.Join(t.TempDir(), "zoxot")
		_ = os.WriteFile(exe, []byte("old zoxot"), 0o755)
		u := &Updater{Releases: srv.URL, Current: "1.0.14", Exe: exe, Keys: testKeys}
		if _, err := u.Install(context.Background()); err == nil || !strings.Contains(err.Error(), "nothing was installed") {
			t.Errorf("%s: err %v", name, err)
		}
		if b, _ := os.ReadFile(exe); string(b) != "old zoxot" {
			t.Errorf("%s: binary is %q", name, b)
		}
		srv.Close()
	}
	// The real keys don't trust the test key either.
	files := release(t, "1.0.20", []byte("new zoxot"))
	srv := site(files, nil)
	defer srv.Close()
	exe := filepath.Join(t.TempDir(), "zoxot")
	_ = os.WriteFile(exe, []byte("old zoxot"), 0o755)
	u := &Updater{Releases: srv.URL, Current: "1.0.14", Exe: exe}
	if _, err := u.Install(context.Background()); err == nil || !strings.Contains(err.Error(), "isn't trusted") {
		t.Errorf("release keys: err %v", err)
	}
}

// install.sh checks downloads with the same keys the update does.
func TestReleaseKeysMatchTheInstaller(t *testing.T) {
	script, err := os.ReadFile("../../scripts/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	if len(ReleaseKeys) == 0 {
		t.Fatal("no release keys")
	}
	for _, k := range ReleaseKeys {
		if _, err := sshsig.ParseKey(k); err != nil {
			t.Errorf("%q: %v", k, err)
		}
		if !strings.Contains(string(script), k) {
			t.Errorf("install.sh doesn't have %q", k)
		}
	}
}

func TestUpdateOffersOnlyNewerReleases(t *testing.T) {
	hits := 0
	srv := site(release(t, "1.0.14", nil), &hits)
	defer srv.Close()
	for _, cur := range []string{"1.0.14", "1.0.15", "1.0.13-dirty", "dev"} {
		u := &Updater{Releases: srv.URL, Current: cur}
		if got := u.Available(context.Background(), false); got != "" {
			t.Errorf("%s: offered %q", cur, got)
		}
	}
	// Asked once, then remembered.
	hits = 0
	u := &Updater{Releases: srv.URL, Current: "1.0.13"}
	for range 3 {
		if got := u.Available(context.Background(), false); got != "1.0.14" {
			t.Errorf("offered %q", got)
		}
	}
	if hits != 1 {
		t.Errorf("%d checks", hits)
	}
	var none *Updater
	if none.Available(context.Background(), true) != "" {
		t.Error("a nil updater offered one")
	}
}

// A release made after the last check shows within the hour, or on a pull
// once the last check is a minute old.
func TestUpdateSeesALaterRelease(t *testing.T) {
	hits := 0
	files := release(t, "1.0.17", nil)
	srv := site(files, &hits)
	defer srv.Close()
	u := &Updater{Releases: srv.URL, Current: "1.0.17"}
	ctx := context.Background()
	if got := u.Available(ctx, false); got != "" || hits != 1 {
		t.Fatalf("offered %q after %d checks", got, hits)
	}
	files["VERSION.txt"] = []byte("1.0.25 abc1234\n")
	if got := u.Available(ctx, false); got != "" {
		t.Errorf("asked again at once: offered %q", got)
	}
	// A pull right after a check doesn't ask again.
	if got := u.Available(ctx, true); got != "" || hits != 1 {
		t.Errorf("pull a moment later: offered %q after %d checks", got, hits)
	}
	u.checked = time.Now().Add(-2 * updateRecheck)
	if got := u.Available(ctx, false); got != "" || hits != 1 {
		t.Errorf("no pull: offered %q after %d checks", got, hits)
	}
	if got := u.Available(ctx, true); got != "1.0.25" || hits != 2 {
		t.Errorf("pull: offered %q after %d checks", got, hits)
	}
	files["VERSION.txt"] = []byte("1.0.26 abc1234\n")
	u.checked = time.Now().Add(-updateCheckEvery - time.Minute)
	if got := u.Available(ctx, false); got != "1.0.26" || hits != 3 {
		t.Errorf("an hour on: offered %q after %d checks", got, hits)
	}
}

// A device that leaves mid-check doesn't count as the site failing: the
// check finishes, and nobody waits ten minutes to hear of the update.
func TestUpdateCheckOutlivesTheRequest(t *testing.T) {
	srv := site(release(t, "1.0.30", nil), nil)
	defer srv.Close()
	u := &Updater{Releases: srv.URL, Current: "1.0.29"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	u.Available(ctx, false)
	if got := u.Available(context.Background(), false); got != "1.0.30" {
		t.Fatalf("offered %q", got)
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"1.0.15", "1.0.14", true}, {"1.0.9", "1.0.10", false}, {"1.1.0", "1.0.99", true}, {"1.0.14", "1.0.14", false}, {"1.0.15", "1.0.14-dirty", false}} {
		if got := newer(c.a, c.b); got != c.want {
			t.Errorf("newer(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

func TestExtraBuildReportsOnlyManualUpdates(t *testing.T) {
	hits := 0
	srv := site(release(t, "1.4.10", nil), &hits)
	defer srv.Close()
	h := newHarness(t)
	h.pairAndLogin()
	for _, tc := range []struct{ current, want string }{
		{"1.4.9-extra", "1.4.10"}, {"1.4.10-extra", ""}, {"1.4.11-extra", ""}, {"1.4.9-dirty-extra", ""},
	} {
		h.server.Version = tc.current
		h.server.Updater = &Updater{Releases: srv.URL, Current: tc.current}
		var info struct{ Update, ManualUpdate string }
		if code := h.do("GET", "/v1/info?check=1", nil, &info); code != http.StatusOK || info.Update != "" || info.ManualUpdate != tc.want {
			t.Fatalf("%s: info %d %+v", tc.current, code, info)
		}
		if code := h.do("POST", "/v1/update", nil, nil); code != http.StatusNotImplemented {
			t.Fatalf("%s: update status %d", tc.current, code)
		}
	}
	if hits != 3 {
		t.Errorf("%d requests, want one version check per clean build", hits)
	}
}

func TestUpdateEndpointRestarts(t *testing.T) {
	files := release(t, "1.0.20", []byte("new zoxot"))
	srv := site(files, nil)
	defer srv.Close()
	h := newHarness(t)
	h.pairAndLogin()
	exe := filepath.Join(t.TempDir(), "zoxot")
	_ = os.WriteFile(exe, []byte("old zoxot"), 0o755)
	restarted := make(chan struct{})
	h.server.Updater = &Updater{Releases: srv.URL, Current: "1.0.14", Exe: exe, Keys: testKeys, Restart: func() error { close(restarted); return nil }}
	var info struct{ Update string }
	h.do("GET", "/v1/info", nil, &info)
	if info.Update != "1.0.20" {
		t.Fatalf("info offers %q", info.Update)
	}
	var got struct{ Version string }
	h.do("POST", "/v1/update", nil, &got)
	if got.Version != "1.0.20" {
		t.Fatalf("updated to %q", got.Version)
	}
	<-restarted
}
