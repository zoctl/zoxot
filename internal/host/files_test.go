package host

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// raw sends body as it is and returns the status and what came back.
func (h *harness) raw(method, path string, body []byte) (int, []byte) {
	h.t.Helper()
	req, _ := http.NewRequest(method, h.srv.URL+path, bytes.NewReader(body))
	if h.token != "" {
		req.Header.Set("Authorization", "Bearer "+h.token)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func TestFileNames(t *testing.T) {
	now := time.Date(2026, 11, 24, 10, 15, 2, 0, time.UTC)
	for _, c := range []struct {
		name string
		n    int
		want string
	}{
		{"pasted.png", 1, "pasted-20261124-101502.png"},
		{"pasted.png", 2, "pasted-20261124-101502-2.png"},
		{"", 1, "pasted-20261124-101502"},
		{"My Photo (1).JPG", 1, "My-Photo-1-20261124-101502.jpg"},
		{"../../etc/passwd", 1, "passwd-20261124-101502"},
		{`..\..\boot.ini`, 1, "boot-20261124-101502.ini"},
		{"x.sh;rm -rf", 1, "x-sh-rm-rf-20261124-101502"},
		{".png", 1, "pasted-20261124-101502.png"},
		{"$(reboot).png", 1, "reboot-20261124-101502.png"},
		{strings.Repeat("a", 80) + ".png", 1, strings.Repeat("a", 40) + "-20261124-101502.png"},
	} {
		if got := fileName(c.name, now, c.n); got != c.want {
			t.Errorf("fileName(%q, %d) = %q, want %q", c.name, c.n, got, c.want)
		}
	}
}

// A pasted picture is saved in the server's own folder, readable by the
// user alone, and the answer is where.
func TestSendAFile(t *testing.T) {
	h := newHarness(t)
	dir := filepath.Join(h.server.Home, "pasted")
	h.server.Files = dir
	if c, _ := h.raw("POST", "/v1/files?name=shot.png", []byte("png")); c != 401 {
		t.Fatalf("before login: %d", c)
	}
	h.pairAndLogin()
	// One from long ago goes when the next comes.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(dir, "old.png")
	if err := os.WriteFile(old, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	long := time.Now().Add(-keepFiles - time.Hour)
	if err := os.Chtimes(old, long, long); err != nil {
		t.Fatal(err)
	}

	picture := bytes.Repeat([]byte("\x89PNG"), 100<<10) // past the 64 KiB a JSON body gets
	var paths []string
	for range 2 {
		var out struct{ Path string }
		c, b := h.raw("POST", "/v1/files?name="+url.QueryEscape("../my shot.PNG"), picture)
		if err := json.Unmarshal(b, &out); c != 201 || err != nil {
			t.Fatalf("send: %d %s", c, b)
		}
		paths = append(paths, out.Path)
	}
	if paths[0] == paths[1] {
		t.Fatalf("both saved as %s", paths[0])
	}
	for _, p := range paths {
		if filepath.Dir(p) != dir || !strings.HasPrefix(filepath.Base(p), "my-shot-") || filepath.Ext(p) != ".png" {
			t.Errorf("saved as %s", p)
		}
		if strings.ContainsAny(p[len(dir):], " '\"\\$") {
			t.Errorf("%s needs quoting in a shell", p)
		}
		b, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(b, picture) {
			t.Errorf("%s: %d bytes, %v", p, len(b), err)
		}
		if info, err := os.Stat(p); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, %v", p, info.Mode(), err)
		}
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("folder: %v, %v", info.Mode(), err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Errorf("the old file stayed: %v", err)
	}

	if c, _ := h.raw("POST", "/v1/files?name=empty.png", nil); c != 400 {
		t.Errorf("empty: %d", c)
	}
	if c, _ := h.raw("POST", "/v1/files?name=big.png", make([]byte, maxUpload+1)); c != 413 {
		t.Errorf("too big: %d", c)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Errorf("%d files left, want the 2 sent", len(entries))
	}

	h.server.Files = ""
	if c, _ := h.raw("POST", "/v1/files?name=shot.png", []byte("png")); c != 501 {
		t.Errorf("with no folder: %d", c)
	}
}

// The app takes a file a session names: by its path, under the home, or
// from the session's folder.
func TestTakeAFile(t *testing.T) {
	h := newHarness(t)
	work := filepath.Join(h.server.Home, "work dir")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte("report "), 200<<10)
	file := filepath.Join(work, "report 1.pdf")
	if err := os.WriteFile(file, want, 0o600); err != nil {
		t.Fatal(err)
	}
	q := func(path, dir string) string {
		return "/v1/files?path=" + url.QueryEscape(path) + "&dir=" + url.QueryEscape(dir)
	}
	if c, _ := h.raw("GET", q(file, ""), nil); c != 401 {
		t.Fatalf("before login: %d", c)
	}
	h.pairAndLogin()
	for _, c := range []struct{ path, dir string }{
		{file, ""},
		{"report 1.pdf", work},
		{"./report 1.pdf", work},
		{"../work dir/report 1.pdf", work},
		{"~/work dir/report 1.pdf", "/nowhere"},
	} {
		code, got := h.raw("GET", q(c.path, c.dir), nil)
		if code != 200 || !bytes.Equal(got, want) {
			t.Errorf("%q in %q: %d, %d bytes", c.path, c.dir, code, len(got))
		}
	}
	pipe := filepath.Join(work, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(work, "locked")
	if err := os.WriteFile(locked, []byte("x"), 0); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path, dir string
		want      int
		says      string
	}{
		{"", work, 400, "which file"},
		{"report 1.pdf", "", 400, "absolute"},
		{"report 1.pdf", "relative", 400, "absolute"},
		{filepath.Join(work, "missing.pdf"), "", 404, "no file at"},
		{work, "", 400, "is a folder"},
		{pipe, "", 400, "isn't a file"},
		{locked, "", 403, "can't read"},
	} {
		if os.Geteuid() == 0 && c.want == 403 {
			continue // root reads anything
		}
		code, got := h.raw("GET", q(c.path, c.dir), nil)
		if code != c.want || !strings.Contains(string(got), c.says) {
			t.Errorf("%q in %q: %d %s, want %d %q", c.path, c.dir, code, got, c.want, c.says)
		}
	}
}
