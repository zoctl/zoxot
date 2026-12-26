package host

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFinishedBetweenRefreshes(t *testing.T) {
	t.Setenv("ZOXOT_HISTORY", "")
	t.Setenv("ZOXOT_HISTORY_LINES", "2")
	h := newHarness(t)
	if c := h.do("GET", "/v1/finished", nil, nil); c != 401 {
		t.Fatalf("unpaired list: %d", c)
	}
	if c := h.do("GET", "/v1/finished/bad", nil, nil); c != 401 {
		t.Fatalf("unpaired detail: %d", c)
	}
	h.pairAndLogin()
	var list []finishedSession
	if c := h.do("GET", "/v1/finished", nil, &list); c != 200 || list == nil || len(list) != 0 {
		t.Fatalf("fresh list: %d %+v", c, list)
	}

	// The session is never listed or attached by a device before exiting.
	cmd := `printf 'skip\nhello\n\033[31mfailed\033[0m'; exec /bin/sh -c 'exit 7'`
	s, err := h.server.Sessions.Start(h.server.Home, cmd, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(5 * time.Second)
	for {
		if c := h.do("GET", "/v1/finished", nil, &list); c != 200 {
			t.Fatalf("list: %d", c)
		}
		if len(list) > 0 {
			break
		}
		if time.Now().After(until) {
			t.Fatal("no result for a quick command")
		}
		time.Sleep(25 * time.Millisecond)
	}
	f := list[0]
	if f.ID != s.ID || f.Dir != s.Dir || f.Command != cmd || f.Created.IsZero() || f.Ended.Before(f.Created) || f.ExitCode == nil || *f.ExitCode != 7 || !f.HasOutput || f.Output != "" {
		t.Fatalf("list result: %+v", f)
	}
	if live := h.server.Sessions.List(); len(live) != 0 {
		t.Fatalf("ended session still live: %+v", live)
	}
	if c := h.do("GET", "/v1/finished/"+s.ID, nil, &f); c != 200 || f.Output != "hello\nfailed" {
		t.Fatalf("detail: %d %+v", c, f)
	}
	if c := h.do("GET", "/v1/finished/unknown", nil, nil); c != 404 {
		t.Fatalf("missing result: %d", c)
	}
	t.Setenv("ZOXOT_HISTORY", "off")
	if c := h.do("GET", "/v1/finished/"+s.ID, nil, nil); c != 404 {
		t.Fatalf("detail after disabling: %d", c)
	}
}

func TestFinishedRetention(t *testing.T) {
	t.Setenv("ZOXOT_HISTORY", "")
	t.Setenv("ZOXOT_HISTORY_LINES", "")
	dir := shortTemp(t)
	now := time.Now()
	if historyDuration() != 24*time.Hour || historyLines() != 0 {
		t.Fatal("unexpected defaults")
	}
	for i := range maxFinished + 2 {
		info := SessionInfo{ID: fmt.Sprintf("%010d", i), Created: now.Add(-time.Minute)}
		if err := saveFinished(dir, info, now.Add(time.Duration(i)), nil, ""); err != nil {
			t.Fatal(err)
		}
	}
	files, err := finishedFiles(dir, now.Add(23*time.Hour))
	if err != nil || len(files) != maxFinished {
		t.Fatalf("kept %d: %v", len(files), err)
	}
	for i, path := range files {
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("private result: %v %v", st, err)
		}
		f, err := readFinished(path, true)
		if err != nil || f.ID != fmt.Sprintf("%010d", maxFinished+1-i) || f.ExitCode == nil || *f.ExitCode != 0 || f.HasOutput || f.Output != "" {
			t.Fatalf("result %d: %+v %v", i, f, err)
		}
	}
	files, err = finishedFiles(dir, now.Add(25*time.Hour))
	if err != nil || len(files) != 0 {
		t.Fatalf("expired: %v %v", files, err)
	}
	t.Setenv("ZOXOT_HISTORY", "30m")
	if historyDuration() != 30*time.Minute {
		t.Fatal("custom duration")
	}
	info := SessionInfo{ID: "abcdefghij", Created: now}
	if err := saveFinished(dir, info, now, errors.New("unknown status"), ""); err != nil {
		t.Fatal(err)
	}
	files, err = finishedFiles(dir, now.Add(29*time.Minute))
	if err != nil || len(files) != 1 {
		t.Fatalf("custom retention: %v %v", files, err)
	}
	if f, err := readFinished(files[0], true); err != nil || f.ExitCode != nil {
		t.Fatalf("unknown status became a success: %+v %v", f, err)
	}
	if paths, err := finishedFiles(dir, now.Add(30*time.Minute)); err != nil || len(paths) > 0 {
		t.Fatalf("still live: %v %v", paths, err)
	}
	if _, err := os.Stat(files[0]); !os.IsNotExist(err) {
		t.Fatalf("result not removed: %v", err)
	}
}

func TestFinishedRefusesLinkedFolder(t *testing.T) {
	t.Setenv("ZOXOT_HISTORY", "24h")
	dir, other := shortTemp(t), shortTemp(t)
	if err := os.Symlink(other, filepath.Join(dir, ".finished")); err != nil {
		t.Fatal(err)
	}
	if err := saveFinished(dir, SessionInfo{ID: "abcdefghij"}, time.Now(), nil, ""); !errors.Is(err, errNotOurs) {
		t.Fatalf("linked folder: %v", err)
	}
	if _, err := finishedFiles(dir, time.Now()); !errors.Is(err, errNotOurs) {
		t.Fatalf("reading linked folder: %v", err)
	}
}

func TestFinishedTextTail(t *testing.T) {
	raw := []byte("one\r\ntwo\r\n\x1b]52;c;secret\a\x1b_Ghidden\x1b\\three\r\n\x1b[1mfo\u202eur\x1b[m")
	if got := textTail(raw, 2); got != "three\nfour" {
		t.Fatalf("tail: %q", got)
	}
	if got := textTail(raw, 0); got != "" {
		t.Fatalf("off: %q", got)
	}
	long := []byte(strings.Repeat(strings.Repeat("x", 500)+"\n", 1000))
	if got := textTail(long, 1000); len(got) > maxTail || len(got) < maxTail-512 {
		t.Fatalf("bounded tail size: %d", len(got))
	}
}

func TestScannerCommandTiming(t *testing.T) {
	for _, fast := range []bool{false, true} {
		at := time.Now()
		now := at
		sc := NewScanner()
		sc.shellOnly = fast
		sc.now = func() time.Time { return now }
		sc.Write([]byte("shell\x1b]133;D;0\x07\x1b]133;A\x07$ \x1b]133;B\x07command\r\n\x1b]13"))
		if sc.Shell != nil {
			t.Fatalf("startup: %+v", sc.Shell)
		}
		sc.Write([]byte("3;C;aid=1\x1b\\output"))
		if sc.Shell == nil || !sc.Shell.Started.Equal(at) || !sc.Shell.Ended.IsZero() {
			t.Fatalf("started: %+v", sc.Shell)
		}
		now = at.Add(5 * time.Second)
		sc.Write([]byte("\r\n\x1b]133;D;7;aid=1\x07\x1b]133;A\x07"))
		if sc.Shell == nil || !sc.Shell.Started.Equal(at) || !sc.Shell.Ended.Equal(now) || sc.Shell.ExitCode == nil || *sc.Shell.ExitCode != 7 || sc.Attention {
			t.Fatalf("ended: %+v", sc.Shell)
		}
		sc.Write([]byte("\x1b]133;C\x07\x1b]133;D;abc\x07"))
		if sc.Shell == nil || sc.Shell.Ended.IsZero() || sc.Shell.ExitCode != nil {
			t.Fatalf("bad status: %+v", sc.Shell)
		}
		sc.Write([]byte("\x1b]133;C\x07\x1b]133;A\x07"))
		if sc.Shell != nil {
			t.Fatalf("missing end: %+v", sc.Shell)
		}
	}
}

func TestWatcherKnowsReplayBoundary(t *testing.T) {
	w := newWatcher("", true)
	defer w.close()
	w.output([]byte("\x07\x1b]133;C\x07"), true)
	if w.scan.Attention || !w.scan.Updated.IsZero() || w.scan.Shell != nil {
		t.Fatalf("replay counted as live")
	}
	w.output([]byte("\x07\x1b]133;C\x07"), false)
	if !w.scan.Attention || w.scan.Updated.IsZero() || w.scan.Shell == nil {
		t.Fatalf("missed immediate live bell")
	}
}

func TestWatcherGetsCommandTimesBeforeFirstList(t *testing.T) {
	t.Setenv("ZOXOT_HISTORY", "off")
	h := newHarness(t)
	dir := h.server.Home
	cmd := `printf '\033]133;C\007'; sleep 0.2; printf '\033]133;D;2\007'; touch done; sleep 10`
	m := h.server.Sessions
	s, err := m.Start(dir, cmd, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Kill(s.ID)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "done")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no command end marker")
		}
		time.Sleep(20 * time.Millisecond)
	}
	for {
		live := m.List()
		if len(live) > 0 && live[0].Shell != nil {
			shell := live[0].Shell
			if shell.ExitCode == nil || *shell.ExitCode != 2 || shell.Ended.Sub(shell.Started) < 100*time.Millisecond {
				t.Fatalf("shell: %+v", shell)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("missing command on first attach")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
