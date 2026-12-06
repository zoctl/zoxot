package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSocketDirFollowsZoxotHome(t *testing.T) {
	t.Setenv("ZOXOT_HOME", "")
	real := DefaultSocketDir()
	t.Setenv("ZOXOT_HOME", "/tmp/demo-a")
	a := DefaultSocketDir()
	t.Setenv("ZOXOT_HOME", "/tmp/demo-b")
	b := DefaultSocketDir()
	if a == real || b == real || a == b || !strings.HasPrefix(a, real+"-") || len(a) > len(real)+9 {
		t.Fatalf("socket dirs %q %q %q", real, a, b)
	}
}

func TestSessionsGetTheShellTheyRun(t *testing.T) {
	env := sessionEnv([]string{"SHELL=/bin/zsh", "PATH=/usr/bin", "TERM=dumb", "LANG=C"}, "/opt/bash")
	shells := 0
	for _, kv := range env {
		if strings.HasPrefix(kv, "SHELL=") {
			shells++
			if kv != "SHELL=/opt/bash" {
				t.Fatalf("SHELL %q", kv)
			}
		}
		if kv == "TERM=dumb" {
			t.Fatal("the server's TERM leaked through")
		}
	}
	if shells != 1 {
		t.Fatalf("%d SHELLs in %q", shells, env)
	}
}

// A session started from inside tmux or iTerm isn't told it's in them.
func TestSessionsDontInheritTheTerminal(t *testing.T) {
	env := sessionEnv([]string{"PATH=/usr/bin", "TMUX=/tmp/tmux-1/default,1,0", "TMUX_PANE=%1", "TERM_PROGRAM=iTerm.app",
		"TERM_PROGRAM_VERSION=3.5", "LC_TERMINAL=iTerm2", "ITERM_SESSION_ID=w0", "KITTY_WINDOW_ID=1", "STY=1.pts"}, "/bin/sh")
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if k == "TERM_PROGRAM" && v == "zoxot" || !terminalVar(k) {
			continue
		}
		t.Errorf("%s came through", kv)
	}
	if !slicesContains(env, "PATH=/usr/bin") || !slicesContains(env, "TERM_PROGRAM=zoxot") {
		t.Fatalf("env %q", env)
	}
}

func slicesContains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// A session that ends after an update's exec, before any list watched it,
// is still waited for: the new server reaps what it inherited at start.
func TestReapAtStart(t *testing.T) {
	dir := shortTemp(t)
	cmd := exec.Command("sleep", "0.2")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	ln, err := net.Listen("unix", filepath.Join(dir, "reapme"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	b, _ := json.Marshal(SessionInfo{ID: "reapme", PID: pid})
	if err := os.WriteFile(filepath.Join(dir, "reapme.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	(&Sessions{Dir: dir}).Reap()
	// Well after it ended: a zombie still there is found by a wait that
	// doesn't block, one reaped isn't.
	time.Sleep(time.Second)
	var ws syscall.WaitStatus
	got, err := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
	if !errors.Is(err, syscall.ECHILD) {
		t.Fatalf("Reap didn't wait for the session: %d %v", got, err)
	}
}

// A program in a session starts with SIGHUP and SIGPIPE at their defaults.
// The session process ignored both, and a shell that keeps what it was
// handed (dash, ksh) passed that on: a writer into a closed pipe wrote on,
// and a program in a session ended from the app kept running.
func TestSessionProgramsGetTheDefaultSignals(t *testing.T) {
	const shell = "/bin/dash"
	if !executable(shell) {
		t.Skip("no " + shell)
	}
	dir := shortTemp(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	m := NewSessions(filepath.Join(dir, "s"), "", exe, shell)
	t.Cleanup(m.Close)
	out := filepath.Join(dir, "out")
	// Each child sends itself the signal: it prints only if it lived.
	cmd := fmt.Sprintf(`for s in HUP PIPE; do %[2]s -c "kill -$s \$\$; echo $s" >> %[1]s; done; echo done >> %[1]s`, out, shell)
	if _, err := m.Start(dir, cmd, 80, 24); err != nil {
		t.Fatal(err)
	}
	var got string
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		b, _ := os.ReadFile(out)
		if got = string(b); strings.Contains(got, "done") {
			break
		}
	}
	if !strings.Contains(got, "done") {
		t.Fatalf("the session didn't finish: %q", got)
	}
	if lived := strings.Fields(strings.TrimSuffix(strings.TrimSpace(got), "done")); len(lived) > 0 {
		t.Errorf("ignored in the session: %v", lived)
	}

	// The session process itself still outlives both.
	s, err := m.Start(dir, "sleep 30", 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Kill(s.ID)
	b, err := os.ReadFile(filepath.Join(m.Dir, s.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var info SessionInfo
	if err := json.Unmarshal(b, &info); err != nil || info.PID <= 1 {
		t.Fatalf("sidecar %s: %v", b, err)
	}
	for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGPIPE} {
		if err := syscall.Kill(info.PID, sig); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if err := syscall.Kill(info.PID, 0); err != nil {
		t.Fatalf("the session process died of a hangup: %v", err)
	}
}

func TestLoginShellIsTheAccountsAndRuns(t *testing.T) {
	// The account record wins over a stale SHELL, and whatever comes back
	// can be started.
	t.Setenv("SHELL", "/nonexistent/sh")
	s := LoginShell()
	if s == "" || !executable(s) {
		t.Fatalf("login shell %q", s)
	}
	if account := accountShell(); account != "" && executable(account) && s != account {
		t.Fatalf("got %q, account says %q", s, account)
	}
	t.Setenv("ZOXOT_SHELL", "/bin/sh")
	if s := LoginShell(); s != "/bin/sh" {
		t.Fatalf("ZOXOT_SHELL ignored: %q", s)
	}
}

func TestKillLeavesAStaleSessionsPIDAlone(t *testing.T) {
	// A session killed outright leaves its socket and sidecar, and its PID
	// can go to another process: here a sleep that must survive the kill.
	dir := shortTemp(t)
	other := exec.Command("sleep", "30")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Process.Kill(); _ = other.Wait() }()
	socket := filepath.Join(dir, "stale1")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	b, _ := json.Marshal(SessionInfo{ID: "stale1", PID: other.Process.Pid})
	if err := os.WriteFile(socket+".json", b, 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Sessions{Dir: dir}
	if err := m.Kill("stale1"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("kill: %v", err)
	}
	if err := other.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("the other process was signalled: %v", err)
	}
	if _, err := os.Lstat(socket); !os.IsNotExist(err) {
		t.Fatalf("stale socket left: %v", err)
	}
}

// A session that's there but can't be reached isn't one that ended: Kill
// says so, leaves its socket and signals nothing.
func TestKillOfASessionThatDoesntAnswer(t *testing.T) {
	dir := shortTemp(t)
	other := exec.Command("sleep", "30")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Process.Kill(); _ = other.Wait() }()
	socket := filepath.Join(dir, "busy1")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := os.Chmod(socket, 0); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(SessionInfo{ID: "busy1", PID: other.Process.Pid})
	if err := os.WriteFile(socket+".json", b, 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Sessions{Dir: dir}
	err = m.Kill("busy1")
	if err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("kill: %v", err)
	}
	if err := other.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("signalled: %v", err)
	}
	if _, err := os.Lstat(socket); err != nil {
		t.Fatalf("socket removed: %v", err)
	}
}

func TestStartErrorsSayWhose(t *testing.T) {
	m := &Sessions{Dir: shortTemp(t)}
	if _, err := m.Start("/no/such/folder", "", 80, 24); startStatus(err) != 400 {
		t.Fatalf("missing folder: %v -> %d", err, startStatus(err))
	}
	if startStatus(errors.New("the session didn't start")) != 500 {
		t.Fatal("a failure to start is the computer's")
	}
}

// A socket folder somebody else could have made (not 0700) lists nothing:
// its sockets would take what's typed into them.
func TestScanSkipsAFolderThatIsntOurs(t *testing.T) {
	dir := shortTemp(t)
	l, err := net.Listen("unix", filepath.Join(dir, "theirs"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	m := &Sessions{GtachDir: dir}
	if ss := m.Brief(); len(ss) != 1 {
		t.Fatalf("ours: %+v", ss)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if ss := m.Brief(); len(ss) != 0 {
		t.Fatalf("not ours: %+v", ss)
	}
}

// "." and ".." never name a session: they're its folder and /tmp.
func TestSocketNamesArentDots(t *testing.T) {
	m := &Sessions{Dir: "/tmp/zoxot-x", GtachDir: "/tmp/gtach-x"}
	for _, id := range []string{".", "..", "gtach-.", "gtach-..", ".hidden", "-flag"} {
		if p, _, ok := m.socket(id); ok {
			t.Errorf("%q: %s", id, p)
		}
	}
	if _, _, ok := m.socket("gtach-work_1.2"); !ok {
		t.Error("a gtach name was refused")
	}
}

// Listings keep each sidecar until it changes, and forget the ones whose
// sessions are gone.
func TestSidecarsReadAgainOnlyWhenChanged(t *testing.T) {
	dir := shortTemp(t)
	socket := filepath.Join(dir, "side1")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	write := func(cmd string) {
		b, _ := json.Marshal(SessionInfo{ID: "side1", Dir: "/tmp", Command: cmd})
		if err := os.WriteFile(socket+".json", b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("make")
	m := &Sessions{Dir: dir}
	if ss := m.Brief(); len(ss) != 1 || ss[0].Command != "make" || ss[0].Dir != "/tmp" {
		t.Fatalf("first: %+v", ss)
	}
	write("make test")
	if ss := m.Brief(); len(ss) != 1 || ss[0].Command != "make test" {
		t.Fatalf("changed: %+v", ss)
	}
	if len(m.sidecars) != 1 {
		t.Fatalf("%d cached", len(m.sidecars))
	}
	l.Close()
	os.Remove(socket)
	if ss := m.Brief(); len(ss) != 0 || len(m.sidecars) != 0 {
		t.Fatalf("gone: %+v, %d cached", ss, len(m.sidecars))
	}
}
