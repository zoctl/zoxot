package host

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pkar/gtach"
)

// Sessions run in their own detached processes (zoxot re-executed with
// --internal-session), each hosting one gtach session on a Unix socket. The
// server only dials those sockets, so restarting it never ends a session,
// and anyone at the computer can join one with gtach -a SOCKET.
type Sessions struct {
	Dir      string // our sockets
	GtachDir string // gtach's automatic sessions, listed too; "" to skip
	Exe      string
	Shell    string

	mu       sync.Mutex
	watchers map[string]*watcher
	recent   []string
	// sidecars keeps each socket's sidecar as last read, until the file
	// changes: every listing (the app's, every two seconds, and each agent
	// listing) read and decoded every one of them again.
	sidecars map[string]sidecar
}

type sidecar struct {
	mod  time.Time
	size int64
	info SessionInfo
}

// sidecar reads the file next to a socket: a SessionInfo for ours, the
// folder for gtach's.
func (m *Sessions) sidecar(f found) SessionInfo {
	path := f.socket + ".json"
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() >= 64<<10 {
		return SessionInfo{}
	}
	m.mu.Lock()
	c, ok := m.sidecars[path]
	m.mu.Unlock()
	if ok && c.mod.Equal(st.ModTime()) && c.size == st.Size() {
		return c.info
	}
	var info SessionInfo
	if b, err := os.ReadFile(path); err == nil {
		if f.source == "gtach" {
			_ = json.Unmarshal(b, &info.Dir)
		} else if json.Unmarshal(b, &info) != nil {
			info = SessionInfo{}
		}
	}
	m.mu.Lock()
	if m.sidecars == nil {
		m.sidecars = map[string]sidecar{}
	}
	m.sidecars[path] = sidecar{st.ModTime(), st.Size(), info}
	m.mu.Unlock()
	return info
}

// SessionInfo is the sidecar next to each of our sockets.
type SessionInfo struct {
	ID      string    `json:"id"`
	Dir     string    `json:"dir"`
	Command string    `json:"command"`
	Created time.Time `json:"created"`
	PID     int       `json:"pid"`
}

// Summary is one row of the session list.
type Summary struct {
	ID           string        `json:"id"`
	Source       string        `json:"source"`
	Dir          string        `json:"dir"`
	Command      string        `json:"command"`
	Title        string        `json:"title"`
	Created      time.Time     `json:"created,omitzero"`
	Updated      time.Time     `json:"updated,omitzero"`
	Active       bool          `json:"active"`
	Status       *Status       `json:"status"`
	Conversation string        `json:"conversation,omitempty"`
	Shell        *ShellCommand `json:"shell,omitempty"`
	Attention    bool          `json:"attention"`
	Notice       string        `json:"notice,omitempty"`
	Preview      string        `json:"preview,omitempty"`
	Socket       string        `json:"socket"`
}

const gtachPrefix = "gtach-"

// socketName is a session's socket in its folder. It never starts with a
// dot, so "." and ".." can't name the folder or the one above.
var socketName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)

// DefaultSocketDir is where sessions' sockets live. A zoxot with its own
// ZOXOT_HOME (a demo, a test) gets its own folder, so its sessions don't
// show up in the real one's list. The folder name is a hash, not the path:
// socket paths have to stay under about 100 bytes.
func DefaultSocketDir() string {
	dir := fmt.Sprintf("/tmp/zoxot-%d", os.Geteuid())
	if h := os.Getenv("ZOXOT_HOME"); h != "" {
		if abs, err := filepath.Abs(h); err == nil {
			h = abs
		}
		sum := sha256.Sum256([]byte(h))
		dir += "-" + hex.EncodeToString(sum[:4])
	}
	return dir
}

func DefaultGtachDir() string     { return fmt.Sprintf("/tmp/gtach-%d", os.Geteuid()) }
func activeWindow() time.Duration { return 3 * time.Second }

func NewSessions(dir, gtachDir, exe, shell string) *Sessions {
	return &Sessions{Dir: dir, GtachDir: gtachDir, Exe: exe, Shell: shell, watchers: map[string]*watcher{}}
}

// ensureDir makes the socket directory, refusing one that isn't ours: /tmp is
// shared, so an existing path could belong to somebody else.
func ensureDir(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return ownDir(dir)
}

var errNotOurs = errors.New("not ours")

// ownDir checks a socket folder is ours alone, as gtach does: a real
// directory, owned by this user, mode 0700. Anyone can make /tmp/gtach-<uid>
// or /tmp/zoxot-<uid> before we do, or after /tmp is cleaned, and fill it
// with sockets of their own.
func ownDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm() != 0o700 || st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%s must be a directory owned by uid %d with mode 0700: %w", dir, os.Geteuid(), errNotOurs)
	}
	return nil
}

// socket maps a session ID to its socket path. IDs only ever name entries in
// the two known directories.
func (m *Sessions) socket(id string) (path, source string, ok bool) {
	if name, g := strings.CutPrefix(id, gtachPrefix); g {
		if m.GtachDir == "" || !socketName.MatchString(name) {
			return "", "", false
		}
		return filepath.Join(m.GtachDir, name), "gtach", true
	}
	if !socketName.MatchString(id) {
		return "", "", false
	}
	return filepath.Join(m.Dir, id), "zoxot", true
}

type found struct {
	id, socket, source string
}

// scan finds the sessions' sockets, and says which folders it couldn't read.
func (m *Sessions) scan() (out []found, failed map[string]bool) {
	for _, d := range []struct{ dir, prefix, source string }{{m.Dir, "", "zoxot"}, {m.GtachDir, gtachPrefix, "gtach"}} {
		if d.dir == "" {
			continue
		}
		// Somebody else's folder has none of our sessions: its sockets
		// would take what's typed into them, and its sidecars name
		// processes for Kill.
		if err := ownDir(d.dir); errors.Is(err, errNotOurs) {
			continue
		}
		// What was read before an error still counts.
		entries, err := os.ReadDir(d.dir)
		if err != nil {
			if failed == nil {
				failed = map[string]bool{}
			}
			failed[filepath.Clean(d.dir)] = true
		}
		for _, e := range entries {
			if e.Type()&os.ModeSocket == 0 || !socketName.MatchString(e.Name()) {
				continue
			}
			out = append(out, found{d.prefix + e.Name(), filepath.Join(d.dir, e.Name()), d.source})
		}
	}
	return out, failed
}

// List returns every live session, newest output first, and keeps one
// watcher attached to each so the list knows what they're doing.
func (m *Sessions) List() []Summary { return m.list(true) }

// Brief lists sessions from their sockets and sidecars alone, without
// attaching, for a one-off command line listing.
func (m *Sessions) Brief() []Summary { return m.list(false) }

func (m *Sessions) list(watch bool) []Summary {
	sessions, failed := m.scan()
	m.mu.Lock()
	seen := map[string]bool{}
	for _, f := range sessions {
		seen[f.id] = true
		if watch && m.watchers[f.id] == nil {
			w := newWatcher(f.socket, f.source == "zoxot")
			m.watchers[f.id] = w
			go w.run()
		}
	}
	for id, w := range m.watchers {
		// A folder that couldn't be read this time says nothing about its
		// sessions: dropped, their watchers lost attention for good, as
		// new ones skip what the replay says.
		if watch && !seen[id] && !failed[filepath.Dir(w.socket)] {
			w.close()
			delete(m.watchers, id)
		}
	}
	watchers := make(map[string]*watcher, len(m.watchers))
	for id, w := range m.watchers {
		watchers[id] = w
	}
	live := make(map[string]bool, len(sessions))
	for _, f := range sessions {
		live[f.socket+".json"] = true
	}
	for path := range m.sidecars {
		if !live[path] && !failed[filepath.Dir(path)] {
			delete(m.sidecars, path)
		}
	}
	m.mu.Unlock()

	out := make([]Summary, 0, len(sessions))
	now := time.Now()
	for _, f := range sessions {
		s := Summary{ID: f.id, Source: f.source, Socket: f.socket}
		info := m.sidecar(f)
		s.Dir = info.Dir
		if f.source == "zoxot" {
			s.Command, s.Created = info.Command, info.Created
		}
		if w := watchers[f.id]; w != nil {
			w.mu.Lock()
			sc := w.scan
			s.Conversation = sc.Conversation
			s.Shell = sc.Shell
			s.Title, s.Updated, s.Attention, s.Notice, s.Preview = sc.Title, sc.Updated, sc.Attention, sc.Notice, sc.Preview
			if sc.Status != nil {
				st := *sc.Status
				s.Status = &st
			}
			if sc.Dir != "" {
				s.Dir = sc.Dir
			}
			w.mu.Unlock()
		}
		s.Active = !s.Updated.IsZero() && now.Sub(s.Updated) < activeWindow()
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].Updated, out[j].Updated
		if a.Equal(b) {
			return out[i].Created.After(out[j].Created)
		}
		return a.After(b)
	})
	return out
}

// Seen clears a session's attention flag once somebody types into it.
func (m *Sessions) Seen(id string) {
	m.mu.Lock()
	w := m.watchers[id]
	m.mu.Unlock()
	if w != nil {
		w.mu.Lock()
		w.scan.Attention = false
		w.mu.Unlock()
	}
}

// Close stops every watcher.
func (m *Sessions) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, w := range m.watchers {
		w.close()
		delete(m.watchers, id)
	}
}

// Recent lists the folders sessions were started in, newest first.
func (m *Sessions) Recent() []string {
	dirs := []string{}
	have := map[string]bool{}
	m.mu.Lock()
	recent := append([]string(nil), m.recent...)
	m.mu.Unlock()
	for _, s := range m.List() {
		if s.Dir != "" && !have[s.Dir] {
			have[s.Dir] = true
			dirs = append(dirs, s.Dir)
		}
	}
	for _, d := range recent {
		if !have[d] {
			have[d] = true
			dirs = append(dirs, d)
		}
	}
	if len(dirs) > 20 {
		dirs = dirs[:20]
	}
	return dirs
}

func (m *Sessions) SetRecent(dirs []string) {
	m.mu.Lock()
	m.recent = dirs
	m.mu.Unlock()
}

func (m *Sessions) remember(dir string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := []string{dir}
	for _, d := range m.recent {
		if d != dir && len(r) < 20 {
			r = append(r, d)
		}
	}
	m.recent = r
}

// spawnSpec travels to the session process over an inherited pipe, never
// through the environment or a temporary file.
type spawnSpec struct {
	ID      string   `json:"id"`
	Socket  string   `json:"socket"`
	Dir     string   `json:"dir"`
	Command string   `json:"command"`
	Argv    []string `json:"argv"`
	Env     []string `json:"env"`
	Rows    uint16   `json:"rows"`
	Cols    uint16   `json:"cols"`
}

var errBadSize = invalid("the terminal size must be between 1 and 1000")

// invalid is a request's mistake (400), as opposed to the computer failing
// to start what it asked for (500).
type invalid string

func (e invalid) Error() string { return string(e) }

// startStatus is the HTTP status for an error from Start.
func startStatus(err error) int {
	var bad invalid
	if errors.As(err, &bad) {
		return 400
	}
	return 500
}

// Start runs command (a shell command line; empty for a login shell) in dir.
// It goes through the user's login shell so PATH and the rest come from the
// user's own startup files, even when the server runs from launchd or systemd.
func (m *Sessions) Start(dir, command string, cols, rows int) (Summary, error) {
	if cols < 1 || cols > 1000 || rows < 1 || rows > 1000 {
		return Summary{}, errBadSize
	}
	if len(command) > 4096 || strings.ContainsRune(command, 0) {
		return Summary{}, invalid("the command is too long or has a NUL byte")
	}
	command = strings.TrimSpace(command)
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || !filepath.IsAbs(dir) {
		return Summary{}, invalid(fmt.Sprintf("%s isn't a folder on this computer", dir))
	}
	if err := ensureDir(m.Dir); err != nil {
		return Summary{}, err
	}
	shell := m.Shell
	if shell == "" {
		// Looked up each time, so a chsh counts from the next session.
		shell = LoginShell()
	}
	argv := []string{shell, "-l"}
	if command != "" {
		argv = append(argv, "-i", "-c", command)
	}
	spec := spawnSpec{ID: randomID(10), Dir: filepath.Clean(dir), Command: command, Argv: argv,
		Env: sessionEnv(os.Environ(), shell), Rows: uint16(rows), Cols: uint16(cols)}
	spec.Socket = filepath.Join(m.Dir, spec.ID)
	if err := spawn(m.Exe, spec); err != nil {
		return Summary{}, err
	}
	m.remember(spec.Dir)
	for _, s := range m.Brief() {
		if s.ID == spec.ID {
			return s, nil
		}
	}
	return Summary{ID: spec.ID, Source: "zoxot", Dir: spec.Dir, Command: command, Socket: spec.Socket}, nil
}

// sessionEnv is the server's environment for a session running shell, with
// SHELL saying which: the server's own is launchd's copy from login, which a
// chsh since then doesn't change. What says which terminal it's in goes:
// zoxot new run in tmux or iTerm passed TMUX or LC_TERMINAL on, and the
// session's programs talked to a terminal that wasn't there.
func sessionEnv(env []string, shell string) []string {
	out := make([]string, 0, len(env)+5)
	hasLang := false
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		switch {
		case k == "TERM" || k == "COLORTERM" || k == "COLUMNS" || k == "LINES" || k == "SHELL" || strings.HasPrefix(k, "ZOXOT_"):
			continue
		case terminalVar(k):
			continue
		case k == "LANG" || k == "LC_ALL" || k == "LC_CTYPE":
			hasLang = true
		}
		out = append(out, kv)
	}
	out = append(out, "TERM=xterm-256color", "COLORTERM=truecolor", "TERM_PROGRAM=zoxot", "SHELL="+shell)
	if !hasLang {
		out = append(out, "LANG=en_US.UTF-8")
	}
	return out
}

// terminalVar says k is set by the terminal or multiplexer a program runs
// in.
func terminalVar(k string) bool {
	switch k {
	case "TERM_PROGRAM", "TERM_PROGRAM_VERSION", "TERM_SESSION_ID", "TERMINFO", "TMUX", "TMUX_PANE", "STY", "WINDOW",
		"LC_TERMINAL", "LC_TERMINAL_VERSION", "VTE_VERSION", "WT_SESSION", "ALACRITTY_WINDOW_ID", "ALACRITTY_SOCKET",
		"ALACRITTY_LOG", "GHOSTTY_RESOURCES_DIR", "GHOSTTY_BIN_DIR", "GHOSTTY_SHELL_FEATURES", "KONSOLE_VERSION",
		"KONSOLE_DBUS_SESSION", "KONSOLE_DBUS_WINDOW", "KONSOLE_DBUS_SERVICE", "ZELLIJ", "ZELLIJ_SESSION_NAME", "ZELLIJ_PANE_ID":
		return true
	}
	for _, p := range []string{"ITERM_", "KITTY_", "WEZTERM_", "__CFBundleIdentifier"} {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

func spawn(exe string, spec spawnSpec) error {
	specR, specW, err := os.Pipe()
	if err != nil {
		return err
	}
	defer specR.Close()
	defer specW.Close()
	readyR, readyW, err := os.Pipe()
	if err != nil {
		return err
	}
	defer readyR.Close()
	defer readyW.Close()
	cmd := exec.Command(exe, "--internal-session")
	cmd.ExtraFiles = []*os.File{specR, readyW}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	// Reap it whenever it ends; it outlives this request and maybe us.
	go func() { _ = cmd.Wait() }()
	specR.Close()
	readyW.Close()
	if err := json.NewEncoder(specW).Encode(spec); err != nil {
		_ = cmd.Process.Kill()
		return err
	}
	specW.Close()
	_ = readyR.SetReadDeadline(time.Now().Add(10 * time.Second))
	// "ok" is the whole answer: waiting for EOF too waits on every process
	// that kept a copy of the pipe.
	var reply []byte
	buf := make([]byte, 4096)
	for len(reply) < 4096 && string(reply) != "ok" {
		n, err := readyR.Read(buf)
		reply = append(reply, buf[:n]...)
		if err != nil {
			break
		}
	}
	if string(reply) != "ok" {
		_ = cmd.Process.Kill()
		if len(reply) == 0 {
			return errors.New("the session didn't start")
		}
		return errors.New(string(reply))
	}
	return nil
}

// RunSession is the --internal-session process: it hosts one gtach session
// until the command exits or the server asks it to stop.
func RunSession() error {
	specFile, ready := os.NewFile(3, "spec"), os.NewFile(4, "ready")
	if specFile == nil || ready == nil {
		return errors.New("--internal-session is started by zoxot serve")
	}
	// Inherited without close-on-exec: the shell and everything it starts
	// would hold the ready pipe open, and the server waited its whole 10 s
	// for an EOF on every new session.
	syscall.CloseOnExec(3)
	syscall.CloseOnExec(4)
	var spec spawnSpec
	if err := json.NewDecoder(io.LimitReader(specFile, 1<<20)).Decode(&spec); err != nil {
		fmt.Fprint(ready, err.Error())
		return err
	}
	specFile.Close()
	// Caught, not ignored: either way this process outlives a hangup or a
	// closed pipe, but an ignored signal stays ignored in what it starts,
	// and a shell that keeps that (dash, ksh) passed it to every program.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGHUP, syscall.SIGPIPE)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	lines := historyLines()
	created := time.Now().UTC()
	s, err := gtach.Start(context.Background(), gtach.Options{
		Socket: spec.Socket, Command: spec.Argv, Env: spec.Env, Dir: spec.Dir,
		Rows: spec.Rows, Cols: spec.Cols, Replay: true,
		// When keeping output, even an immediate exit must wait for the
		// relay to attach before the PTY's last bytes are discarded.
		WaitForClient: lines > 0,
	})
	if err != nil {
		fmt.Fprint(ready, err.Error())
		return err
	}
	info := SessionInfo{ID: spec.ID, Dir: spec.Dir, Command: spec.Command, Created: created, PID: os.Getpid()}
	b, _ := json.Marshal(info)
	sidecar := spec.Socket + ".json"
	if err := writeAtomic(sidecar, b); err != nil {
		fmt.Fprint(ready, err.Error())
		s.Close()
		return err
	}
	defer os.Remove(sidecar)
	// Listening before the server hears it's ready, so its first attach
	// goes through the relay.
	ctx, cancel := context.WithCancel(context.Background())
	r, rerr := startRelay(ctx, spec.Socket, spec.Rows, spec.Cols)
	if lines > 0 && rerr != nil {
		// A direct attach would normally work without a relay, but
		// WaitForClient would then leave an unattended job waiting forever.
		cancel()
		fmt.Fprint(ready, rerr.Error())
		s.Close()
		return rerr
	}
	fmt.Fprint(ready, "ok")
	ready.Close()
	go func() { <-stop; s.Close() }()
	err = s.Wait()
	ended := time.Now().UTC()
	// gtach has written the session's last output and closed: the relay
	// reads to that end and stops on its own. Cancelled at once, it closed
	// its connection with the last output unread, and it was lost.
	if rerr == nil {
		select {
		case <-r.done:
		case <-time.After(3 * time.Second):
		}
	}
	cancel()
	var output string
	if rerr == nil {
		r.wait()
		output = textTail(r.hist.data, lines)
	}
	// Failure to save a result mustn't change the command's exit status.
	_ = saveFinished(filepath.Dir(spec.Socket), info, ended, err, output)
	// Close stdio-less leftovers: the sidecar goes with the socket.
	_ = os.Remove(sidecar)
	if err != nil && !isExit(err) {
		return err
	}
	return nil
}

func isExit(err error) bool {
	var ee *exec.ExitError
	return errors.As(err, &ee)
}

func writeAtomic(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".session-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Kill ends one of our sessions. gtach's own sessions belong to whoever
// started them at the computer.
func (m *Sessions) Kill(id string) error {
	socket, source, ok := m.socket(id)
	if !ok {
		return os.ErrNotExist
	}
	if source != "zoxot" {
		return errors.New("this session was started with gtach at the computer: end it there")
	}
	var info SessionInfo
	b, err := os.ReadFile(socket + ".json")
	if err != nil {
		return os.ErrNotExist
	}
	if err := json.Unmarshal(b, &info); err != nil || info.PID <= 1 || info.ID != id {
		return errors.New("this session has no record of its process")
	}
	// Only a session that still answers owns its PID: one killed outright
	// left the number free for any other process to get.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	c, err := gtach.Dial(ctx, socket)
	cancel()
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, os.ErrNotExist) {
		removeStale(socket)
		return os.ErrNotExist
	}
	// One too busy to answer in time is still there: "already ended" left
	// it running with the app sure it was gone.
	if err != nil {
		return fmt.Errorf("the session didn't answer: %w", err)
	}
	c.Close()
	err = syscall.Kill(info.PID, syscall.SIGTERM)
	if errors.Is(err, syscall.ESRCH) {
		return os.ErrNotExist
	}
	return err
}

// Dial connects to a session for attaching.
func (m *Sessions) Dial(ctx context.Context, id string) (*gtach.Client, error) {
	socket, _, ok := m.socket(id)
	if !ok {
		return nil, os.ErrNotExist
	}
	if _, err := os.Lstat(socket); err != nil {
		return nil, os.ErrNotExist
	}
	return gtach.Dial(ctx, socket)
}

// Open connects to a session for attaching: through its relay, or straight
// to gtach, with the modes to put ahead of the replay, for a session
// without one.
func (m *Sessions) Open(ctx context.Context, id string) (attachSource, []byte, error) {
	socket, source, ok := m.socket(id)
	if !ok {
		return nil, nil, os.ErrNotExist
	}
	if source == "zoxot" {
		if c, err := dialRelay(ctx, socket); err == nil {
			return c, nil, nil
		}
	}
	c, err := m.Dial(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	return gtachSource{c}, m.Modes(id), nil
}

// Modes is what puts session id's terminal modes back ahead of its replay
// (`Modes`), for a session started by 1.0.31; nil for any other.
func (m *Sessions) Modes(id string) []byte {
	socket, source, ok := m.socket(id)
	if !ok || source != "zoxot" {
		return nil
	}
	return readModes(socket)
}

// watcher stays attached to one session and feeds its output to a Scanner.
type watcher struct {
	socket string
	// ours: one of zoxot's sessions, not gtach's own.
	ours     bool
	reapOnce sync.Once
	mu       sync.Mutex
	scan     *Scanner
	ctx      context.Context
	cancel   context.CancelFunc
}

// A direct gtach connection has no replay boundary. Only on those older
// sessions do we estimate one.
const replayQuiet = 500 * time.Millisecond

func newWatcher(socket string, ours bool) *watcher {
	ctx, cancel := context.WithCancel(context.Background())
	return &watcher{socket: socket, ours: ours, scan: NewScanner(), ctx: ctx, cancel: cancel}
}

// reap waits for a live session's process if it's our child. Sessions are
// started by the server and reaped by its cmd.Wait, but an update execs a
// new server in the same process, which inherits the children without
// their waits, and each became a zombie when it ended. Waiting on one that
// isn't ours (a server started fresh) returns at once; one this server
// started is reaped by whichever wait gets there first.
func reap(socket string) {
	var info SessionInfo
	b, err := os.ReadFile(socket + ".json")
	if err != nil || json.Unmarshal(b, &info) != nil || info.PID <= 1 {
		return
	}
	// One wait per process, however many watchers came and went.
	if _, waiting := reaping.LoadOrStore(info.PID, true); waiting {
		return
	}
	defer reaping.Delete(info.PID)
	for {
		_, err := syscall.Wait4(info.PID, nil, 0, nil)
		if err != syscall.EINTR {
			return
		}
	}
}

// reaping is the processes reap is waiting for.
var reaping sync.Map

// Reap waits for each of zoxot's sessions that's a child of this process,
// for a server just started: one an update's exec left without its wait,
// ending before a list put a watcher on it, stayed a zombie for good, as
// the sidecar reap reads the PID from goes with it.
func (m *Sessions) Reap() {
	found, _ := m.scan()
	for _, f := range found {
		if f.source == "zoxot" {
			go reap(f.socket)
		}
	}
}

// removeStale removes a dead session's socket and sidecar.
func removeStale(socket string) {
	_ = os.Remove(socket)
	_ = os.Remove(socket + ".json")
	_ = os.Remove(modesFile(socket))
	_ = os.Remove(relaySocket(socket))
}

func (w *watcher) close() { w.cancel() }

func (w *watcher) run() {
	for w.ctx.Err() == nil {
		w.watch()
		w.mu.Lock()
		w.scan.Conversation = ""
		w.mu.Unlock()
		select {
		case <-w.ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

func (w *watcher) watch() {
	if w.ours {
		if c, err := dialRelay(w.ctx, w.socket); err == nil {
			w.watchRelay(c)
			return
		}
	}
	c, err := gtach.Dial(w.ctx, w.socket)
	if err != nil {
		// Nobody's listening: the session was killed outright and left its
		// socket behind. Ours are cleared away, or the list shows it for
		// good and this dials it every second.
		if w.ours && errors.Is(err, syscall.ECONNREFUSED) {
			removeStale(w.socket)
		}
		return
	}
	defer c.Close()
	if w.ours {
		w.reapOnce.Do(func() { go reap(w.socket) })
	}
	stop := context.AfterFunc(w.ctx, func() { c.Close() })
	defer stop()
	if c.Attach() != nil {
		return
	}
	// A drop mid-sequence left the scanner inside it, and the replay's
	// start went into that sequence.
	w.mu.Lock()
	w.scan.resetParser()
	w.mu.Unlock()
	attached := time.Now()
	buf := make([]byte, 32<<10)
	for {
		n, err := c.Read(buf)
		if n > 0 {
			w.output(buf[:n], time.Since(attached) < replayQuiet)
		}
		if err != nil {
			return
		}
	}
}

func (w *watcher) watchRelay(c *relayClient) {
	defer c.Close()
	w.reapOnce.Do(func() { go reap(w.socket) })
	stop := context.AfterFunc(w.ctx, func() { c.Close() })
	defer stop()
	if c.Attach() != nil {
		return
	}
	w.mu.Lock()
	w.scan.resetParser()
	w.mu.Unlock()
	replaying := true
	for {
		kind, data, err := readRelay(c.conn)
		if err != nil {
			return
		}
		switch kind {
		case relayOutput:
			w.output(data, replaying)
		case relayReplayed:
			replaying = false
			var shell ShellCommand
			if json.Unmarshal(data, &shell) == nil && !shell.Started.IsZero() {
				w.mu.Lock()
				w.scan.Shell = &shell
				w.mu.Unlock()
			}
		}
	}
}

func (w *watcher) output(data []byte, replay bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	before, updated, shell := w.scan.Attention, w.scan.Updated, w.scan.Shell
	_, _ = w.scan.Write(data)
	if replay {
		// Replay isn't new activity. Don't invent command times by
		// recording when the replay arrived.
		w.scan.Attention, w.scan.Updated, w.scan.Shell = before, updated, shell
	}
}

// LoginShell is ZOXOT_SHELL when set, else the account's shell (chsh), read
// from the account record rather than SHELL: under launchd that's a copy
// taken at login, so it misses a change until the next one. SHELL is the
// fallback, then /bin/sh.
func LoginShell() string {
	if s := os.Getenv("ZOXOT_SHELL"); s != "" {
		return s
	}
	// A shell that's gone (an uninstalled Homebrew bash) can't start one.
	if s := accountShell(); s != "" && executable(s) {
		return s
	}
	if s := os.Getenv("SHELL"); s != "" {
		return s
	}
	return "/bin/sh"
}

func executable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Mode()&0o111 != 0
}

func accountShell() string {
	if runtime.GOOS == "darwin" {
		if u := os.Getenv("USER"); u != "" {
			out, err := exec.Command("/usr/bin/dscl", ".", "-read", "/Users/"+u, "UserShell").Output()
			if err == nil {
				if _, s, ok := bytes.Cut(bytes.TrimSpace(out), []byte(": ")); ok && len(s) > 0 {
					return string(s)
				}
			}
		}
	}
	if b, err := os.ReadFile("/etc/passwd"); err == nil {
		uid := fmt.Sprint(os.Getuid())
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Split(line, ":")
			if len(f) >= 7 && f[2] == uid && f[6] != "" {
				return f[6]
			}
		}
	}
	return ""
}
