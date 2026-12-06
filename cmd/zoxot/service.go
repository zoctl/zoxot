package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const serviceLabel = "com.zoxobit.zoxot"

// service installs, removes or shows `zoxot serve` as a login service:
// a LaunchAgent on macOS, a systemd user unit on Linux.
func service(args []string) error {
	if len(args) == 0 {
		args = []string{"status"}
	}
	fs := flag.NewFlagSet("service "+args[0], flag.ContinueOnError)
	addr := fs.String("addr", defaultAddr, "listen address for zoxot serve; an installed service keeps its own")
	if err := parseFlags(fs, args[1:]); err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	svc, err := newService(home)
	if err != nil {
		return err
	}
	switch args[0] {
	case "install":
		exe, err := serviceExe()
		if err != nil {
			return err
		}
		// Installing again is every upgrade, and it says no address: the
		// one the service has stays, or the app loses the computer.
		installedAddr(fs, addr, svc)
		return svc.install(exe, *addr)
	case "uninstall", "remove":
		return svc.uninstall()
	case "status":
		return svc.status()
	default:
		return fmt.Errorf("service: unknown command %q (install, uninstall, status)", args[0])
	}
}

// installedAddr makes addr the installed service's address, unless -addr
// asked for one or no service is installed.
func installedAddr(fs *flag.FlagSet, addr *string, svc serviceManager) {
	asked := false
	fs.Visit(func(f *flag.Flag) { asked = asked || f.Name == "addr" })
	if asked {
		return
	}
	if a := svc.addr(); a != "" {
		*addr = a
	}
}

type serviceManager interface {
	install(exe, addr string) error
	uninstall() error
	status() error
	// addr is the address the installed service listens on, or "".
	addr() string
}

// Tests put their own in.
var newService = func(home string) (serviceManager, error) {
	switch runtime.GOOS {
	case "darwin":
		return launchd{home: home, uid: os.Getuid()}, nil
	case "linux":
		return systemd{home: home}, nil
	}
	return nil, fmt.Errorf("service: no login service on %s; run zoxot serve yourself", runtime.GOOS)
}

// serviceExe is the zoxot the service runs: this one.
var serviceExe = func() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return "", err
	}
	if strings.Contains(exe, "go-build") {
		return "", errors.New("run an installed zoxot (make install), not go run")
	}
	return exe, nil
}

// The service's environment. launchd and systemd start programs with a bare
// PATH, and sessions inherit it, so keep the usual tool folders.
func servicePath(home string) string {
	dirs := []string{filepath.Join(home, ".local", "bin"), filepath.Join(home, "go", "bin"),
		"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"}
	return strings.Join(dirs, ":")
}

type launchd struct {
	home string
	uid  int
}

func (l launchd) plist() string {
	return filepath.Join(l.home, "Library", "LaunchAgents", serviceLabel+".plist")
}

func (l launchd) logFile() string {
	return filepath.Join(l.home, "Library", "Logs", "zoxot.log")
}

// logMax is how big the LaunchAgent's log gets before it starts over:
// launchd only ever appends to it, and nothing else rotates it.
const logMax = 4 << 20

// keepLogShort trims the log at path hourly while serve writes to it.
func keepLogShort(ctx context.Context, path string) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		trimLog(os.Stderr, path, logMax)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// trimLog starts f over once it's past max, keeping its last quarter in
// path+".old", when f is the file at path.
func trimLog(f *os.File, path string, max int64) bool {
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= max {
		return false
	}
	if pi, err := os.Stat(path); err != nil || !os.SameFile(fi, pi) {
		return false
	}
	r, err := os.Open(path)
	if err != nil {
		return false
	}
	tail := make([]byte, max/4)
	n, _ := r.ReadAt(tail, fi.Size()-int64(len(tail)))
	r.Close()
	if err := os.WriteFile(path+".old", tail[:n], 0o644); err != nil {
		return false
	}
	if err := f.Truncate(0); err != nil {
		return false
	}
	// Opened without O_APPEND, the next write would land past a hole.
	_, _ = f.Seek(0, io.SeekStart)
	return true
}

func launchdPlist(exe, addr, path, logFile string) []byte {
	var b bytes.Buffer
	esc := html.EscapeString
	fmt.Fprintf(&b, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>serve</string>
		<string>-addr</string>
		<string>%s</string>
	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>%s</string>
	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>StandardOutPath</key>
	<string>%s</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`, serviceLabel, esc(exe), esc(addr), esc(path), esc(logFile), esc(logFile))
	return b.Bytes()
}

// addr reads the address back from the plist: the string after -addr.
func (l launchd) addr() string {
	b, err := os.ReadFile(l.plist())
	if err != nil {
		return ""
	}
	return launchdAddr(b)
}

func launchdAddr(plist []byte) string {
	d := xml.NewDecoder(bytes.NewReader(plist))
	d.Strict = false
	d.Entity = xml.HTMLEntity
	next := false
	for {
		tok, err := d.Token()
		if err != nil {
			return ""
		}
		c, ok := tok.(xml.CharData)
		if !ok {
			continue
		}
		s := strings.TrimSpace(string(c))
		switch {
		case s == "":
		case next:
			return s
		case s == "-addr":
			next = true
		}
	}
}

func (l launchd) install(exe, addr string) error {
	if err := os.MkdirAll(filepath.Dir(l.plist()), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(l.logFile()), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(l.plist(), launchdPlist(exe, addr, servicePath(l.home), l.logFile()), 0o644); err != nil {
		return err
	}
	domain := "gui/" + strconv.Itoa(l.uid)
	// bootout fails when it isn't loaded, which is fine.
	_ = exec.Command("launchctl", "bootout", domain+"/"+serviceLabel).Run()
	// bootout returns before the old one is gone, and bootstrap fails
	// until it is.
	var out []byte
	var err error
	for try := 0; ; try++ {
		if out, err = exec.Command("launchctl", "bootstrap", domain, l.plist()).CombinedOutput(); err == nil {
			break
		}
		if try == 10 {
			return fmt.Errorf("launchctl bootstrap: %v: %s", err, strings.TrimSpace(string(out)))
		}
		time.Sleep(300 * time.Millisecond)
	}
	fmt.Printf("zoxot serve runs at login now, from %s.\nLog: %s\n", l.plist(), l.logFile())
	return nil
}

func (l launchd) uninstall() error {
	_ = exec.Command("launchctl", "bootout", "gui/"+strconv.Itoa(l.uid)+"/"+serviceLabel).Run()
	if err := os.Remove(l.plist()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Println("zoxot serve no longer runs at login.")
	return nil
}

func (l launchd) status() error {
	if _, err := os.Stat(l.plist()); err != nil {
		fmt.Println("not installed: zoxot service install runs zoxot serve at login")
		return nil
	}
	out, err := exec.Command("launchctl", "print", "gui/"+strconv.Itoa(l.uid)+"/"+serviceLabel).CombinedOutput()
	if err != nil {
		fmt.Printf("installed (%s) but not loaded\n", l.plist())
		return nil
	}
	state, pid := launchdState(string(out))
	if pid != "" {
		pid = " (pid " + pid + ")"
	}
	fmt.Printf("%s%s, log %s\n", state, pid, l.logFile())
	return nil
}

// launchdState reads the job's own state and pid from launchctl print: the
// first of each, as the blocks nested further down (event triggers, for
// one) have a state of their own, and the last one used to win.
func launchdState(out string) (state, pid string) {
	state = "unknown"
	var seenState bool
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "state = "); ok && !seenState {
			state, seenState = v, true
		}
		if v, ok := strings.CutPrefix(line, "pid = "); ok && pid == "" {
			pid = v
		}
	}
	return state, pid
}

type systemd struct{ home string }

func (s systemd) unit() string {
	return filepath.Join(s.home, ".config", "systemd", "user", "zoxot.service")
}

func systemdUnit(exe, addr, path string) []byte {
	// Quoted, with systemd's % specifiers escaped: a path with a space or
	// a % broke the unit.
	q := func(s string) string { return strings.ReplaceAll(strconv.Quote(s), "%", "%%") }
	// ExecStart also expands $VAR and ${VAR}; Environment doesn't, and
	// there $$ would stay two dollars.
	arg := func(s string) string { return strings.ReplaceAll(q(s), "$", "$$") }
	return fmt.Appendf(nil, `[Unit]
Description=zoxot: terminal sessions for the Zoxot app
After=network-online.target

[Service]
ExecStart=%s serve -addr %s
Environment=%s
Restart=always
RestartSec=3
# Sessions are processes of their own: restarting or upgrading the server
# leaves them running.
KillMode=process

[Install]
WantedBy=default.target
`, arg(exe), arg(addr), q("PATH="+path))
}

// addr reads the address back from the unit's ExecStart.
func (s systemd) addr() string {
	b, err := os.ReadFile(s.unit())
	if err != nil {
		return ""
	}
	return systemdAddr(b)
}

func systemdAddr(unit []byte) string {
	for _, line := range strings.Split(string(unit), "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "ExecStart=")
		if !ok {
			continue
		}
		i := strings.LastIndex(rest, " serve -addr ")
		if i < 0 {
			return ""
		}
		// What systemdUnit's arg did, undone. Units written before it
		// quoted have the address bare.
		a := strings.TrimSpace(rest[i+len(" serve -addr "):])
		a = strings.ReplaceAll(strings.ReplaceAll(a, "$$", "$"), "%%", "%")
		if u, err := strconv.Unquote(a); err == nil {
			return u
		}
		if strings.ContainsAny(a, " \t\"") {
			return ""
		}
		return a
	}
	return ""
}

func (s systemd) install(exe, addr string) error {
	if err := os.MkdirAll(filepath.Dir(s.unit()), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(s.unit(), systemdUnit(exe, addr, servicePath(s.home)), 0o644); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "--now", "zoxot.service"}, {"restart", "zoxot.service"}} {
		if out, err := exec.Command("systemctl", append([]string{"--user"}, args...)...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl --user %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	fmt.Printf("zoxot serve runs at login now, from %s.\n", s.unit())
	fmt.Println("To keep it running after you log out: loginctl enable-linger")
	return nil
}

func (s systemd) uninstall() error {
	_ = exec.Command("systemctl", "--user", "disable", "--now", "zoxot.service").Run()
	if err := os.Remove(s.unit()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
	fmt.Println("zoxot serve no longer runs at login.")
	return nil
}

func (s systemd) status() error {
	if _, err := os.Stat(s.unit()); err != nil {
		fmt.Println("not installed: zoxot service install runs zoxot serve at login")
		return nil
	}
	out, _ := exec.Command("systemctl", "--user", "is-active", "zoxot.service").Output()
	fmt.Printf("%s (journalctl --user -u zoxot)\n", strings.TrimSpace(string(out)))
	return nil
}
