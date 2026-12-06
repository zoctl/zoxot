package main

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLaunchdPlistIsValidXML(t *testing.T) {
	b := launchdPlist("/Users/me/bin/zox & ot", ":7703", "/usr/bin:/bin", "/Users/me/Library/Logs/zoxot.log")
	d := xml.NewDecoder(strings.NewReader(string(b)))
	d.Strict = true
	d.Entity = xml.HTMLEntity
	var strs []string
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		if c, ok := tok.(xml.CharData); ok && strings.TrimSpace(string(c)) != "" {
			strs = append(strs, string(c))
		}
	}
	want := []string{"Label", serviceLabel, "ProgramArguments", "/Users/me/bin/zox & ot", "serve", "-addr", ":7703"}
	for i, w := range want {
		if i >= len(strs) || strs[i] != w {
			t.Fatalf("plist strings = %q, want prefix %q", strs, want)
		}
	}
}

// fakeService is a login service that's installed at an address.
type fakeService struct {
	got  *string
	read func() string
}

func (f fakeService) install(exe, addr string) error { *f.got = addr; return nil }
func (f fakeService) uninstall() error               { return nil }
func (f fakeService) status() error                  { return nil }
func (f fakeService) addr() string                   { return f.read() }

// The installer runs `zoxot service install` on every upgrade, with no
// -addr: a service installed at another address went back to :7703, and
// the app, paired at that address, lost the computer.
func TestServiceInstallKeepsTheAddress(t *testing.T) {
	dir := t.TempDir()
	l := launchd{home: dir}
	s := systemd{home: dir}
	for _, p := range []string{l.plist(), s.unit()} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	oldService, oldExe := newService, serviceExe
	defer func() { newService, serviceExe = oldService, oldExe }()
	serviceExe = func() (string, error) { return "/opt/zoxot", nil }
	var got string
	install := func(read func() string, args ...string) string {
		t.Helper()
		got = ""
		newService = func(string) (serviceManager, error) { return fakeService{got: &got, read: read}, nil }
		if err := service(append([]string{"install"}, args...)); err != nil {
			t.Fatal(err)
		}
		return got
	}

	if a := install(l.addr); a != defaultAddr {
		t.Fatalf("a first install listens on %q, want %q", a, defaultAddr)
	}
	for _, addr := range []string{"100.64.0.7:8443", "[fd7a::1]:7703", "my$host%1:99"} {
		if err := os.WriteFile(l.plist(), launchdPlist("/opt/zox & ot", addr, "/usr/bin", "/tmp/log"), 0o644); err != nil {
			t.Fatal(err)
		}
		if a := install(l.addr); a != addr {
			t.Errorf("launchd: installing again listens on %q, was %q", a, addr)
		}
		if err := os.WriteFile(s.unit(), systemdUnit("/opt/my serve -addr bin/zoxot", addr, "/usr/bin"), 0o644); err != nil {
			t.Fatal(err)
		}
		if a := install(s.addr); a != addr {
			t.Errorf("systemd: installing again listens on %q, was %q", a, addr)
		}
		// Asked for, it changes.
		if a := install(s.addr, "-addr", ":7799"); a != ":7799" {
			t.Errorf("install -addr :7799 listens on %q", a)
		}
		if a := install(s.addr, "-addr", defaultAddr); a != defaultAddr {
			t.Errorf("install -addr %s listens on %q", defaultAddr, a)
		}
	}
	// zoxot pair's link and its "isn't answering" follow the service too.
	newService = func(string) (serviceManager, error) { return fakeService{got: &got, read: s.addr}, nil }
	if err := os.WriteFile(s.unit(), systemdUnit("/opt/zoxot", "0.0.0.0:8443", "/usr/bin"), 0o644); err != nil {
		t.Fatal(err)
	}
	if p, err := pairPort(nil); err != nil || p != "8443" {
		t.Errorf("pair's port is %q (%v), the service's is 8443", p, err)
	}
	if p, err := pairPort([]string{"-addr", ":7000"}); err != nil || p != "7000" {
		t.Errorf("pair -addr :7000 has port %q (%v)", p, err)
	}
	// Bound to one address, pair checks and shows only that one.
	if h, p, err := pairAddr([]string{"-addr", "10.0.0.2:7000"}); err != nil || h != "10.0.0.2" || p != "7000" {
		t.Errorf("pair -addr 10.0.0.2:7000 is %q %q (%v)", h, p, err)
	}
	for _, a := range []string{":7703", "0.0.0.0:7703", "[::]:7703"} {
		if h := boundHost(a); h != "" {
			t.Errorf("%s is bound to %q", a, h)
		}
	}
	if l := reachable("10.0.0.2", "7000"); len(l) != 1 || l[0] != "10.0.0.2:7000" {
		t.Errorf("reachable %v", l)
	}
	if l := reachable("::1", "7000"); len(l) != 1 || l[0] != "[::1]:7000" {
		t.Errorf("reachable %v", l)
	}
	// A unit from before the arguments were quoted.
	old := "[Service]\nExecStart=/home/me/.local/bin/zoxot serve -addr 10.0.0.2:7000\n"
	if a := systemdAddr([]byte(old)); a != "10.0.0.2:7000" {
		t.Errorf("an unquoted unit's address reads as %q", a)
	}
}

// The LaunchAgent's log starts over past its limit, its tail kept, and the
// next line goes at its start, not past a hole. Another file is left alone.
func TestTrimLog(t *testing.T) {
	for _, flags := range []int{os.O_WRONLY | os.O_APPEND, os.O_WRONLY} {
		path := filepath.Join(t.TempDir(), "zoxot.log")
		f, err := os.OpenFile(path, flags|os.O_CREATE, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		f.WriteString(strings.Repeat("a", 90) + strings.Repeat("b", 25))
		if trimLog(f, path+"x", 100) {
			t.Fatal("trimmed another file")
		}
		if !trimLog(f, path, 100) {
			t.Fatal("not trimmed")
		}
		f.WriteString("next\n")
		if b, _ := os.ReadFile(path); string(b) != "next\n" {
			t.Fatalf("log %q", b)
		}
		if b, _ := os.ReadFile(path + ".old"); string(b) != strings.Repeat("b", 25) {
			t.Fatalf("old %q", b)
		}
		if trimLog(f, path, 100) {
			t.Fatal("trimmed under the limit")
		}
	}
}

func TestSystemdUnitQuotesArguments(t *testing.T) {
	u := string(systemdUnit("/home/me/my bin/zoxot", ":7703", "/home/me/my bin:/usr/bin"))
	if !strings.Contains(u, `ExecStart="/home/me/my bin/zoxot" serve -addr ":7703"`) {
		t.Fatalf("unit:\n%s", u)
	}
	if !strings.Contains(u, `Environment="PATH=/home/me/my bin:/usr/bin"`) {
		t.Fatalf("PATH isn't quoted:\n%s", u)
	}
	if u := string(systemdUnit("/opt/50%/zoxot", ":7703", "/usr/bin")); !strings.Contains(u, `"/opt/50%%/zoxot"`) {
		t.Fatalf("%% isn't escaped:\n%s", u)
	}
	// ExecStart expands $; Environment takes it as it is.
	if u := string(systemdUnit("/opt/a$b/zoxot", ":7703", "/opt/a$b")); !strings.Contains(u, `ExecStart="/opt/a$$b/zoxot"`) ||
		!strings.Contains(u, `Environment="PATH=/opt/a$b"`) {
		t.Fatalf("$ isn't escaped where systemd expands it:\n%s", u)
	}
	// Without it systemd kills every session in the server's cgroup on each
	// restart, which every upgrade is.
	if !strings.Contains(u, "\nKillMode=process\n") {
		t.Fatalf("unit doesn't keep sessions over a restart:\n%s", u)
	}
}

func TestLaunchdStateIsTheJobs(t *testing.T) {
	out := `gui/501/com.zoxobit.zoxot = {
	active count = 1
	type = LaunchAgent
	state = running
	pid = 4242
	event triggers = {
		trigger = {
			state = waiting
			pid = 1
		}
	}
}`
	state, pid := launchdState(out)
	if state != "running" || pid != "4242" {
		t.Fatalf("got %q %q, want running 4242", state, pid)
	}
	if state, pid := launchdState("nothing here"); state != "unknown" || pid != "" {
		t.Fatalf("got %q %q for no state", state, pid)
	}
}
