package main

import (
	"errors"
	"flag"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"zoxobit.com/zoxot/internal/host"
)

// An address one look misses stays until a second look misses it too.
func TestReachKeepsOneMiss(t *testing.T) {
	r := &reach{}
	if !r.merge([]string{"box.local:7703", "box.tail.ts.net:7703"}) {
		t.Fatal("first look changed nothing")
	}
	if r.merge([]string{"box.tail.ts.net:7703", "box.local:7703"}) {
		t.Fatal("the same addresses in another order changed")
	}
	if r.merge([]string{"box.local:7703"}) || len(r.addrs()) != 2 {
		t.Fatalf("one miss dropped it: %v", r.addrs())
	}
	if !r.merge([]string{"box.local:7703"}) || len(r.addrs()) != 1 {
		t.Fatalf("two misses kept it: %v", r.addrs())
	}
	if !r.merge([]string{"box.local:7703", "10.0.0.2:7703"}) {
		t.Fatal("a new address changed nothing")
	}
}

// Slow headers and idle connections end; the server as a whole has no read
// or write deadline, which would cut WebSockets off.
func TestHTTPServerTimeouts(t *testing.T) {
	s := httpServer(":0", http.NotFoundHandler(), nil)
	if s.ReadHeaderTimeout == 0 || s.IdleTimeout == 0 {
		t.Fatalf("header %v, idle %v", s.ReadHeaderTimeout, s.IdleTimeout)
	}
	if s.ReadTimeout != 0 || s.WriteTimeout != 0 {
		t.Fatalf("read %v, write %v would end WebSockets", s.ReadTimeout, s.WriteTimeout)
	}
	if s.ErrorLog == nil {
		t.Fatal("TLS handshake noise goes to stderr")
	}
}

// zoxot pair says why its code stopped working.
func TestCodeGone(t *testing.T) {
	st := host.State{Dir: t.TempDir()}
	code, err := st.NewPairCode(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := codeGone(st, code, time.Now()); err != nil {
		t.Fatalf("a live code: %v", err)
	}
	if err := codeGone(st, code, code.Expires.Add(time.Second)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired: %v", err)
	}
	if _, err := st.NewPairCode(time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := codeGone(st, code, time.Now()); err == nil || !strings.Contains(err.Error(), "replaced") {
		t.Fatalf("replaced: %v", err)
	}
	_ = st.ClearPairCode()
	if err := codeGone(st, code, code.Expires.Add(time.Second)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired and cleared by the server: %v", err)
	}
	if err := codeGone(st, code, time.Now()); err == nil || !strings.Contains(err.Error(), "wrong guesses") {
		t.Fatalf("used up: %v", err)
	}
}

// zoxot new keeps its arguments whole, and one argument is a shell line.
func TestCommandLine(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, ""},
		{[]string{"make && make test"}, "make && make test"},
		{[]string{"vim", "my notes.md"}, "vim 'my notes.md'"},
		{[]string{"grep", "a;b", "it's"}, `grep 'a;b' 'it'\''s'`},
	} {
		if got := commandLine(c.args); got != c.want {
			t.Errorf("commandLine(%q) = %s, want %s", c.args, got, c.want)
		}
	}
}

// A subcommand that takes flags only refuses an argument, and -h is help.
func TestParseFlags(t *testing.T) {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	addr := fs.String("addr", ":7703", "")
	if err := parseFlags(fs, []string{"-addr", ":1", "7703"}); err == nil || !strings.Contains(err.Error(), `"7703"`) {
		t.Fatalf("a leftover argument: %v", err)
	}
	if *addr != ":1" {
		t.Fatalf("addr %q", *addr)
	}
	fs = flag.NewFlagSet("pair", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := parseFlags(fs, []string{"-h"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("-h: %v", err)
	}
}
