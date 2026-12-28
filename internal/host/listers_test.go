package host

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// lister is an agent listed by a program of its own.
type lister struct {
	exe  string
	list []AgentSession
	// wait, if set, holds Sessions until it closes; started closes first.
	wait, started chan struct{}
}

func (l *lister) Path() string { return l.exe }

func (l *lister) ResumeSuffix(id string) string { return " sessions resume " + id }

func (l *lister) Sessions(ctx context.Context) ([]AgentSession, error) {
	if l.wait != nil {
		close(l.started)
		<-l.wait
	}
	return l.list, nil
}

// fakeLister is fakeAgents with the agent "other" listed by its program.
func fakeLister(t *testing.T, home string, list ...AgentSession) (*Agents, *lister) {
	t.Helper()
	a := fakeAgents(t, home)
	exe := filepath.Join(home, "bin", "other")
	writeLines(t, exe, time.Now(), "#!/bin/sh", "exec sleep 30")
	os.Chmod(exe, 0o755)
	l := &lister{exe: exe, list: list}
	a.Listers = map[string]Lister{"other": l}
	return a, l
}

func TestOpenSessionsIncludeOlderListings(t *testing.T) {
	h := newHarness(t)
	key, pub := newKey(t)
	var paired struct{ Device string }
	h.do("POST", "/v1/pair", map[string]string{"name": "Phone", "key": pub, "proof": ""}, &paired)
	h.login(key, paired.Device)
	var rows []AgentSession
	now := time.Now()
	for i := 0; i <= agentListEach; i++ {
		rows = append(rows, AgentSession{ID: fmt.Sprintf("%08x", i), Updated: now.Add(-time.Duration(i) * time.Hour), Open: i == 0 || i == agentListEach})
	}
	rows[0].Preview, rows[0].Terminal = "Open\n  elsewhere", "bogus"
	rows = append(rows, AgentSession{ID: "../invalid", Open: true})
	h.server.Agents, _ = fakeLister(t, h.server.Home, rows...)
	var list struct {
		Sessions []AgentSession
		HasOlder bool
	}
	if c := h.do("GET", "/v1/agents/sessions?open=1", nil, &list); c != 200 || list.HasOlder || len(list.Sessions) != 2 {
		t.Fatalf("open sessions: %d %+v", c, list)
	}
	first := list.Sessions[0]
	if first.ID != rows[0].ID || first.Agent != "other" || first.Terminal != "" || first.Preview != "Open elsewhere" || list.Sessions[1].ID != rows[agentListEach].ID {
		t.Fatalf("open sessions: %+v", list)
	}
	if !h.server.Agents.listed.IsZero() {
		t.Fatal("open sessions loaded saved history")
	}
	if c := h.do("GET", "/v1/agents/sessions", nil, &list); c != 200 || !list.HasOlder {
		t.Fatalf("recent sessions: %d, hasOlder %v", c, list.HasOlder)
	}
	var recent int
	for _, s := range list.Sessions {
		if s.Agent == "other" {
			recent++
		}
	}
	if recent != agentListEach {
		t.Fatalf("got %d recent listings, want %d", recent, agentListEach)
	}
}

func TestListerSessionsResume(t *testing.T) {
	h := newHarness(t)
	key, pub := newKey(t)
	var paired struct{ Device string }
	h.do("POST", "/v1/pair", map[string]string{"name": "Phone", "key": pub, "proof": ""}, &paired)
	h.login(key, paired.Device)
	now := time.Now()
	h.server.Agents, _ = fakeLister(t, h.server.Home,
		AgentSession{ID: "aaaa1111", Dir: h.server.Home, Preview: "fix\nthe   build", Updated: now, Open: true},
		AgentSession{ID: "../../x", Dir: "/", Updated: now},
		AgentSession{ID: "cccc3333", Dir: "relative", Preview: "old", Updated: now.Add(-time.Hour)})
	var list struct {
		Agents   []string
		Sessions []AgentSession
	}
	if c := h.do("GET", "/v1/agents/sessions", nil, &list); c != 200 || strings.Join(list.Agents, " ") != "claude codex pi other" {
		t.Fatalf("list: %d %v", c, list.Agents)
	}
	var others []AgentSession
	for _, s := range list.Sessions {
		if s.Agent == "other" {
			others = append(others, s)
		}
	}
	if len(others) != 2 || others[0].ID != "aaaa1111" || others[0].Preview != "fix the build" || !others[0].Open || others[1].Dir != "" {
		t.Fatalf("listed %+v", others)
	}
	body := map[string]int{"cols": 80, "rows": 24}
	if c := h.do("POST", "/v1/agents/other/sessions/bbbb2222/resume", body, nil); c != 404 {
		t.Fatalf("resume one it didn't list: %d", c)
	}
	var s Summary
	if c := h.do("POST", "/v1/agents/other/sessions/aaaa1111/resume", body, &s); c != 201 {
		t.Fatalf("resume: %d", c)
	}
	if !strings.HasSuffix(s.Command, "/other sessions resume aaaa1111") || s.Dir != h.server.Home {
		t.Fatalf("resumed %+v", s)
	}
	var again Summary
	if c := h.do("POST", "/v1/agents/other/sessions/aaaa1111/resume", body, &again); c != 200 || again.ID != s.ID {
		t.Fatalf("resume again: %d %s, want %s", c, again.ID, s.ID)
	}
	var moved Summary
	if c := h.do("POST", "/v1/agents/other/sessions/cccc3333/resume", body, &moved); c != 201 || moved.Dir != h.server.Home {
		t.Fatalf("resume with no folder: %d %+v", c, moved)
	}
	for _, id := range []string{s.ID, moved.ID} {
		_ = h.server.Sessions.Kill(id)
	}
}

// A Codex resume's " resume <id>" also ends a " sessions resume <id>": the
// program has to match too.
func TestRunningMatchesTheProgram(t *testing.T) {
	a, _ := fakeLister(t, shortTemp(t))
	id := "0123abcd0123abcd"
	list := []Summary{{ID: "z", Source: "zoxot", Command: "'/opt/my tools/other' sessions resume " + id}}
	if _, ok := a.running(list, "codex", id); ok {
		t.Fatal("other's session taken for codex's")
	}
	if s, ok := a.running(list, "other", id); !ok || s.ID != "z" {
		t.Fatal("other's session not found")
	}
	list = append(list, Summary{ID: "c", Source: "zoxot", Command: "/usr/local/bin/codex resume " + id})
	if s, ok := a.running(list, "codex", id); !ok || s.ID != "c" {
		t.Fatal("codex's session not found")
	}
	if _, ok := a.running([]Summary{{Source: "tmux", Command: "codex resume " + id}}, "codex", id); ok {
		t.Fatal("another program's session taken")
	}
	if _, ok := a.running(list, "vim", id); ok {
		t.Fatal("an agent nobody knows matched")
	}
}

// A Lister's program can be slow: resuming Claude Code, Codex or Pi
// doesn't wait for it.
func TestResumeDoesntWaitOnAListing(t *testing.T) {
	a, l := fakeLister(t, shortTemp(t))
	l.wait, l.started = make(chan struct{}), make(chan struct{})
	defer close(l.wait)
	go a.Sessions(context.Background())
	<-l.started
	done := make(chan bool, 1)
	go func() {
		_, ok := a.find(context.Background(), "claude", "11111111-2222-3333-4444-555555555555")
		done <- ok
	}()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("not found")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waited on the listing")
	}
}

// A release adds no Listers.
func TestNoListersBuiltIn(t *testing.T) {
	if len(listerMakers) != 0 && os.Getenv("ZOXOT_EXTRA") == "" {
		t.Fatalf("%d Listers compiled in", len(listerMakers))
	}
}
