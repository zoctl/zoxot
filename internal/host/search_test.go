package host

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func appendLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(strings.Join(lines, "")); err != nil {
		t.Fatal(err)
	}
}

func hitNames(h []AgentHit) string {
	var out []string
	for _, x := range h {
		out = append(out, x.Agent+" "+x.ID[:8])
	}
	return strings.Join(out, ", ")
}

func TestAgentSearchFindsLaterPrompts(t *testing.T) {
	home := shortTemp(t)
	a := fakeAgents(t, home)
	ctx := context.Background()
	claude := filepath.Join(home, ".claude", "projects", "-work-app", "11111111-2222-3333-4444-555555555555.jsonl")
	// A later prompt, a tool's output past the line limit, and a prompt
	// still being written.
	appendLines(t, claude,
		`{"type":"user","cwd":"/work/app","message":{"role":"user","content":[{"type":"text","text":"now the lexer should take unicode"}]}}`+"\n",
		`{"type":"user","message":{"content":[{"type":"tool_result","content":"`+strings.Repeat("zebra ", agentLine/5)+`"}]}}`+"\n",
		`{"type":"user","cwd":"/work/app","message":{"role":"user","content":"giraffe`)
	codex := filepath.Join(home, ".codex", "sessions", "2026", "11", "07", "rollout-2026-11-07T10-00-00-019a0000-0000-7000-8000-000000000001.jsonl")
	appendLines(t, codex,
		`{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"roll back the lexer change on staging"}]}}`+"\n",
		`{"type":"event_msg","payload":{"type":"user_message","message":"roll back the lexer change on staging"}}`+"\n")

	for q, want := range map[string]string{
		"lexer unicode": "claude 11111111, codex 019a0000",
		"staging":       "codex 019a0000",
		"footer links":  "pi 019a1111",
		"infra":         "codex 019a0000",
		"release notes": "claude 66666666",
		"zebra":         "",
		"giraffe":       "",
	} {
		if got := hitNames(a.Search(ctx, q)); got != want {
			t.Errorf("%q: %q, want %q", q, got, want)
		}
	}
	if d := a.search.docs[codex]; len(d.prompts) != 2 {
		t.Errorf("codex prompts %q", d.prompts)
	}

	// The unfinished line is read once it ends, and only what's new.
	appendLines(t, claude, ` at the zoo"}}`+"\n")
	a.listed = time.Time{}
	if got := hitNames(a.Search(ctx, "giraffe")); got != "claude 11111111" {
		t.Errorf("after the line ended: %q", got)
	}
	if d := a.search.docs[claude]; len(d.prompts) != 3 {
		t.Errorf("claude prompts %q", d.prompts)
	}

	// A file written again from the start is read again.
	writeLines(t, claude, time.Now(), `{"type":"user","cwd":"/work/app","message":{"role":"user","content":"tidy the docs"}}`)
	a.listed = time.Time{}
	if got := hitNames(a.Search(ctx, "lexer")); got != "codex 019a0000" {
		t.Errorf("after a rewrite: %q", got)
	}
	if got := hitNames(a.Search(ctx, "tidy")); got != "claude 11111111" {
		t.Errorf("rewritten prompt: %q", got)
	}

	// A session no longer listed leaves the index.
	if err := os.Remove(codex); err != nil {
		t.Fatal(err)
	}
	a.listed = time.Time{}
	if got := hitNames(a.Search(ctx, "staging")); got != "" {
		t.Errorf("removed session still found: %q", got)
	}
	if _, ok := a.search.docs[codex]; ok {
		t.Error("removed session kept")
	}
}

// A search given up on stops reading files, and the next one reads them.
func TestAgentSearchStopsWhenGivenUp(t *testing.T) {
	home := shortTemp(t)
	a := fakeAgents(t, home)
	claude := filepath.Join(home, ".claude", "projects", "-work-app", "11111111-2222-3333-4444-555555555555.jsonl")
	appendLines(t, claude, `{"type":"user","cwd":"/work/app","message":{"role":"user","content":"giraffe at the zoo"}}`+"\n")
	a.Sessions(context.Background())
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	a.Search(gone, "giraffe")
	if d := a.search.docs[claude]; d == nil || d.read != 0 {
		t.Fatalf("read after the search was given up: %+v", d)
	}
	if got := hitNames(a.Search(context.Background(), "giraffe")); got != "claude 11111111" {
		t.Fatalf("next search: %q", got)
	}
}

// A session whose prompts filled the index's share isn't read again as it
// grows.
func TestAgentSearchStopsReadingAFullSession(t *testing.T) {
	path := filepath.Join(shortTemp(t), "s.jsonl")
	line := func(c string) string {
		return `{"type":"user","message":{"role":"user","content":"` + strings.Repeat(c, 30<<10) + `"}}` + "\n"
	}
	if err := os.WriteFile(path, []byte(line("a")+line("b")+line("c")), 0o600); err != nil {
		t.Fatal(err)
	}
	var d searchDoc
	d.readPrompts("claude", path)
	if !d.full || len(d.prompts) != 2 {
		t.Fatalf("full %v, %d prompts", d.full, len(d.prompts))
	}
	appendLines(t, path, line("d"))
	d.readPrompts("claude", path)
	if fi, _ := os.Stat(path); d.read != fi.Size() || len(d.prompts) != 2 {
		t.Fatalf("read %d of %d, %d prompts", d.read, fi.Size(), len(d.prompts))
	}
}

func TestEachLineSkipsLongAndUnfinished(t *testing.T) {
	in := "one\n" + strings.Repeat("x", 20) + "\ntwo\nthree"
	var got []string
	n := eachLine(strings.NewReader(in), 8, func(l []byte) { got = append(got, string(l)) })
	if strings.Join(got, ",") != "one,two" || n != int64(len(in)-len("three")) {
		t.Fatalf("lines %q, read %d", got, n)
	}
}

func TestAgentSearchAPI(t *testing.T) {
	h := newHarness(t)
	key, pub := newKey(t)
	var paired struct{ Device string }
	h.do("POST", "/v1/pair", map[string]string{"name": "Phone", "key": pub, "proof": ""}, &paired)
	h.login(key, paired.Device)
	if c := h.do("GET", "/v1/agents/search?q=x", nil, nil); c != 404 {
		t.Fatalf("no agents: %d", c)
	}
	h.server.Agents = fakeAgents(t, h.server.Home)
	var r struct{ Hits []AgentHit }
	if c := h.do("GET", "/v1/agents/search?q=deploy+plan", nil, &r); c != 200 || hitNames(r.Hits) != "codex 019a0000" {
		t.Fatalf("search: %d %+v", c, r.Hits)
	}
	var empty map[string]any
	if c := h.do("GET", "/v1/agents/search?q=+", nil, &empty); c != 200 || empty["hits"] == nil {
		t.Fatalf("empty query: %d %v", c, empty)
	}
	if c := h.do("GET", "/v1/agents/search?q="+strings.Repeat("a+", maxQuery), nil, nil); c != 400 {
		t.Fatalf("long query: %d", c)
	}
}
