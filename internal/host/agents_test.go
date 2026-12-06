package host

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeLines(t *testing.T, path string, mod time.Time, lines ...string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mod, mod); err != nil {
		t.Fatal(err)
	}
}

// fakeAgents is a home with Claude Code, Codex and Pi sessions, each agent
// a script that waits, so a resumed session stays.
func fakeAgents(t *testing.T, home string) *Agents {
	t.Helper()
	bin := filepath.Join(home, "bin")
	exes := map[string]string{}
	for _, name := range []string{"claude", "codex", "pi"} {
		exes[name] = filepath.Join(bin, name)
		writeLines(t, exes[name], time.Now(), "#!/bin/sh", "exec sleep 30")
		os.Chmod(exes[name], 0o755)
	}
	a := &Agents{Home: home, env: func(string) string { return "" }, exes: exes, looked: time.Now().Add(time.Hour)}
	now := time.Now()
	claude := filepath.Join(home, ".claude", "projects", "-work-app")
	writeLines(t, filepath.Join(claude, "11111111-2222-3333-4444-555555555555.jsonl"), now.Add(-time.Minute),
		`{"type":"file-history-snapshot","snapshot":{}}`,
		`{"type":"user","cwd":"`+home+`","isMeta":true,"message":{"role":"user","content":"Caveat: the messages below"}}`,
		`{"type":"user","cwd":"`+home+`","message":{"role":"user","content":"<command-name>/clear</command-name>"}}`,
		`{"type":"user","cwd":"`+home+`","message":{"role":"user","content":[{"type":"text","text":"Make the parser\naccept tabs"}]}}`,
		`{"type":"assistant","cwd":"`+home+`","message":{"role":"assistant","content":[{"type":"text","text":"On it"}]}}`,
		`{"type":"user","cwd":"`+home+`","message":{"role":"user","content":[{"type":"tool_result","content":"ok"}]}}`)
	// Named, then titled by Claude Code: the name stays.
	writeLines(t, filepath.Join(claude, "66666666-7777-8888-9999-000000000000.jsonl"), now.Add(-2*time.Hour),
		`{"type":"user","cwd":"/work/app","message":{"role":"user","content":"hi"}}`,
		`{"type":"custom-title","customTitle":"release notes","sessionId":"x"}`,
		`{"type":"ai-title","aiTitle":"Greeting","sessionId":"x"}`)
	// A long one titled at its end.
	long := []string{`{"type":"user","cwd":"/work/app","message":{"role":"user","content":"start"}}`}
	pad := `{"type":"assistant","message":{"content":[{"type":"text","text":"` + strings.Repeat("x", 1000) + `"}]}}`
	for range 400 {
		long = append(long, pad)
	}
	long = append(long, `{"type":"ai-title","aiTitle":"Speed up the build","sessionId":"x"}`)
	writeLines(t, filepath.Join(claude, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.jsonl"), now.Add(-3*time.Hour), long...)
	// A subagent's, and a session with nothing typed: neither shows.
	writeLines(t, filepath.Join(claude, "11111111-2222-3333-4444-555555555555", "subagents", "agent-1.jsonl"), now,
		`{"type":"user","cwd":"/work/app","isSidechain":true,"message":{"role":"user","content":"look around"}}`)
	writeLines(t, filepath.Join(claude, "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee.jsonl"), now,
		`{"type":"file-history-snapshot","snapshot":{}}`)

	codex := filepath.Join(home, ".codex", "sessions", "2026", "11", "07")
	writeLines(t, filepath.Join(codex, "rollout-2026-11-07T10-00-00-019a0000-0000-7000-8000-000000000001.jsonl"), now.Add(-30*time.Minute),
		`{"type":"session_meta","payload":{"id":"019a0000-0000-7000-8000-000000000001","cwd":"/work/infra","source":"cli","originator":"codex-tui"}}`,
		`{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"# AGENTS.md instructions for /work"},{"type":"input_text","text":"<environment_context>x</environment_context>"}]}}`,
		`{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Review the deploy plan"}]}}`)
	writeLines(t, filepath.Join(codex, "rollout-2026-11-07T11-00-00-019a0000-0000-7000-8000-000000000002.jsonl"), now,
		`{"type":"session_meta","payload":{"id":"019a0000-0000-7000-8000-000000000002","cwd":"/work/infra","source":"exec"}}`,
		`{"type":"event_msg","payload":{"type":"user_message","message":"a script's run"}}`)

	pi := filepath.Join(home, ".pi", "agent", "sessions", "--work-site--")
	writeLines(t, filepath.Join(pi, "2026-11-07T09-00-00-000Z_019a1111-2222-7333-8444-555555555555.jsonl"), now.Add(-time.Hour),
		`{"type":"session","version":"3","id":"019a1111-2222-7333-8444-555555555555","timestamp":"2026-11-07T09:00:00Z","cwd":"/work/site"}`,
		`{"type":"message","id":"a","message":{"role":"user","content":[{"type":"text","text":"Fix the footer links"}]}}`,
		`{"type":"session_info","id":"b","name":"footer"}`,
		`{"type":"session_info","id":"c","name":""}`)
	return a
}

func TestAgentSessionsFromTheirFiles(t *testing.T) {
	home := shortTemp(t)
	a := fakeAgents(t, home)
	list, errs := a.Sessions(context.Background())
	if len(errs) != 0 {
		t.Fatalf("problems %v", errs)
	}
	var got []string
	for _, s := range list {
		got = append(got, s.Agent+" "+s.ID[:8]+" "+s.Dir+" "+s.Preview)
	}
	want := []string{
		"claude 11111111 " + home + " Make the parser accept tabs",
		"codex 019a0000 /work/infra Review the deploy plan",
		"pi 019a1111 /work/site Fix the footer links",
		"claude 66666666 /work/app release notes",
		"claude aaaaaaaa /work/app Speed up the build",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("listed\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Unchanged files aren't read again; a changed one is.
	a.listed = time.Time{}
	path := filepath.Join(home, ".claude", "projects", "-work-app", "66666666-7777-8888-9999-000000000000.jsonl")
	writeLines(t, path, time.Now(), `{"type":"user","cwd":"/work/app","message":{"role":"user","content":"hello again"}}`)
	list, _ = a.Sessions(context.Background())
	if list[0].ID[:8] != "66666666" || list[0].Preview != "hello again" || len(a.files) != 7 {
		t.Fatalf("after a change %+v, %d files", list[0], len(a.files))
	}
}

func TestAgentSessionsResume(t *testing.T) {
	h := newHarness(t)
	key, pub := newKey(t)
	var paired struct{ Device string }
	h.do("POST", "/v1/pair", map[string]string{"name": "Phone", "key": pub, "proof": ""}, &paired)
	h.login(key, paired.Device)
	if c := h.do("GET", "/v1/agents/sessions", nil, nil); c != 404 {
		t.Fatalf("no agents: %d", c)
	}
	h.server.Agents = fakeAgents(t, h.server.Home)
	var info struct{ Agents []string }
	if h.do("GET", "/v1/info", nil, &info); strings.Join(info.Agents, " ") != "claude codex pi" {
		t.Fatalf("info agents %v", info.Agents)
	}
	body := map[string]int{"cols": 80, "rows": 24}
	for path, want := range map[string]int{
		"/v1/agents/vim/sessions/11111111-2222-3333-4444-555555555555/resume":    400,
		"/v1/agents/claude/sessions/..%2Fx/resume":                               400,
		"/v1/agents/claude/sessions/--------/resume":                             400,
		"/v1/agents/claude/sessions/-1111111-2222-3333-4444-555555555555/resume": 400,
		"/v1/agents/other/sessions/11111111-2222-3333-4444-555555555555/resume":  400,
		"/v1/agents/codex/sessions/11111111-2222-3333-4444-555555555555/resume":  404,
		"/v1/agents/codex/sessions/019a0000-0000-7000-8000-000000000002/resume":  404,
	} {
		if c := h.do("POST", path, body, nil); c != want {
			t.Errorf("%s: %d, want %d", path, c, want)
		}
	}
	var s Summary
	if c := h.do("POST", "/v1/agents/claude/sessions/11111111-2222-3333-4444-555555555555/resume", body, &s); c != 201 {
		t.Fatalf("resume: %d", c)
	}
	if !strings.HasSuffix(s.Command, "/claude --resume 11111111-2222-3333-4444-555555555555") || s.Dir != h.server.Home {
		t.Fatalf("resumed %+v", s)
	}
	var again Summary
	if c := h.do("POST", "/v1/agents/claude/sessions/11111111-2222-3333-4444-555555555555/resume", body, &again); c != 200 || again.ID != s.ID {
		t.Fatalf("resume again: %d %s, want %s", c, again.ID, s.ID)
	}
	// Pi's folder is gone here: it starts at home.
	var p Summary
	if c := h.do("POST", "/v1/agents/pi/sessions/019a1111-2222-7333-8444-555555555555/resume", body, &p); c != 201 ||
		p.Dir != h.server.Home || !strings.HasSuffix(p.Command, "/pi --session 019a1111-2222-7333-8444-555555555555") {
		t.Fatalf("resume pi: %d %+v", c, p)
	}
	var list struct{ Sessions []AgentSession }
	h.do("GET", "/v1/agents/sessions", nil, &list)
	if len(list.Sessions) != 5 || list.Sessions[0].Terminal != s.ID {
		t.Fatalf("list %+v", list.Sessions)
	}
	for _, id := range []string{s.ID, p.ID} {
		_ = h.server.Sessions.Kill(id)
	}
}

// Codex puts its instructions in the session_meta line, so a long
// AGENTS.md makes it longer than any other line read; it still counts.
func TestCodexLongSessionMeta(t *testing.T) {
	path := filepath.Join(shortTemp(t), "rollout-019a0000-0000-7000-8000-000000000003.jsonl")
	meta := `{"type":"session_meta","payload":{"id":"019a0000-0000-7000-8000-000000000003","cwd":"/work/infra","source":"cli",` +
		`"base_instructions":{"text":"` + strings.Repeat("x", 100<<10) + `"}}}`
	writeLines(t, path, time.Now(), meta,
		`{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Ship it"}]}}`)
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	s, ok := readAgentFile("codex", path, st.Size())
	if !ok || s.Dir != "/work/infra" || s.Preview != "Ship it" {
		t.Fatalf("%+v %v", s, ok)
	}
}
