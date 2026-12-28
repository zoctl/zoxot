package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Agents lists the saved sessions of the coding agents on this computer,
// Claude Code, Codex and Pi from the files they keep and any Listers
// through their own programs, and resumes one in a terminal session in its
// folder.
type Agents struct {
	Home string
	// Listers are the agents listed by a program of their own, by name.
	Listers map[string]Lister
	// env reads the agents' config overrides; tests replace it.
	env func(string) string

	lookMu sync.Mutex
	exes   map[string]string
	looked time.Time

	// listMu is held while listing, so devices asking at once share one.
	listMu sync.Mutex
	list   []AgentSession
	errs   map[string]string
	listed time.Time
	files  map[string]agentFile
	older  []olderSession
	// Some programs allow renaming a session file. Remember those found
	// by paging so that a resume still finds the right file by ID.
	renamed map[string]string

	search agentSearch
}

// AgentSession is one saved session of a coding agent.
type AgentSession struct {
	Agent   string    `json:"agent"`
	ID      string    `json:"id"`
	Dir     string    `json:"dir"`
	Preview string    `json:"preview,omitempty"`
	Updated time.Time `json:"updated"`
	// Open means a terminal somewhere holds it open (a Lister says so).
	Open bool `json:"open,omitempty"`
	// Terminal is the zoxot session already running it.
	Terminal string `json:"terminal,omitempty"`
	Excerpt  string `json:"excerpt,omitempty"`
}

// Older files already turned up in the directory scan. Leave them unopened
// until someone asks for a page. Listers return their metadata directly.
type olderSession struct {
	AgentSession
	path string
}

// agentFile is what one session file said, kept while it doesn't change.
type agentFile struct {
	size    int64
	mod     time.Time
	session AgentSession
	ok      bool
}

// The agents read from files, in the order the app offers them; Listers
// follow.
var fileAgents = []string{"claude", "codex", "pi"}

const (
	agentLookEvery = time.Minute      // how long a program found or not stays so
	agentListFor   = 10 * time.Second // how long one listing serves
	agentPreview   = 200              // bytes of a session's preview

	agentFilesEach = 150       // newest files read per agent
	agentListEach  = 100       // sessions kept per agent
	agentHead      = 256 << 10 // read from the start of a session file
	agentTail      = 64 << 10  // and from its end, for titles set later
	agentLine      = 64 << 10  // longer lines are tool output, not prompts
	// Codex's first line, session_meta, carries its instructions and the
	// AGENTS.md files: past agentLine with long ones, and the session went
	// unlisted.
	agentFirstLine = agentHead
)

// agentIDFormat is a session ID: hex digits and dashes, starting with a
// digit, since one starting with a dash went after --resume as an option.
var agentIDFormat = regexp.MustCompile(`^[0-9a-fA-F][0-9a-fA-F-]{7,63}$`)

// NewAgents lists the agents under home, with every Lister AddLister added.
func NewAgents(home string) *Agents {
	a := &Agents{Home: home, env: os.Getenv}
	for _, m := range listerMakers {
		if a.Listers == nil {
			a.Listers = map[string]Lister{}
		}
		a.Listers[m.name] = m.make(home)
	}
	return a
}

// names are every agent's names, in the order the app offers them.
func (a *Agents) names() []string {
	out := slices.Clone(fileAgents)
	if a != nil {
		out = append(out, slices.Sorted(maps.Keys(a.Listers))...)
	}
	return out
}

// exe finds an agent's program, looking again after a minute.
func (a *Agents) exe(agent string) string {
	if a == nil {
		return ""
	}
	if l, ok := a.Listers[agent]; ok {
		return l.Path()
	}
	a.lookMu.Lock()
	defer a.lookMu.Unlock()
	if a.exes == nil || time.Since(a.looked) >= agentLookEvery {
		a.exes = map[string]string{}
		for _, name := range fileAgents {
			a.exes[name] = findExe(a.Home, name)
		}
		a.looked = time.Now()
	}
	return a.exes[agent]
}

// Installed lists the agents on this computer.
func (a *Agents) Installed() []string {
	var out []string
	for _, name := range a.names() {
		if a.exe(name) != "" {
			out = append(out, name)
		}
	}
	return out
}

// dir is where an agent keeps its sessions.
func (a *Agents) dir(agent string) string {
	pick := func(env, def string) string {
		if v := a.env(env); v != "" && filepath.IsAbs(v) {
			return v
		}
		return filepath.Join(a.Home, def)
	}
	switch agent {
	case "claude":
		return filepath.Join(pick("CLAUDE_CONFIG_DIR", ".claude"), "projects")
	case "codex":
		return filepath.Join(pick("CODEX_HOME", ".codex"), "sessions")
	case "pi":
		return filepath.Join(pick("PI_CODING_AGENT_DIR", filepath.Join(".pi", "agent")), "sessions")
	}
	return ""
}

// glob matches an agent's session files: Claude Code's per project (its
// subagents' are a folder further down), Codex's per day, Pi's per folder.
func (a *Agents) glob(agent string) string {
	switch agent {
	case "claude":
		return filepath.Join(a.dir(agent), "*", "*.jsonl")
	case "codex":
		return filepath.Join(a.dir(agent), "*", "*", "*", "rollout-*.jsonl")
	case "pi":
		return filepath.Join(a.dir(agent), "*", "*.jsonl")
	}
	return ""
}

// Sessions lists every installed agent's sessions, newest first. One
// listing serves every device for a few seconds; a file is read again only
// once it changes. An agent that can't list says why in the second result.
func (a *Agents) Sessions(ctx context.Context) ([]AgentSession, map[string]string) {
	a.listMu.Lock()
	if a.fresh() {
		defer a.listMu.Unlock()
		return a.list, a.errs
	}
	a.listMu.Unlock()
	// A Lister's program can take many seconds: run under listMu, every
	// other agent's listing and resume would wait on it.
	type listed struct {
		list []AgentSession
		err  error
	}
	from := map[string]listed{}
	for name, l := range a.Listers {
		if l.Path() != "" {
			list, err := l.Sessions(ctx)
			from[name] = listed{list, err}
		}
	}
	a.listMu.Lock()
	defer a.listMu.Unlock()
	if a.fresh() {
		return a.list, a.errs
	}
	var list []AgentSession
	var older []olderSession
	errs := map[string]string{}
	files := map[string]agentFile{}
	for _, agent := range a.names() {
		if _, ok := a.Listers[agent]; ok {
			r, ok := from[agent]
			if !ok {
				continue
			}
			if r.err != nil {
				errs[agent] = r.err.Error()
			}
			count := 0
			for _, s := range r.list {
				if !s.prepareListing(agent) {
					continue
				}
				if count < agentListEach {
					list = append(list, s)
				} else {
					older = append(older, olderSession{AgentSession: s})
				}
				count++
			}
			continue
		}
		if a.exe(agent) == "" {
			continue
		}
		recent, rest := a.read(agent, files)
		list = append(list, recent...)
		older = append(older, rest...)
	}
	slices.SortStableFunc(list, func(x, y AgentSession) int { return y.Updated.Compare(x.Updated) })
	slices.SortStableFunc(older, func(x, y olderSession) int { return y.Updated.Compare(x.Updated) })
	if len(a.renamed) > 0 {
		names := map[string]string{}
		for _, e := range older {
			if id := a.renamed[e.path]; id != "" {
				names[e.path] = id
			}
		}
		a.renamed = names
	}
	a.older = older
	a.list, a.errs, a.files, a.listed = list, errs, files, time.Now()
	return list, errs
}

// fresh says the last listing still serves; listMu is held.
func (a *Agents) fresh() bool { return !a.listed.IsZero() && time.Since(a.listed) < agentListFor }

// find returns one agent's session. Only a Lister's needs a whole listing.
func (a *Agents) find(ctx context.Context, agent, id string) (AgentSession, bool) {
	var list []AgentSession
	var older []olderSession
	if _, ok := a.Listers[agent]; ok {
		list, _ = a.Sessions(ctx)
		a.listMu.Lock()
		older = a.older
		a.listMu.Unlock()
	} else {
		a.listMu.Lock()
		if a.fresh() {
			list, older = a.list, a.older
		} else {
			list, older = a.read(agent, map[string]agentFile{})
		}
		a.listMu.Unlock()
	}
	i := slices.IndexFunc(list, func(s AgentSession) bool { return s.Agent == agent && s.ID == id })
	if i >= 0 {
		return list[i], true
	}
	// A resume takes only an ID. Re-read the matching file, even if we
	// returned it in a previous search, and never trust a supplied folder.
	for _, entry := range older {
		if ctx.Err() != nil {
			break
		}
		if entry.Agent != agent {
			continue
		}
		if entry.path == "" {
			if entry.ID == id {
				return entry.AgentSession, true
			}
		} else if strings.HasSuffix(entry.path, id+".jsonl") || a.wasRenamed(entry.path, id) {
			if s, ok := entry.load(); ok && s.ID == id {
				return s, true
			}
		}
	}
	return AgentSession{}, false
}

func (a *Agents) wasRenamed(path, id string) bool {
	a.listMu.Lock()
	defer a.listMu.Unlock()
	return a.renamed[path] == id
}

// read lists one agent's sessions from its newest files.
func (a *Agents) read(agent string, files map[string]agentFile) ([]AgentSession, []olderSession) {
	paths, _ := filepath.Glob(a.glob(agent))
	type stat struct {
		path string
		size int64
		mod  time.Time
	}
	stats := make([]stat, 0, len(paths))
	for _, p := range paths {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			stats = append(stats, stat{p, info.Size(), info.ModTime()})
		}
	}
	slices.SortStableFunc(stats, func(x, y stat) int { return y.mod.Compare(x.mod) })
	var out []AgentSession
	var older []olderSession
	for i, st := range stats {
		if i >= agentFilesEach || len(out) == agentListEach {
			older = append(older, olderSession{AgentSession: AgentSession{Agent: agent, Updated: st.mod}, path: st.path})
			continue
		}
		f, seen := a.files[st.path]
		if !seen || f.size != st.size || !f.mod.Equal(st.mod) {
			f = agentFile{size: st.size, mod: st.mod}
			f.session, f.ok = readAgentFile(agent, st.path, st.size)
			f.session.Agent, f.session.Updated = agent, st.mod
		}
		files[st.path] = f
		if f.ok {
			out = append(out, f.session)
		}
	}
	return out, older
}

// readAgentFile reads a session file's start, and its end when it's long:
// the folder, the first prompt and a title come early, renames later.
func readAgentFile(agent, path string, size int64) (AgentSession, bool) {
	f, err := os.Open(path)
	if err != nil {
		return AgentSession{}, false
	}
	defer f.Close()
	var chunks [][]byte
	if size <= agentHead+agentTail {
		b, err := io.ReadAll(io.LimitReader(f, agentHead+agentTail))
		if err != nil {
			return AgentSession{}, false
		}
		chunks = append(chunks, b)
	} else {
		head := make([]byte, agentHead)
		tail := make([]byte, agentTail)
		if _, err := io.ReadFull(f, head); err != nil {
			return AgentSession{}, false
		}
		if _, err := f.ReadAt(tail, size-agentTail); err != nil {
			return AgentSession{}, false
		}
		// Each ends or starts part-way through a line: drop the pieces.
		if i := bytes.LastIndexByte(head, '\n'); i >= 0 {
			head = head[:i]
		}
		if i := bytes.IndexByte(tail, '\n'); i >= 0 {
			tail = tail[i+1:]
		}
		chunks = append(chunks, head, tail)
	}
	var p agentParse
	for i, c := range chunks {
		first := i == 0
		for line := range bytes.SplitSeq(c, []byte{'\n'}) {
			limit := agentLine
			if first && agent == "codex" {
				limit = agentFirstLine
			}
			first = false
			if len(line) == 0 || len(line) > limit {
				continue
			}
			switch agent {
			case "claude":
				p.claude(line)
			case "codex":
				p.codex(line)
			case "pi":
				p.pi(line)
			}
		}
	}
	if agent == "claude" {
		p.id = strings.TrimSuffix(filepath.Base(path), ".jsonl")
	}
	preview := p.title
	if preview == "" {
		preview = p.first
	}
	if preview == "" {
		preview = p.last
	}
	// The folder goes back in every listing and is where a resume starts:
	// only a plain absolute one.
	if p.skip || !shownDir(p.dir) || preview == "" || !agentIDFormat.MatchString(p.id) {
		return AgentSession{}, false
	}
	return AgentSession{ID: p.id, Dir: p.dir, Preview: clip(strings.Join(strings.Fields(preview), " "), agentPreview)}, true
}

// agentParse gathers what the lines of one session file say.
type agentParse struct {
	id, dir string
	// title is a name given to the session, first its first prompt, last
	// the last prompt Claude Code noted.
	title, first, last string
	// custom: the owner named it, which outranks Claude Code's own title.
	custom bool
	// skip: a subagent's or a script's run, not a session to pick up.
	skip bool
	// collect streams prompts to the search index as they arrive.
	collect func(string)
}

func (p *agentParse) prompt(text string) {
	text = strings.TrimSpace(text)
	if (p.first != "" && p.collect == nil) || text == "" {
		return
	}
	// What the agent adds as the user: instructions files, environment,
	// command output, reminders.
	if strings.HasPrefix(text, "<") || strings.HasPrefix(text, "# AGENTS.md") || strings.HasPrefix(text, "Caveat:") {
		return
	}
	if p.collect != nil {
		p.collect(text)
	}
	if p.first == "" {
		p.first = text
	}
}

// texts reads message content: a string, or parts with text.
func texts(raw json.RawMessage, kinds ...string) []string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return []string{s}
	}
	var parts []struct{ Type, Text string }
	if json.Unmarshal(raw, &parts) != nil {
		return nil
	}
	var out []string
	for _, part := range parts {
		if slices.Contains(kinds, part.Type) {
			out = append(out, part.Text)
		}
	}
	return out
}

func (p *agentParse) claude(line []byte) {
	var l struct {
		Type        string `json:"type"`
		CWD         string `json:"cwd"`
		IsSidechain bool   `json:"isSidechain"`
		IsMeta      bool   `json:"isMeta"`
		Message     struct {
			Content json.RawMessage `json:"content"`
		} `json:"message"`
		AITitle     string `json:"aiTitle"`
		CustomTitle string `json:"customTitle"`
		LastPrompt  string `json:"lastPrompt"`
	}
	if json.Unmarshal(line, &l) != nil {
		return
	}
	if p.dir == "" && l.CWD != "" {
		p.dir = l.CWD
	}
	switch {
	case l.Type == "custom-title" && l.CustomTitle != "":
		p.title, p.custom = l.CustomTitle, true
	case l.Type == "ai-title" && l.AITitle != "" && !p.custom:
		p.title = l.AITitle
	case l.Type == "last-prompt" && l.LastPrompt != "":
		p.last = l.LastPrompt
	case l.Type == "user" && !l.IsMeta && !l.IsSidechain && (p.first == "" || p.collect != nil):
		for _, t := range texts(l.Message.Content, "text") {
			p.prompt(t)
		}
	}
}

func (p *agentParse) codex(line []byte) {
	var l struct {
		Type    string `json:"type"`
		Payload struct {
			Type    string          `json:"type"`
			ID      string          `json:"id"`
			CWD     string          `json:"cwd"`
			Source  json.RawMessage `json:"source"`
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
			Message string          `json:"message"`
		} `json:"payload"`
	}
	if json.Unmarshal(line, &l) != nil {
		return
	}
	pl := l.Payload
	switch {
	case l.Type == "session_meta" && p.id == "":
		p.id, p.dir = pl.ID, pl.CWD
		// Interactive sessions only, as `codex resume` lists them: not
		// `codex exec` runs or subagents.
		var src string
		if len(pl.Source) > 0 && (json.Unmarshal(pl.Source, &src) != nil || (src != "cli" && src != "vscode")) {
			p.skip = true
		}
	case l.Type == "response_item" && pl.Type == "message" && pl.Role == "user":
		for _, t := range texts(pl.Content, "input_text") {
			p.prompt(t)
		}
	case l.Type == "event_msg" && pl.Type == "user_message":
		p.prompt(pl.Message)
	}
}

func (p *agentParse) pi(line []byte) {
	var l struct {
		Type    string `json:"type"`
		ID      string `json:"id"`
		CWD     string `json:"cwd"`
		Name    string `json:"name"`
		Message struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"message"`
	}
	if json.Unmarshal(line, &l) != nil {
		return
	}
	switch {
	case l.Type == "session" && p.id == "":
		p.id, p.dir = l.ID, l.CWD
	case l.Type == "session_info":
		// The latest name wins, and an empty one clears it.
		p.title = strings.TrimSpace(l.Name)
	case l.Type == "message" && l.Message.Role == "user":
		for _, t := range texts(l.Message.Content, "text") {
			p.prompt(t)
		}
	}
}

// resumeSuffix is what follows the program in the command that continues
// a session; it ends with the session's ID.
func (a *Agents) resumeSuffix(agent, id string) string {
	switch agent {
	case "claude":
		return " --resume " + id
	case "codex":
		return " resume " + id
	case "pi":
		return " --session " + id
	}
	if l, ok := a.Listers[agent]; ok {
		return l.ResumeSuffix(id)
	}
	return ""
}

// running finds the zoxot session that already continues one: its command
// is the agent's program and the suffix. Codex's " resume <id>" also ends
// another program's " sessions resume <id>".
func (a *Agents) running(list []Summary, agent, id string) (Summary, bool) {
	suffix := a.resumeSuffix(agent, id)
	if suffix == "" {
		return Summary{}, false
	}
	for _, t := range list {
		program, ok := strings.CutSuffix(t.Command, suffix)
		if t.Source == "zoxot" && ok && filepath.Base(strings.Trim(program, "'")) == agent {
			return t, true
		}
	}
	return Summary{}, false
}

var errNoAgents = errors.New("no coding agents are installed on this computer")

// findExe finds a program on PATH, else where installers and package
// managers put it, since a service's PATH is short.
func findExe(home, name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, dir := range []string{
		filepath.Join(home, ".local", "bin"),
		filepath.Join(home, "go", "bin"),
		filepath.Join(home, ".claude", "local"),
		filepath.Join(home, ".npm-global", "bin"),
		filepath.Join(home, ".bun", "bin"),
		filepath.Join(home, ".volta", "bin"),
		"/opt/homebrew/bin",
		"/usr/local/bin",
	} {
		p := filepath.Join(dir, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

// ShellQuote quotes s for a POSIX shell.
func ShellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// The folder goes back in every listing and is where a resume starts.
// Only the server can link a listing to a running terminal.
func (s *AgentSession) prepareListing(agent string) bool {
	if !agentIDFormat.MatchString(s.ID) {
		return false
	}
	if !shownDir(s.Dir) {
		s.Dir = ""
	}
	s.Agent, s.Terminal = agent, ""
	s.Preview = clip(strings.Join(strings.Fields(s.Preview), " "), agentPreview)
	return true
}

// Only a Lister reports open sessions. Ask it before paging: an idle
// session can be older than the recent list. Never scan saved files for
// the overview or alter the cache used for search and paging.
func (a *Agents) openSessions(ctx context.Context) ([]AgentSession, map[string]string) {
	var open []AgentSession
	errs := map[string]string{}
	for agent, l := range a.Listers {
		if l.Path() == "" {
			continue
		}
		list, err := l.Sessions(ctx)
		if err != nil {
			errs[agent] = err.Error()
		}
		for _, s := range list {
			if s.Open && s.prepareListing(agent) {
				open = append(open, s)
			}
		}
	}
	slices.SortStableFunc(open, func(x, y AgentSession) int { return y.Updated.Compare(x.Updated) })
	return open, errs
}

func (s *Server) agentSessions(w http.ResponseWriter, r *http.Request) {
	installed := s.Agents.Installed()
	if len(installed) == 0 {
		writeError(w, http.StatusNotFound, errNoAgents)
		return
	}
	a := s.Agents
	var list []AgentSession
	var errs map[string]string
	var hasOlder bool
	if r.URL.Query().Get("open") == "1" {
		list, errs = a.openSessions(r.Context())
	} else {
		list, errs = a.Sessions(r.Context())
		a.listMu.Lock()
		hasOlder = len(a.older) > 0
		a.listMu.Unlock()
	}
	terms := s.Sessions.Brief()
	out := make([]AgentSession, len(list))
	for i, a := range list {
		if t, ok := s.Agents.running(terms, a.Agent, a.ID); ok {
			a.Terminal = t.ID
		}
		out[i] = a
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": installed, "sessions": out, "problems": errs, "hasOlder": hasOlder})
}

// agentResume continues an agent's session in a terminal session in its
// folder, or returns the terminal session that already runs it.
func (s *Server) agentResume(w http.ResponseWriter, r *http.Request) {
	agent, id := r.PathValue("agent"), r.PathValue("id")
	var req struct {
		Cols int `json:"cols"`
		Rows int `json:"rows"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !slices.Contains(s.Agents.names(), agent) || !agentIDFormat.MatchString(id) {
		writeError(w, http.StatusBadRequest, errors.New("that isn't an agent's session"))
		return
	}
	exe := s.Agents.exe(agent)
	if exe == "" {
		writeError(w, http.StatusNotFound, errors.New(agent+" isn't installed on this computer"))
		return
	}
	found, ok := s.Agents.find(r.Context(), agent, id)
	if !ok {
		writeError(w, http.StatusNotFound, errors.New(agent+" has no session "+id))
		return
	}
	s.resumeMu.Lock()
	defer s.resumeMu.Unlock()
	if t, ok := s.Agents.running(s.Sessions.Brief(), agent, id); ok {
		writeJSON(w, http.StatusOK, t)
		return
	}
	// The app gave up waiting: started now, it was a session nobody
	// opened, and a second one when they tried again.
	if r.Context().Err() != nil {
		return
	}
	dir := found.Dir
	if info, err := os.Stat(dir); err != nil || !info.IsDir() || !filepath.IsAbs(dir) {
		dir = s.Home
	}
	sum, err := s.Sessions.Start(dir, ShellQuote(exe)+s.Agents.resumeSuffix(agent, id), req.Cols, req.Rows)
	if err != nil {
		writeError(w, startStatus(err), err)
		return
	}
	s.logf("resumed %s session %s as %s in %s", agent, id, sum.ID, sum.Dir)
	writeJSON(w, http.StatusCreated, sum)
}
