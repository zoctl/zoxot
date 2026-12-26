package host

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"zoxobit.com/zoxot/internal/bm25"
)

// The search ranks recent agent sessions by their titles, folders and a
// rolling window of prompts. Each file's prompts are read once and then
// only what's been added to it since. The BM25 index changes one session
// at a time.

const (
	// searchPrompts caps the most recent prompt text kept per session.
	searchPrompts = 64 << 10
	olderPage     = 40
	// maxQuery caps a search's length in bytes.
	maxQuery = 1024
)

// agentSearch is the index and what each session file gave it.
type agentSearch struct {
	mu    sync.Mutex
	index *bm25.Index
	// docs maps a session file's path (or a Lister's name, ":" and ID) to its
	// document; byDoc goes back to the session.
	docs  map[string]*searchDoc
	byDoc map[int]AgentSession
}

type searchDoc struct {
	id int
	// made says what the document was made from: the session's preview
	// and folder, and gen, which counts changes to prompts. read is how
	// far the file was read, to the end of its last whole line.
	made    docKey
	gen     int
	prompts []string
	size    int
	read    int64
}

// docKey is what a search document was made from.
type docKey struct {
	preview, dir string
	gen          int
}

// AgentHit is one session a search found, best first.
type AgentHit struct {
	Agent   string `json:"agent"`
	ID      string `json:"id"`
	Excerpt string `json:"excerpt,omitempty"`
}

// Search ranks the listed sessions for a query by what was typed in them,
// their names and their folders.
func (a *Agents) Search(ctx context.Context, query string) []AgentHit {
	list, _ := a.Sessions(ctx)
	a.listMu.Lock()
	paths := make(map[string]string, len(a.files)) // agent:id to path
	for p, f := range a.files {
		if f.ok {
			paths[f.session.Agent+":"+f.session.ID] = p
		}
	}
	a.listMu.Unlock()

	s := &a.search
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.index == nil {
		s.index = bm25.New()
		s.docs, s.byDoc = map[string]*searchDoc{}, map[int]AgentSession{}
	}
	keep := make(map[string]bool, len(list))
	for _, sess := range list {
		// A Lister's sessions have no file here: their preview and folder.
		key, file := paths[sess.Agent+":"+sess.ID], true
		if key == "" {
			key, file = sess.Agent+":"+sess.ID, false
		}
		d := s.docs[key]
		if d == nil {
			d = &searchDoc{id: -1}
			s.docs[key] = d
		}
		// The first search reads every file, which can take a while: one
		// given up on stops reading, and the next goes on from there.
		if file && ctx.Err() == nil {
			d.readPrompts(ctx, sess.Agent, key)
		}
		keep[key] = true
		// Compared without joining every session's prompts on each search.
		made := docKey{sess.Preview, sess.Dir, d.gen}
		if d.id >= 0 && made == d.made {
			s.byDoc[d.id] = sess
			continue
		}
		if d.id >= 0 {
			s.index.Remove(d.id)
			delete(s.byDoc, d.id)
		}
		d.made, d.id = made, s.index.Add(sess.Preview+"\n"+sess.Dir+"\n"+strings.Join(d.prompts, "\n"))
		s.byDoc[d.id] = sess
	}
	for key, d := range s.docs {
		if !keep[key] {
			if d.id >= 0 {
				s.index.Remove(d.id)
				delete(s.byDoc, d.id)
			}
			delete(s.docs, key)
		}
	}
	var out []AgentHit
	if ctx.Err() != nil {
		return nil
	}
	terms := searchTerms(query)
	for _, h := range s.index.Matches(query) {
		if sess, ok := s.byDoc[h.ID]; ok {
			hit := AgentHit{Agent: sess.Agent, ID: sess.ID}
			if d := s.docs[paths[sess.Agent+":"+sess.ID]]; d != nil {
				hit.Excerpt = d.excerpt(terms)
			}
			out = append(out, hit)
		}
	}
	return out
}

// readPrompts reads what's been added to a session file since the last
// time, keeping the prompts typed in it. A file that got shorter was
// rewritten: it's read again from the start.
func (d *searchDoc) readPrompts(ctx context.Context, agent, path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() < d.read {
		d.read, d.prompts, d.size = 0, nil, 0
		d.gen++
	} else if info.Size() == d.read {
		return
	}
	if _, err := f.Seek(d.read, io.SeekStart); err != nil {
		return
	}
	// Stop can arrive in the middle of a large file. eachLine leaves the
	// unfinished line for next time.
	stop := context.AfterFunc(ctx, func() { f.Close() })
	defer stop()
	p := agentParse{collect: d.addPrompt}
	d.read += eachLine(f, agentLine, func(line []byte) {
		// Every prompt line says user; most others don't.
		if !bytes.Contains(line, []byte("user")) {
			return
		}
		switch agent {
		case "claude":
			p.claude(line)
		case "codex":
			p.codex(line)
		case "pi":
			p.pi(line)
		}
	})
}

func (d *searchDoc) addPrompt(t string) {
	// Codex notes each prompt twice.
	if n := len(d.prompts); n > 0 && d.prompts[n-1] == t {
		return
	}
	for len(d.prompts) > 0 && d.size+len(t) > searchPrompts {
		d.size -= len(d.prompts[0])
		d.prompts[0] = ""
		d.prompts = d.prompts[1:]
	}
	d.prompts = append(d.prompts, t)
	d.size += len(t)
	d.gen++
}

func searchTerms(query string) []string {
	return strings.FieldsFunc(strings.ToLower(query), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r)
	})
}

// Return only a small window around a match, newest prompt first. The
// computer keeps the full prompt and never sends the rest of the file.
func (d *searchDoc) excerpt(terms []string) string {
	for i := len(d.prompts) - 1; i >= 0; i-- {
		p := d.prompts[i]
		lower := strings.ToLower(p)
		for _, t := range terms {
			if at := strings.Index(lower, t); at >= 0 {
				start := max(0, len([]rune(lower[:at]))-48)
				text := string([]rune(p)[start:])
				if start > 0 {
					text = "…" + text
				}
				return clip(cleanText(strings.Join(strings.Fields(text), " ")), agentPreview)
			}
		}
	}
	return ""
}

// eachLine calls fn with each whole line no longer than limit, skipping
// longer ones, and returns how many bytes the whole lines took: a last
// line still being written is left for next time.
func eachLine(r io.Reader, limit int, fn func([]byte)) int64 {
	br := bufio.NewReaderSize(r, limit+1)
	var done int64
	long := false
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			done += int64(len(line))
			long = true
			continue
		}
		if err != nil {
			// No newline: unfinished, unless a long line ran to the end.
			return done
		}
		done += int64(len(line))
		if !long {
			fn(line[:len(line)-1])
		}
		long = false
	}
}

func (s *Server) agentSearch(w http.ResponseWriter, r *http.Request) {
	if len(s.Agents.Installed()) == 0 {
		writeError(w, http.StatusNotFound, errNoAgents)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	// Every word of a query is a pass over the index.
	if len(q) > maxQuery {
		writeError(w, http.StatusBadRequest, errors.New("the search is too long"))
		return
	}
	if r.URL.Query().Has("older") {
		offset, err := strconv.Atoi(r.URL.Query().Get("older"))
		if err != nil || offset < 0 {
			writeError(w, http.StatusBadRequest, errors.New("invalid older session offset"))
			return
		}
		list, next := s.Agents.olderPage(r.Context(), q, offset)
		terms := s.Sessions.Brief()
		for i, a := range list {
			if t, ok := s.Agents.running(terms, a.Agent, a.ID); ok {
				list[i].Terminal = t.ID
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"older": list, "next": next})
		return
	}
	hits := []AgentHit{}
	if q != "" {
		if h := s.Agents.Search(r.Context(), q); h != nil {
			hits = h
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"hits": hits})
}

func (entry olderSession) load() (AgentSession, bool) {
	if entry.path == "" {
		return entry.AgentSession, true
	}
	fi, err := os.Stat(entry.path)
	if err != nil || !fi.Mode().IsRegular() {
		return AgentSession{}, false
	}
	s, ok := readAgentFile(entry.Agent, entry.path, fi.Size())
	s.Agent, s.Updated = entry.Agent, fi.ModTime()
	return s, ok
}

// olderPage reads at most one page of files and releases their prompt
// text immediately. Paging through years of history leaves the frequently
// queried recent index small and hot. A blank query browses the archive.
func (a *Agents) olderPage(ctx context.Context, query string, offset int) ([]AgentSession, *int) {
	a.Sessions(ctx)
	a.listMu.Lock()
	entries := a.older
	a.listMu.Unlock()
	out := []AgentSession{}
	terms := searchTerms(query)
	for range olderPage {
		if offset >= len(entries) || ctx.Err() != nil {
			return out, nil
		}
		e := entries[offset]
		offset++
		s, ok := e.load()
		if !ok {
			continue
		}
		if query != "" {
			var d searchDoc
			if e.path != "" {
				d.readPrompts(ctx, e.Agent, e.path)
			}
			s.Excerpt = d.excerpt(terms)
			match := strings.ToLower(s.Preview + " " + s.Dir)
			if s.Excerpt == "" && !strings.Contains(match, strings.ToLower(query)) && !slices.ContainsFunc(terms, func(t string) bool { return strings.Contains(match, t) }) {
				continue
			}
		}
		if e.path != "" && !strings.HasSuffix(e.path, s.ID+".jsonl") {
			a.listMu.Lock()
			if a.renamed == nil {
				a.renamed = map[string]string{}
			}
			a.renamed[e.path] = s.ID
			a.listMu.Unlock()
		}
		out = append(out, s)
	}
	if offset < len(entries) {
		return out, &offset
	}
	return out, nil
}
