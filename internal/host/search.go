package host

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"

	"zoxobit.com/zoxot/internal/bm25"
)

// The search ranks the listed agent sessions by everything typed in them,
// not only the first prompt or title the list shows: each session file's
// prompts are read once and then only what's been added to it since, and
// a BM25 index over them changes one session at a time.

const (
	// searchPrompts caps the prompt text kept per session.
	searchPrompts = 64 << 10
	// searchHits caps the sessions a search returns.
	searchHits = 100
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
	// full says the prompts reached searchPrompts.
	full bool
}

// docKey is what a search document was made from.
type docKey struct {
	preview, dir string
	gen          int
}

// AgentHit is one session a search found, best first.
type AgentHit struct {
	Agent string `json:"agent"`
	ID    string `json:"id"`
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
			d.readPrompts(sess.Agent, key)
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
	for _, h := range s.index.Search(query, searchHits) {
		if sess, ok := s.byDoc[h.ID]; ok {
			out = append(out, AgentHit{Agent: sess.Agent, ID: sess.ID})
		}
	}
	return out
}

// readPrompts reads what's been added to a session file since the last
// time, keeping the prompts typed in it. A file that got shorter was
// rewritten: it's read again from the start.
func (d *searchDoc) readPrompts(agent, path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() < d.read {
		d.read, d.prompts, d.size, d.full = 0, nil, 0, false
		d.gen++
	} else if info.Size() == d.read {
		return
	} else if d.full {
		// Nothing more is kept from it: a long session's every new
		// line was read and dropped.
		d.read = info.Size()
		return
	}
	if _, err := f.Seek(d.read, io.SeekStart); err != nil {
		return
	}
	p := agentParse{collect: true}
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
	for _, t := range p.prompts {
		// Codex notes each prompt twice.
		if n := len(d.prompts); n > 0 && d.prompts[n-1] == t {
			continue
		}
		if d.size+len(t) > searchPrompts {
			d.full = true
			break
		}
		d.prompts = append(d.prompts, t)
		d.size += len(t)
		d.gen++
	}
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
	hits := []AgentHit{}
	if q != "" {
		if h := s.Agents.Search(r.Context(), q); h != nil {
			hits = h
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"hits": hits})
}
