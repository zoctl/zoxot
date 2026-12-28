package host

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/websocket"
	"zoxobit.com/zoxot/internal/discover"
)

// Server is the HTTPS API a paired device talks to.
type Server struct {
	Auth     *Auth
	Sessions *Sessions
	Version  string
	Home     string
	Log      *log.Logger
	// Peers, if set, lists and wakes the other servers on the network.
	Peers *Peers
	// Awake, if set, holds off sleep while the app is in use.
	Awake *Awake
	// Addrs, if set, lists the "host:port" addresses devices can reach
	// this computer at, on the local network and over a VPN like Tailscale.
	Addrs func() []string
	// Agents, if set, lists and resumes the coding agents' saved sessions.
	Agents *Agents
	// Updater, if set, offers newer releases and installs them.
	Updater *Updater
	// Files, if set, is the folder that keeps what devices send (a pasted
	// picture), whose path goes into the session.
	Files string

	push *pushRegistry

	// resumeMu makes looking for the terminal session that continues an
	// agent's session, and starting one, a single step: two taps (or two
	// devices) resuming at once started it twice.
	resumeMu sync.Mutex

	// For tests, which change them while another test's attach may still
	// be ending: how often an attach checks for a revoke and pings, how
	// long it gives a write, when not zero, and what's told when one ends.
	attachRecheck, attachPing, attachWrite atomic.Int64
	attachEnded                            atomic.Pointer[func()]
}

const maxBody = 64 << 10

// bodyTimeout is how long a request body may take to arrive.
var bodyTimeout = 30 * time.Second

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/pair", s.pair)
	mux.HandleFunc("GET /v1/challenge", s.challenge)
	mux.HandleFunc("GET /v1/hello", s.hello)
	mux.HandleFunc("POST /v1/login", s.login)
	mux.Handle("POST /v1/rekey", s.authed(s.rekey))
	mux.Handle("POST /v1/push", s.authed(s.subscribePush))
	mux.Handle("GET /v1/info", s.authed(s.info))
	mux.Handle("GET /v1/agents/sessions", s.authed(s.agentSessions))
	mux.Handle("GET /v1/agents/search", s.authed(s.agentSearch))
	mux.Handle("POST /v1/agents/{agent}/sessions/{id}/resume", s.authed(s.agentResume))
	mux.Handle("GET /v1/finished", s.authed(s.finished))
	mux.Handle("GET /v1/finished/{id}", s.authed(s.finishedDetail))
	mux.Handle("GET /v1/sessions", s.authed(s.list))
	mux.Handle("POST /v1/sessions", s.authed(s.start))
	mux.Handle("DELETE /v1/sessions/{id}", s.authed(s.kill))
	mux.Handle("GET /v1/sessions/{id}/attach", s.authed(s.attach))
	mux.Handle("GET /v1/folders", s.authed(s.folders))
	mux.Handle("POST /v1/files", s.authed(s.putFile))
	mux.Handle("GET /v1/files", s.authed(s.getFile))
	mux.Handle("GET /v1/peers", s.authed(s.peers))
	mux.Handle("POST /v1/wake", s.authed(s.wake))
	mux.Handle("POST /v1/update", s.authed(s.update))
	return mux
}

// TLSConfig serves cert to everyone; phones check it against their pin.
func TLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
}

func (s *Server) authed(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.Auth.Check(r); errors.Is(err, errBadLogin) {
			writeError(w, http.StatusUnauthorized, errors.New("log in again"))
			return
		} else if err != nil {
			// The app logged in again on a 401, and that failed too. The
			// error names the state file's path: it's for the log, not for
			// whoever asked.
			s.logf("login check: %v", err)
			writeError(w, http.StatusServiceUnavailable, errors.New("the paired devices couldn't be read on the computer"))
			return
		}
		s.Awake.Touch(time.Now())
		h(w, r)
	})
}

// hello tells another computer on the network which network cards wake
// this one, which it trusts over what an announcement says. They're in
// the announcement anyway, but not for the internet.
func (s *Server) hello(w http.ResponseWriter, r *http.Request) {
	if !Nearby(r.RemoteAddr) {
		http.Error(w, "not on this network", http.StatusForbidden)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"macs": discover.LocalMACs()})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	// Headers have a deadline (ReadHeaderTimeout), the body none: one
	// trickled a byte at a time held the handler and its connection for
	// good. Not on the server as a whole, where it would end WebSockets.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(bodyTimeout))
	body := http.MaxBytesReader(w, r.Body, maxBody)
	d := json.NewDecoder(body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, errors.New("the request didn't make sense"))
		return false
	}
	// The rest of the body under the deadline too, then no deadline: left
	// set, the read net/http starts once the body is done timed out later
	// and cancelled the request's context in the middle of the handler.
	_, _ = io.Copy(io.Discard, body)
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	return true
}

func (s *Server) pair(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name  string `json:"name"`
		Key   string `json:"key"`
		Proof string `json:"proof"`
	}
	if !decode(w, r, &req) {
		return
	}
	proof, err := base64.StdEncoding.DecodeString(req.Proof)
	if err != nil {
		writeError(w, http.StatusBadRequest, errWrongCode)
		return
	}
	d, err := s.Auth.Pair(req.Name, req.Key, proof, Nearby(r.RemoteAddr))
	switch {
	case errors.Is(err, errNoCode), errors.Is(err, errWrongCode), errors.Is(err, errNeedCode):
		writeError(w, http.StatusForbidden, err)
		return
	case errors.Is(err, errBadKey):
		writeError(w, http.StatusBadRequest, err)
		return
	case err != nil:
		s.logf("pair: %v", err)
		writeError(w, http.StatusInternalServerError, errors.New("pairing failed on the computer"))
		return
	}
	s.logf("paired %s (%s)", d.Name, d.ID)
	host, _ := os.Hostname()
	writeJSON(w, http.StatusOK, map[string]string{"device": d.ID, "host": host})
}

func (s *Server) challenge(w http.ResponseWriter, r *http.Request) {
	n, err := s.Auth.Challenge()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"nonce": n})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Device    string `json:"device"`
		Nonce     string `json:"nonce"`
		Signature string `json:"signature"`
	}
	if !decode(w, r, &req) {
		return
	}
	sig, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil {
		writeError(w, http.StatusBadRequest, errBadLogin)
		return
	}
	t, exp, err := s.Auth.Login(req.Device, req.Nonce, sig)
	if err != nil {
		writeError(w, authStatus(err), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": t, "expires": exp})
}

// authStatus is the status for a login or rekey that failed: 401 only when
// the device has to log in again, since the app answers a 401 with another
// login, and a full disk or a broken devices.json read as "isn't paired".
func authStatus(err error) int {
	switch {
	case errors.Is(err, errBadLogin), errors.Is(err, errChallenge):
		return http.StatusUnauthorized
	case errors.Is(err, errBusy):
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}

func (s *Server) rekey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Key string `json:"key"`
	}
	if !decode(w, r, &req) {
		return
	}
	device, _ := s.Auth.Check(r)
	switch err := s.Auth.Rekey(bearer(r), req.Key); {
	case errors.Is(err, errBadKey):
		writeError(w, http.StatusBadRequest, err)
	case err != nil:
		writeError(w, authStatus(err), err)
	default:
		s.logf("device %s has a new key", device)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) info(w http.ResponseWriter, r *http.Request) {
	host, _ := os.Hostname()
	info := struct {
		Host    string   `json:"host"`
		Version string   `json:"version"`
		Home    string   `json:"home"`
		Addrs   []string `json:"addrs,omitempty"`
		// Agents are the coding agents whose sessions /v1/agents lists.
		Agents []string `json:"agents,omitempty"`
		// Update is a newer release the app can install with POST /v1/update;
		// ?check=1 asks the release site again (a pull on the list).
		Update string `json:"update,omitempty"`
		// Older clients treat any Update as installable.
		ManualUpdate string `json:"manualUpdate,omitempty"`
	}{Host: host, Version: s.Version, Home: s.Home, Agents: s.Agents.Installed()}
	if v := s.Updater.Available(r.Context(), r.URL.Query().Get("check") == "1"); v != "" {
		if isRelease(s.Updater.Current) {
			info.Update = v
		} else {
			info.ManualUpdate = v
		}
	}
	if s.Addrs != nil {
		info.Addrs = s.Addrs()
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"sessions": s.Sessions.List()})
}

func (s *Server) start(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Dir     string `json:"dir"`
		Command string `json:"command"`
		Cols    int    `json:"cols"`
		Rows    int    `json:"rows"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Dir == "" {
		req.Dir = s.Home
	}
	// A request the app gave up on starts nothing it would never open.
	if r.Context().Err() != nil {
		return
	}
	sum, err := s.Sessions.Start(req.Dir, req.Command, req.Cols, req.Rows)
	if err != nil {
		writeError(w, startStatus(err), err)
		return
	}
	s.logf("started %s in %s: %q", sum.ID, sum.Dir, sum.Command)
	writeJSON(w, http.StatusCreated, sum)
}

func (s *Server) kill(w http.ResponseWriter, r *http.Request) {
	err := s.Sessions.Kill(r.PathValue("id"))
	switch {
	case errors.Is(err, os.ErrNotExist):
		writeError(w, http.StatusNotFound, errors.New("that session has already ended"))
	case err != nil:
		writeError(w, http.StatusConflict, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// foldersWait is how long a folder listing waits on the disk, and
// readDir what reads it; tests replace them.
var (
	foldersWait = 10 * time.Second
	readDir     = os.ReadDir
)

func (s *Server) folders(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("path")
	if path == "" {
		path = s.Home
	}
	if !filepath.IsAbs(path) {
		writeError(w, http.StatusBadRequest, errors.New("folders are absolute paths"))
		return
	}
	path = filepath.Clean(path)
	// A network share that stopped answering held each request, and the
	// app's retries, forever.
	type listing struct {
		entries []os.DirEntry
		err     error
	}
	done := make(chan listing, 1)
	read := readDir
	go func() {
		e, err := read(path)
		done <- listing{e, err}
	}()
	var entries []os.DirEntry
	select {
	case l := <-done:
		if l.err != nil {
			writeError(w, http.StatusNotFound, errors.New("can't open "+path))
			return
		}
		entries = l.entries
	case <-time.After(foldersWait):
		writeError(w, http.StatusGatewayTimeout, errors.New(path+" didn't answer"))
		return
	case <-r.Context().Done():
		return
	}
	hidden := r.URL.Query().Get("hidden") == "1"
	names := []string{}
	files := []string{}
	includeFiles := r.URL.Query().Get("files") == "1"
	for _, e := range entries {
		if !hidden && strings.HasPrefix(e.Name(), ".") {
			continue
		}
		isDir, regular := e.IsDir(), e.Type().IsRegular()
		if e.Type()&os.ModeSymlink != 0 {
			if info, err := os.Stat(filepath.Join(path, e.Name())); err == nil {
				isDir, regular = info.IsDir(), info.Mode().IsRegular()
			}
		}
		if isDir {
			names = append(names, e.Name())
		} else if includeFiles && regular && len(files) < 2000 {
			files = append(files, e.Name())
		}
	}
	sort.Slice(names, func(i, j int) bool { return strings.ToLower(names[i]) < strings.ToLower(names[j]) })
	if len(names) > 2000 {
		names = names[:2000]
	}
	parent := filepath.Dir(path)
	if parent == path {
		parent = ""
	}
	result := map[string]any{"path": path, "parent": parent, "folders": names,
		"home": s.Home, "recent": s.Sessions.Recent()}
	if includeFiles {
		result["files"] = files
	}
	writeJSON(w, http.StatusOK, result)
}

// frame keeps a WebSocket message's type, which websocket.Message drops.
type frame struct {
	text bool
	data []byte
}

var frameCodec = websocket.Codec{
	Marshal: func(v any) ([]byte, byte, error) {
		f := v.(frame)
		if f.text {
			return f.data, websocket.TextFrame, nil
		}
		return f.data, websocket.BinaryFrame, nil
	},
	Unmarshal: func(data []byte, payloadType byte, v any) error {
		f := v.(*frame)
		f.text, f.data = payloadType == websocket.TextFrame, data
		return nil
	},
}

// Don't type a background refresh into a prompt that replaced the program
// since the last list. The program still checks the instance on receipt.
func (m *Sessions) conversationInput(id string, request []byte) []byte {
	var q struct{ Instance, Action string }
	if base64.StdEncoding.EncodedLen(len(request))+16 > 65536 || json.Unmarshal(request, &q) != nil || q.Instance == "" {
		return nil
	}
	m.mu.Lock()
	w := m.watchers[id]
	m.mu.Unlock()
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.scan.Conversation != q.Instance {
		return nil
	}
	if q.Action != "snapshot" {
		w.scan.Attention = false
	}
	return []byte("\x1b]7503;request;" + base64.StdEncoding.EncodeToString(request) + "\x1b\\")
}

// control is a text message on the attach socket.
type control struct {
	Type    string `json:"type"`
	Request []byte `json:"request,omitempty"`
	Cols    int    `json:"cols,omitempty"`
	Rows    int    `json:"rows,omitempty"`
}

// attach bridges a WebSocket to a session: binary frames carry terminal bytes
// both ways, text frames carry JSON control messages (resize from the device,
// exit from us).
// attachRecheck is how often an attached device is checked for a revoke.
const attachRecheck = 5 * time.Second

// attachPing is how often an attach pings the phone. A phone gone is seen
// only by a read or a write on its socket: with the program not reading
// its input, the reader waits on the session, and with nothing to show,
// the writer on output, so the attach and its session client stayed.
const attachPing = 30 * time.Second

// every is d, or what a test set in t.
func every(t *atomic.Int64, d time.Duration) time.Duration {
	if v := t.Load(); v > 0 {
		return time.Duration(v)
	}
	return d
}

// pingCodec sends a WebSocket ping, which the phone's networking answers
// itself; the answer is dropped as it's read.
var pingCodec = websocket.Codec{Marshal: func(any) ([]byte, byte, error) { return nil, websocket.PingFrame, nil }}

// attachWrite is how long one write to the phone may take.
const attachWrite = 10 * time.Second

// attachInput is how much typed input an attach holds for a program that
// isn't reading it before the attach ends: a big paste comes in faster than
// a terminal takes it.
const attachInput = 16 << 20

func (s *Server) attach(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	device, _ := s.Auth.Check(r)
	// An observer follows the terminal at the existing size. This is a
	// property of this connection, not a new kind of device permission.
	readOnly := r.URL.Query().Get("readOnly") == "1"
	cols, _ := strconv.Atoi(r.URL.Query().Get("cols"))
	rows, _ := strconv.Atoi(r.URL.Query().Get("rows"))
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	c, modes, err := s.Sessions.Open(ctx, id)
	cancel()
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		writeError(w, http.StatusNotFound, errors.New("that session has ended"))
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, fmt.Errorf("the session didn't answer: %w", err))
		return
	}
	// A failed handshake never calls Handler, which closes c: each one left
	// a connection open on the session.
	handled := false
	ws := websocket.Server{
		// Devices aren't browsers: the bearer token is the check, not Origin.
		Handshake: func(*websocket.Config, *http.Request) error { return nil },
		Handler: func(conn *websocket.Conn) {
			handled = true
			defer func() {
				if f := s.attachEnded.Load(); f != nil {
					(*f)()
				}
			}()
			defer conn.Close()
			defer c.Close()
			conn.PayloadType = websocket.BinaryFrame
			conn.MaxPayloadBytes = 1 << 20
			if !readOnly && cols > 0 && rows > 0 && cols <= 1000 && rows <= 1000 {
				_ = c.Resize(uint16(rows), uint16(cols))
			}
			if c.Attach() != nil {
				return
			}
			var once sync.Once
			done := make(chan struct{})
			finish := func() { once.Do(func() { close(done) }) }
			// A send gets attachWrite, and after it the deadline goes past
			// the next ping: the pong for each of the phone's pings is
			// written inside Receive, whenever it comes, and with the
			// deadline left 10s after the last output an idle session's
			// pong failed and ended the attach.
			write := every(&s.attachWrite, attachWrite)
			idle := func() {
				_ = conn.SetWriteDeadline(time.Now().Add(every(&s.attachPing, attachPing) + write))
			}
			send := func(codec websocket.Codec, f frame) error {
				_ = conn.SetWriteDeadline(time.Now().Add(write))
				err := codec.Send(conn, f)
				if err == nil {
					idle()
				}
				return err
			}
			idle()
			// Revoking a device ends what it has open too: the token was
			// checked once, at the upgrade, and a lost phone kept typing
			// into its shells until its socket dropped.
			go func() {
				tick := time.NewTicker(every(&s.attachRecheck, attachRecheck))
				defer tick.Stop()
				for {
					select {
					case <-done:
						return
					case <-tick.C:
						if !s.Auth.Paired(device) {
							finish()
							return
						}
					}
				}
			}()
			go func() {
				tick := time.NewTicker(every(&s.attachPing, attachPing))
				defer tick.Stop()
				for {
					select {
					case <-done:
						return
					case <-tick.C:
						if send(pingCodec, frame{}) != nil {
							finish()
							return
						}
						// Someone watching a session without typing (a
						// long build) keeps the computer awake too.
						s.Awake.Touch(time.Now())
					}
				}
			}()
			// gtach gives a client a second per write and drops one that
			// falls behind, so the session is read as fast as it writes and
			// the phone is sent what piled up, however slow its network.
			out := newBacklog(attachBacklog)
			// The modes the program set before the replay's start, ahead of
			// it, for a session without a relay to send them.
			if len(modes) > 0 {
				out.put(modes, false)
			}
			go func() {
				buf := make([]byte, 32<<10)
				for {
					b, text, err := c.next(buf)
					if len(b) > 0 && !out.put(b, text) {
						return
					}
					if err != nil {
						out.end(err)
						return
					}
				}
			}()
			go func() {
				defer finish()
				for {
					b, text, err := out.take(256<<10, done)
					if len(b) > 0 {
						if send(frameCodec, frame{text: text, data: b}) != nil {
							return
						}
					}
					if err == nil {
						continue
					}
					// An end with the session still taking clients is a drop,
					// not an exit: gtach closes its socket first when the
					// command ends. Said as an exit, the phone gave up on a
					// live session; closed, it reattaches and gets the replay.
					if (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) && !s.alive(id) {
						_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
						_ = frameCodec.Send(conn, frame{text: true, data: []byte(`{"type":"exit"}`)})
					}
					return
				}
			}()
			// Input and resizes go to the session from their own goroutine:
			// written from the reader, a program not reading its input held
			// the reader on the session's socket, the phone's pings went
			// unanswered, and it dropped the attach and what was typed.
			in := newBacklog(attachInput)
			go func() {
				defer finish()
				for {
					b, text, err := in.take(64<<10, done)
					if text {
						var ctl control
						if json.Unmarshal(b, &ctl) == nil {
							_ = c.Resize(uint16(ctl.Rows), uint16(ctl.Cols))
						}
					} else if len(b) > 0 {
						if _, err := c.Write(b); err != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
			go func() {
				defer finish()
				for {
					var f frame
					if err := frameCodec.Receive(conn, &f); err != nil {
						return
					}
					// Keep reading to handle pings, pongs and close, but
					// never forward a key, resize, or acknowledge a bell.
					if readOnly {
						continue
					}
					if f.text {
						var ctl control
						if json.Unmarshal(f.data, &ctl) != nil {
							continue
						}
						if ctl.Type == "conversation" {
							if data := s.Sessions.conversationInput(id, ctl.Request); data != nil && !in.put(data, false) {
								return
							}
							continue
						}
						if ctl.Type == "resize" &&
							ctl.Cols > 0 && ctl.Rows > 0 && ctl.Cols <= 1000 && ctl.Rows <= 1000 &&
							!in.put(f.data, true) {
							return
						}
						continue
					}
					if len(f.data) > 0 {
						s.Sessions.Seen(id)
						s.Awake.Touch(time.Now())
						if !in.put(f.data, false) {
							return
						}
					}
				}
			}()
			<-done
		},
	}
	ws.ServeHTTP(w, r)
	if !handled {
		c.Close()
	}
}

// attachBacklog is how far a phone can fall behind before it's dropped (and
// reattaches for the replay) rather than the server holding more for it.
const attachBacklog = 4 << 20

// alive says a session still takes clients.
func (s *Server) alive(id string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := s.Sessions.Dial(ctx, id)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// backlog carries a session's output from the reader to the WebSocket
// writer, in order with the relay's control messages, merging the output
// that piles up into bigger frames.
type backlog struct {
	mu     sync.Mutex
	pieces []piece
	size   int
	max    int
	err    error
	wake   chan struct{}
}

// piece is output, or a control message (text).
type piece struct {
	data []byte
	text bool
}

var errBehind = errors.New("the device fell too far behind")

func newBacklog(max int) *backlog { return &backlog{max: max, wake: make(chan struct{}, 1)} }

func (b *backlog) signal() {
	select {
	case b.wake <- struct{}{}:
	default:
	}
}

// put adds p, or ends the backlog when it's full and says so.
func (b *backlog) put(p []byte, text bool) bool {
	b.mu.Lock()
	ok := b.err == nil && b.size+len(p) <= b.max
	if ok {
		if n := len(b.pieces); !text && n > 0 && !b.pieces[n-1].text {
			b.pieces[n-1].data = append(b.pieces[n-1].data, p...)
		} else {
			b.pieces = append(b.pieces, piece{append([]byte(nil), p...), text})
		}
		b.size += len(p)
	} else if b.err == nil {
		b.err = errBehind
	}
	b.mu.Unlock()
	b.signal()
	return ok
}

// end says the source ended with err, after what was put.
func (b *backlog) end(err error) {
	b.mu.Lock()
	if b.err == nil {
		b.err = err
	}
	b.mu.Unlock()
	b.signal()
}

// take waits for output and returns up to n bytes of it, or the next
// control message whole; once it's all taken, the error the source ended
// with. A full backlog ends at once.
func (b *backlog) take(n int, done <-chan struct{}) ([]byte, bool, error) {
	for {
		b.mu.Lock()
		if errors.Is(b.err, errBehind) {
			b.mu.Unlock()
			return nil, false, errBehind
		}
		if len(b.pieces) > 0 {
			p := &b.pieces[0]
			k := len(p.data)
			if !p.text {
				k = min(n, k)
			}
			out, text := p.data[:k:k], p.text
			p.data = p.data[k:]
			if len(p.data) == 0 {
				b.pieces[0] = piece{}
				b.pieces = b.pieces[1:]
			}
			b.size -= k
			b.mu.Unlock()
			return out, text, nil
		}
		err := b.err
		b.mu.Unlock()
		if err != nil {
			return nil, false, err
		}
		select {
		case <-b.wake:
		case <-done:
			return nil, false, io.ErrClosedPipe
		}
	}
}

// update installs the newest release, answers with its version, and then
// starts it in place of this server. Sessions keep running; devices
// reconnect when it's back.
func (s *Server) update(w http.ResponseWriter, r *http.Request) {
	if s.Updater == nil || !isRelease(s.Updater.Current) {
		writeError(w, http.StatusNotImplemented, errors.New("this zoxot can't update itself"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	v, err := s.Updater.Install(ctx)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, errUpdating) {
			status = http.StatusConflict
		}
		writeError(w, status, err)
		return
	}
	s.logf("updated to %s; restarting", v)
	writeJSON(w, http.StatusOK, map[string]string{"version": v})
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	go func() {
		// Long enough for the answer to reach the device.
		time.Sleep(500 * time.Millisecond)
		if err := s.Updater.restart(); err != nil {
			s.logf("restarting after the update: %v", err)
		}
	}()
}

func (s *Server) logf(format string, args ...any) {
	if s.Log != nil {
		s.Log.Printf(format, args...)
	}
}
