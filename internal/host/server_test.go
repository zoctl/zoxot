package host

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
	"zoxobit.com/zoxot/internal/discover"
)

// The test binary doubles as the session process.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "--internal-session" {
		if err := RunSession(); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// Pinned in the Swift tests too: both sides must build the same proof.
func TestPairProofVector(t *testing.T) {
	got := base64.StdEncoding.EncodeToString(PairProof("7k3m-q9td-2whx", "fp", "key", "Phone"))
	// printf 'zoxot-pair-v1\nfp\nkey\nPhone' | openssl dgst -sha256 -hmac 7K3MQ9TD2WHX -binary | base64
	const want = "276Z2kOMWTwz6byUU2fMeGzhaWLAFj/ccCKemnyQbhQ="
	if got != want {
		t.Errorf("proof %s, want %s", got, want)
	}
}

type harness struct {
	t      *testing.T
	srv    *httptest.Server
	server *Server
	state  State
	fp     string
	client *http.Client
	token  string
}

func shortTemp(t *testing.T) string {
	// macOS caps socket paths at 104 bytes, and t.TempDir's names are long.
	d, err := os.MkdirTemp("", "zx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func newHarness(t *testing.T) *harness {
	base := shortTemp(t)
	st := State{Dir: base + "/state"}
	cert, fp, err := st.Certificate()
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(base+"/s", 0o700); err != nil {
		t.Fatal(err)
	}
	m := NewSessions(base+"/s", "", exe, "/bin/sh")
	t.Cleanup(m.Close)
	s := &Server{Auth: NewAuth(st, fp), Sessions: m, Version: "test", Home: base}
	srv := httptest.NewUnstartedServer(s.Handler())
	srv.TLS = TLSConfig(cert)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if Fingerprint(cs.PeerCertificates[0].Raw) != fp {
				return fmt.Errorf("pin mismatch")
			}
			return nil
		},
	}}}
	return &harness{t: t, srv: srv, server: s, state: st, fp: fp, client: client}
}

func (h *harness) do(method, path string, body any, out any) int {
	h.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, h.srv.URL+path, r)
	if h.token != "" {
		req.Header.Set("Authorization", "Bearer "+h.token)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func (h *harness) pairAndLogin() *ecdsa.PrivateKey {
	h.t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	raw, _ := key.PublicKey.Bytes()
	pub := base64.StdEncoding.EncodeToString(raw)
	code, err := h.state.NewPairCode(time.Minute)
	if err != nil {
		h.t.Fatal(err)
	}
	// A wrong code fails and doesn't pair.
	wrong := PairProof("AAAAAAAAAAAA", h.fp, pub, "Phone")
	if c := h.do("POST", "/v1/pair", map[string]string{"name": "Phone", "key": pub, "proof": base64.StdEncoding.EncodeToString(wrong)}, nil); c != 403 {
		h.t.Fatalf("wrong code: %d", c)
	}
	// A proof for another certificate (a man in the middle's) fails too.
	mitm := PairProof(code.Code, "other", pub, "Phone")
	if c := h.do("POST", "/v1/pair", map[string]string{"name": "Phone", "key": pub, "proof": base64.StdEncoding.EncodeToString(mitm)}, nil); c != 403 {
		h.t.Fatalf("mitm proof: %d", c)
	}
	proof := PairProof(FormatCode(code.Code), h.fp, pub, "Phone")
	var paired struct{ Device string }
	if c := h.do("POST", "/v1/pair", map[string]string{"name": "Phone", "key": pub, "proof": base64.StdEncoding.EncodeToString(proof)}, &paired); c != 200 {
		h.t.Fatalf("pair: %d", c)
	}
	// The code works once.
	if c := h.do("POST", "/v1/pair", map[string]string{"name": "Phone", "key": pub, "proof": base64.StdEncoding.EncodeToString(proof)}, nil); c != 403 {
		h.t.Fatalf("second pair: %d", c)
	}
	var ch struct{ Nonce string }
	h.do("GET", "/v1/challenge", nil, &ch)
	sum := sha256.Sum256(LoginMessage(h.fp, ch.Nonce, paired.Device))
	sig, _ := ecdsa.SignASN1(rand.Reader, key, sum[:])
	var login struct{ Token string }
	if c := h.do("POST", "/v1/login", map[string]string{"device": paired.Device, "nonce": ch.Nonce, "signature": base64.StdEncoding.EncodeToString(sig)}, &login); c != 200 {
		h.t.Fatalf("login: %d", c)
	}
	// A nonce works once.
	if c := h.do("POST", "/v1/login", map[string]string{"device": paired.Device, "nonce": ch.Nonce, "signature": base64.StdEncoding.EncodeToString(sig)}, nil); c != 401 {
		h.t.Fatalf("replayed login: %d", c)
	}
	h.token = login.Token
	return key
}

func TestPairLoginAndRevoke(t *testing.T) {
	h := newHarness(t)
	if c := h.do("GET", "/v1/sessions", nil, nil); c != 401 {
		t.Fatalf("unauthenticated list: %d", c)
	}
	h.pairAndLogin()
	if c := h.do("GET", "/v1/info", nil, nil); c != 200 {
		t.Fatalf("info: %d", c)
	}
	n, err := h.state.Revoke("phone")
	if err != nil || n != 1 {
		t.Fatalf("revoke %d %v", n, err)
	}
	if c := h.do("GET", "/v1/info", nil, nil); c != 401 {
		t.Fatalf("revoked token still works: %d", c)
	}
}

// A start the app gave up on before it ran starts nothing: it was a session
// nobody opened, and a second one when they tried again.
func TestStartAfterTheAppGaveUp(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest("POST", "/v1/sessions", strings.NewReader(`{"command":"sleep 30","cols":80,"rows":24}`)).WithContext(ctx)
	h.server.start(httptest.NewRecorder(), r)
	if l := h.server.Sessions.Brief(); len(l) != 0 {
		t.Fatalf("started %+v", l)
	}
}

// A folder that doesn't answer (a network share gone away) is a 504, not a
// request held forever.
func TestFoldersThatDontAnswer(t *testing.T) {
	h := newHarness(t)
	release := make(chan struct{})
	oldWait, oldRead := foldersWait, readDir
	foldersWait = 200 * time.Millisecond
	readDir = func(string) ([]os.DirEntry, error) {
		<-release
		return nil, nil
	}
	defer func() { close(release); foldersWait, readDir = oldWait, oldRead }()
	pipe := h.server.Home
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		h.server.folders(w, httptest.NewRequest("GET", "/v1/folders?path="+pipe, nil))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting")
	}
	if w.Code != http.StatusGatewayTimeout {
		t.Fatalf("status %d", w.Code)
	}
}

// An observer receives both replay and live output, but even a client
// that sends sizes and keystrokes on that socket leaves the owner alone.
func TestReadOnlyAttach(t *testing.T) {
	h := newHarness(t)
	h.pairAndLogin()
	s, err := h.server.Sessions.Start(shortTemp(t), "echo ready; read line; echo got-$line; stty size; sleep 30", 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer h.server.Sessions.Kill(s.ID)
	dial := func(query string) *websocket.Conn {
		t.Helper()
		u := strings.Replace(h.srv.URL, "https://", "wss://", 1) + "/v1/sessions/" + s.ID + "/attach" + query
		cfg, _ := websocket.NewConfig(u, "https://zoxot.invalid")
		cfg.TlsConfig = &tls.Config{InsecureSkipVerify: true}
		cfg.Header = http.Header{"Authorization": {"Bearer " + h.token}}
		ws, err := websocket.DialConfig(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ws.Close() })
		ws.SetDeadline(time.Now().Add(5 * time.Second))
		return ws
	}
	watch := dial("?readOnly=1&cols=100&rows=30")
	for _, f := range []frame{
		{text: true, data: []byte(`{"type":"resize","cols":110,"rows":40}`)},
		{data: []byte("observer\r")},
	} {
		if err := frameCodec.Send(watch, f); err != nil {
			t.Fatal(err)
		}
	}
	owner := dial("")
	if err := frameCodec.Send(owner, frame{data: []byte("owner\r")}); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	for !strings.Contains(output.String(), "24 80") {
		var f frame
		if err := frameCodec.Receive(watch, &f); err != nil {
			t.Fatalf("read: %v (seen %q)", err, output.String())
		}
		if f.text {
			var c control
			if json.Unmarshal(f.data, &c) == nil && c.Type == "size" && (c.Cols != 80 || c.Rows != 24) {
				t.Fatalf("observer resized the session: %s", f.data)
			}
		} else {
			output.Write(f.data)
		}
	}
	if got := output.String(); !strings.Contains(got, "ready") || !strings.Contains(got, "got-owner") || strings.Contains(got, "observer") {
		t.Fatalf("observer changed the input: %q", got)
	}
}

// A device revoked while attached loses the session it has open.
func TestRevokeEndsAnAttach(t *testing.T) {
	h := newHarness(t)
	h.server.attachRecheck.Store(int64(50 * time.Millisecond))
	h.pairAndLogin()
	var s Summary
	if c := h.do("POST", "/v1/sessions", map[string]any{"dir": shortTemp(t), "command": "sleep 30", "cols": 80, "rows": 24}, &s); c != 201 {
		t.Fatalf("start: %d", c)
	}
	defer h.do("DELETE", "/v1/sessions/"+s.ID, nil, nil)
	u := strings.Replace(h.srv.URL, "https://", "wss://", 1) + "/v1/sessions/" + s.ID + "/attach?cols=80&rows=24"
	cfg, _ := websocket.NewConfig(u, "https://zoxot.invalid")
	cfg.TlsConfig = &tls.Config{InsecureSkipVerify: true}
	cfg.Header = http.Header{"Authorization": {"Bearer " + h.token}}
	ws, err := websocket.DialConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	if n, err := h.state.Revoke("phone"); n != 1 || err != nil {
		t.Fatalf("revoke %d %v", n, err)
	}
	_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		var f frame
		err := frameCodec.Receive(ws, &f)
		if err == nil {
			continue
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("the revoked device is still attached")
		}
		break
	}
}

// A phone that goes away while the program isn't reading its input ends
// its attach: the reader waited on the session, the writer on output that
// never came, and neither saw the socket close.
func TestAttachEndsWhenThePhoneLeavesAStuckSession(t *testing.T) {
	ended := make(chan struct{}, 1)
	h := newHarness(t)
	h.server.attachPing.Store(int64(100 * time.Millisecond))
	f := func() { ended <- struct{}{} }
	h.server.attachEnded.Store(&f)
	h.pairAndLogin()
	var s Summary
	if c := h.do("POST", "/v1/sessions", map[string]any{"dir": shortTemp(t), "command": "stty raw -echo; sleep 30", "cols": 80, "rows": 24}, &s); c != 201 {
		t.Fatalf("start: %d", c)
	}
	defer h.do("DELETE", "/v1/sessions/"+s.ID, nil, nil)
	u := strings.Replace(h.srv.URL, "https://", "wss://", 1) + "/v1/sessions/" + s.ID + "/attach?cols=80&rows=24"
	cfg, _ := websocket.NewConfig(u, "https://zoxot.invalid")
	cfg.TlsConfig = &tls.Config{InsecureSkipVerify: true}
	cfg.Header = http.Header{"Authorization": {"Bearer " + h.token}}
	raw, err := tls.Dial("tcp", strings.TrimPrefix(h.srv.URL, "https://"), cfg.TlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	ws, err := websocket.NewClient(cfg, raw)
	if err != nil {
		t.Fatal(err)
	}
	// More than the terminal and the sockets hold, to a program that
	// doesn't read it.
	go func() {
		chunk := bytes.Repeat([]byte("a"), 1<<20)
		for range 8 {
			if frameCodec.Send(ws, frame{data: chunk}) != nil {
				return
			}
		}
	}()
	time.Sleep(time.Second)
	// The socket, not the WebSocket, whose close waits for the sends.
	raw.Close()
	closed := time.Now()
	select {
	case <-ended:
		t.Logf("ended %v after the close", time.Since(closed))
	case <-time.After(5 * time.Second):
		t.Fatal("the attach outlived the phone")
	}
}

// The phone's ping to a quiet session is answered however long since the
// last output: the pong is written under the write deadline, which a send
// left a few seconds after itself, so the pong failed and the attach ended.
func TestQuietAttachAnswersPings(t *testing.T) {
	ended := make(chan struct{}, 1)
	h := newHarness(t)
	h.server.attachPing.Store(int64(time.Hour))
	h.server.attachWrite.Store(int64(200 * time.Millisecond))
	f := func() { ended <- struct{}{} }
	h.server.attachEnded.Store(&f)
	h.pairAndLogin()
	var s Summary
	if c := h.do("POST", "/v1/sessions", map[string]any{"dir": shortTemp(t), "command": "sleep 30", "cols": 80, "rows": 24}, &s); c != 201 {
		t.Fatalf("start: %d", c)
	}
	defer h.do("DELETE", "/v1/sessions/"+s.ID, nil, nil)
	u := strings.Replace(h.srv.URL, "https://", "wss://", 1) + "/v1/sessions/" + s.ID + "/attach?cols=80&rows=24"
	cfg, _ := websocket.NewConfig(u, "https://zoxot.invalid")
	cfg.TlsConfig = &tls.Config{InsecureSkipVerify: true}
	cfg.Header = http.Header{"Authorization": {"Bearer " + h.token}}
	ws, err := websocket.DialConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	// The replay, then quiet for longer than a write may take.
	go func() {
		for {
			var f frame
			if frameCodec.Receive(ws, &f) != nil {
				return
			}
		}
	}()
	time.Sleep(time.Second)
	if err := pingCodec.Send(ws, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ended:
		t.Fatal("a ping to a quiet attach ended it")
	case <-time.After(time.Second):
	}
}

func TestPairCodeBurnsAfterAttempts(t *testing.T) {
	h := newHarness(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	raw, _ := key.PublicKey.Bytes()
	pub := base64.StdEncoding.EncodeToString(raw)
	if _, err := h.state.NewPairCode(time.Minute); err != nil {
		t.Fatal(err)
	}
	for range pairAttempts {
		h.do("POST", "/v1/pair", map[string]string{"name": "x", "key": pub, "proof": base64.StdEncoding.EncodeToString([]byte("nope"))}, nil)
	}
	if _, err := h.state.PairCode(); !os.IsNotExist(err) {
		t.Fatalf("code survived %d wrong guesses: %v", pairAttempts, err)
	}
}

func TestSessionRoundTrip(t *testing.T) {
	h := newHarness(t)
	h.pairAndLogin()
	dir := shortTemp(t)
	var s Summary
	cmd := `printf '\033[?1049h\033[?25l\033]0;my title\007\033]7501;state=blocked:kind=question\007'; read x; echo "got $x"; sleep 30`
	if c := h.do("POST", "/v1/sessions", map[string]any{"dir": dir, "command": cmd, "cols": 80, "rows": 24}, &s); c != 201 {
		t.Fatalf("start: %d", c)
	}
	if s.Command != cmd || s.Dir == "" {
		t.Fatalf("summary %+v", s)
	}

	// The list picks up the title and status from the session's output.
	deadline := time.Now().Add(10 * time.Second)
	for {
		var list struct{ Sessions []Summary }
		h.do("GET", "/v1/sessions", nil, &list)
		if len(list.Sessions) == 1 && list.Sessions[0].Title == "my title" && list.Sessions[0].Status != nil {
			if st := list.Sessions[0].Status; st.State != "blocked" || st.Kind != "question" {
				t.Fatalf("status %+v", st)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("list never showed the title: %+v", list.Sessions)
		}
		time.Sleep(100 * time.Millisecond)
	}
	const modes = "\x1b[?1049h\x1b[?25l"
	u := strings.Replace(h.srv.URL, "https://", "wss://", 1) + "/v1/sessions/" + s.ID + "/attach?cols=100&rows=30"
	cfg, _ := websocket.NewConfig(u, "https://zoxot.invalid")
	cfg.TlsConfig = &tls.Config{InsecureSkipVerify: true}
	cfg.Header = http.Header{"Authorization": {"Bearer " + h.token}}
	ws, err := websocket.DialConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	if err := frameCodec.Send(ws, frame{text: true, data: []byte(`{"type":"resize","cols":90,"rows":20}`)}); err != nil {
		t.Fatal(err)
	}
	if err := frameCodec.Send(ws, frame{data: []byte("hello\r")}); err != nil {
		t.Fatal(err)
	}
	var seen bytes.Buffer
	var controls []string
	_ = ws.SetReadDeadline(time.Now().Add(10 * time.Second))
	for !strings.Contains(seen.String(), "got hello") || !slices.Contains(controls, `{"cols":90,"rows":20,"type":"size"}`) {
		var f frame
		if err := frameCodec.Receive(ws, &f); err != nil {
			t.Fatalf("read: %v (seen %q, controls %q)", err, seen.String(), controls)
		}
		if f.text {
			controls = append(controls, string(f.data))
		} else {
			seen.Write(f.data)
		}
	}
	// The replay came through the relay: the size the session started at,
	// the output (title sequence and modes along), the size the attach
	// asked for, then its end; the resize after it came live.
	if !strings.Contains(seen.String(), "my title") || !strings.Contains(seen.String(), modes) {
		t.Errorf("no replay: %q", seen.String())
	}
	want := []string{`{"cols":80,"rows":24,"type":"size"}`, `{"cols":100,"rows":30,"type":"size"}`, `{"type":"replayed"}`, `{"cols":90,"rows":20,"type":"size"}`}
	if !slices.Equal(controls, want) {
		t.Errorf("controls %q, want %q", controls, want)
	}

	if c := h.do("DELETE", "/v1/sessions/"+s.ID, nil, nil); c != 204 {
		t.Fatalf("kill: %d", c)
	}
	// The attached socket gets an exit message, then closes.
	gotExit := false
	for {
		var f frame
		if err := frameCodec.Receive(ws, &f); err != nil {
			break
		}
		if f.text && strings.Contains(string(f.data), "exit") {
			gotExit = true
		}
	}
	if !gotExit {
		t.Error("no exit message")
	}
	deadline = time.Now().Add(5 * time.Second)
	for {
		var list struct{ Sessions []Summary }
		h.do("GET", "/v1/sessions", nil, &list)
		if len(list.Sessions) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("session still listed after kill")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestStartRejects(t *testing.T) {
	h := newHarness(t)
	h.pairAndLogin()
	for _, body := range []map[string]any{
		{"dir": "/no/such/folder", "cols": 80, "rows": 24},
		{"dir": "relative", "cols": 80, "rows": 24},
		{"cols": 0, "rows": 24},
		{"cols": 80, "rows": 24, "extra": 1},
	} {
		if c := h.do("POST", "/v1/sessions", body, nil); c != 400 {
			t.Errorf("%v: %d", body, c)
		}
	}
	if c := h.do("DELETE", "/v1/sessions/../../etc", nil, nil); c == 204 {
		t.Error("path traversal accepted")
	}
}

func TestFolders(t *testing.T) {
	h := newHarness(t)
	h.pairAndLogin()
	var out struct {
		Path    string
		Folders []string
	}
	if c := h.do("GET", "/v1/folders", nil, &out); c != 200 {
		t.Fatalf("folders: %d", c)
	}
	if len(out.Folders) == 0 || out.Folders[0] != "s" && out.Folders[0] != "state" {
		t.Errorf("folders %+v", out)
	}
	if c := h.do("GET", "/v1/folders?path=relative", nil, nil); c != 400 {
		t.Errorf("relative: %d", c)
	}
}

func TestPeersAndWake(t *testing.T) {
	h := newHarness(t)
	var woke []string
	p := NewPeers(h.state, h.fp, nil)
	p.Browse = func(context.Context) ([]discover.Host, error) {
		return []discover.Host{
			{Name: "self", Fingerprint: h.fp, Port: 7703, IPs: []netip.Addr{netip.MustParseAddr("10.0.0.1")}},
			{Name: "studio", Fingerprint: "fp-studio", Port: 7703, IPs: []netip.Addr{netip.MustParseAddr("10.0.0.2")}, Seen: time.Now()},
		}, nil
	}
	p.Wake = func(_ context.Context, d discover.Host) bool { woke = append(woke, d.Name); return true }
	p.Verify = func(_ context.Context, h discover.Host) (discover.Host, bool) { return h, true }
	p.Refresh(context.Background())
	h.server.Peers = p
	if c := h.do("GET", "/v1/peers", nil, nil); c != 401 {
		t.Fatalf("unauthenticated peers: %d", c)
	}
	h.pairAndLogin()
	var list struct {
		Peers []struct {
			Name, Fingerprint string
			Wakeable          bool
		}
	}
	if c := h.do("GET", "/v1/peers", nil, &list); c != 200 || len(list.Peers) != 1 || list.Peers[0].Name != "studio" || !list.Peers[0].Wakeable {
		t.Fatalf("peers %d %+v", c, list)
	}
	var res struct{ Awake bool }
	if c := h.do("POST", "/v1/wake", map[string]string{"fingerprint": "fp-studio"}, &res); c != 200 || !res.Awake || len(woke) != 1 {
		t.Fatalf("wake %d %+v %v", c, res, woke)
	}
	if c := h.do("POST", "/v1/wake", map[string]string{"fingerprint": h.fp}, nil); c != 404 {
		t.Fatalf("waking itself: %d", c)
	}
	// What was seen survives a restart.
	if again := NewPeers(h.state, h.fp, nil).List(); len(again) != 1 || again[0].Name != "studio" {
		t.Fatalf("reloaded %+v", again)
	}
}

func TestAwakeThrottles(t *testing.T) {
	var calls [][]string
	a := &Awake{Hold: func(args ...string) { calls = append(calls, args) }}
	now := time.Now()
	a.Touch(now)
	a.Touch(now.Add(time.Minute))
	a.Touch(now.Add(5 * time.Minute))
	if len(calls) != 2 || strings.Join(calls[0], " ") != "-i -s -t 900" {
		t.Fatalf("calls %v", calls)
	}
	var none *Awake
	none.Touch(now)
}

// The hold is kept by the wall clock, which goes on while the Mac sleeps:
// a monotonic reading, which doesn't, kept a woken Mac looking held.
func TestAwakeByTheWallClock(t *testing.T) {
	calls := 0
	a := &Awake{Hold: func(...string) { calls++ }}
	a.Touch(time.Now())
	if strings.Contains(a.until.String(), "m=") {
		t.Fatalf("until has a monotonic reading: %v", a.until)
	}
	// Hours on by the wall clock, though not by the monotonic one.
	a.Touch(time.Now().Round(0).Add(8 * time.Hour))
	if calls != 2 {
		t.Fatalf("%d holds", calls)
	}
}

func TestBacklogKeepsOrderAndEnds(t *testing.T) {
	done := make(chan struct{})
	b := newBacklog(64)
	b.put([]byte("abc"), false)
	b.put([]byte("def"), false)
	b.put([]byte(`{"type":"size"}`), true)
	b.put([]byte("gh"), false)
	got, text, err := b.take(4, done)
	if string(got) != "abcd" || text || err != nil {
		t.Fatalf("take %q %v %v", got, text, err)
	}
	b.end(io.EOF)
	got, _, err = b.take(4, done)
	if string(got) != "ef" || err != nil {
		t.Fatalf("take after end %q %v", got, err)
	}
	// A control message comes whole, between the output either side.
	got, text, _ = b.take(4, done)
	if string(got) != `{"type":"size"}` || !text {
		t.Fatalf("control %q %v", got, text)
	}
	got, text, _ = b.take(4, done)
	if string(got) != "gh" || text {
		t.Fatalf("after control %q %v", got, text)
	}
	if _, _, err := b.take(4, done); !errors.Is(err, io.EOF) {
		t.Fatalf("end: %v", err)
	}
	// A device that falls too far behind is dropped at once, not fed late.
	b = newBacklog(4)
	b.put([]byte("abc"), false)
	if b.put([]byte("de"), false) {
		t.Fatal("a full backlog took more")
	}
	if _, _, err := b.take(4, done); !errors.Is(err, errBehind) {
		t.Fatalf("full: %v", err)
	}
	// A waiting take returns when the connection closes.
	b = newBacklog(4)
	close(done)
	if _, _, err := b.take(4, done); err == nil {
		t.Fatal("take outlived the connection")
	}
}

func TestAliveUntilTheSessionEnds(t *testing.T) {
	h := newHarness(t)
	h.pairAndLogin()
	var s Summary
	if c := h.do("POST", "/v1/sessions", map[string]any{"dir": shortTemp(t), "command": "sleep 30", "cols": 80, "rows": 24}, &s); c != 201 {
		t.Fatalf("start: %d", c)
	}
	if !h.server.alive(s.ID) {
		t.Fatal("a running session isn't alive")
	}
	if c := h.do("DELETE", "/v1/sessions/"+s.ID, nil, nil); c != 204 {
		t.Fatalf("kill: %d", c)
	}
	deadline := time.Now().Add(5 * time.Second)
	for h.server.alive(s.ID) {
		if time.Now().After(deadline) {
			t.Fatal("still alive after it was killed")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A record anyone could send doesn't move a peer or add one: only the
// computer with that certificate answering does. The list stays bounded.
func TestPeersTrustOnlyWhatAnswers(t *testing.T) {
	st := State{Dir: t.TempDir()}
	p := NewPeers(st, "self", nil)
	real := netip.MustParseAddr("10.0.0.2")
	announce := []discover.Host{{Name: "studio", Fingerprint: "fp-studio", Port: 7703, IPs: []netip.Addr{real}, MACs: []string{"aa"}, Seen: time.Now()}}
	p.Browse = func(context.Context) ([]discover.Host, error) { return announce, nil }
	p.Verify = func(_ context.Context, h discover.Host) (discover.Host, bool) {
		if h.IPs[0] == real {
			h.MACs = []string{"aa"}
		}
		return h, h.IPs[0] == real
	}
	p.Refresh(context.Background())
	if l := p.List(); len(l) != 1 {
		t.Fatalf("real peer: %+v", l)
	}
	fake := netip.MustParseAddr("10.0.0.66")
	announce = []discover.Host{
		{Name: "studio", Fingerprint: "fp-studio", Port: 7703, IPs: []netip.Addr{fake}, MACs: []string{"evil"}, Seen: time.Now()},
		{Name: "ghost", Fingerprint: "fp-ghost", Port: 7703, IPs: []netip.Addr{fake}, Seen: time.Now()},
	}
	p.Refresh(context.Background())
	l := p.List()
	if len(l) != 1 || l[0].IPs[0] != real || l[0].MACs[0] != "aa" {
		t.Fatalf("spoofed: %+v", l)
	}
	// At the real computer's address, where it answers, another machine's
	// cards don't take its wake: the cards are the ones it says it has.
	announce = []discover.Host{{Name: "studio", Fingerprint: "fp-studio", Port: 7703, IPs: []netip.Addr{real}, MACs: []string{"evil"}, Seen: time.Now()}}
	p.Refresh(context.Background())
	if l := p.List(); len(l) != 1 || !slices.Equal(l[0].MACs, []string{"aa"}) {
		t.Fatalf("cards taken: %+v", l)
	}
	p.Verify = func(_ context.Context, h discover.Host) (discover.Host, bool) { return h, true }
	announce = nil
	for i := range 100 {
		announce = append(announce, discover.Host{Name: "h", Fingerprint: "fp" + strconv.Itoa(i), Port: 1, IPs: []netip.Addr{fake},
			Seen: time.Now().Add(time.Duration(i) * time.Second)})
	}
	p.Refresh(context.Background())
	if n := len(p.List()); n != maxPeers {
		t.Fatalf("%d peers kept", n)
	}
}

// A computer on two networks, heard with its addresses in another order,
// or announcing more cards than hello keeps, isn't checked again: each
// check is dials that wake it behind a sleep proxy.
func TestPeersSameInAnyOrder(t *testing.T) {
	p := NewPeers(State{Dir: t.TempDir()}, "self", nil)
	a, b := netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("192.168.1.2")
	var macs []string
	for i := range 10 {
		macs = append(macs, fmt.Sprintf("02:00:00:00:00:%02x", i))
	}
	announce := []discover.Host{{Name: "studio", Fingerprint: "fp", Port: 7703, IPs: []netip.Addr{a, b}, MACs: macs, Seen: time.Now()}}
	p.Browse = func(context.Context) ([]discover.Host, error) { return announce, nil }
	checks := 0
	p.Verify = func(_ context.Context, h discover.Host) (discover.Host, bool) {
		checks++
		h.MACs = wakeMACs(h.MACs)
		return h, true
	}
	p.Refresh(context.Background())
	announce[0].IPs = []netip.Addr{b, a}
	p.Refresh(context.Background())
	if checks != 1 {
		t.Fatalf("checked %d times", checks)
	}
}

// A computer says which cards wake it, over its own certificate, and only
// to its network.
func TestHelloSaysTheCards(t *testing.T) {
	h := newHarness(t)
	addr := strings.TrimPrefix(h.srv.URL, "https://")
	macs, ok := hello(context.Background(), h.fp, addr)
	if !ok || macs == nil || !slices.Equal(macs, discover.LocalMACs()) && !(len(macs) == 0 && len(discover.LocalMACs()) == 0) {
		t.Fatalf("hello: %v %v, want %v", macs, ok, discover.LocalMACs())
	}
	if _, ok := hello(context.Background(), "another", addr); ok {
		t.Fatal("answered for another certificate")
	}
	req := httptest.NewRequest("GET", "/v1/hello", nil)
	req.RemoteAddr = "203.0.113.9:4000"
	w := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("from the internet: %d", w.Code)
	}
}

// A body that never comes ends the request instead of holding it.
func TestTrickledBodyTimesOut(t *testing.T) {
	h := newHarness(t)
	defer func(d time.Duration) { bodyTimeout = d }(bodyTimeout)
	bodyTimeout = 200 * time.Millisecond
	r, w := io.Pipe()
	defer w.Close()
	go func() { _, _ = w.Write([]byte(`{"name":`)) }()
	req, _ := http.NewRequest("POST", h.srv.URL+"/v1/pair", r)
	req.ContentLength = 100
	start := time.Now()
	resp, err := h.client.Do(req)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %v (%v)", d, err)
	}
}

// A sleep proxy answering for a computer without its addresses still
// counts as seeing it: it's kept at the addresses it had, not dropped.
func TestPeersSeenThroughASleepProxy(t *testing.T) {
	st := State{Dir: t.TempDir()}
	p := NewPeers(st, "self", nil)
	ip := netip.MustParseAddr("10.0.0.2")
	then := time.Now().Add(-peerKeep + time.Minute)
	announce := []discover.Host{{Name: "studio", Fingerprint: "fp-studio", Port: 7703, IPs: []netip.Addr{ip}, Seen: then}}
	p.Browse = func(context.Context) ([]discover.Host, error) { return announce, nil }
	p.Verify = func(_ context.Context, h discover.Host) (discover.Host, bool) { return h, true }
	p.Refresh(context.Background())
	now := time.Now()
	announce = []discover.Host{{Name: "studio", Fingerprint: "fp-studio", Port: 7703, Seen: now}}
	p.Verify = func(_ context.Context, h discover.Host) (discover.Host, bool) {
		t.Error("verified again")
		return h, false
	}
	p.Refresh(context.Background())
	l := p.List()
	if len(l) != 1 || !l[0].Seen.Equal(now) || len(l[0].IPs) != 1 || l[0].IPs[0] != ip {
		t.Fatalf("after the proxy: %+v", l)
	}
	// A record with no addresses that changes the name can't be checked,
	// so it changes nothing, and doesn't count as seeing it either.
	announce = []discover.Host{{Name: "fake", Fingerprint: "fp-studio", Port: 7703, Seen: now.Add(time.Hour)}}
	p.Refresh(context.Background())
	if l := p.List(); len(l) != 1 || l[0].Name != "studio" || !l[0].Seen.Equal(now) {
		t.Fatalf("after a changed record: %+v", l)
	}
}
