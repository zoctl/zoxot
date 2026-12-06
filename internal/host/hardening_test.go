package host

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkar/gtach"
	"zoxobit.com/zoxot/internal/discover"
)

// Two peers that never read past the end don't keep the session's
// process alive: one deadline covers both.
func TestRelayShutdownWithTwoStuckPeers(t *testing.T) {
	dir := shortTemp(t)
	ln, err := net.Listen("unix", filepath.Join(dir, "s@relay"))
	if err != nil {
		t.Fatal(err)
	}
	r := &relay{socket: filepath.Join(dir, "s"), ln: ln, hist: newHistory(1<<10, 24, 80), peers: map[*relayPeer]bool{}}
	for range 2 {
		a, b := net.Pipe()
		t.Cleanup(func() { b.Close() })
		p := newRelayPeer(a)
		p.send(relayMessage(relayOutput, []byte("nobody reads this")))
		r.peers[p] = true
	}
	done := make(chan struct{})
	go func() { r.shutdown(); close(done) }()
	select {
	case <-done:
	case <-time.After(relayFlush + 3*time.Second):
		t.Fatal("the second stuck peer held the shutdown")
	}
}

// A closed peer queues nothing more.
func TestClosedPeerQueuesNothing(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	p := newRelayPeer(a)
	p.close()
	p.send(relayMessage(relayOutput, []byte("late")))
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.queue) != 0 || p.queued != 0 {
		t.Fatalf("queued %d messages, %d bytes", len(p.queue), p.queued)
	}
}

// What piles up goes out in one write, in order.
func TestPeerWritesItsQueueInOrder(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	p := newRelayPeer(a)
	defer p.close()
	for i := range 50 {
		p.send(relayMessage(relayOutput, fmt.Appendf(nil, "m%d", i)))
	}
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	for i := range 50 {
		kind, got, err := readRelay(b)
		if err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
		if want := fmt.Sprintf("m%d", i); kind != relayOutput || string(got) != want {
			t.Fatalf("message %d: %q, want %q", i, got, want)
		}
	}
}

// With nobody attached, output goes into the history and nowhere else, and
// a history at its limit takes it without allocating.
func TestOutputForNobodyDoesntAllocate(t *testing.T) {
	r := &relay{hist: newHistory(64<<10, 24, 80), peers: map[*relayPeer]bool{}}
	p := bytes.Repeat([]byte("output line\r\n"), 300)
	for range 100 {
		r.output(p)
	}
	if n := testing.AllocsPerRun(200, func() { r.output(p) }); n > 0 {
		t.Fatalf("%v allocations an output", n)
	}
	if got := len(r.hist.data); got > r.hist.limit+len(p) {
		t.Fatalf("history holds %d bytes past a %d limit", got, r.hist.limit)
	}
}

// Keys typed after gtach dropped the relay's connection, before its read
// loop noticed, go through a fresh one instead of the dead one.
func TestRelayKeysFallBackToAFreshConnection(t *testing.T) {
	dir := shortTemp(t)
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conns := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns <- c
		}
	}()
	dead, err := gtach.Dial(context.Background(), sock)
	if err != nil {
		t.Fatal(err)
	}
	first := <-conns
	defer first.Close()
	dead.Close()
	r := &relay{socket: sock, src: dead}
	go r.session(func(c *gtach.Client) error { _, err := c.Write([]byte("typed")); return err })
	select {
	case c := <-conns:
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		var got []byte
		buf := make([]byte, 256)
		for !bytes.Contains(got, []byte("typed")) {
			n, err := c.Read(buf)
			got = append(got, buf[:n]...)
			if err != nil {
				t.Fatalf("read %q: %v", got, err)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the keys went to the dead connection")
	}
}

// While one request asks the release site, the others answer from what's
// known instead of each waiting on it.
func TestUpdateChecksOneAtATime(t *testing.T) {
	entered := make(chan struct{}, 8)
	release := make(chan struct{})
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		entered <- struct{}{}
		<-release
		_, _ = w.Write([]byte("1.0.30 abc1234\n"))
	}))
	defer srv.Close()
	defer close(release)
	u := &Updater{Releases: srv.URL, Current: "1.0.20"}
	first := make(chan string)
	go func() { first <- u.Available(context.Background(), false) }()
	<-entered
	start := time.Now()
	if got := u.Available(context.Background(), true); got != "" {
		t.Fatalf("offered %q before the check ended", got)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("the second caller waited %v", d)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("%d checks at once", n)
	}
	release <- struct{}{}
	if got := <-first; got != "1.0.30" {
		t.Fatalf("first caller got %q", got)
	}
	if got := u.Available(context.Background(), false); got != "1.0.30" || hits.Load() != 1 {
		t.Fatalf("after: %q, %d checks", got, hits.Load())
	}
}

// An expired code is removed rather than left to fail every pair.
func TestExpiredCodeIsRemoved(t *testing.T) {
	st := State{Dir: t.TempDir()}
	a := NewAuth(st, "fp")
	_, pub := newKey(t)
	if _, err := a.Pair("Phone", pub, nil, true); err != nil {
		t.Fatal(err)
	}
	code, err := st.NewPairCode(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	a.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	_, other := newKey(t)
	if _, err := a.Pair("Tablet", other, PairProof(code.Code, "fp", other, "Tablet"), true); !errors.Is(err, errNoCode) {
		t.Fatalf("expired code: %v", err)
	}
	if _, err := st.PairCode(); !os.IsNotExist(err) {
		t.Fatalf("expired code kept: %v", err)
	}
}

// Wrong guesses at a code that's since been replaced are forgotten.
func TestFailuresForOldCodesGo(t *testing.T) {
	st := State{Dir: t.TempDir()}
	a := NewAuth(st, "fp")
	_, pub := newKey(t)
	if _, err := a.Pair("Phone", pub, nil, true); err != nil {
		t.Fatal(err)
	}
	_, other := newKey(t)
	first, _ := st.NewPairCode(time.Minute)
	_, _ = a.Pair("Tablet", other, PairProof("AAAAAAAAAAAA", "fp", other, "Tablet"), true)
	second, _ := st.NewPairCode(time.Minute)
	_, _ = a.Pair("Tablet", other, PairProof("AAAAAAAAAAAA", "fp", other, "Tablet"), true)
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.failures[first.Code]; ok || a.failures[second.Code] != 1 || len(a.failures) != 1 {
		t.Fatalf("failures %v", a.failures)
	}
}

// Once the new key logs in, the retired key's tokens stop working.
func TestRetiredKeysTokensGo(t *testing.T) {
	h := newHarness(t)
	old, pub := newKey(t)
	var paired struct{ Device string }
	h.do("POST", "/v1/pair", map[string]string{"name": "Phone", "key": pub, "proof": ""}, &paired)
	h.login(old, paired.Device)
	oldToken := h.token
	shared, sharedPub := newKey(t)
	if c := h.do("POST", "/v1/rekey", map[string]string{"key": sharedPub}, nil); c != 204 {
		t.Fatalf("rekey: %d", c)
	}
	if c := h.do("GET", "/v1/sessions", nil, nil); c != 200 {
		t.Fatalf("old token before the new key logged in: %d", c)
	}
	h.token = ""
	if c := h.login(shared, paired.Device); c != 200 {
		t.Fatalf("new key: %d", c)
	}
	newToken := h.token
	h.token = oldToken
	if c := h.do("GET", "/v1/sessions", nil, nil); c != 401 {
		t.Fatalf("old token after the new key logged in: %d", c)
	}
	h.token = newToken
	if c := h.do("GET", "/v1/sessions", nil, nil); c != 200 {
		t.Fatalf("new token: %d", c)
	}
}

// Logins run side by side, and a nonce still logs in only once.
func TestLoginsSideBySide(t *testing.T) {
	a := NewAuth(State{Dir: t.TempDir()}, "fp")
	key, pub := newKey(t)
	d, err := a.Pair("Phone", pub, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(nonce string) []byte {
		sum := sha256.Sum256(LoginMessage("fp", nonce, d.ID))
		sig, _ := ecdsa.SignASN1(rand.Reader, key, sum[:])
		return sig
	}
	var wg sync.WaitGroup
	var failed atomic.Int32
	tokens := sync.Map{}
	for range 32 {
		wg.Go(func() {
			n, err := a.Challenge()
			if err != nil {
				failed.Add(1)
				return
			}
			tok, _, err := a.Login(d.ID, n, sign(n))
			if err != nil {
				failed.Add(1)
				return
			}
			if _, dup := tokens.LoadOrStore(tok, true); dup {
				failed.Add(1)
			}
		})
	}
	wg.Wait()
	if n := failed.Load(); n != 0 {
		t.Fatalf("%d of 32 logins failed", n)
	}
	n, _ := a.Challenge()
	sig := sign(n)
	var ok atomic.Int32
	for range 16 {
		wg.Go(func() {
			if _, _, err := a.Login(d.ID, n, sig); err == nil {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("one nonce logged in %d times", ok.Load())
	}
}

func openFiles(t *testing.T) int {
	t.Helper()
	for _, d := range []string{"/dev/fd", "/proc/self/fd"} {
		if e, err := os.ReadDir(d); err == nil {
			return len(e)
		}
	}
	t.Skip("can't count open files here")
	return 0
}

// An attach whose WebSocket handshake fails leaves no connection open on
// the session.
func TestFailedHandshakeLeavesNothingOpen(t *testing.T) {
	h := newHarness(t)
	h.pairAndLogin()
	var s Summary
	if c := h.do("POST", "/v1/sessions", map[string]any{"dir": shortTemp(t), "command": "sleep 30", "cols": 80, "rows": 24}, &s); c != 201 {
		t.Fatalf("start: %d", c)
	}
	// One first, for the connections a request opens anyway.
	if c := h.do("GET", "/v1/sessions/"+s.ID+"/attach", nil, nil); c == 101 || c == 200 {
		t.Fatalf("a plain GET attached: %d", c)
	}
	before := openFiles(t)
	for range 20 {
		h.do("GET", "/v1/sessions/"+s.ID+"/attach", nil, nil)
	}
	time.Sleep(100 * time.Millisecond)
	if grew := openFiles(t) - before; grew >= 10 {
		t.Fatalf("20 failed handshakes left %d more files open", grew)
	}
}

// A folder that can't be read for a moment doesn't drop its sessions'
// watchers; once it reads without them, they go.
func TestUnreadableFolderKeepsWatchers(t *testing.T) {
	base := shortTemp(t)
	dir := filepath.Join(base, "s")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "w1"))
	if err != nil {
		t.Fatal(err)
	}
	m := &Sessions{Dir: dir, watchers: map[string]*watcher{}}
	defer m.Close()
	if l := m.List(); len(l) != 1 || len(m.watchers) != 1 {
		t.Fatalf("listed %d, %d watchers", len(l), len(m.watchers))
	}
	if err := os.Rename(dir, dir+"x"); err != nil {
		t.Fatal(err)
	}
	m.List()
	if len(m.watchers) != 1 {
		t.Fatal("an unreadable folder dropped its watcher")
	}
	ln.Close()
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	m.List()
	if len(m.watchers) != 0 {
		t.Fatal("a session that's gone kept its watcher")
	}
}

// New records are checked a few at a time.
func TestPeersVerifyAFewAtATime(t *testing.T) {
	p := NewPeers(State{Dir: t.TempDir()}, "self", nil)
	var hosts []discover.Host
	for i := range 30 {
		hosts = append(hosts, discover.Host{Name: "h", Fingerprint: fmt.Sprintf("fp%d", i), Port: 1,
			IPs: []netip.Addr{netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)})}, Seen: time.Now()})
	}
	p.Browse = func(context.Context) ([]discover.Host, error) { return hosts, nil }
	var now, most atomic.Int32
	p.Verify = func(_ context.Context, h discover.Host) (discover.Host, bool) {
		n := now.Add(1)
		for {
			m := most.Load()
			if n <= m || most.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		now.Add(-1)
		return h, true
	}
	p.Refresh(context.Background())
	if m := most.Load(); m > 8 || m < 2 {
		t.Fatalf("%d checks at once", m)
	}
	if n := len(p.List()); n != 30 {
		t.Fatalf("%d peers", n)
	}
}

// A pairing clears the code it used, not a newer one another zoxot pair
// made meanwhile.
func TestPairKeepsANewerCode(t *testing.T) {
	a := NewAuth(State{Dir: t.TempDir()}, "fp")
	_, pub := newKey(t)
	if _, err := a.Pair("First", pub, nil, true); err != nil {
		t.Fatal(err)
	}
	used, err := a.state.NewPairCode(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var newer PairCode
	now := time.Now
	a.now = func() time.Time {
		if newer.Code == "" {
			newer, _ = a.state.NewPairCode(time.Minute)
		}
		return now()
	}
	_, other := newKey(t)
	if _, err := a.Pair("Second", other, PairProof(used.Code, "fp", other, "Second"), false); err != nil {
		t.Fatal(err)
	}
	if p, err := a.state.PairCode(); err != nil || p.Code != newer.Code {
		t.Fatalf("the newer code went: %+v %v", p, err)
	}
}

// zoxot pair clears its own code when it ends, not a newer one.
func TestClearPairCodeIf(t *testing.T) {
	st := State{Dir: t.TempDir()}
	old, _ := st.NewPairCode(time.Minute)
	newer, _ := st.NewPairCode(time.Minute)
	if err := st.ClearPairCodeIf(old.Code); err != nil {
		t.Fatal(err)
	}
	if p, err := st.PairCode(); err != nil || p.Code != newer.Code {
		t.Fatalf("the newer code went: %+v %v", p, err)
	}
	if err := st.ClearPairCodeIf(newer.Code); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PairCode(); !os.IsNotExist(err) {
		t.Fatalf("own code kept: %v", err)
	}
	if err := st.ClearPairCodeIf(newer.Code); err != nil {
		t.Fatalf("no code at all: %v", err)
	}
}
