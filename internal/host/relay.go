package host

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/pkar/gtach"
)

// The relay runs in each session's own process, attached to its gtach
// session for as long as it lives. It keeps the recent output along with
// the sizes the terminal had while it was written, and the server's
// attaches go through it.
//
// gtach replays raw output, and a reattach fed all of it to a terminal at
// the phone's size of the moment. Output written for other sizes (the
// keyboard up, then down) doesn't land the same there: a full-screen
// program sets its scroll region to the rows it had, a terminal that's
// resized resets it, and replayed without the resize the region held, so
// the program's next full redraw scrolled inside 25 rows of a 41-row screen,
// leaving its input line in the middle and an older one at the bottom. With
// the sizes in place the phone resizes its terminal where the real one was
// resized.

// relaySocket is where a session's relay listens. The name is outside
// socketName, so the listing never takes it for a session.
func relaySocket(socket string) string { return socket + "@relay" }

// Relay messages, both ways: a kind byte, a 4-byte big-endian length, then
// that many bytes.
const (
	// To the relay.
	relayAttach = 'a' // send the history, then what follows
	relayInput  = 'i' // keys
	relayResize = 'r' // rows and cols, 2 bytes each
	// From the relay.
	relayOutput   = 'o' // output
	relaySize     = 's' // the terminal had these rows and cols from here on
	relayReplayed = 'e' // the history is done, what follows is live

	relayMaxMessage = 1 << 20
	// relayChunk splits the history into messages.
	relayChunk = 64 << 10
	// relayPeerMax is how much a peer may fall behind before it's dropped.
	relayPeerMax = 16 << 20
)

func relayMessage(kind byte, p []byte) []byte {
	m := make([]byte, 5+len(p))
	m[0] = kind
	binary.BigEndian.PutUint32(m[1:5], uint32(len(p)))
	copy(m[5:], p)
	return m
}

func sizeMessage(rows, cols uint16) []byte {
	var b [4]byte
	binary.BigEndian.PutUint16(b[:2], rows)
	binary.BigEndian.PutUint16(b[2:], cols)
	return relayMessage(relaySize, b[:])
}

func readRelay(r io.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > relayMaxMessage {
		return 0, nil, fmt.Errorf("relay: %d-byte message", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, nil, err
	}
	return h[0], b, nil
}

// termSize is a terminal size, and where in the output it took effect.
type termSize struct {
	at         int64
	rows, cols uint16
}

// history is a session's recent output with the sizes along it.
type history struct {
	limit int
	data  []byte
	buf   []byte
	// base is where data starts in all the output written.
	base  int64
	sizes []termSize
	// start is the size, and startModes the modes, in force at base.
	start      termSize
	startModes *Modes
	// cont is how many more of a character's continuation bytes the next
	// write skips: a trim that took all of data stopped inside one.
	cont int
}

func newHistory(limit int, rows, cols uint16) *history {
	return &history{limit: limit, start: termSize{rows: rows, cols: cols}, startModes: NewModes()}
}

func (h *history) end() int64 { return h.base + int64(len(h.data)) }

func (h *history) size() termSize {
	if n := len(h.sizes); n > 0 {
		return h.sizes[n-1]
	}
	return h.start
}

func (h *history) write(p []byte) {
	// The start is inside a string trimmed away (a long image or clipboard
	// write): the rest of it goes the same way, or the replay would start
	// with its tail as text.
	skipped := 0
	for len(h.data) == 0 && skipped < len(p) && (!h.startModes.ground() || (h.cont > 0 && !utf8.RuneStart(p[skipped]))) {
		// A picture is megabytes: its body goes in one step, not by the
		// byte.
		if n := h.startModes.stringRun(p[skipped:]); n > 0 {
			skipped += n
			continue
		}
		if h.startModes.ground() {
			h.cont--
		}
		_, _ = h.startModes.Write(p[skipped : skipped+1])
		skipped++
	}
	if skipped < len(p) {
		h.cont = 0
	}
	if skipped > 0 {
		p = p[skipped:]
		h.base += int64(skipped)
		h.passSizes()
	}
	h.add(p)
	h.trim()
}

// add appends p to data. Past the limit, data lives in buf, twice the
// limit, and moves back to its start when it runs out of room: appending
// and cutting the front off a plain slice reallocated about a megabyte for
// every quarter of one written.
func (h *history) add(p []byte) {
	need := len(h.data) + len(p)
	if need > cap(h.data) {
		if h.buf == nil && need <= h.limit {
			h.data = append(h.data, p...)
			return
		}
		if size := max(2*h.limit, need); len(h.buf) < size {
			h.buf = make([]byte, size)
		}
		h.data = h.buf[:copy(h.buf, h.data)]
	}
	h.data = append(h.data, p...)
}

// resize notes the terminal's new size at the end of the output so far,
// and says whether it's new.
func (h *history) resize(rows, cols uint16) bool {
	if s := h.size(); s.rows == rows && s.cols == cols {
		return false
	}
	s := termSize{at: h.end(), rows: rows, cols: cols}
	switch n := len(h.sizes); {
	case n == 0 && len(h.data) == 0:
		h.start = s
	case n > 0 && h.sizes[n-1].at == s.at:
		h.sizes[n-1] = s
	default:
		h.sizes = append(h.sizes, s)
	}
	return true
}

// trim drops the oldest output past the limit, moving the start size and
// modes on over it. It starts the history on a whole sequence and
// character, as one cut short would show as stray text.
func (h *history) trim() {
	over := len(h.data) - h.limit
	if over <= 0 {
		return
	}
	cut := over
	_, _ = h.startModes.Write(h.data[:cut])
	// A string sequence is skipped whole however long (an image, a
	// clipboard write): capped, a cut inside one replayed its tail as text.
	for cut < len(h.data) && (!h.startModes.ground() || (cut-over < 4 && !utf8.RuneStart(h.data[cut]))) {
		if n := h.startModes.stringRun(h.data[cut:]); n > 0 {
			cut += n
			continue
		}
		_, _ = h.startModes.Write(h.data[cut : cut+1])
		cut++
	}
	if cut == len(h.data) && h.startModes.ground() && cut-over < 4 {
		h.cont = 4 - (cut - over)
	}
	h.data = h.data[cut:]
	h.base += int64(cut)
	h.passSizes()
}

// passSizes makes the last size the start has passed the start's size.
func (h *history) passSizes() {
	i := 0
	for i < len(h.sizes) && h.sizes[i].at <= h.base {
		h.start = h.sizes[i]
		i++
	}
	h.sizes = h.sizes[i:]
}

// restarted is the history for gtach's own replay after a drop: the size
// and modes the old one ended with go ahead of it. Started empty, a
// program's alternate screen, hidden cursor and mouse modes set before
// gtach's replay began were lost, and its frames drew on the main screen.
func (h *history) restarted() *history {
	s := h.size()
	// gtach's replay is much the same output as this history's: its
	// keyboard pushes, unlike modes that are set or not, would count
	// twice from the end of it, and a program that popped its one push
	// on the way out left the shell kitty keys. They're as at the start.
	kitty := [2][]int{slices.Clone(h.startModes.kitty[0]), slices.Clone(h.startModes.kitty[1])}
	_, _ = h.startModes.Write(h.data)
	h.startModes.kitty = kitty
	// gtach's replay starts over, not inside the sequence the old output
	// was cut off in (a drop comes with heavy output, often an image):
	// left there, write skipped the replay up to wherever it seemed to end.
	h.startModes.toGround()
	n := newHistory(h.limit, s.rows, s.cols)
	n.startModes = h.startModes
	return n
}

// replay is what an attach gets first: the size and modes at the start,
// the output with each size where it took effect, and the end of it.
func (h *history) replay() [][]byte {
	var out [][]byte
	if h.start.rows > 0 && h.start.cols > 0 {
		out = append(out, sizeMessage(h.start.rows, h.start.cols))
	}
	if p := h.startModes.Preamble(); len(p) > 0 {
		out = append(out, relayMessage(relayOutput, p))
	}
	from := 0
	output := func(to int) {
		for from < to {
			n := min(to-from, relayChunk)
			out = append(out, relayMessage(relayOutput, h.data[from:from+n]))
			from += n
		}
	}
	for _, s := range h.sizes {
		output(int(s.at - h.base))
		out = append(out, sizeMessage(s.rows, s.cols))
	}
	output(len(h.data))
	return append(out, relayMessage(relayReplayed, nil))
}

// relay serves a session's attaches from its history (see above).
type relay struct {
	socket string
	ln     net.Listener
	limit  int

	mu      sync.Mutex
	hist    *history
	clock   *Scanner
	peers   map[*relayPeer]bool
	src     *gtach.Client
	closed  bool
	resizes sync.Mutex
	done    chan struct{}
}

// startRelay listens next to the session's socket and reads its output
// until ctx ends or the session does.
func startRelay(ctx context.Context, socket string, rows, cols uint16) (*relay, error) {
	if rows == 0 || cols == 0 {
		// gtach's own default.
		rows, cols = 24, 80
	}
	path := relaySocket(socket)
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	r := &relay{socket: socket, ln: ln, limit: gtach.ReplayLimit, hist: newHistory(gtach.ReplayLimit, rows, cols),
		peers: map[*relayPeer]bool{}, done: make(chan struct{})}
	// WaitForClient can hold a fast command's output for us. Make sure
	// it has its first client before reporting a successful start.
	c, err := gtach.Dial(ctx, socket)
	if err == nil {
		err = c.Attach()
		if err != nil {
			c.Close()
		}
	}
	if err != nil {
		ln.Close()
		return nil, err
	}
	go r.accept()
	go r.read(ctx, c)
	return r, nil
}

// wait returns once the relay has stopped.
func (r *relay) wait() { <-r.done }

func (r *relay) read(ctx context.Context, initial *gtach.Client) {
	defer close(r.done)
	defer r.shutdown()
	first := true
	for {
		c := initial
		if !first {
			var err error
			c, err = gtach.Dial(ctx, r.socket)
			if err != nil {
				return
			}
		}
		stop := context.AfterFunc(ctx, func() { c.Close() })
		if first || c.Attach() == nil {
			r.mu.Lock()
			r.src = c
			if !first {
				// Dropped (gtach drops a reader that falls a second
				// behind, as over a sleep): its attach replays gtach's own
				// history, so start over from that, and have every peer
				// attach again for it.
				r.hist = r.hist.restarted()
				if r.clock != nil {
					r.clock.resetParser()
				}
				for p := range r.peers {
					p.close()
					delete(r.peers, p)
				}
			}
			first = false
			r.mu.Unlock()
			buf := make([]byte, 32<<10)
			for {
				n, err := c.Read(buf)
				if n > 0 {
					r.output(buf[:n])
				}
				if err != nil {
					break
				}
			}
			r.mu.Lock()
			r.src = nil
			r.mu.Unlock()
		}
		stop()
		c.Close()
		select {
		case <-ctx.Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (r *relay) output(p []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hist.write(p)
	if r.clock == nil {
		r.clock = NewScanner()
		r.clock.shellOnly = true
	}
	_, _ = r.clock.Write(p)
	// Most sessions sit with nobody attached: no copy for nobody.
	if len(r.peers) > 0 {
		r.broadcast(relayMessage(relayOutput, p))
	}
}

func (r *relay) broadcast(m []byte) {
	for peer := range r.peers {
		peer.send(m)
	}
}

func (r *relay) shutdown() {
	r.mu.Lock()
	r.closed = true
	peers := make([]*relayPeer, 0, len(r.peers))
	for p := range r.peers {
		peers = append(peers, p)
	}
	r.mu.Unlock()
	// What the session said last goes out before the end: closed at once,
	// a peer dropped what it hadn't sent, often a program's last lines.
	// One deadline for all of them: a channel from time.After fires once,
	// so a second stuck peer waited forever and the session never ended.
	deadline, cancel := context.WithTimeout(context.Background(), relayFlush)
	defer cancel()
	for _, p := range peers {
		p.finish()
	}
	for _, p := range peers {
		select {
		case <-p.done:
		case <-deadline.Done():
			p.close()
		}
	}
	r.ln.Close()
	_ = os.Remove(relaySocket(r.socket))
}

func (r *relay) accept() {
	for {
		conn, err := r.ln.Accept()
		if err != nil {
			return
		}
		go r.serve(conn)
	}
}

func (r *relay) serve(conn net.Conn) {
	p := newRelayPeer(conn)
	defer func() {
		r.mu.Lock()
		delete(r.peers, p)
		r.mu.Unlock()
		p.close()
	}()
	for {
		kind, b, err := readRelay(conn)
		if err != nil {
			return
		}
		switch kind {
		case relayAttach:
			r.mu.Lock()
			if r.closed {
				r.mu.Unlock()
				return
			}
			if !r.peers[p] {
				replay := r.hist.replay()
				// The watcher uses the real timestamps, even if the
				// command started before the replay. Older peers ignore
				// the payload on the end marker.
				if r.clock != nil && r.clock.Shell != nil {
					j, _ := json.Marshal(r.clock.Shell)
					replay[len(replay)-1] = relayMessage(relayReplayed, j)
				}
				for _, m := range replay {
					p.send(m)
				}
				r.peers[p] = true
			}
			r.mu.Unlock()
		case relayInput:
			r.session(rest(b, (*gtach.Client).Write))
		case relayResize:
			if len(b) != 4 {
				return
			}
			rows, cols := binary.BigEndian.Uint16(b[:2]), binary.BigEndian.Uint16(b[2:])
			if rows == 0 || cols == 0 {
				return
			}
			// The size goes in ahead of the resize, so whatever the
			// program draws for it comes after; one at a time, so the
			// last size noted is the one the terminal has.
			r.resizes.Lock()
			r.mu.Lock()
			if r.hist.resize(rows, cols) {
				r.broadcast(sizeMessage(rows, cols))
			}
			r.mu.Unlock()
			r.session(func(c *gtach.Client) error { return c.Resize(rows, cols) })
			r.resizes.Unlock()
		default:
			return
		}
	}
}

// session runs fn on the relay's connection to the session, or a new one
// while it's between connections or the one it has just failed (gtach has
// dropped it, and the read loop hasn't noticed yet): keys and resizes went
// to a dead connection.
func (r *relay) session(fn func(*gtach.Client) error) {
	r.mu.Lock()
	c := r.src
	r.mu.Unlock()
	if c != nil && fn(c) == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := gtach.Dial(ctx, r.socket)
	if err != nil {
		return
	}
	defer c.Close()
	_ = fn(c)
}

// rest writes b with write, and on each later call only what the calls
// before didn't: gtach sends input 4 KiB at a time, and a paste whose
// connection failed partway was sent again whole on the next, typed twice.
func rest(b []byte, write func(*gtach.Client, []byte) (int, error)) func(*gtach.Client) error {
	return func(c *gtach.Client) error {
		n, err := write(c, b)
		b = b[n:]
		return err
	}
}

// relayPeer writes to one attach in order, without the relay waiting on it.
type relayPeer struct {
	conn   net.Conn
	mu     sync.Mutex
	queue  [][]byte
	queued int
	// sending is what run took off the queue and is writing: it counts
	// against relayPeerMax too, or a reader that stalled held twice it.
	sending int
	ending  bool
	closed  bool
	wake    chan struct{}
	once    sync.Once
	done    chan struct{}
}

func newRelayPeer(conn net.Conn) *relayPeer {
	p := &relayPeer{conn: conn, wake: make(chan struct{}, 1), done: make(chan struct{})}
	go p.run()
	return p
}

func (p *relayPeer) send(m []byte) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	if p.sending+p.queued+len(m) > relayPeerMax {
		p.mu.Unlock()
		p.close()
		return
	}
	p.queue = append(p.queue, m)
	p.queued += len(m)
	p.mu.Unlock()
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *relayPeer) close() {
	p.once.Do(func() {
		p.mu.Lock()
		p.closed, p.queue, p.queued = true, nil, 0
		p.mu.Unlock()
		close(p.done)
		p.conn.Close()
	})
}

// relayFlush is how long a peer gets to send what it has once the session
// has ended.
const relayFlush = 2 * time.Second

// finish closes the peer once it has sent what's queued.
func (p *relayPeer) finish() {
	p.mu.Lock()
	p.ending = true
	p.mu.Unlock()
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *relayPeer) run() {
	for {
		select {
		case <-p.done:
			return
		case <-p.wake:
		}
		p.mu.Lock()
		q := p.queue
		p.queue, p.queued, p.sending = nil, 0, p.queued
		p.mu.Unlock()
		// One writev for what piled up, not a write per message: a replay
		// is dozens of them.
		bufs := net.Buffers(q)
		if _, err := bufs.WriteTo(p.conn); err != nil {
			p.close()
			return
		}
		p.mu.Lock()
		p.sending = 0
		done := p.ending && len(p.queue) == 0
		p.mu.Unlock()
		if done {
			p.close()
			return
		}
	}
}

// relayClient is the server's end of an attach through a relay.
type relayClient struct {
	conn net.Conn
	mu   sync.Mutex
}

func dialRelay(ctx context.Context, socket string) (*relayClient, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", relaySocket(socket))
	if err != nil {
		return nil, err
	}
	return &relayClient{conn: conn}, nil
}

func (c *relayClient) send(kind byte, p []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.conn.Write(relayMessage(kind, p))
	return err
}

func (c *relayClient) Attach() error { return c.send(relayAttach, nil) }

func (c *relayClient) Write(p []byte) (int, error) {
	total := 0
	for total < len(p) {
		n := min(len(p)-total, relayMaxMessage)
		if err := c.send(relayInput, p[total:total+n]); err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

func (c *relayClient) Resize(rows, cols uint16) error {
	var b [4]byte
	binary.BigEndian.PutUint16(b[:2], rows)
	binary.BigEndian.PutUint16(b[2:], cols)
	return c.send(relayResize, b[:])
}

func (c *relayClient) Close() error { return c.conn.Close() }

// next is the next piece for the phone: output, or a control message.
func (c *relayClient) next([]byte) ([]byte, bool, error) {
	for {
		kind, b, err := readRelay(c.conn)
		if err != nil {
			return nil, false, err
		}
		switch kind {
		case relayOutput:
			return b, false, nil
		case relaySize:
			if len(b) != 4 {
				return nil, false, errors.New("relay: bad size")
			}
			j, _ := json.Marshal(map[string]any{"type": "size",
				"rows": binary.BigEndian.Uint16(b[:2]), "cols": binary.BigEndian.Uint16(b[2:])})
			return j, true, nil
		case relayReplayed:
			return []byte(`{"type":"replayed"}`), true, nil
		}
	}
}

// gtachSource is an attach straight to a gtach session: a gtach session at
// the computer, or one of ours started before the relay.
type gtachSource struct{ *gtach.Client }

func (g gtachSource) next(buf []byte) ([]byte, bool, error) {
	n, err := g.Read(buf)
	return buf[:n], false, err
}

// attachSource is what the server's attach reads and writes.
type attachSource interface {
	Attach() error
	Write([]byte) (int, error)
	Resize(rows, cols uint16) error
	Close() error
	next(buf []byte) (data []byte, text bool, err error)
}
