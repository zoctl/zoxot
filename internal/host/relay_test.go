package host

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pkar/gtach"
)

// replayText spells out a replay: output as is, sizes as <rowsxcols>,
// the end as <end>.
func replayText(t *testing.T, msgs [][]byte) string {
	t.Helper()
	var b bytes.Buffer
	for _, m := range msgs {
		kind, p, err := readRelay(bytes.NewReader(m))
		if err != nil {
			t.Fatal(err)
		}
		switch kind {
		case relayOutput:
			b.Write(p)
		case relaySize:
			fmt.Fprintf(&b, "<%dx%d>", binary.BigEndian.Uint16(p[:2]), binary.BigEndian.Uint16(p[2:]))
		case relayReplayed:
			b.WriteString("<end>")
		}
	}
	return b.String()
}

func TestHistoryKeepsSizesWhereTheyWere(t *testing.T) {
	h := newHistory(1000, 24, 80)
	// A resize before any output is the size it starts at.
	h.resize(41, 49)
	h.write([]byte("one"))
	h.resize(25, 49)
	// The same size again isn't news; two at one spot keep the last.
	if h.resize(25, 49) {
		t.Fatal("an unchanged size counted")
	}
	h.write([]byte("\x1b[1;25rtwo"))
	h.resize(30, 49)
	h.resize(41, 49)
	h.write([]byte("three"))
	if got, want := replayText(t, h.replay()), "<41x49>one<25x49>\x1b[1;25rtwo<41x49>three<end>"; got != want {
		t.Fatalf("replay %q, want %q", got, want)
	}
}

func TestHistoryTrimsPastALongString(t *testing.T) {
	// An image longer than the old 4 KiB give-up, cut in the middle.
	image := "\x1bPq" + strings.Repeat("#0;2;0;0;0~", 1000) + "\x1b\\"
	h := newHistory(len(image)/2, 24, 80)
	h.write([]byte(image + "after"))
	if got := replayText(t, h.replay()); got != "<24x80>after<end>" {
		t.Fatalf("replay %q", got)
	}
	// Cut with the string still going: the rest of it is dropped as it comes.
	h = newHistory(8, 24, 80)
	h.write([]byte("\x1b]52;c;" + strings.Repeat("QUJD", 10)))
	h.write([]byte("QUJD\x07ok"))
	if got := replayText(t, h.replay()); got != "<24x80>ok<end>" {
		t.Fatalf("replay %q", got)
	}
	// A size noted while it was dropped still starts the replay.
	h = newHistory(8, 24, 80)
	h.write([]byte("\x1b]52;c;" + strings.Repeat("QUJD", 10)))
	h.resize(30, 50)
	h.write([]byte("QUJD\x07ok"))
	if got := replayText(t, h.replay()); got != "<30x50>ok<end>" {
		t.Fatalf("replay %q", got)
	}
}

// A picture megabytes past the limit goes by in runs to its end, not a
// byte at a time under the relay's lock, and the text after it replays.
func TestHistoryDropsAHugeString(t *testing.T) {
	h := newHistory(1<<16, 24, 80)
	h.write([]byte("\x1b_Gf=100;"))
	chunk := []byte(strings.Repeat("QUJD", 8<<10))
	for range 256 { // 8 MiB
		h.write(chunk)
	}
	if len(h.data) != 0 || h.startModes.ground() {
		t.Fatalf("%d bytes kept, ground %v", len(h.data), h.startModes.ground())
	}
	h.write([]byte("\x1b\\after"))
	if got := replayText(t, h.replay()); got != "<24x80>after<end>" {
		t.Fatalf("replay %q", got)
	}
}

// A program may report idle once, at the start: a reattach after more than the
// replay's worth of output still starts with it.
func TestHistoryKeepsTheLastStatus(t *testing.T) {
	h := newHistory(64, 24, 80)
	h.write([]byte("\x1b]7501;state=idle:app=agent\x1b\\"))
	for range 20 {
		h.write([]byte("a frame of output\r\n"))
	}
	got := replayText(t, h.replay())
	if !strings.HasPrefix(got, "<24x80>\x1b]7501;state=idle:app=agent\x1b\\") || !strings.HasSuffix(got, "output\r\n<end>") {
		t.Fatalf("replay %q", got)
	}
}

func TestHistoryRestartedKeepsModesAndSize(t *testing.T) {
	h := newHistory(1<<10, 24, 80)
	h.write([]byte("\x1b[?1049h\x1b[?25lagent"))
	h.resize(41, 49)
	h.write([]byte("frame"))
	n := h.restarted()
	n.write([]byte("gtach replay"))
	got := replayText(t, n.replay())
	if !strings.HasPrefix(got, "<41x49>") || !strings.Contains(got, "?1049h") || !strings.Contains(got, "?25l") || !strings.HasSuffix(got, "gtach replay<end>") {
		t.Fatalf("replay %q", got)
	}
}

// gtach's replay after a drop repeats the output the history had: a
// keyboard push in it counts once, or the program's one pop on the way out
// left the shell kitty keys.
func TestHistoryRestartedCountsPushesOnce(t *testing.T) {
	h := newHistory(1<<10, 24, 80)
	h.write([]byte("\x1b[>1uediting"))
	n := h.restarted()
	n.write([]byte("\x1b[>1uediting"))
	n.write([]byte("\x1b[<u$ "))
	// What the phone's terminal is left with: the preamble, then the rest.
	m := NewModes()
	_, _ = m.Write(n.startModes.Preamble())
	_, _ = m.Write(n.data)
	if got := string(m.Preamble()); got != "" {
		t.Fatalf("after the pop: %q", got)
	}
}

func TestHistoryRestartedInsideASequence(t *testing.T) {
	h := newHistory(1<<10, 24, 80)
	h.write([]byte("\x1b[?25l\x1b_Gf=100;iVBORw0KGgo"))
	n := h.restarted()
	n.write([]byte("gtach replay"))
	got := replayText(t, n.replay())
	if !strings.Contains(got, "?25l") || !strings.HasSuffix(got, "gtach replay<end>") {
		t.Fatalf("replay %q", got)
	}
}

func TestRelayPeerSendsWhatsQueuedBeforeClosing(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	p := newRelayPeer(a)
	for i := range 50 {
		p.send(relayMessage(relayOutput, []byte(fmt.Sprintf("line %d\n", i))))
	}
	p.send(relayMessage(relayOutput, []byte("bye")))
	p.finish()
	var got bytes.Buffer
	for {
		kind, m, err := readRelay(b)
		if err != nil {
			if err != io.EOF {
				t.Fatal(err)
			}
			break
		}
		if kind == relayOutput {
			got.Write(m)
		}
	}
	if !strings.HasPrefix(got.String(), "line 0\n") || !strings.HasSuffix(got.String(), "line 49\nbye") {
		t.Fatalf("got %q", got.String())
	}
	select {
	case <-p.done:
	case <-time.After(time.Second):
		t.Fatal("not closed")
	}
}

func TestHistoryTrimsOnAWholeSequence(t *testing.T) {
	h := newHistory(10, 24, 80)
	// Past the limit by a byte: the cut lands inside the alternate screen's
	// sequence and moves on to its end, which goes into the start's modes.
	h.write([]byte("\x1b[?1049habc"))
	if got, want := replayText(t, h.replay()), "<24x80>\x1b[?1049habc<end>"; got != want {
		t.Fatalf("replay %q, want %q", got, want)
	}
	// A size the cut passes becomes the start.
	h.resize(25, 49)
	h.write([]byte("0123456789"))
	if got, want := replayText(t, h.replay()), "<25x49>\x1b[?1049h0123456789<end>"; got != want {
		t.Fatalf("replay %q, want %q", got, want)
	}
	// A cut inside a character moves on to the next.
	h = newHistory(4, 24, 80)
	h.write([]byte("a→bc"))
	if got := replayText(t, h.replay()); got != "<24x80>bc<end>" {
		t.Fatalf("replay %q", got)
	}
}

// A trim that took the whole history stopped inside a character: the rest
// of it, in the next write, goes too.
func TestHistoryTrimsARuneAcrossWrites(t *testing.T) {
	h := newHistory(2, 24, 80)
	h.write([]byte("\xf0\x9f\x98"))
	h.write([]byte("\x80b"))
	if got := replayText(t, h.replay()); got != "<24x80>b<end>" {
		t.Fatalf("replay %q", got)
	}
	// Whole, the next character stays.
	h = newHistory(2, 24, 80)
	h.write([]byte("a\xf0\x9f\x98\x80"))
	h.write([]byte("\xc3\xa9"))
	if got := replayText(t, h.replay()); got != "<24x80>\u00e9<end>" {
		t.Fatalf("replay %q", got)
	}
}

// What a peer is writing counts against its limit with what's queued: a
// reader that stalled held twice it.
func TestRelayPeerCountsWhatItsWriting(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	p := newRelayPeer(a)
	p.send(make([]byte, relayPeerMax/2+1))
	deadline := time.Now().Add(5 * time.Second)
	for {
		p.mu.Lock()
		taken := p.queued == 0
		p.mu.Unlock()
		if taken {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("never taken")
		}
		time.Sleep(time.Millisecond)
	}
	p.send(make([]byte, relayPeerMax/2+1))
	select {
	case <-p.done:
	case <-time.After(time.Second):
		t.Fatal("kept past its limit")
	}
}

func TestHistoryKeepsTheLastLimitThroughItsBuffer(t *testing.T) {
	h := newHistory(100, 24, 80)
	var all []byte
	for i := range 500 {
		p := []byte(fmt.Sprintf("%d,", i))
		all = append(all, p...)
		h.write(p)
		if len(h.data) > 100 {
			t.Fatalf("kept %d bytes", len(h.data))
		}
		if !bytes.HasSuffix(all, h.data) || h.end() != int64(len(all)) {
			t.Fatalf("history %q isn't the end of the output", h.data)
		}
	}
	if len(h.buf) != 200 {
		t.Errorf("buffer %d bytes", len(h.buf))
	}
}

// A retry after a connection took part of the input sends only the rest.
func TestRelayInputRetrySendsTheRest(t *testing.T) {
	var got []string
	calls := 0
	fn := rest([]byte("abcdefgh"), func(_ *gtach.Client, b []byte) (int, error) {
		calls++
		got = append(got, string(b))
		if calls == 1 {
			return 3, io.ErrClosedPipe
		}
		return len(b), nil
	})
	if err := fn(nil); err == nil {
		t.Fatal("the first write should fail")
	}
	if err := fn(nil); err != nil {
		t.Fatal(err)
	}
	if want := []string{"abcdefgh", "defgh"}; !slices.Equal(got, want) {
		t.Fatalf("writes %q, want %q", got, want)
	}
}
