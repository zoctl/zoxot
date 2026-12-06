package host

import (
	"bytes"
	"os"
	"slices"
	"strconv"
	"strings"
)

// Modes follows the terminal modes a program sets once and then relies on:
// the alternate screen, a hidden cursor, mouse reporting, bracketed paste,
// keypad and cursor-key modes, the kitty keyboard flags, xterm's
// modifyOtherKeys and the cursor shape, and the last program status (OSC 7501). A reattach replays only
// the last ReplayLimit bytes of output, and a program that has run for a
// while set them long before that: a full-screen program's frames went to
// the phone's main screen, under a cursor it had hidden, and the text left
// behind (a stale input line, two cursors) stayed after it quit; and an
// idle program, which says so once, lost the idle report that tells the
// app a notch is a row.
// Preamble puts them back ahead of the replay: the relay's (relay.go), and
// the .modes file sessions started by 1.0.31 keep.
type Modes struct {
	state int
	buf   []byte
	// cut says the CSI in buf outgrew it: one read cut short set some
	// other mode (1006 cut to 100, 1049 to 1).
	cut bool
	dec map[int]bool
	// saved is what CSI ? Pm s saved of the followed modes, for CSI ? Pm r.
	saved  map[int]bool
	keypad bool
	shape  int
	// kitty is the kitty keyboard stack of the main screen and of the
	// alternate one: each screen has its own.
	kitty [2][]int
	// modify is xterm's modifyOtherKeys (CSI > 4 ; n m), 0 when off.
	modify int
	// osc is set inside an OSC, whose text so far is in str (over when
	// it outgrew maxStatus); status is the last OSC 7501 that wasn't a clear.
	osc    bool
	str    []byte
	over   bool
	status []byte
}

// maxStatus bounds an OSC 7501 kept: room for a 2048-byte message in
// base64.
const maxStatus = 4096

// decDefaults are the DEC private modes Modes follows, as a terminal starts.
// 47 and 1047 are folded into 1049.
var decDefaults = map[int]bool{
	1: false, 7: true, 25: true, 1049: false,
	1000: false, 1002: false, 1003: false, 1004: false,
	1005: false, 1006: false, 1015: false, 1016: false,
	2004: false, 2027: false,
}

// decOrder is the order Preamble sets them in: the alternate screen first,
// since entering it clears it.
var decOrder = []int{1049, 1, 7, 25, 1000, 1002, 1003, 1004, 1005, 1006, 1015, 1016, 2004, 2027}

// A terminal has one mouse reporting mode and one format for its reports:
// setting one of a group replaces the others, and resetting any turns the
// group off. Followed one by one, 1000 then 1002, and 1002 reset on the
// way out, left 1000 on in the replay, and taps in the shell typed mouse
// reports.
var mouseGroups = [][]int{{1000, 1002, 1003}, {1005, 1006, 1015, 1016}}

const (
	mGround = iota
	mEsc
	mCSI
	mString
	mStringEsc
	mSkip
)

// maxKitty bounds the kitty keyboard stack, as terminals do.
const maxKitty = 16

func NewModes() *Modes { return &Modes{dec: map[int]bool{}} }

// ground says the output so far doesn't end inside a sequence.
func (m *Modes) ground() bool { return m.state == mGround }

// toGround drops a sequence the output so far ended inside, for output that
// starts over rather than going on from it.
func (m *Modes) toGround() {
	m.state, m.buf, m.cut = mGround, m.buf[:0], false
	m.osc, m.str, m.over = false, m.str[:0], false
}

// stringEnd finds the first byte in p that can end the string Write is in:
// ESC, CAN or SUB, and BEL for an OSC only. A DCS or APC (a picture)
// carries BEL as data, and ended there, the rest of it was read as output.
func (m *Modes) stringEnd(p []byte) int {
	if m.osc {
		return bytes.IndexAny(p, "\x1b\x18\x1a\x07")
	}
	return bytes.IndexAny(p, "\x1b\x18\x1a")
}

// stringRun says how much of the start of p is inside a string Modes keeps
// nothing of and can't end it: bytes Write would pass over. 0 outside one.
func (m *Modes) stringRun(p []byte) int {
	if m.state != mString || (m.osc && !m.over) {
		return 0
	}
	if i := m.stringEnd(p); i >= 0 {
		return i
	}
	return len(p)
}

// Write follows p. Nearly all of a session's output is text, or a string
// it keeps nothing of (an image), and every byte of it passes through here
// in the session's process: those runs are skipped to the next byte that
// ends them, not stepped through one at a time.
func (m *Modes) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		switch {
		case m.state == mGround:
			i := bytes.IndexByte(p, 0x1b)
			if i < 0 {
				return n, nil
			}
			p = p[i:]
		case m.state == mString && (!m.osc || m.over):
			i := m.stringEnd(p)
			if i < 0 {
				return n, nil
			}
			p = p[i:]
		}
		m.step(p[0])
		p = p[1:]
	}
	return n, nil
}

func (m *Modes) step(c byte) {
	switch m.state {
	case mGround:
		if c == 0x1b {
			m.state = mEsc
		}
	case mEsc:
		m.state = mGround
		switch c {
		case '[':
			m.state, m.buf, m.cut = mCSI, m.buf[:0], false
		case ']', 'P', 'X', '^', '_':
			m.state = mString
			m.osc, m.str, m.over = c == ']', m.str[:0], false
		case '(', ')', '*', '+', '-', '.', '/', '#', '%', ' ':
			m.state = mSkip
		case '=':
			m.keypad = true
		case '>':
			m.keypad = false
		case 'c':
			*m = Modes{dec: map[int]bool{}, buf: m.buf[:0]}
		case 0x1b:
			m.state = mEsc
		}
	case mSkip:
		// ESC ( cut short by another sequence: that one still counts.
		m.state = mGround
		if c == 0x1b {
			m.state = mEsc
		}
	case mCSI:
		switch {
		case c >= 0x40 && c <= 0x7e:
			if !m.cut {
				m.csi(c)
			}
			m.state = mGround
		case c == 0x1b:
			m.state = mEsc
		case c == 0x18 || c == 0x1a:
			// CAN and SUB cancel it.
			m.state = mGround
		case c < 0x20 || c == 0x7f:
			// A control inside one is carried out, not part of it.
		case len(m.buf) < 64:
			m.buf = append(m.buf, c)
		default:
			m.cut = true
		}
	case mString:
		switch {
		case c == 0x07 && m.osc:
			m.state = mGround
			m.oscEnd()
		case c == 0x18 || c == 0x1a:
			m.state, m.osc = mGround, false
		case c == 0x1b:
			m.state = mStringEsc
		case !m.osc || m.over:
		case len(m.str) < maxStatus:
			m.str = append(m.str, c)
		default:
			m.over = true
		}
	case mStringEsc:
		// ST ends it; anything else is a new sequence cutting it short.
		m.state = mGround
		if c != '\\' {
			m.state = mEsc
			m.step(c)
			return
		}
		m.oscEnd()
	}
}

// oscEnd takes an OSC that ended: a program status report is kept, or
// dropped when it's a clear.
func (m *Modes) oscEnd() {
	if !m.osc || m.over {
		return
	}
	m.osc = false
	fields, ok := bytes.CutPrefix(m.str, []byte("7501;"))
	if !ok || string(fields) == "?" {
		// A query asks the terminal; replayed, it would ask the phone's
		// on every attach, in place of the report.
		return
	}
	clear := false
	for f := range bytes.SplitSeq(fields, []byte(":")) {
		k, v, _ := bytes.Cut(f, []byte("="))
		switch k := string(bytes.TrimSpace(k)); {
		case k == "id" && len(bytes.TrimSpace(v)) > 0:
			// A child record (Scanner.programStatus): the root report
			// it sits under is the one to keep.
			return
		case k == "state" && string(bytes.TrimSpace(v)) == "clear":
			clear = true
		}
	}
	m.status = nil
	if !clear {
		m.status = append([]byte(nil), m.str...)
	}
}

func (m *Modes) csi(final byte) {
	// Colors and cursor moves, most of what a program sends, set nothing
	// kept here: no string made for each.
	switch final {
	case 'h', 'l', 'q', 'u':
	case 'm':
		if len(m.buf) == 0 || m.buf[0] != '>' {
			return
		}
	case 's', 'r':
		// Without ? these are the cursor save and the scroll margins.
		if len(m.buf) == 0 || m.buf[0] != '?' {
			return
		}
	case 'p':
		// DECSTR, the soft reset: the cursor shows, and cursor keys and
		// the keypad go back to normal.
		if string(m.buf) == "!" {
			m.dec[25], m.dec[1], m.keypad = true, false, false
		}
		return
	default:
		return
	}
	b := string(m.buf)
	switch {
	case final == 'm':
		// Resource 4 is modifyOtherKeys; with no value it goes back to off.
		p := strings.Split(b[1:], ";")
		if p[0] != "4" || len(p) > 2 {
			return
		}
		n := 0
		if len(p) == 2 {
			v, err := strconv.Atoi(p[1])
			if err != nil || v < 0 || v > 2 {
				return
			}
			n = v
		}
		m.modify = n
	case strings.HasPrefix(b, "?") && strings.ContainsRune("hlsr", rune(final)):
		// A parameter it can't read is skipped, as a terminal does: one
		// left out of ?1049;;2004h lost both modes after it.
		for _, p := range strings.Split(b[1:], ";") {
			n, err := strconv.Atoi(p)
			if err != nil {
				continue
			}
			if n == 47 || n == 1047 {
				n = 1049
			}
			if _, ok := decDefaults[n]; !ok {
				continue
			}
			switch final {
			case 's':
				if m.saved == nil {
					m.saved = map[int]bool{}
				}
				m.saved[n] = m.on(n)
			case 'r':
				if on, ok := m.saved[n]; ok {
					m.setDEC(n, on)
				}
			default:
				m.setDEC(n, final == 'h')
			}
		}
	case final == 'q' && strings.HasSuffix(b, " "):
		n, _ := strconv.Atoi(strings.TrimSuffix(b, " "))
		m.shape = n
	case final == 'u' && strings.HasPrefix(b, ">"):
		n, _ := strconv.Atoi(b[1:])
		k := m.stack()
		if len(*k) == maxKitty {
			*k = (*k)[1:]
		}
		*k = append(*k, n)
	case final == 'u' && strings.HasPrefix(b, "<"):
		n := 1
		if b != "<" {
			n, _ = strconv.Atoi(b[1:])
		}
		k := m.stack()
		*k = (*k)[:len(*k)-min(max(n, 0), len(*k))]
	case final == 'u' && strings.HasPrefix(b, "="):
		k := m.stack()
		p := strings.SplitN(b[1:], ";", 2)
		flags, _ := strconv.Atoi(p[0])
		mode := 1
		if len(p) == 2 {
			mode, _ = strconv.Atoi(p[1])
		}
		if len(*k) == 0 {
			*k = append(*k, 0)
		}
		top := &(*k)[len(*k)-1]
		switch mode {
		case 1:
			*top = flags
		case 2:
			*top |= flags
		case 3:
			*top &^= flags
		}
	}
}

// on is DEC mode n as the terminal has it.
func (m *Modes) on(n int) bool {
	if on, ok := m.dec[n]; ok {
		return on
	}
	return decDefaults[n]
}

// setDEC sets or resets followed DEC mode n.
func (m *Modes) setDEC(n int, on bool) {
	for _, g := range mouseGroups {
		if slices.Contains(g, n) {
			for _, o := range g {
				m.dec[o] = false
			}
		}
	}
	if n == 1049 && on && !m.dec[1049] {
		// A fresh alternate screen has no keyboard flags.
		m.kitty[1] = nil
	}
	m.dec[n] = on
}

// stack is the kitty keyboard stack of the screen in use.
func (m *Modes) stack() *[]int {
	if m.dec[1049] {
		return &m.kitty[1]
	}
	return &m.kitty[0]
}

// Preamble is what sets every followed mode that isn't as a terminal
// starts; nil when none.
func (m *Modes) Preamble() []byte {
	var b bytes.Buffer
	kitty := func(k []int) {
		for _, f := range k {
			b.WriteString("\x1b[>" + strconv.Itoa(f) + "u")
		}
	}
	// The main screen's flags while on it, ahead of the alternate one.
	kitty(m.kitty[0])
	for _, n := range decOrder {
		on, ok := m.dec[n]
		if !ok || on == decDefaults[n] {
			continue
		}
		suffix := "l"
		if on {
			suffix = "h"
		}
		b.WriteString("\x1b[?" + strconv.Itoa(n) + suffix)
	}
	if m.dec[1049] {
		kitty(m.kitty[1])
	}
	if m.modify != 0 {
		b.WriteString("\x1b[>4;" + strconv.Itoa(m.modify) + "m")
	}
	if m.keypad {
		b.WriteString("\x1b=")
	}
	if m.shape != 0 {
		b.WriteString("\x1b[" + strconv.Itoa(m.shape) + " q")
	}
	if m.status != nil {
		b.WriteString("\x1b]")
		b.Write(m.status)
		b.WriteString("\x1b\\")
	}
	if b.Len() == 0 {
		return nil
	}
	return b.Bytes()
}

// modesFile is where a 1.0.31 session's process kept its Preamble for the
// server; later ones have a relay instead.
func modesFile(socket string) string { return socket + ".modes" }

// maxModes bounds what the server reads back: every followed mode plus a
// full kitty stack is well under it.
const maxModes = 1024

// readModes is a session's Preamble, if its process keeps one.
func readModes(socket string) []byte {
	f, err := os.Open(modesFile(socket))
	if err != nil {
		return nil
	}
	defer f.Close()
	b := make([]byte, maxModes+1)
	n, _ := f.Read(b)
	if n == 0 || n > maxModes {
		return nil
	}
	return b[:n]
}
