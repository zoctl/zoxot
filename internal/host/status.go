package host

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Status is what a program last said about itself through OSC 7501 (the
// program status protocol), or OSC 9;4 progress when it never sent 7501.
type Status struct {
	State    string `json:"state"`
	Kind     string `json:"kind,omitempty"`
	App      string `json:"app,omitempty"`
	Title    string `json:"title,omitempty"`
	Message  string `json:"message,omitempty"`
	Progress int    `json:"progress"`
}

// ShellCommand describes the last command marked by the shell (OSC 133).
// A missing marker leaves its time unknown. The terminal text between
// markers never becomes a command to run.
type ShellCommand struct {
	Started  time.Time `json:"started,omitzero"`
	Ended    time.Time `json:"ended,omitzero"`
	ExitCode *int      `json:"exitCode,omitempty"`
}

// Scanner watches a session's output without emulating a screen. It keeps
// the title, working directory, program status, the last notification and a
// rough last line of text for the session list. The phone runs the real
// emulator; this only has to be good enough for a one-line summary.
type Scanner struct {
	state        int
	buf          []byte
	line         []byte
	saw7501      bool
	Title        string
	Dir          string
	Status       *Status
	Conversation string
	Shell        *ShellCommand
	Notice       string
	Attention    bool
	Preview      string
	Updated      time.Time
	// last is the newest line with text, made into Preview once a write
	// is done: a build's output is thousands of lines a second, and each
	// was copied, cleaned and clipped only for the next to replace it.
	last    []byte
	pending bool
	now     func() time.Time
	// collectLine is used only when saving an optional tail at exit.
	collectLine func([]byte)
	// The relay follows only OSC 133, to timestamp a command before a
	// watcher first attaches. Skip all the work of building previews.
	shellOnly bool
	// kitty holds an OSC 99 notification's title and body while its
	// pieces arrive, kittyID its identifier.
	kitty   [2]string
	kittyID string
}

const (
	sGround = iota
	sEsc
	sEscIntermediate
	sCSI
	sOSC
	sOSCEsc
	sString
	sStringEsc
)

const (
	maxOSC     = 4096
	maxLine    = 512
	maxPreview = 200
)

func NewScanner() *Scanner { return &Scanner{now: time.Now} }

// Write never fails; it lets a Scanner sit behind an io.Writer.
func (s *Scanner) Write(p []byte) (int, error) {
	if len(p) > 0 {
		s.Updated = s.now()
	}
	for i := 0; i < len(p); {
		switch s.state {
		case sGround:
			if s.shellOnly {
				j := bytes.IndexByte(p[i:], 0x1b)
				if j < 0 {
					return len(p), nil
				}
				i += j
				break
			}
			// Text is most of the output, and every session's goes through
			// here: a run of it is taken at once, not a byte at a time.
			j := i
			for j < len(p) && p[j] >= 0x20 && p[j] != 0x7f {
				j++
			}
			if j > i {
				if room := maxLine - len(s.line); room > 0 {
					s.line = append(s.line, p[i:i+min(room, j-i)]...)
				}
				i = j
				continue
			}
		case sString:
			// An image is megabytes of a string nothing is read from. Only
			// ESC (ST, or a sequence cutting it short), CAN and SUB end it,
			// as in the app's terminal: a BEL is part of it.
			j := len(p) - i
			for _, e := range []byte{0x1b, 0x18, 0x1a} {
				if k := bytes.IndexByte(p[i:i+j], e); k >= 0 {
					j = k
				}
			}
			if j > 0 {
				i += j
				continue
			}
		}
		s.step(p[i])
		i++
	}
	s.preview()
	return len(p), nil
}

// preview makes Preview from the newest line with text, once a write.
func (s *Scanner) preview() {
	if s.pending {
		s.pending = false
		if text := strings.TrimSpace(cleanText(string(s.last))); text != "" {
			s.Preview = clip(text, maxPreview)
		}
	}
}

func (s *Scanner) step(c byte) {
	// CAN and SUB cancel any sequence, as in every VT parser.
	if (c == 0x18 || c == 0x1a) && s.state != sGround {
		s.state = sGround
		return
	}
	switch s.state {
	case sGround:
		switch {
		case c == 0x1b:
			s.state = sEsc
		case c == 0x07:
			s.Attention = true
		case c == '\n':
			s.commitLine()
		case c == '\r':
			// A redrawn line (a progress bar) still leaves its last frame.
			s.commitLine()
		case c == 0x08:
			if len(s.line) > 0 {
				_, n := utf8.DecodeLastRune(s.line)
				s.line = s.line[:len(s.line)-n]
			}
		case c == '\t':
			s.addByte(' ')
		case c < 0x20 || c == 0x7f:
		default:
			s.addByte(c)
		}
	case sEsc:
		switch c {
		case ']':
			s.state, s.buf = sOSC, s.buf[:0]
		case '[':
			s.state, s.buf = sCSI, s.buf[:0]
		case 'P', 'X', '^', '_':
			s.state = sString
		case '(', ')', '*', '+', '-', '.', '/', '#', '%', ' ':
			s.state = sEscIntermediate
		case 'c':
			// RIS: a full reset drops every program status record.
			s.Status, s.Shell, s.saw7501, s.Title = nil, nil, false, ""
			s.kitty, s.kittyID = [2]string{}, ""
			s.commitLine()
			s.state = sGround
		case 0x1b:
			// ESC starts again: a tmux passthrough doubles the ESC of
			// what it wraps, and the sequence after it was read as text.
		default:
			s.state = sGround
		}
	case sEscIntermediate:
		if c == 0x1b {
			s.state = sEsc
		} else {
			s.state = sGround
		}
	case sCSI:
		switch {
		case c == 0x1b:
			// ESC aborts the sequence and starts the next one: taken as
			// part of it, the OSC after lost its first byte and showed as text.
			s.state = sEsc
			return
		case c == 0x18 || c == 0x1a:
			s.state = sGround
			return
		}
		if c >= 0x40 && c <= 0x7e {
			// Cursor moves split what a full-screen program draws into lines.
			if strings.IndexByte("ABCDEFGHJdf", c) >= 0 {
				s.commitLine()
			}
			s.state = sGround
		} else if len(s.buf) < 64 {
			s.buf = append(s.buf, c)
		}
	case sOSC:
		switch c {
		case 0x07:
			s.osc()
			s.state = sGround
		case 0x1b:
			s.state = sOSCEsc
		default:
			if len(s.buf) < maxOSC {
				s.buf = append(s.buf, c)
			} else {
				s.buf = append(s.buf[:0], 0) // poisoned: too long
			}
		}
	case sOSCEsc:
		if c == '\\' {
			s.osc()
			s.state = sGround
		} else {
			s.state = sEsc
			s.step(c)
		}
	case sString:
		if c == 0x1b {
			s.state = sStringEsc
		}
	case sStringEsc:
		// ST ends it; anything else is a new sequence cutting it short,
		// as in an OSC, or an unterminated DCS (an aborted tmux
		// passthrough) hid every report until the next BEL.
		if c == '\\' {
			s.state = sGround
		} else {
			s.state = sEsc
			s.step(c)
		}
	}
}

func (s *Scanner) addByte(c byte) {
	if len(s.line) < maxLine {
		s.line = append(s.line, c)
	}
}

func (s *Scanner) commitLine() {
	l := s.line
	s.line = s.line[:0]
	// A line capped mid-character ended in U+FFFD.
	if len(l) >= maxLine {
		for i := len(l) - 1; i >= 0 && i >= len(l)-utf8.UTFMax; i-- {
			if utf8.RuneStart(l[i]) {
				if !utf8.FullRune(l[i:]) {
					l = l[:i]
				}
				break
			}
		}
	}
	l = bytes.TrimSpace(l)
	if !hasText(l) {
		return
	}
	if s.collectLine != nil {
		s.collectLine(l)
	}
	s.last = append(s.last[:0], l...)
	s.pending = true
}

// hasText says whether cleanText would leave anything but spaces, without
// making a string to find out.
func hasText(l []byte) bool {
	for len(l) > 0 {
		r, n := utf8.DecodeRune(l)
		l = l[n:]
		if !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r) && !unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

// resetParser forgets a sequence cut off by a dropped connection, so the
// replay after it isn't read as the rest of it.
func (s *Scanner) resetParser() {
	s.state, s.buf, s.kitty, s.kittyID = sGround, s.buf[:0], [2]string{}, ""
}

// An empty instance withdraws the advertisement.
var conversationInstance = regexp.MustCompile(`^[A-Za-z0-9_-]{0,64}$`)

func (s *Scanner) osc() {
	body := s.buf
	if len(body) == 1 && body[0] == 0 {
		return
	}
	num, rest, _ := bytes.Cut(body, []byte(";"))
	if s.shellOnly && string(num) != "133" {
		return
	}
	switch string(num) {
	case "0", "2":
		s.Title = clip(cleanText(string(rest)), 200)
	case "7":
		if u, err := url.Parse(string(rest)); err == nil && u.Scheme == "file" && shownDir(u.Path) {
			s.Dir = u.Path
		}
	case "7501":
		s.programStatus(string(rest))
	case "7503":
		// Only an ST-terminated hello advertises a conversation.
		if s.state != sOSCEsc {
			return
		}
		if id, ok := bytes.CutPrefix(rest, []byte("hello;")); ok && conversationInstance.Match(id) {
			s.Conversation = string(id)
		}
	case "9":
		if p, ok := bytes.CutPrefix(rest, []byte("4;")); ok {
			s.progress(string(p))
		} else if p, ok := bytes.CutPrefix(rest, []byte("9;")); ok {
			// ConEmu's working directory, which shell prompts send.
			if d := strings.Trim(string(p), `"`); shownDir(d) {
				s.Dir = d
			}
		} else if !conEmu(rest) {
			s.notify(string(rest))
		}
	case "777":
		parts := strings.SplitN(string(rest), ";", 3)
		if len(parts) == 3 && parts[0] == "notify" {
			s.notify(strings.TrimSpace(parts[1] + ": " + parts[2]))
		}
	case "99":
		s.kittyNotify(string(rest))
	case "133":
		s.shellMarker(string(rest))
	}
}

func (s *Scanner) shellMarker(body string) {
	marker, args, _ := strings.Cut(body, ";")
	switch marker {
	case "A":
		s.Conversation = ""
		// A new prompt ends working and blocked records, and a command
		// that didn't say how it ended.
		if s.Status != nil && (s.Status.State == "working" || s.Status.State == "blocked") {
			s.Status = nil
		}
		if s.Shell != nil && s.Shell.Ended.IsZero() {
			s.Shell = nil
		}
	case "C":
		s.Shell = &ShellCommand{Started: s.Updated}
	case "D":
		// A startup prompt sometimes says D before the first command.
		if s.Shell == nil || !s.Shell.Ended.IsZero() {
			return
		}
		cmd := &ShellCommand{Started: s.Shell.Started, Ended: s.Updated}
		code, _, _ := strings.Cut(args, ";")
		if v, err := strconv.ParseUint(code, 10, 8); err == nil {
			n := int(v)
			cmd.ExitCode = &n
		}
		s.Shell = cmd
	}
}

// conEmu says an OSC 9 body is one of ConEmu's commands (9;1 to 9;12,
// a number with its arguments after a semicolon, or none, as 9;12 at a
// prompt), which aren't notifications: with them a shell's prompt marked
// its session for attention every time.
func conEmu(rest []byte) bool {
	n, _, _ := bytes.Cut(rest, []byte(";"))
	if len(n) == 0 || len(n) > 2 {
		return false
	}
	v, err := strconv.Atoi(string(n))
	return err == nil && v >= 1 && v <= 12 && n[0] != '0'
}

func (s *Scanner) notify(text string) {
	text = strings.TrimSpace(cleanText(text))
	s.Attention = true
	if text != "" {
		s.Notice = clip(text, 300)
	}
}

// kittyNotify reads kitty's OSC 99, "settings;text": the settings say what
// the text is (p: title, body, or a query or control message), whether it's
// base64 (e=1), and whether more pieces follow (d=0). Read as plain text, a
// program asking whether the terminal shows notifications flagged its
// session, and an encoded one showed base64.
func (s *Scanner) kittyNotify(body string) {
	settings, text, _ := strings.Cut(body, ";")
	part, done, encoded, id := "title", true, false, ""
	for kv := range strings.SplitSeq(settings, ":") {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case "p":
			part = v
		case "d":
			done = v != "0"
		case "e":
			encoded = v == "1"
		case "i":
			id = v
		}
	}
	// Pieces of another notification: one left unfinished isn't glued
	// onto it.
	if id != s.kittyID {
		s.kitty, s.kittyID = [2]string{}, id
	}
	if encoded {
		b, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return
		}
		text = string(b)
	}
	switch part {
	case "title", "":
		s.kitty[0] = clip(s.kitty[0]+text, 300)
	case "body":
		s.kitty[1] = clip(s.kitty[1]+text, 300)
	default:
		// ?, close, alive, icon, buttons: no notification of its own.
		return
	}
	if !done {
		return
	}
	title, msg := strings.TrimSpace(s.kitty[0]), strings.TrimSpace(s.kitty[1])
	s.kitty = [2]string{}
	if title != "" && msg != "" {
		msg = title + ": " + msg
	} else if msg == "" {
		msg = title
	}
	s.notify(msg)
}

// progress maps OSC 9;4 (state;percent) onto a status until a program sends
// a real OSC 7501 report.
func (s *Scanner) progress(body string) {
	if s.saw7501 {
		return
	}
	st, pr, _ := strings.Cut(body, ";")
	percent := -1
	if n, err := strconv.Atoi(pr); err == nil && n >= 0 && n <= 100 {
		percent = n
	}
	switch st {
	case "0":
		s.Status = nil
	case "1", "4":
		s.Status = &Status{State: "working", Progress: percent}
	case "3":
		s.Status = &Status{State: "working", Progress: -1}
	case "2":
		s.Status = &Status{State: "error", Progress: -1}
	}
}

func (s *Scanner) programStatus(body string) {
	if body == "?" {
		return
	}
	pairs := map[string]string{}
	for _, pair := range strings.Split(body, ":") {
		k, v, ok := strings.Cut(pair, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || k == "" || len(k) > 16 || !validKey(k) || !validValue(v) {
			// An unknown key may carry anything a later version defines, but
			// a mangled message or title means the report isn't what the
			// program meant to say.
			if k == "msg" || k == "title" {
				return
			}
			continue
		}
		pairs[k] = v
	}
	st := Status{State: pairs["state"], Progress: -1}
	switch st.State {
	case "idle", "working", "done", "blocked", "error", "clear":
	default:
		return
	}
	// Only the root record shows in the list; child records stay with the
	// phone's emulator, which sees the same bytes.
	if id := pairs["id"]; id != "" {
		return
	}
	s.saw7501 = true
	if st.State == "clear" {
		s.Conversation = ""
		s.Status = nil
		return
	}
	var ok bool
	if st.Message, ok = decodeText(pairs["msg"], 2732, 2048); !ok {
		return
	}
	if st.Title, ok = decodeText(pairs["title"], 256, 192); !ok {
		return
	}
	if app := pairs["app"]; len(app) <= 32 && validApp(app) {
		st.App = app
	}
	if st.State == "blocked" {
		switch pairs["kind"] {
		case "permission", "question", "auth":
			st.Kind = pairs["kind"]
		}
	}
	if st.State == "working" || st.State == "blocked" {
		if n, err := strconv.Atoi(pairs["progress"]); err == nil && n >= 0 && n <= 100 {
			st.Progress = n
		}
	}
	if st.State == "blocked" || st.State == "done" || st.State == "error" {
		s.Attention = true
	}
	s.Status = &st
}

func validKey(k string) bool {
	for i := 0; i < len(k); i++ {
		if k[i] < 'a' || k[i] > 'z' {
			return false
		}
	}
	return true
}

func validValue(v string) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_.,+/=-", c) >= 0) {
			return false
		}
	}
	return true
}

func validApp(v string) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_.+-", c) >= 0) {
			return false
		}
	}
	return true
}

// decodeText decodes a base64 free-text value; ok is false when the whole
// report must be dropped.
func decodeText(v string, maxEncoded, maxDecoded int) (string, bool) {
	if v == "" {
		return "", true
	}
	if len(v) > maxEncoded {
		return "", false
	}
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(v, "="))
	if err != nil || len(b) > maxDecoded || !utf8.Valid(b) {
		return "", false
	}
	for _, r := range string(b) {
		if r < 0x20 || r >= 0x7f && r <= 0x9f {
			return "", false
		}
	}
	return cleanText(string(b)), true
}

// cleanText drops control and invisible formatting characters (including
// text direction overrides), so a program can't dress up what the list shows.
func cleanText(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

// maxDir caps the folder a program says it's in.
const maxDir = 1024

// shownDir says whether a folder a program reported (OSC 7, 9;9) can be
// shown as the session's and offered for new sessions as it is. Any output
// can send one, a file being shown included, and the path is
// percent-decoded: one with control or format characters (a right-to-left
// override can pass it off as another folder) is left out, not cleaned
// into a different folder.
func shownDir(d string) bool {
	return len(d) <= maxDir && filepath.IsAbs(d) && utf8.ValidString(d) && cleanText(d) == d
}

func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}
