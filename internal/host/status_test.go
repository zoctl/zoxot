package host

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func scan(s string) *Scanner {
	sc := NewScanner()
	sc.Write([]byte(s))
	return sc
}

func TestScannerTitleDirPreview(t *testing.T) {
	sc := scan("\x1b]0;build \u202eevil\x07\x1b]7;file://mac/Users/me/src\x1b\\hello\r\n\x1b[1;32mgreen\x1b[0m done\r\n\r\n")
	if sc.Title != "build evil" {
		t.Errorf("title %q", sc.Title)
	}
	if sc.Dir != "/Users/me/src" {
		t.Errorf("dir %q", sc.Dir)
	}
	if sc.Preview != "green done" {
		t.Errorf("preview %q", sc.Preview)
	}
	if sc.Attention {
		t.Error("attention without a bell")
	}
}

func TestScannerCursorMovesSplitLines(t *testing.T) {
	sc := scan("\x1b[1;1Hfirst\x1b[2;1Hsecond\x1b[3;1H")
	if sc.Preview != "second" {
		t.Errorf("preview %q", sc.Preview)
	}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestScannerConversation(t *testing.T) {
	const hello = "\x1b]7503;hello;"
	const st = "\x1b\\"
	id := "-Az_" + strings.Repeat("9", 60)
	sc := NewScanner()
	for _, b := range []byte(hello + id + st) {
		sc.Write([]byte{b})
	}
	if sc.Conversation != id || sc.Attention || sc.Preview != "" {
		t.Fatalf("conversation %q, attention %v, preview %q", sc.Conversation, sc.Attention, sc.Preview)
	}
	for _, in := range []string{
		"7503;hello;other\n", hello + "other\x07", "\x1b]7503;hello" + st,
		hello + id + "x" + st, hello + "a.b" + st, hello + "a;b" + st,
		hello + "a b" + st, hello + "é" + st,
		"\x1b]7503;part;1;0;true;e30=" + st, "\x1b]7503;request;e30=" + st,
		"\x1b]7501;state=clear:id=child" + st,
	} {
		sc.Write([]byte(in))
		if sc.Conversation != id {
			t.Fatalf("%q changed conversation to %q", in, sc.Conversation)
		}
	}
	for _, clear := range []string{hello + st, "\x1b]133;A\x07", "\x1b]7501;state=clear" + st} {
		sc.Write([]byte(hello + "x" + st + clear))
		if sc.Conversation != "" {
			t.Errorf("%q kept conversation %q", clear, sc.Conversation)
		}
	}
}

func TestConversationSummary(t *testing.T) {
	m := NewSessions(shortTemp(t), "", "", "")
	socket := filepath.Join(m.Dir, "s")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := newWatcher(socket, true)
	defer w.close()
	m.watchers["s"] = w

	w.output([]byte("\x1b]7503;hello;previous\x1b\\"), true)
	rows := m.List()
	if len(rows) != 1 || rows[0].Conversation != "previous" || !rows[0].Updated.IsZero() || rows[0].Attention {
		t.Fatalf("replay: %+v", rows)
	}
	w.output([]byte("\x1b]7503;hello;x\x1b\\"), false)
	live, err := json.Marshal(m.List())
	if err != nil || !strings.Contains(string(live), `"conversation":"x"`) {
		t.Fatalf("live: %s, %v", live, err)
	}
	q := []byte(`{"Instance":"x","Action":"snapshot"}`)
	w.scan.Attention = true
	if data := m.conversationInput("s", q); !strings.HasPrefix(string(data), "\x1b]7503;request;") || !w.scan.Attention {
		t.Fatal("snapshot missing or acknowledged a bell")
	}
	w.output([]byte("\x1b]133;A\x07"), false)
	if m.conversationInput("s", q) != nil {
		t.Fatal("wrote to a shell")
	}
	cleared, err := json.Marshal(m.List())
	if err != nil || strings.Contains(string(cleared), `"conversation"`) {
		t.Fatalf("cleared: %s, %v", cleared, err)
	}
}

func TestScannerProgramStatus(t *testing.T) {
	sc := scan("\x1b]7501;state=blocked:kind=permission:app=terraform:msg=" + b64("Apply 3 to add?") + "\x1b\\")
	if sc.Status == nil || sc.Status.State != "blocked" || sc.Status.Kind != "permission" ||
		sc.Status.App != "terraform" || sc.Status.Message != "Apply 3 to add?" || sc.Status.Progress != -1 {
		t.Fatalf("status %+v", sc.Status)
	}
	if !sc.Attention {
		t.Error("blocked should ask for attention")
	}
	// Child records don't replace the root.
	sc.Write([]byte("\x1b]7501;state=working:id=us-east\x07"))
	if sc.Status.State != "blocked" {
		t.Errorf("child record replaced root: %+v", sc.Status)
	}
	// Each report replaces the record; kind only goes with blocked.
	sc.Write([]byte("\x1b]7501;state=working:kind=auth:progress=40\x07"))
	if sc.Status.State != "working" || sc.Status.Kind != "" || sc.Status.App != "" || sc.Status.Progress != 40 {
		t.Errorf("status %+v", sc.Status)
	}
	// A prompt start drops working.
	sc.Write([]byte("\x1b]133;A\x07"))
	if sc.Status != nil {
		t.Errorf("prompt kept %+v", sc.Status)
	}
	// OSC 9;4 is ignored once 7501 was seen.
	sc.Write([]byte("\x1b]9;4;1;50\x07"))
	if sc.Status != nil {
		t.Errorf("9;4 after 7501: %+v", sc.Status)
	}
}

// The bytes a coding agent's TUI writes while an approval waits.
func TestScannerReadsAnApproval(t *testing.T) {
	sc := scan("\x1b]7501;state=blocked:app=agent:kind=permission:msg=QXBwcm92ZSBleGVjOiBybSAtcmYgYnVpbGQ/ICh5IG9uY2UsIGcgYWx3YXlzLCBuKQ==\x1b\\")
	if sc.Status == nil || sc.Status.App != "agent" || sc.Status.Kind != "permission" ||
		sc.Status.Message != "Approve exec: rm -rf build? (y once, g always, n)" {
		t.Fatalf("status %+v", sc.Status)
	}
}

func TestScannerDropsBadReports(t *testing.T) {
	for _, body := range []string{
		"state=done:msg=" + b64("two\nlines"),
		"state=done:msg=Q",   // not base64
		"state=done:msg=!!!", // not even base64's alphabet
		"state=done:title=a b",
		"state=nonsense",
		"msg=" + b64("no state"),
	} {
		sc := scan("\x1b]7501;" + body + "\x07")
		if sc.Status != nil {
			t.Errorf("%q gave %+v", body, sc.Status)
		}
	}
	sc := scan("\x1b]7501;state=done:kind=permission:progress=50:app=bad app\x07")
	if sc.Status == nil || sc.Status.Kind != "" || sc.Status.Progress != -1 {
		t.Errorf("status %+v", sc.Status)
	}
}

func TestScannerProgressAndNotifications(t *testing.T) {
	sc := scan("\x1b]9;4;1;30\x07")
	if sc.Status == nil || sc.Status.State != "working" || sc.Status.Progress != 30 {
		t.Fatalf("status %+v", sc.Status)
	}
	sc.Write([]byte("\x1b]9;4;0\x07"))
	if sc.Status != nil {
		t.Errorf("status %+v", sc.Status)
	}
	sc = scan("\x1b]777;notify;Claude;Needs your input\x07")
	if !sc.Attention || sc.Notice != "Claude: Needs your input" {
		t.Errorf("notice %q %v", sc.Notice, sc.Attention)
	}
	sc = scan("\x1b]9;Build finished\x1b\\")
	if !sc.Attention || sc.Notice != "Build finished" {
		t.Errorf("notice %q", sc.Notice)
	}
	sc = scan("abc\x07")
	if !sc.Attention {
		t.Error("bell")
	}
}

func TestScannerKittyNotifications(t *testing.T) {
	for _, q := range []string{"\x1b]99;i=1:p=?;\x1b\\", "\x1b]99;i=1:p=close;\x1b\\", "\x1b]99;i=1:p=alive;\x1b\\"} {
		if sc := scan(q); sc.Attention || sc.Notice != "" {
			t.Errorf("%q: attention %v notice %q", q, sc.Attention, sc.Notice)
		}
	}
	for in, want := range map[string]string{
		"\x1b]99;;Hello world\x1b\\":                                                      "Hello world",
		"\x1b]99;i=1:d=0;Build\x1b\\\x1b]99;i=1:p=body;finished\x1b\\":                    "Build: finished",
		"\x1b]99;i=1:e=1;" + base64.StdEncoding.EncodeToString([]byte("Done ✓")) + "\x07": "Done ✓",
	} {
		if sc := scan(in); !sc.Attention || sc.Notice != want {
			t.Errorf("%q: attention %v notice %q, want %q", in, sc.Attention, sc.Notice, want)
		}
	}
	if sc := scan("\x1b]99;i=1:d=0;Build\x1b\\"); sc.Attention {
		t.Error("a first piece notified")
	}
}

func TestScannerOversizedOSC(t *testing.T) {
	big := make([]byte, maxOSC+10)
	for i := range big {
		big[i] = 'a'
	}
	sc := scan("\x1b]0;" + string(big) + "\x07after\n")
	if sc.Title != "" || sc.Preview != "after" {
		t.Errorf("title %d preview %q", len(sc.Title), sc.Preview)
	}
}

func TestCodes(t *testing.T) {
	if got := FormatCode("7K3MQ9TD2WHX"); got != "7K3M-Q9TD-2WHX" {
		t.Error(got)
	}
	if got := NormalizeCode("7k3m-q9td 2whx"); got != "7K3MQ9TD2WHX" {
		t.Error(got)
	}
	if got := NormalizeCode("oil"); got != "011" {
		t.Error(got)
	}
	// Pasted with a newline, a tab or a no-break space, as the app strips.
	if got := NormalizeCode("\t7K3M\u00a0Q9TD 2WHX\r\n"); got != "7K3MQ9TD2WHX" {
		t.Error(got)
	}
}

func TestScannerEscAbortsACSI(t *testing.T) {
	sc := scan("\x1b[1;2\x1b]0;title\x07after\r\n")
	if sc.Title != "title" || sc.Preview != "after" {
		t.Errorf("title %q preview %q", sc.Title, sc.Preview)
	}
}

func TestScannerEscEndsAnUnterminatedString(t *testing.T) {
	sc := scan("\x1bPtmux;half\x1b]0;title\x07after\r\n")
	if sc.Title != "title" || sc.Preview != "after" {
		t.Errorf("title %q preview %q", sc.Title, sc.Preview)
	}
}

func TestScannerConEmuIsNoNotice(t *testing.T) {
	sc := scan("\x1b]9;9;\"/home/me/src\"\x07\x1b]9;12;\x07")
	if sc.Attention || sc.Notice != "" {
		t.Errorf("attention %v notice %q", sc.Attention, sc.Notice)
	}
	if sc.Dir != "/home/me/src" {
		t.Errorf("dir %q", sc.Dir)
	}
	if sc := scan("\x1b]9;build done\x07"); !sc.Attention || sc.Notice != "build done" {
		t.Errorf("notification lost: %v %q", sc.Attention, sc.Notice)
	}
}

// A folder any output can report (cat a file) is only taken whole and
// plain: a right-to-left override, an escape or a relative or huge path
// leaves the last good one.
func TestScannerDirIsPlain(t *testing.T) {
	for _, bad := range []string{
		"\x1b]7;file://mac/tmp/a%E2%80%AEcrs\x07",
		"\x1b]7;file://mac/tmp/a%1B%5B2Jb\x07",
		"\x1b]7;file://mac/tmp/a%FFb\x07",
		"\x1b]9;9;\"src/x\"\x07",
		"\x1b]9;9;/" + strings.Repeat("a", maxDir) + "\x07",
	} {
		if sc := scan("\x1b]7;file://mac/Users/me/src\x07" + bad); sc.Dir != "/Users/me/src" {
			t.Errorf("%q: dir %q", bad, sc.Dir)
		}
	}
	if sc := scan("\x1b]7;file://mac/Users/me/my%20src\x07"); sc.Dir != "/Users/me/my src" {
		t.Errorf("space: dir %q", sc.Dir)
	}
}

// ConEmu's commands come bare too: 9;12 at every prompt isn't a notice.
func TestScannerBareConEmu(t *testing.T) {
	for _, s := range []string{"\x1b]9;12\x07", "\x1b]9;4\x07", "\x1b]9;5\x1b\\"} {
		if sc := scan(s); sc.Attention || sc.Notice != "" {
			t.Errorf("%q: attention %v notice %q", s, sc.Attention, sc.Notice)
		}
	}
}

// A tmux passthrough doubles the ESC of what it wraps: the notification
// inside is read, and none of it shows as text.
func TestScannerTmuxPassthrough(t *testing.T) {
	sc := scan("\x1bPtmux;\x1b\x1b]9;Build done\x07\x1b\\after\r\n")
	if sc.Notice != "Build done" || sc.Preview != "after" {
		t.Fatalf("notice %q preview %q", sc.Notice, sc.Preview)
	}
}

// A BEL in an APC or DCS is data: only ST ends one.
func TestScannerBelInsideAString(t *testing.T) {
	sc := scan("before\r\n\x1b_Gdata\x07more payload\x1b\\\r\n")
	if sc.Preview != "before" {
		t.Fatalf("preview %q", sc.Preview)
	}
}

// An OSC 99 notification left unfinished isn't glued onto the next one.
func TestScannerKittyPiecesOfAnother(t *testing.T) {
	sc := scan("\x1b]99;i=1:d=0;Build\x1b\\\x1b]99;;Hello\x1b\\")
	if sc.Notice != "Hello" {
		t.Fatalf("notice %q", sc.Notice)
	}
}

func TestScannerLongLineEndsOnAWholeCharacter(t *testing.T) {
	sc := scan(strings.Repeat("é", 300) + "\r\n")
	if strings.ContainsRune(sc.Preview, '\uFFFD') {
		t.Errorf("preview %q", sc.Preview)
	}
}

func TestScannerResetAfterADrop(t *testing.T) {
	sc := scan("\x1b]0;cut off")
	sc.resetParser()
	sc.Write([]byte("replayed\r\n"))
	if sc.Preview != "replayed" {
		t.Errorf("preview %q", sc.Preview)
	}
}

// Only the last line with text in a write becomes the preview; a line of
// nothing but controls leaves the one before.
func TestScannerPreviewIsTheLastLine(t *testing.T) {
	sc := NewScanner()
	sc.Write([]byte("one\ntwo\nthree\n\u202e\u200b \n"))
	if sc.Preview != "three" {
		t.Fatalf("preview %q", sc.Preview)
	}
	sc.Write([]byte("four"))
	if sc.Preview != "three" {
		t.Fatalf("a line not ended yet: %q", sc.Preview)
	}
	sc.Write([]byte("\r\n"))
	if sc.Preview != "four" {
		t.Fatalf("preview %q", sc.Preview)
	}
}

// A write of many lines makes the preview once, not once a line.
func TestScannerLinesDontAllocate(t *testing.T) {
	sc := NewScanner()
	var b strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&b, "compiling module %d of 1000\r\n", i)
	}
	out := []byte(b.String())
	sc.Write(out)
	if n := testing.AllocsPerRun(20, func() { sc.Write(out) }); n > 4 {
		t.Fatalf("%v allocations a write", n)
	}
	if sc.Preview != "compiling module 999 of 1000" {
		t.Fatalf("preview %q", sc.Preview)
	}
}

// Write takes runs of text and of strings at once. However the output is
// cut into writes, the scanner has to end where a byte at a time does.
func TestScannerWriteMatchesByteAtATime(t *testing.T) {
	long := strings.Repeat("wide line 日本語 ", 60)
	pieces := []string{
		"plain text, élan 日本語\r\n", "progress 10%\rprogress 20%\r", "tab\there\b\b", long, long + "\r\n", "\x7f\x01\x00",
		"\x1b[31;1mred\x1b[0m", "\x1b[2;1Hrow two\x1b[3;1H", "\x1b[?1049h", "\x1b(B", "\x1bc", "\x07",
		"\x1b]0;title\x07", "\x1b]2;other \u202etitle\x1b\\", "\x1b]7;file://host/home/me/src\x07",
		"\x1b]7501;state=working:app=x:progress=40\x1b\\", "\x1b]7501;state=clear\x07", "\x1b]9;4;1;50\x07", "\x1b]9;build done\x07",
		"\x1b]777;notify;Title;Body\x07", "\x1b]99;i=1:d=0;Hello\x1b\\\x1b]99;i=1:d=1:p=body;there\x1b\\",
		"\x1b]52;c;" + strings.Repeat("QUJD", 2000) + "\x07", "\x1b_Gf=100;" + strings.Repeat("QUJD", 300) + "\x1b\\",
		"\x1bPq#0;2;0;0;0\x1b\\", "\x1b^pm\x07", "\x1b_Gcut short\x1b[2J", "\x1b]0;cut short\x1b[1mbold", "\x1b_G\x1b\x1b\\",
		"\x1b[?25", "\x1b", "\x1b]", "\x1b_", "\x1bX\x1b", "\x1b[1\x18x", "text\x1b[Kmore\n",
	}
	at := time.Unix(1700000000, 0)
	state := func(s *Scanner) string {
		return fmt.Sprintf("%d %q %q %q|%q %q %+v %q %v %q %q %v %v %q", s.state, s.buf, s.line, s.last,
			s.Title, s.Dir, s.Status, s.Notice, s.Attention, s.Preview, s.kitty, s.saw7501, s.pending, s.Updated.Format(time.RFC3339))
	}
	fresh := func() *Scanner {
		s := NewScanner()
		s.now = func() time.Time { return at }
		return s
	}
	rng := rand.New(rand.NewSource(2))
	for round := 0; round < 2000; round++ {
		var out []byte
		for i := 0; i < 1+rng.Intn(8); i++ {
			out = append(out, pieces[rng.Intn(len(pieces))]...)
		}
		want := fresh()
		want.Updated = at
		for _, c := range out {
			want.step(c)
		}
		want.preview()
		whole := fresh()
		_, _ = whole.Write(out)
		if state(whole) != state(want) {
			t.Fatalf("%q in one write:\n got %s\nwant %s", out, state(whole), state(want))
		}
		cut := fresh()
		for rest := out; len(rest) > 0; {
			n := 1 + rng.Intn(min(len(rest), 700))
			_, _ = cut.Write(rest[:n])
			rest = rest[n:]
		}
		if state(cut) != state(want) {
			t.Fatalf("%q in pieces:\n got %s\nwant %s", out, state(cut), state(want))
		}
	}
}
