package host

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

func TestModesPreamble(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"none", "plain text\r\n\x1b[1;31mred\x1b[0m", ""},
		// A full-screen program's start, in pieces the way a pty hands them over.
		{"full screen", "\x1b[?1049h\x1b[?25l\x1b[?1000;1006h\x1b[?2004h\x1b[>1u\x1b[?2027h\x1b[?2026h frame \x1b[?2026l",
			"\x1b[?1049h\x1b[?25l\x1b[?1000h\x1b[?1006h\x1b[?2004h\x1b[?2027h\x1b[>1u"},
		{"quit", "\x1b[?1049h\x1b[?25l\x1b[>1u\x1b[?1000h ... \x1b[<u\x1b[?1000l\x1b[?25h\x1b[?1049l", ""},
		{"old alt screens", "\x1b[?47h", "\x1b[?1049h"},
		{"1047 left", "\x1b[?1047h\x1b[?1047l", ""},
		{"keypad and keys", "\x1b=\x1b[?1h", "\x1b[?1h\x1b="},
		{"keypad off", "\x1b=\x1b>", ""},
		{"no wrap", "\x1b[?7l", "\x1b[?7l"},
		{"cursor shape", "\x1b[5 q", "\x1b[5 q"},
		{"cursor shape reset", "\x1b[5 q\x1b[0 q", ""},
		{"kitty set", "\x1b[>1u\x1b[=3;2u", "\x1b[>3u"},
		{"kitty clear bits", "\x1b[>7u\x1b[=2;3u", "\x1b[>5u"},
		{"kitty pop more than pushed", "\x1b[>1u\x1b[<5u", ""},
		{"kitty query ignored", "\x1b[?u", ""},
		// xterm's modifyOtherKeys, what a program without the kitty flags
		// asks for: an editor open for a day took Ctrl and Shift keys as
		// plain ones after a reattach.
		{"modify other keys", "\x1b[>4;2m", "\x1b[>4;2m"},
		{"modify other keys 1", "\x1b[>4;2m\x1b[>4;1m", "\x1b[>4;1m"},
		{"modify other keys off", "\x1b[>4;2m\x1b[>4;0m", ""},
		{"modify other keys reset", "\x1b[>4;2m\x1b[>4m", ""},
		{"modify other keys after colors", "\x1b[>4;2m\x1b[1;31mred\x1b[0m\x1b[4;2m", "\x1b[>4;2m"},
		{"another key resource", "\x1b[>4;2m\x1b[>2;1m\x1b[>1m", "\x1b[>4;2m"},
		{"modify other keys bad", "\x1b[>4;9m\x1b[>4;xm", ""},
		{"reset drops modify other keys", "\x1b[>4;2m\x1bc", ""},
		{"kitty then modify other keys", "\x1b[>4;2m\x1b[>1u\x1b=", "\x1b[>1u\x1b[>4;2m\x1b="},
		// One mouse mode and one report format at a time, as in a terminal.
		{"mouse modes replace", "\x1b[?1003h\x1b[?1000h", "\x1b[?1000h"},
		{"mouse off by another", "\x1b[?1000h\x1b[?1002h\x1b[?1002l", ""},
		{"mouse formats replace", "\x1b[?1000;1005h\x1b[?1006h", "\x1b[?1000h\x1b[?1006h"},
		{"mouse format off", "\x1b[?1000;1006h\x1b[?1015l", "\x1b[?1000h"},
		// Each screen has its own kitty keyboard stack.
		{"kitty per screen", "\x1b[>1u\x1b[?1049h\x1b[>3u", "\x1b[>1u\x1b[?1049h\x1b[>3u"},
		{"kitty main after alt", "\x1b[>1u\x1b[?1049h\x1b[>3u\x1b[<u\x1b[?1049l", "\x1b[>1u"},
		{"kitty fresh alt screen", "\x1b[?1049h\x1b[>3u\x1b[?1049l\x1b[?1049h", "\x1b[?1049h"},
		{"mode report ignored", "\x1b[?2026$p", ""},
		{"bad parameter skipped", "\x1b[?1049;;2004h\x1b[?25;1:2;1h", "\x1b[?1049h\x1b[?1h\x1b[?2004h"},
		{"save and restore", "\x1b[?1000;2004s\x1b[?1000;2004h\x1b[?1000;2004r", ""},
		{"restore what was on", "\x1b[?2004h\x1b[?2004s\x1b[?2004l\x1b[?2004r", "\x1b[?2004h"},
		{"restore nothing saved", "\x1b[?2004h\x1b[?2004r", "\x1b[?2004h"},
		{"cursor save isn't a mode save", "\x1b[s\x1b[?25l\x1b[u\x1b[1;5r", "\x1b[?25l"},
		{"reset drops what was saved", "\x1b[?2004h\x1b[?2004s\x1bc\x1b[?2004r", ""},
		{"soft reset", "\x1b[?25l\x1b[?1h\x1b=\x1b[?2004h\x1b[!p", "\x1b[?2004h"},
		{"overlong cut", "\x1b[?" + strings.Repeat("0;", 31) + "1049h", ""},
		{"cancelled", "\x1b[?1049\x18h\x1b[?25\x1al", ""},
		{"control inside", "\x1b[?10\r49h", "\x1b[?1049h"},
		{"charset cut short", "\x1b(\x1b[?1049h", "\x1b[?1049h"},
		{"osc cancelled", "\x1b]7501;state=idle\x18\x1b[?25l", "\x1b[?25l"},
		{"unknown mode", "\x1b[?9999h", ""},
		{"reset", "\x1b[?1049h\x1b[?25l\x1bc", ""},
		// Mode text inside a title or a DCS isn't a mode.
		{"inside osc", "\x1b]0;[?25l\x07", ""},
		// An escape ends a string early, as in a terminal.
		{"osc cut by escape", "\x1b]0;x\x1b[?25l\x07", "\x1b[?25l"},
		{"inside osc st", "\x1b]2;x\x1b\\\x1b[?25l", "\x1b[?25l"},
		{"inside dcs", "\x1bP$q[?25l\x1b\\", ""},
		{"cut short", "\x1b[?10\x1b[?25l", "\x1b[?25l"},
		// The last program status, which a program may send only when it changes.
		{"status", "\x1b]7501;state=idle:app=agent\x1b\\ frames", "\x1b]7501;state=idle:app=agent\x1b\\"},
		{"status bel", "\x1b]7501;state=done:app=agent\x07", "\x1b]7501;state=done:app=agent\x1b\\"},
		{"last status", "\x1b]7501;state=idle:app=agent\x07 \x1b]7501;state=working:app=agent\x07", "\x1b]7501;state=working:app=agent\x1b\\"},
		{"status cleared", "\x1b]7501;state=idle:app=agent\x07\x1b]7501;state=clear\x07", ""},
		{"status after a title", "\x1b]7501;state=idle\x07\x1b]2;agent\x07", "\x1b]7501;state=idle\x1b\\"},
		{"status cut by escape", "\x1b]7501;state=idle\x1b[?25l", "\x1b[?25l"},
		{"status in a dcs", "\x1bP7501;state=idle\x1b\\", ""},
		{"status too long", "\x1b]7501;state=idle:msg=" + strings.Repeat("QUJD", maxStatus) + "\x07", ""},
		{"status and modes", "\x1b[?1049h\x1b]7501;state=idle\x07", "\x1b[?1049h\x1b]7501;state=idle\x1b\\"},
		{"reset drops status", "\x1b]7501;state=idle\x07\x1bc", ""},
		// Child records and queries leave the root report as it was.
		{"child record", "\x1b]7501;state=idle:app=agent\x07\x1b]7501;state=working:id=job1\x07", "\x1b]7501;state=idle:app=agent\x1b\\"},
		{"child clear", "\x1b]7501;state=idle:app=agent\x07\x1b]7501;state=clear:id=job1\x07", "\x1b]7501;state=idle:app=agent\x1b\\"},
		{"query", "\x1b]7501;state=idle:app=agent\x07\x1b]7501;?\x07", "\x1b]7501;state=idle:app=agent\x1b\\"},
		{"empty id is the root", "\x1b]7501;state=idle\x07\x1b]7501;state=done:id=\x07", "\x1b]7501;state=done:id=\x1b\\"},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := NewModes()
			for i := range len(c.in) {
				_, _ = m.Write([]byte{c.in[i]})
			}
			if got := string(m.Preamble()); got != c.want {
				t.Errorf("byte at a time: %q, want %q", got, c.want)
			}
			m = NewModes()
			_, _ = m.Write([]byte(c.in))
			if got := string(m.Preamble()); got != c.want {
				t.Errorf("at once: %q, want %q", got, c.want)
			}
		})
	}
}

// Write skips over text and strings it keeps nothing of. However the
// output is cut into writes, it has to end where a byte at a time does.
// BEL ends an OSC only: a picture's APC or a DCS goes on past one, and
// ended there, a trim could start the replay inside its payload.
func TestModesBelInsideAString(t *testing.T) {
	for _, s := range []string{"\x1b_Gf=100;\x07AAAA", "\x1bPq\x07#0"} {
		for _, step := range []bool{false, true} {
			m := NewModes()
			if step {
				for i := range len(s) {
					m.Write([]byte{s[i]})
				}
			} else {
				m.Write([]byte(s))
			}
			if m.ground() {
				t.Errorf("%q (step %v) ended at the BEL", s, step)
			}
		}
	}
	m := NewModes()
	m.Write([]byte("\x1b]2;title\x07"))
	if !m.ground() {
		t.Error("an OSC goes on past its BEL")
	}
}

func TestModesWriteMatchesByteAtATime(t *testing.T) {
	pieces := []string{
		"plain text, élan 日本語\r\n", "\x1b[?1049h", "\x1b[?25l", "\x1b[?1000;1006h", "\x1b[31;1mred\x1b[0m",
		"\x1b[5 q", "\x1b[>1u", "\x1b[<u", "\x1b[=5;2u", "\x1b[>4;2m", "\x1b[>4m", "\x1b[>4;", "\x1b=", "\x1b>", "\x1b(B", "\x1bc",
		"\x1b]0;title\x07", "\x1b]7501;state=working:app=x\x1b\\", "\x1b]7501;state=clear\x07", "\x1b]7501;?\x07",
		"\x1b]7501;id=a:state=idle\x1b\\", "\x1b]52;c;" + strings.Repeat("QUJD", 2000) + "\x07",
		"\x1b_Gf=100;" + strings.Repeat("QUJD", 300) + "\x1b\\", "\x1bPq#0;2;0;0;0\x1b\\", "\x1b^pm\x07",
		"\x1b_Gcut short\x1b[?2004h", "\x1b]0;cut short\x1b[?1004h", "\x1b]7501;state=idle\x1b\x1b\\",
		"\x1b[?25", "\x1b", "\x1b]", "\x1b\x1b[?7l", "\x07", "\x1b[?47h\x1b[?1047l", "\x1b_", "\x1bX\x1b",
	}
	state := func(m *Modes) string {
		return fmt.Sprintf("%d %q %v %q %v %q", m.state, m.Preamble(), m.osc, m.str, m.over, m.buf)
	}
	rng := rand.New(rand.NewSource(1))
	for round := 0; round < 2000; round++ {
		var out []byte
		for i := 0; i < 1+rng.Intn(8); i++ {
			out = append(out, pieces[rng.Intn(len(pieces))]...)
		}
		want := NewModes()
		for _, c := range out {
			want.step(c)
		}
		whole := NewModes()
		_, _ = whole.Write(out)
		if state(whole) != state(want) {
			t.Fatalf("%q in one write:\n got %s\nwant %s", out, state(whole), state(want))
		}
		cut := NewModes()
		for rest := out; len(rest) > 0; {
			n := 1 + rng.Intn(min(len(rest), 40))
			_, _ = cut.Write(rest[:n])
			rest = rest[n:]
		}
		if state(cut) != state(want) {
			t.Fatalf("%q in pieces:\n got %s\nwant %s", out, state(cut), state(want))
		}
	}
}
