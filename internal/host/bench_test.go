package host

import (
	"bytes"
	"fmt"
	"testing"
)

// benchOutput is what a build or a test run writes: lines of text with a
// few colors, and now and then a title and a progress report.
func benchOutput(n int) []byte {
	var b bytes.Buffer
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, "\x1b[32mok\x1b[0m  \texample.com/project/internal/package%03d\t%d.%03ds\r\n", i%500, i%7, i%1000)
		fmt.Fprintf(&b, "    --- PASS: TestSomethingWithALongName/case_%d (0.00s) élan 日本語\r\n", i)
		if i%50 == 0 {
			fmt.Fprintf(&b, "\x1b]0;build %d\x07\x1b]9;4;1;%d\x07", i, i%100)
		}
	}
	return b.Bytes()[:n]
}

func BenchmarkScannerWrite(b *testing.B) {
	out := benchOutput(1 << 20)
	s := NewScanner()
	b.SetBytes(32 << 10)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		at := (i * (32 << 10)) % (len(out) - 32<<10)
		_, _ = s.Write(out[at : at+32<<10])
	}
}

func BenchmarkModesWrite(b *testing.B) {
	out := benchOutput(1 << 20)
	m := NewModes()
	b.SetBytes(32 << 10)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		at := (i * (32 << 10)) % (len(out) - 32<<10)
		_, _ = m.Write(out[at : at+32<<10])
	}
}

// A full history: every write trims as much as it adds.
func BenchmarkHistoryWrite(b *testing.B) {
	out := benchOutput(1 << 20)
	h := newHistory(1<<20, 24, 80)
	h.write(out)
	b.SetBytes(32 << 10)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		at := (i * (32 << 10)) % (len(out) - 32<<10)
		h.write(out[at : at+32<<10])
	}
}

// An image: one long string nothing is kept of.
func BenchmarkModesWriteImage(b *testing.B) {
	out := append([]byte("\x1b_Gf=100,a=T;"), bytes.Repeat([]byte("QUJDREVGR0hJSktMTU5PUA=="), 40000)...)
	out = append(out, "\x1b\\"...)
	m := NewModes()
	b.SetBytes(int64(len(out)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = m.Write(out)
	}
}

func BenchmarkScannerWriteImage(b *testing.B) {
	out := append([]byte("\x1b_Gf=100,a=T;"), bytes.Repeat([]byte("QUJDREVGR0hJSktMTU5PUA=="), 40000)...)
	out = append(out, "\x1b\\"...)
	s := NewScanner()
	b.SetBytes(int64(len(out)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = s.Write(out)
	}
}
