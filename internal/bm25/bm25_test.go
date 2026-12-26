package bm25

import (
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
)

func lines(t *testing.T, name string) []string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

// checkGolden compares hits with a golden line ("id:score ..."): ids in
// order, except that ties within 1e-12 may swap, and scores to 1e-12
// relative.
func checkGolden(t *testing.T, name string, q int, hits []Hit, line string) {
	t.Helper()
	var want []Hit
	for _, f := range strings.Fields(line) {
		id, s, _ := strings.Cut(f, ":")
		i, _ := strconv.Atoi(id)
		x, _ := strconv.ParseFloat(s, 64)
		want = append(want, Hit{i, x})
	}
	if len(hits) != len(want) {
		t.Errorf("%s query %d: %d hits, want %d", name, q+1, len(hits), len(want))
		return
	}
	for i, h := range hits {
		w := want[i]
		if math.Abs(h.Score-w.Score) > 1e-12*math.Abs(w.Score) {
			t.Errorf("%s query %d hit %d: score %.17g, want %.17g", name, q+1, i, h.Score, w.Score)
		}
		if h.ID != w.ID && math.Abs(h.Score-w.Score) > 1e-12*math.Abs(w.Score) {
			t.Errorf("%s query %d hit %d: id %d, want %d", name, q+1, i, h.ID, w.ID)
		}
	}
}

// TestGolden checks every query in testdata/queries.txt against the
// scores the BM25Okapi this was copied from gave, itself checked against
// rank_bm25: golden.txt over docs.txt, golden-removed.txt once the
// documents in removed.txt are gone.
func TestGolden(t *testing.T) {
	ix := New()
	for i, d := range lines(t, "docs.txt") {
		if id := ix.Add(d); id != i {
			t.Fatalf("id %d, want %d", id, i)
		}
	}
	queries := lines(t, "queries.txt")
	for _, suffix := range []string{"", "-removed"} {
		if suffix != "" {
			for _, f := range strings.Fields(lines(t, "removed.txt")[0]) {
				id, _ := strconv.Atoi(f)
				if !ix.Remove(id) {
					t.Fatalf("remove %d", id)
				}
			}
		}
		golden := lines(t, "golden"+suffix+".txt")
		if len(golden) != len(queries) {
			t.Fatalf("golden%s: %d lines for %d queries", suffix, len(golden), len(queries))
		}
		for q, query := range queries {
			checkGolden(t, "golden"+suffix, q, ix.Search(query, 0), golden[q])
		}
	}
}

func TestWords(t *testing.T) {
	for s, want := range map[string]string{
		"It's 6:35am, OK?": "its 6 35am ok",
		// Non-ASCII bytes are word bytes, unlowered: a dash is a word.
		"café — Übersetzung":    "café — Übersetzung",
		"--verbose flag":        "verbose flag",
		"":                      "",
		"utils.go\tparser_test": "utils go parser test",
	} {
		if got := strings.Join(words(s), " "); got != want {
			t.Errorf("words(%q) = %q, want %q", s, got, want)
		}
	}
}

func TestMatchesIncludesZeroAndNegativeScores(t *testing.T) {
	ix := New()
	id := ix.Add("one")
	if h := ix.Matches("one"); len(h) != 1 || h[0].ID != id || h[0].Score >= 0 {
		t.Fatalf("one document: %v", h)
	}
	ix.Add("two")
	if h := ix.Matches("one"); len(h) != 1 || h[0].ID != id || h[0].Score != 0 {
		t.Fatalf("two documents: %v", h)
	}
	ix.Remove(id)
	if h := ix.Matches("one"); len(h) != 0 {
		t.Fatalf("after removal: %v", h)
	}
}

func TestSearchK(t *testing.T) {
	ix := New()
	ix.Add("a b")
	ix.Add("b c")
	ix.Add("c d")
	ix.Add("a b")
	ix.Add("e f") // "a" in fewer than half, so its idf is above 0
	if hits := ix.Search("a", 1); len(hits) != 1 || hits[0].ID != 0 {
		t.Errorf("tie: %v", hits)
	}
	if hits := ix.Search("zzz", 5); len(hits) != 0 {
		t.Errorf("unknown word: %v", hits)
	}
	if ix.Remove(9) || !ix.Remove(1) || ix.Remove(1) || ix.Len() != 4 {
		t.Error("remove")
	}
	// "c" is left in 2 alone.
	if hits := ix.Search("c", 0); len(hits) != 1 || hits[0].ID != 2 {
		t.Errorf("after remove: %v", hits)
	}
}
