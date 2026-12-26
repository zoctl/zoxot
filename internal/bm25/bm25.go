// Package bm25 ranks short texts against a query with Okapi BM25, scored
// as the Python package rank_bm25's BM25Okapi scores them, with its
// defaults (k1 1.5, b 0.75, epsilon 0.25):
//
//	ix := bm25.New()
//	id := ix.Add("make the parser accept tabs")
//	hits := ix.Search("parser tabs", 10) // best first
//
// A text's words are its runs of ASCII letters and digits and non-ASCII
// bytes, lowered, with apostrophes dropped. Scores add up per query word
// in query order, and a word repeated in the query counts each time.
package bm25

import (
	"math"
	"sort"
)

const (
	k1 = 1.5
	b  = 0.75
	// epsilon is the floor for negative idfs, as a fraction of the
	// average idf.
	epsilon = 0.25
)

// Hit is a document's id and score.
type Hit struct {
	ID    int
	Score float64
}

type posting struct {
	doc int32
	tf  int32
}

type doc struct {
	tokens []string
	terms  []string // distinct, in first-occurrence order
	alive  bool
}

// Index is an inverted index of documents. It's not safe for concurrent
// use.
type Index struct {
	docs     []doc
	postings map[string][]posting // ascending doc ids
	n, total int

	dirty bool
	idf   map[string]float64
	avgdl float64
}

// New returns an empty index.
func New() *Index {
	return &Index{postings: map[string][]posting{}, idf: map[string]float64{}}
}

// Len is the number of documents in the index.
func (ix *Index) Len() int { return ix.n }

// Add indexes a text and returns its id: 0 for the first, then counting
// up. Removed ids are not reused.
func (ix *Index) Add(s string) int {
	toks := words(s)
	id := len(ix.docs)
	freq := map[string]int32{}
	var terms []string
	for _, t := range toks {
		if freq[t] == 0 {
			terms = append(terms, t)
		}
		freq[t]++
	}
	for _, t := range terms {
		ix.postings[t] = append(ix.postings[t], posting{int32(id), freq[t]})
	}
	ix.docs = append(ix.docs, doc{tokens: toks, terms: terms, alive: true})
	ix.n++
	ix.total += len(toks)
	ix.dirty = true
	return id
}

// Remove takes a document out of the index; scores then are as if it
// had never been added. It reports whether the id was there.
func (ix *Index) Remove(id int) bool {
	if id < 0 || id >= len(ix.docs) || !ix.docs[id].alive {
		return false
	}
	d := &ix.docs[id]
	for _, t := range d.terms {
		ps := ix.postings[t]
		i := sort.Search(len(ps), func(i int) bool { return int(ps[i].doc) >= id })
		ps = append(ps[:i], ps[i+1:]...)
		if len(ps) == 0 {
			delete(ix.postings, t)
		} else {
			ix.postings[t] = ps
		}
	}
	ix.n--
	ix.total -= len(d.tokens)
	*d = doc{}
	ix.dirty = true
	return true
}

// update recomputes the average length and every idf. The average idf
// sums the words in the order rank_bm25 meets them: documents by id,
// each document's words by first occurrence.
func (ix *Index) update() {
	if !ix.dirty {
		return
	}
	ix.dirty = false
	clear(ix.idf)
	if ix.n == 0 {
		ix.avgdl = 0
		return
	}
	ix.avgdl = float64(ix.total) / float64(ix.n)
	n := float64(ix.n)
	var sum float64
	var negative []string
	for i := range ix.docs {
		for _, t := range ix.docs[i].terms {
			if _, ok := ix.idf[t]; ok {
				continue
			}
			c := float64(len(ix.postings[t]))
			idf := math.Log(n-c+0.5) - math.Log(c+0.5)
			sum += idf
			if idf < 0 {
				negative = append(negative, t)
			}
			ix.idf[t] = idf
		}
	}
	eps := epsilon * (sum / float64(len(ix.idf)))
	for _, t := range negative {
		ix.idf[t] = eps
	}
}

// Search returns the k best documents scoring above 0, best first, ties
// by lower id. k <= 0 returns all of them.
func (ix *Index) Search(query string, k int) []Hit {
	return ix.search(query, k, false)
}

// Matches ranks every document with a query term, including terms whose
// IDF is zero or negative. On a computer with only one or two sessions
// even an exact match may have a nonpositive score.
func (ix *Index) Matches(query string) []Hit {
	return ix.search(query, 0, true)
}

func (ix *Index) search(query string, k int, all bool) []Hit {
	ix.update()
	acc := make([]float64, len(ix.docs))
	var matched []bool
	if all {
		matched = make([]bool, len(ix.docs))
	}
	if ix.n > 0 {
		norm := func(id int32) float64 {
			return (1 - b) + b*float64(len(ix.docs[id].tokens))/ix.avgdl
		}
		for _, q := range words(query) {
			idf, ok := ix.idf[q]
			if !ok {
				continue // rank_bm25 adds 0 times the tf part
			}
			for _, p := range ix.postings[q] {
				if all {
					matched[p.doc] = true
				}
				tf := float64(p.tf)
				// float64() stops arm64 fusing the multiply-add. Go
				// still differs in the last bits: its math.Log isn't libm's.
				acc[p.doc] += float64(idf * (tf * (k1 + 1) / (tf + float64(k1*norm(p.doc)))))
			}
		}
	}
	var hits []Hit
	for i, s := range acc {
		if (s > 0 || all && matched[i]) && ix.docs[i].alive {
			hits = append(hits, Hit{i, s})
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].ID < hits[j].ID
	})
	if k > 0 && len(hits) > k {
		hits = hits[:k]
	}
	return hits
}

// words splits a text into lowered words: runs of ASCII letters, digits
// and non-ASCII bytes (so a UTF-8 character stays whole), apostrophes
// dropped, anything else a break.
func words(s string) []string {
	var out []string
	var cur []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'':
		case c >= 'A' && c <= 'Z':
			cur = append(cur, c+('a'-'A'))
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c >= 0x80:
			cur = append(cur, c)
		default:
			if len(cur) > 0 {
				out = append(out, string(cur))
				cur = cur[:0]
			}
		}
	}
	if len(cur) > 0 {
		out = append(out, string(cur))
	}
	return out
}
