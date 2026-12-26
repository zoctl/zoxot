package main

import (
	"strings"
	"testing"
)

func TestForwardKeys(t *testing.T) {
	for _, input := range []string{"hi\x03\r", "hi\x03\r\x1cbye"} {
		var b strings.Builder
		if err := forwardKeys(&b, strings.NewReader(input)); err != nil || b.String() != "hi\x03\r" {
			t.Fatalf("got %q, %v", b.String(), err)
		}
	}
}
