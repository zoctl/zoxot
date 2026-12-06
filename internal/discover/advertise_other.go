//go:build !darwin

package discover

import "io"

// Advertise answers for h with a responder of its own.
func Advertise(h Host, hostname string, logf func(string, ...any)) (io.Closer, error) {
	return NewResponder(h, hostname, logf)
}
