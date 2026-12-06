package discover

import (
	"io"
	"os/exec"
	"strconv"
	"time"
)

// Advertise registers h with macOS's own mDNSResponder through dns-sd, not
// with a responder of ours: only services it knows go to the network's
// Bonjour sleep proxy while the Mac sleeps, and a connection to one of
// them is what wakes it. A shell holds dns-sd and stops it when stdin
// closes, so dns-sd goes with zoxot even when zoxot is killed.
func Advertise(h Host, hostname string, logf func(string, ...any)) (io.Closer, error) {
	args := []string{"-c", `/usr/bin/dns-sd -R "$@" >/dev/null 2>&1 & p=$!; read _; kill $p; wait $p`, "sh",
		InstanceName(h.Name), Service, "local", strconv.Itoa(h.Port)}
	cmd := exec.Command("/bin/sh", append(args, TXT(h)...)...)
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	return &registration{in: in, done: done}, nil
}

// registration's Close returns once dns-sd has gone, so registering again
// under the same name doesn't clash with it.
type registration struct {
	in   io.Closer
	done chan struct{}
}

func (r *registration) Close() error {
	err := r.in.Close()
	select {
	case <-r.done:
	case <-time.After(2 * time.Second):
	}
	return err
}
