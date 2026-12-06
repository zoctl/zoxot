package host

import (
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"time"
)

// A computer woken through the network's sleep proxy goes back to sleep
// within a minute unless something holds it. On a Mac, each request from
// the app holds off sleep for a while, and a session someone is watching
// holds it until they stop.
const (
	awakeFor     = 15 * time.Minute
	awakeRefresh = 11 * time.Minute
)

// Awake holds off sleep; the zero value does nothing.
type Awake struct {
	// Hold runs caffeinate with args; nil where there's none.
	Hold func(args ...string)

	mu    sync.Mutex
	until time.Time
}

// KeepAwake uses caffeinate on macOS. Other systems running a server don't
// sleep under it.
func KeepAwake() *Awake {
	if runtime.GOOS != "darwin" {
		return &Awake{}
	}
	return &Awake{Hold: func(args ...string) {
		cmd := exec.Command("/usr/bin/caffeinate", args...)
		if cmd.Start() == nil {
			go func() { _ = cmd.Wait() }()
		}
	}}
}

// Touch keeps the computer awake for awakeFor from now, starting at most
// one caffeinate every four minutes.
func (a *Awake) Touch(now time.Time) {
	if a == nil || a.Hold == nil {
		return
	}
	// By the wall clock: the monotonic one stops while the Mac sleeps, so
	// woken hours later through the sleep proxy it still seemed held, no
	// caffeinate ran, and it went back to sleep under the phone.
	now = now.Round(0)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.until.Sub(now) >= awakeRefresh {
		return
	}
	a.until = now.Add(awakeFor)
	a.Hold("-i", "-s", "-t", strconv.Itoa(int(awakeFor.Seconds())))
}
