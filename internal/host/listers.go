package host

import "context"

// A Lister is a coding agent whose saved sessions come from a program it
// runs, not from files zoxot reads. A build adds one with AddLister from an
// init function in a file the Makefile's EXTRA compiles in; a release has
// none.
type Lister interface {
	// Path is the agent's program, or "" when it isn't installed.
	Path() string
	// Sessions lists its sessions, newest first. It can take a while:
	// nothing else waits on it.
	Sessions(ctx context.Context) ([]AgentSession, error)
	// ResumeSuffix is what follows the program in the command that
	// continues session id, ending with id.
	ResumeSuffix(id string) string
}

var listerMakers []listerMaker

type listerMaker struct {
	name string
	make func(home string) Lister
}

// AddLister adds the agent name, made by make for the server's home folder.
// Call it from an init function.
func AddLister(name string, make func(home string) Lister) {
	listerMakers = append(listerMakers, listerMaker{name, make})
}
