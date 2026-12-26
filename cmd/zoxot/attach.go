package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/pkar/gtach"
	"golang.org/x/term"
)

// attach resolves an ID exactly as ls lists it, including standalone gtach
// sessions. Never interpret an ID as a path.
func attach(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: zoxot attach ID")
	}
	m, err := sessions(true)
	if err != nil {
		return err
	}
	for _, s := range m.Brief() {
		if s.ID != args[0] {
			continue
		}
		c, err := gtach.Dial(context.Background(), s.Socket)
		if err != nil {
			return err
		}
		defer c.Close()
		return interact(c, os.Stdin, os.Stdout)
	}
	return fmt.Errorf("%s: no such session", args[0])
}

func interact(c *gtach.Client, in *os.File, out io.Writer) error {
	fd := int(in.Fd())
	if !term.IsTerminal(fd) {
		return errors.New("attach needs a terminal")
	}
	events := make(chan os.Signal, 1)
	signal.Notify(events, syscall.SIGWINCH, syscall.SIGTERM, syscall.SIGHUP, os.Interrupt)
	defer signal.Stop(events)
	old, err := term.MakeRaw(fd)
	if err != nil {
		return err
	}
	defer term.Restore(fd, old)
	resize := func() error {
		cols, rows, err := term.GetSize(fd)
		if err != nil {
			return err
		}
		if cols > 0 && rows > 0 {
			return c.Resize(uint16(rows), uint16(cols))
		}
		return nil
	}
	if err := c.Attach(); err != nil {
		return err
	}
	if err := resize(); err != nil {
		return err
	}
	done := make(chan error, 2)
	go func() { _, err := io.Copy(out, c); done <- err }()
	// This is the foreground command. A blocked stdin read ends with it.
	go func() { done <- forwardKeys(c, in) }()
	for {
		select {
		case err := <-done:
			return err
		case sig := <-events:
			if sig != syscall.SIGWINCH {
				return nil
			}
			if err := resize(); err != nil {
				return err
			}
		}
	}
}

func forwardKeys(dst io.Writer, src io.Reader) error {
	var buf [8192]byte
	for {
		n, err := src.Read(buf[:])
		detach := bytes.IndexByte(buf[:n], 0x1c)
		if detach >= 0 {
			n = detach
		}
		if n > 0 {
			if _, e := dst.Write(buf[:n]); e != nil {
				return e
			}
		}
		if detach >= 0 || err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
