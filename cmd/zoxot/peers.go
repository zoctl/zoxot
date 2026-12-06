package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"zoxobit.com/zoxot/internal/discover"
	"zoxobit.com/zoxot/internal/host"
)

// look browses the network now and adds what zoxot serve has remembered.
func look(ctx context.Context) ([]discover.Host, string, error) {
	st, err := state()
	if err != nil {
		return nil, "", err
	}
	_, fp, err := st.Certificate()
	if err != nil {
		return nil, "", err
	}
	p := host.NewPeers(st, fp, nil)
	found, err := discover.Browse(ctx, 2*time.Second)
	if err != nil {
		return nil, fp, err
	}
	known := p.List()
	for _, h := range found {
		known = slices.DeleteFunc(known, func(k discover.Host) bool { return k.Fingerprint == h.Fingerprint })
	}
	return append(found, known...), fp, nil
}

func peersCmd(args []string) error {
	fs := flag.NewFlagSet("peers", flag.ContinueOnError)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	hosts, self, err := look(context.Background())
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		fmt.Println("No zoxot servers on this network.")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tADDRESSES\tSEEN\tWAKE")
	for _, h := range hosts {
		name := h.Name
		if h.Fingerprint == self {
			name += " (this one)"
		}
		var ips []string
		for _, ip := range h.IPs {
			ips = append(ips, ip.String())
		}
		seen := "now"
		if d := time.Since(h.Seen); d > time.Minute {
			seen = d.Round(time.Minute).String() + " ago"
		}
		wake := "-"
		if len(h.MACs) > 0 {
			wake = strings.Join(h.MACs, ",")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", name, strings.Join(ips, " "), seen, wake)
	}
	return w.Flush()
}

func wakeCmd(args []string) error {
	fs := flag.NewFlagSet("wake", flag.ContinueOnError)
	wait := fs.Duration("wait", 30*time.Second, "how long to keep trying")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: zoxot wake NAME")
	}
	ctx, cancel := context.WithTimeout(context.Background(), *wait)
	defer cancel()
	hosts, self, err := look(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(hosts, func(h discover.Host) bool {
		return strings.EqualFold(h.Name, fs.Arg(0)) && h.Fingerprint != self
	})
	if i < 0 {
		return fmt.Errorf("no zoxot server called %q on this network (zoxot peers lists them)", fs.Arg(0))
	}
	h := hosts[i]
	fmt.Printf("Waking %s...\n", h.Name)
	if !discover.Wake(ctx, h, host.Answers(h.Fingerprint)) {
		return fmt.Errorf("%s didn't answer: check it's on power with Wake for network access on", h.Name)
	}
	fmt.Printf("%s is awake.\n", h.Name)
	return nil
}
