package discover

import (
	"context"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// browse asks mDNSResponder through dns-sd. macOS's Local Network privacy
// stops a LaunchAgent's own multicast ("no route to host") without asking
// anyone, but not its requests to mDNSResponder.
func browse(ctx context.Context, wait time.Duration) ([]Host, error) {
	out, err := dnssd(ctx, wait, "-Z", Service, "local")
	if err != nil {
		return nil, err
	}
	// A dns-sd for each: a network full of fake records started hundreds.
	hosts := capHosts(parseZone(out))
	var wg sync.WaitGroup
	for i := range hosts {
		wg.Add(1)
		go func(h *Host, target string) {
			defer wg.Done()
			ips, _ := dnssd(ctx, time.Second, "-G", "v4", target)
			h.IPs = capIPs(parseAddrs(ips, target))
		}(&hosts[i], hosts[i].target)
	}
	wg.Wait()
	return hosts, nil
}

// dnssd runs dns-sd, which never exits by itself, for wait and returns
// what it printed.
func dnssd(ctx context.Context, wait time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/dns-sd", args...)
	var b strings.Builder
	cmd.Stdout = &b
	if err := cmd.Start(); err != nil {
		return "", err
	}
	_ = cmd.Wait()
	return b.String(), nil
}
