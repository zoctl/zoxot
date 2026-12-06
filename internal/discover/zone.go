package discover

import (
	"net/netip"
	"strconv"
	"strings"
)

// parseZone reads the SRV and TXT records `dns-sd -Z` prints for Service.
// Hosts carry their SRV target for the address lookup.
func parseZone(out string) []Host {
	type entry struct {
		h      Host
		target string
		txt    []string
	}
	byName := map[string]*entry{}
	var order []string
	suffix := "." + Service
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, ";") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 || !strings.HasSuffix(f[0], suffix) {
			continue
		}
		name := unescapeLabel(strings.TrimSuffix(f[0], suffix))
		e := byName[name]
		if e == nil {
			e = &entry{h: Host{Name: name}}
			byName[name] = e
			order = append(order, name)
		}
		switch f[1] {
		case "SRV":
			if len(f) >= 6 {
				if p, err := strconv.Atoi(f[4]); err == nil {
					e.h.Port = p
				}
				e.target = f[5]
			}
		case "TXT":
			_, rest, _ := strings.Cut(line, "TXT")
			e.txt = quoted(rest)
		}
	}
	var hosts []Host
	for _, n := range order {
		e := byName[n]
		h := e.h
		port := h.Port
		if e.txt == nil || !ParseTXT(e.txt, &h) {
			continue
		}
		if port > 0 {
			h.Port = port
		}
		if h.Port == 0 {
			continue
		}
		h.target = e.target
		hosts = append(hosts, h)
	}
	return hosts
}

// quoted splits `"a" "b c" "d\"e"` into its strings.
func quoted(s string) []string {
	var out []string
	for {
		i := strings.IndexByte(s, '"')
		if i < 0 {
			return out
		}
		s = s[i+1:]
		var b strings.Builder
		closed := false
		for len(s) > 0 {
			c := s[0]
			s = s[1:]
			if c == '\\' && len(s) > 0 {
				b.WriteByte(s[0])
				s = s[1:]
				continue
			}
			if c == '"' {
				closed = true
				break
			}
			b.WriteByte(c)
		}
		if !closed {
			return out
		}
		out = append(out, b.String())
	}
}

// unescapeLabel undoes DNS escapes in a label: \032 is a space, \. a dot.
func unescapeLabel(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] != '\\' || i+1 == len(s):
			b.WriteByte(s[i])
		case i+4 <= len(s) && digits(s[i+1:i+4]):
			n, _ := strconv.Atoi(s[i+1 : i+4])
			b.WriteByte(byte(n))
			i += 3
		default:
			b.WriteByte(s[i+1])
			i++
		}
	}
	return b.String()
}

func digits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// parseAddrs reads the IPv4 addresses `dns-sd -G v4 host` printed for host.
func parseAddrs(out, host string) []netip.Addr {
	var ips []netip.Addr
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || f[1] != "Add" || !strings.EqualFold(f[4], host) {
			continue
		}
		if ip, err := netip.ParseAddr(f[5]); err == nil && ip.Is4() && !ip.IsLoopback() && !containsAddr(ips, ip) {
			ips = append(ips, ip)
		}
	}
	return ips
}
