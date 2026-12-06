// Package discover finds zoxot servers on the local network with
// multicast DNS (DNS-SD service _zoxot._tcp), advertises this one, and
// wakes a sleeping one.
//
// A server's TXT record carries what the app and other servers need:
//
//	v=1                       the record's version
//	fp=...                    the certificate fingerprint the app pins
//	port=7703                 where it listens
//	addrs=name.local,10.0.0.2 ways to reach it, best first
//	mac=aa:bb:cc:dd:ee:ff     its network cards, for Wake-on-LAN
package discover

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Service is the DNS-SD service type.
const Service = "_zoxot._tcp"

// Host is one zoxot server seen on the network.
type Host struct {
	// Name is the DNS-SD instance name, the computer's name.
	Name        string       `json:"name"`
	Fingerprint string       `json:"fingerprint"`
	Port        int          `json:"port"`
	Addrs       []string     `json:"addrs,omitempty"`
	IPs         []netip.Addr `json:"ips,omitempty"`
	MACs        []string     `json:"macs,omitempty"`
	Seen        time.Time    `json:"seen"`

	// target is the SRV record's host name, while browsing.
	target string
}

// maxTXT is the most a TXT string holds.
const maxTXT = 255

// TXT encodes h as the strings of its TXT record. Lists stop short of
// overflowing their string rather than cut an entry in half.
func TXT(h Host) []string {
	list := func(key string, vs []string) string {
		s := key + "="
		for i, v := range vs {
			sep := ""
			if i > 0 {
				sep = ","
			}
			if len(s)+len(sep)+len(v) > maxTXT {
				break
			}
			s += sep + v
		}
		return s
	}
	out := []string{"v=1", "fp=" + h.Fingerprint, "port=" + strconv.Itoa(h.Port)}
	if len(h.Addrs) > 0 {
		out = append(out, list("addrs", h.Addrs))
	}
	if len(h.MACs) > 0 {
		out = append(out, list("mac", h.MACs))
	}
	return out
}

// ParseTXT fills h's fields from a TXT record. It reports false for a
// record that isn't a zoxot server's: no version 1 or no fingerprint.
func ParseTXT(txt []string, h *Host) bool {
	v1 := false
	for _, s := range txt {
		k, v, _ := strings.Cut(s, "=")
		switch strings.ToLower(k) {
		case "v":
			v1 = v == "1"
		case "fp":
			h.Fingerprint = v
		case "port":
			if p, err := strconv.Atoi(v); err == nil && p > 0 && p < 65536 {
				h.Port = p
			}
		case "addrs":
			h.Addrs = split(v)
		case "mac":
			h.MACs = nil
			for _, m := range split(v) {
				if hw, err := net.ParseMAC(m); err == nil && len(hw) == 6 {
					h.MACs = append(h.MACs, hw.String())
				}
			}
		}
	}
	return v1 && h.Fingerprint != ""
}

func split(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Local describes this computer for its TXT record: its LAN interfaces'
// hardware addresses. Point-to-point links (VPNs) have none worth waking.
func LocalMACs() []string {
	var out []string
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 || len(i.HardwareAddr) != 6 {
			continue
		}
		if len(ipv4s(&i)) == 0 {
			continue
		}
		if m := i.HardwareAddr.String(); !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}

// ipv4s lists ifi's IPv4 unicast addresses.
func ipv4s(ifi *net.Interface) []netip.Addr {
	addrs, _ := ifi.Addrs()
	var out []netip.Addr
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if ip = ip.Unmap(); ok && ip.Is4() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			out = append(out, ip)
		}
	}
	return out
}

// InstanceName makes a DNS-SD instance name from a host name: the first
// label, since a dot would start a new one.
func InstanceName(hostname string) string {
	n, _, _ := strings.Cut(strings.TrimSuffix(hostname, ".local"), ".")
	if n == "" {
		n = "zoxot"
	}
	if len(n) > 63 {
		n = n[:63]
	}
	return n
}
