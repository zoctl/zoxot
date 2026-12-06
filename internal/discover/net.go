package discover

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

// lanInterfaces lists the interfaces mDNS runs on: up, multicast, with an
// IPv4 address, and not loopback or a point-to-point VPN link.
func lanInterfaces() []net.Interface {
	ifaces, _ := net.Interfaces()
	var out []net.Interface
	for _, i := range ifaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagMulticast == 0 || i.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		if len(ipv4s(&i)) > 0 {
			out = append(out, i)
		}
	}
	return out
}

// Browse returns the zoxot servers that answer within wait.
func Browse(ctx context.Context, wait time.Duration) ([]Host, error) {
	hosts, err := browse(ctx, wait)
	now := time.Now().UTC()
	for i := range hosts {
		hosts[i].Seen = now
	}
	return hosts, err
}

// MagicPacket is the Wake-on-LAN packet for mac: six 0xff bytes, then the
// address sixteen times.
func MagicPacket(mac string) ([]byte, error) {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return nil, errors.New("discover: not an Ethernet address")
	}
	p := make([]byte, 0, 102)
	p = append(p, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	for range 16 {
		p = append(p, hw...)
	}
	return p, nil
}

// broadcasts lists where Wake-on-LAN packets go: the limited broadcast
// address and each LAN's own broadcast address.
func broadcasts() []netip.AddrPort {
	out := []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{255, 255, 255, 255}), 9)}
	for _, ifi := range lanInterfaces() {
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.To4() == nil || len(n.Mask) != net.IPv4len {
				continue
			}
			ip := n.IP.To4()
			var bc [4]byte
			for i := range bc {
				bc[i] = ip[i] | ^n.Mask[i]
			}
			out = append(out, netip.AddrPortFrom(netip.AddrFrom4(bc), 9))
		}
	}
	return out
}

// sendMagic sends h's Wake-on-LAN packets: broadcast, and straight to the
// addresses it was seen at, which a sleep proxy answers for.
func sendMagic(h Host) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return
	}
	defer c.Close()
	allowBroadcast(c)
	c.SetWriteDeadline(time.Now().Add(time.Second))
	dsts := broadcasts()
	for _, ip := range h.IPs {
		if ip.Is4() {
			dsts = append(dsts, netip.AddrPortFrom(ip, 9))
		}
	}
	for _, m := range h.MACs {
		p, err := MagicPacket(m)
		if err != nil {
			continue
		}
		for _, d := range dsts {
			_, _ = c.WriteToUDPAddrPort(p, d)
		}
	}
}

// magic sends h's Wake-on-LAN packets; tests count them.
var magic = sendMagic

// Wake tries to wake h until awake says it answers or ctx ends. Each round
// sends Wake-on-LAN packets and connects to h's port at each address it
// was seen at: on a network with a Bonjour sleep proxy (an Apple TV or
// HomePod), a connection to a sleeping Mac's advertised port wakes it.
func Wake(ctx context.Context, h Host, awake func(ctx context.Context, addr string) bool) bool {
	var addrs []string
	for _, ip := range h.IPs {
		addrs = append(addrs, netip.AddrPortFrom(ip, uint16(h.Port)).String())
	}
	if len(addrs) == 0 {
		// Wake-on-LAN needs only the cards: a record heard without its
		// addresses still gets them, though nothing says it woke.
		for round := range 3 {
			if round > 0 {
				select {
				case <-ctx.Done():
					return false
				case <-time.After(wakeRound):
				}
			}
			magic(h)
		}
		return false
	}
	for round := 0; ; round++ {
		if round < 3 {
			magic(h)
		}
		for _, a := range addrs {
			try, cancel := context.WithTimeout(ctx, 2*time.Second)
			ok := awake(try, a)
			cancel()
			if ok {
				return true
			}
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(wakeRound):
		}
	}
}

// wakeRound is the wait between Wake's rounds.
var wakeRound = time.Second
