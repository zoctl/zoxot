package discover

import (
	"context"
	"net"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// Responder answers mDNS questions about this server on every LAN, next to
// whatever else (avahi, another app) listens on port 5353.
type Responder struct {
	host     Host
	hostname string
	logf     func(string, ...any)

	conn *net.UDPConn
	p    *ipv4.PacketConn

	mu     sync.Mutex
	zones  map[int]*zone // by interface index
	joined map[int]bool

	done chan struct{}
	once sync.Once
}

func reuse(network, address string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		if serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); serr != nil {
			return
		}
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
	})
	if err != nil {
		return err
	}
	return serr
}

// NewResponder starts answering for h, whose SRV record names hostname.
func NewResponder(h Host, hostname string, logf func(string, ...any)) (*Responder, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	lc := net.ListenConfig{Control: reuse}
	pc, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:5353")
	if err != nil {
		return nil, err
	}
	r := &Responder{host: h, hostname: hostname, logf: logf, conn: pc.(*net.UDPConn),
		zones: map[int]*zone{}, joined: map[int]bool{}, done: make(chan struct{})}
	r.p = ipv4.NewPacketConn(r.conn)
	_ = r.p.SetControlMessage(ipv4.FlagInterface, true)
	_ = r.p.SetMulticastTTL(255)
	_ = r.p.SetMulticastLoopback(true)
	r.refresh()
	go r.serve()
	go r.watch()
	return r, nil
}

// refresh joins the group on new interfaces and rebuilds each one's zone
// with its addresses. It announces whatever changed.
func (r *Responder) refresh() {
	zones := map[int]*zone{}
	for _, ifi := range lanInterfaces() {
		z, err := newZone(r.host, r.hostname, ipv4s(&ifi))
		if err != nil {
			r.logf("mdns: %v", err)
			return
		}
		r.mu.Lock()
		joined := r.joined[ifi.Index]
		r.mu.Unlock()
		if !joined {
			// A network it couldn't join hears nothing from it either:
			// announced there, it couldn't answer the questions after.
			if err := r.p.JoinGroup(&ifi, &net.UDPAddr{IP: mdnsGroup.Addr().AsSlice()}); err != nil {
				r.logf("mdns: join on %s: %v", ifi.Name, err)
				continue
			}
			r.mu.Lock()
			r.joined[ifi.Index] = true
			r.mu.Unlock()
		}
		zones[ifi.Index] = z
	}
	r.mu.Lock()
	old := r.zones
	r.zones = zones
	r.mu.Unlock()
	for idx, z := range zones {
		if o, ok := old[idx]; !ok || !slices.Equal(o.ips, z.ips) {
			r.announce(idx, z, false)
		}
	}
}

func (r *Responder) announce(idx int, z *zone, goodbye bool) {
	msg := z.announcement(goodbye)
	r.conn.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = r.p.WriteTo(msg, &ipv4.ControlMessage{IfIndex: idx}, net.UDPAddrFromAddrPort(mdnsGroup))
}

// watch announces again a second and three seconds in, as RFC 6762 8.3
// asks, then follows address changes.
func (r *Responder) watch() {
	for _, d := range []time.Duration{time.Second, 2 * time.Second} {
		select {
		case <-r.done:
			return
		case <-time.After(d):
		}
		r.mu.Lock()
		zones := maps(r.zones)
		r.mu.Unlock()
		for idx, z := range zones {
			r.announce(idx, z, false)
		}
	}
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-r.done:
			return
		case <-t.C:
			r.refresh()
		}
	}
}

func maps(m map[int]*zone) map[int]*zone {
	out := make(map[int]*zone, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (r *Responder) serve() {
	buf := make([]byte, 9000)
	group := net.UDPAddrFromAddrPort(mdnsGroup)
	for {
		n, cm, src, err := r.p.ReadFrom(buf)
		if err != nil {
			select {
			case <-r.done:
				return
			default:
			}
			r.logf("mdns: %v", err)
			time.Sleep(time.Second)
			continue
		}
		if cm == nil {
			continue
		}
		r.mu.Lock()
		z := r.zones[cm.IfIndex]
		r.mu.Unlock()
		u, ok := src.(*net.UDPAddr)
		if z == nil || !ok {
			continue
		}
		legacy := u.Port != mdnsPort
		// A unicast question gets a unicast answer only from the link
		// (RFC 6762 5.5): on a public interface anyone could ask for the
		// fingerprint, addresses and MACs, or bounce a bigger reply off a
		// forged source.
		if legacy && !onLink(cm.IfIndex, u.IP) {
			continue
		}
		reply := z.reply(buf[:n], legacy)
		if reply == nil {
			continue
		}
		r.conn.SetWriteDeadline(time.Now().Add(time.Second))
		if legacy {
			_, _ = r.p.WriteTo(reply, &ipv4.ControlMessage{IfIndex: cm.IfIndex}, u)
		} else {
			_, _ = r.p.WriteTo(reply, &ipv4.ControlMessage{IfIndex: cm.IfIndex}, group)
		}
	}
}

// onLink says ip is on one of interface idx's subnets.
func onLink(idx int, ip net.IP) bool {
	ifi, err := net.InterfaceByIndex(idx)
	if err != nil {
		return false
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.Contains(ip) {
			return true
		}
	}
	return false
}

// Close says goodbye on every network and stops answering.
func (r *Responder) Close() error {
	r.once.Do(func() {
		close(r.done)
		r.mu.Lock()
		zones := maps(r.zones)
		r.mu.Unlock()
		for idx, z := range zones {
			r.announce(idx, z, true)
		}
		r.conn.Close()
	})
	return nil
}

// allowBroadcast lets c send to broadcast addresses.
func allowBroadcast(c *net.UDPConn) {
	if rc, err := c.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1) })
	}
}
