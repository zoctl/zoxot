//go:build !darwin

package discover

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
)

// browse asks every LAN for zoxot servers and returns those that
// answer within wait, asking again for whatever the first answers left
// out.
func browse(ctx context.Context, wait time.Duration) ([]Host, error) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return nil, err
	}
	defer c.Close()
	p := ipv4.NewPacketConn(c)
	ifaces := lanInterfaces()
	if len(ifaces) == 0 {
		return nil, errors.New("discover: no network to look on")
	}
	var b [2]byte
	_, _ = rand.Read(b[:])
	id := binary.BigEndian.Uint16(b[:])
	dst := net.UDPAddrFromAddrPort(mdnsGroup)
	send := func(qs ...dnsmessage.Question) {
		msg := query(id, qs...)
		for _, ifi := range ifaces {
			if p.SetMulticastInterface(&ifi) == nil {
				c.SetWriteDeadline(time.Now().Add(time.Second))
				_, _ = p.WriteTo(msg, nil, dst)
			}
		}
	}
	start := time.Now()
	end := start.Add(wait)
	if d, ok := ctx.Deadline(); ok && d.Before(end) {
		end = d
	}
	followUp := start.Add(wait / 2)
	send(question(serviceName, dnsmessage.TypePTR))
	r := newRecords()
	buf := make([]byte, 9000)
	asked := false
	for {
		next := end
		if !asked && followUp.Before(end) {
			next = followUp
		}
		c.SetReadDeadline(next)
		n, _, err := c.ReadFromUDP(buf)
		if err == nil {
			r.add(buf[:n])
			continue
		}
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			return nil, err
		}
		if ctx.Err() != nil || !time.Now().Before(end) {
			break
		}
		if !asked {
			asked = true
			if qs := r.missing(); len(qs) > 0 {
				send(qs...)
			}
		}
	}
	return r.hosts(), nil
}
