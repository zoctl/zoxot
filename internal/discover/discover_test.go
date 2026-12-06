package discover

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func sample() Host {
	return Host{Name: "studio", Fingerprint: "abc_-123", Port: 7703,
		Addrs: []string{"studio.local", "10.0.0.2"}, MACs: []string{"AA:BB:CC:DD:EE:01"}}
}

func TestTXTRoundTrip(t *testing.T) {
	txt := TXT(sample())
	want := []string{"v=1", "fp=abc_-123", "port=7703", "addrs=studio.local,10.0.0.2", "mac=AA:BB:CC:DD:EE:01"}
	if !slices.Equal(txt, want) {
		t.Fatalf("TXT = %q, want %q", txt, want)
	}
	var h Host
	if !ParseTXT(txt, &h) {
		t.Fatal("ParseTXT rejected its own record")
	}
	if h.Fingerprint != "abc_-123" || h.Port != 7703 || !slices.Equal(h.Addrs, []string{"studio.local", "10.0.0.2"}) ||
		!slices.Equal(h.MACs, []string{"aa:bb:cc:dd:ee:01"}) {
		t.Fatalf("parsed %+v", h)
	}
}

func TestTXTRejectsOthers(t *testing.T) {
	for _, txt := range [][]string{{"fp=x"}, {"v=2", "fp=x"}, {"v=1"}} {
		var h Host
		if ParseTXT(txt, &h) {
			t.Errorf("accepted %q", txt)
		}
	}
}

func TestTXTListsStayWhole(t *testing.T) {
	h := sample()
	h.Addrs = nil
	for i := range 40 {
		h.Addrs = append(h.Addrs, strings.Repeat("a", 9)+string(rune('a'+i%26)))
	}
	for _, s := range TXT(h) {
		if len(s) > maxTXT {
			t.Fatalf("%d-byte TXT string", len(s))
		}
		if strings.HasPrefix(s, "addrs=") && strings.HasSuffix(s, ",") {
			t.Fatalf("cut list %q", s)
		}
	}
}

func TestInstanceName(t *testing.T) {
	for in, want := range map[string]string{"studio.local": "studio", "pi.example.com": "pi", "": "zoxot", "mac": "mac"} {
		if got := InstanceName(in); got != want {
			t.Errorf("InstanceName(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestBrowseHearsResponder runs a browse's records against a responder's
// replies: a one-shot PTR question, then what the browse thinks is missing.
func TestBrowseHearsResponder(t *testing.T) {
	z, err := newZone(sample(), "studio-host", []netip.Addr{netip.MustParseAddr("192.168.1.20")})
	if err != nil {
		t.Fatal(err)
	}
	reply := z.reply(query(7, question(serviceName, dnsmessage.TypePTR)), true)
	if reply == nil {
		t.Fatal("no reply to a PTR question")
	}
	var p dnsmessage.Parser
	h, err := p.Start(reply)
	if err != nil || h.ID != 7 || !h.Response {
		t.Fatalf("reply header %+v, %v", h, err)
	}
	r := newRecords()
	r.add(reply)
	if qs := r.missing(); len(qs) != 0 {
		t.Fatalf("still missing %v", qs)
	}
	hosts := r.hosts()
	if len(hosts) != 1 {
		t.Fatalf("hosts = %+v", hosts)
	}
	got := hosts[0]
	if got.Name != "studio" || got.Port != 7703 || got.Fingerprint != "abc_-123" ||
		!slices.Equal(got.IPs, []netip.Addr{netip.MustParseAddr("192.168.1.20")}) {
		t.Fatalf("host = %+v", got)
	}
}

// TestBrowseAsksForTheRest: a PTR alone leads to SRV and TXT questions,
// and the responder answers those.
func TestBrowseAsksForTheRest(t *testing.T) {
	z, _ := newZone(sample(), "studio-host", []netip.Addr{netip.MustParseAddr("192.168.1.20")})
	ptrOnly := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Answers: []dnsmessage.Resource{z.ptr(false)}}
	b, _ := ptrOnly.Pack()
	r := newRecords()
	r.add(b)
	qs := r.missing()
	if len(qs) != 2 {
		t.Fatalf("missing = %v", qs)
	}
	reply := z.reply(query(1, qs...), true)
	r.add(reply)
	if len(r.hosts()) != 1 || len(r.hosts()[0].IPs) != 1 {
		t.Fatalf("hosts = %+v", r.hosts())
	}
}

func TestResponderIgnoresOthers(t *testing.T) {
	z, _ := newZone(sample(), "studio-host", nil)
	if z.reply(query(1, question(name("_hap._tcp.local."), dnsmessage.TypePTR)), true) != nil {
		t.Fatal("answered for another service")
	}
	if reply := z.reply(query(1, question(metaName, dnsmessage.TypePTR)), false); reply == nil {
		t.Fatal("no answer to the service-type enumeration")
	}
	// A multicast reply has no ID or questions and flushes caches.
	var p dnsmessage.Parser
	h, _ := p.Start(z.reply(query(9, question(serviceName, dnsmessage.TypePTR)), false))
	qs, _ := p.AllQuestions()
	if h.ID != 0 || len(qs) != 0 {
		t.Fatalf("multicast reply echoed the query: %+v %v", h, qs)
	}
}

func TestGoodbyeZeroesTTLs(t *testing.T) {
	z, _ := newZone(sample(), "studio-host", []netip.Addr{netip.MustParseAddr("10.0.0.2")})
	var p dnsmessage.Parser
	if _, err := p.Start(z.announcement(true)); err != nil {
		t.Fatal(err)
	}
	_ = p.SkipAllQuestions()
	rs, err := p.AllAnswers()
	if err != nil || len(rs) != 4 {
		t.Fatalf("answers %d, %v", len(rs), err)
	}
	for _, r := range rs {
		if r.Header.TTL != 0 {
			t.Fatalf("%v has TTL %d", r.Header.Name, r.Header.TTL)
		}
	}
	r := newRecords()
	r.add(z.announcement(true))
	if len(r.instances) != 0 {
		t.Fatal("a goodbye added an instance")
	}
}

func TestMagicPacket(t *testing.T) {
	p, err := MagicPacket("01:23:45:67:89:ab")
	if err != nil || len(p) != 102 {
		t.Fatalf("%d bytes, %v", len(p), err)
	}
	if !bytes.Equal(p[:6], bytes.Repeat([]byte{0xff}, 6)) || !bytes.Equal(p[96:], []byte{1, 0x23, 0x45, 0x67, 0x89, 0xab}) {
		t.Fatalf("packet % x", p)
	}
	if _, err := MagicPacket("nope"); err == nil {
		t.Fatal("accepted a bad address")
	}
}

// What `dns-sd -Z _zoxot._tcp local` and `dns-sd -G v4` print.
const zoneOut = `Browsing for _zoxot._tcp.local
DATE: ---Sat 07 Nov 2026---
10:57:01.102  ...STARTING...

; To direct clients to browse a different domain, substitute that domain in place of '@'
lb._dns-sd._udp                                 PTR     @

_zoxot._tcp                                     PTR     My\032Mac._zoxot._tcp
My\032Mac._zoxot._tcp                           SRV     0 0 7703 my-mac.local. ; Replace with unicast FQDN of target host
My\032Mac._zoxot._tcp                           TXT     "v=1" "fp=abc" "port=7703" "addrs=my-mac.local,10.0.0.3" "mac=aa:bb:cc:dd:ee:ff"

_zoxot._tcp                                     PTR     pi._zoxot._tcp
pi._zoxot._tcp                                  SRV     0 0 7704 pi.local. ; Replace with unicast FQDN of target host
pi._zoxot._tcp                                  TXT     "v=1" "fp=def" "port=7704" "addrs=pi.local,10.0.0.4"

_zoxot._tcp                                     PTR     other._zoxot._tcp
other._zoxot._tcp                               SRV     0 0 80 other.local.
other._zoxot._tcp                               TXT     "hello"
`

func TestParseZone(t *testing.T) {
	hosts := parseZone(zoneOut)
	if len(hosts) != 2 {
		t.Fatalf("hosts %+v", hosts)
	}
	mac, pi := hosts[0], hosts[1]
	if mac.Name != "My Mac" || mac.Fingerprint != "abc" || mac.Port != 7703 || mac.target != "my-mac.local." ||
		!slices.Equal(mac.MACs, []string{"aa:bb:cc:dd:ee:ff"}) {
		t.Fatalf("mac %+v", mac)
	}
	if pi.Name != "pi" || pi.Port != 7704 || pi.target != "pi.local." {
		t.Fatalf("pi %+v", pi)
	}
	g := `Timestamp     A/R  Flags         IF  Hostname                               Address                                      TTL
10:57:03.617  Add  40000002      14  pi.local.                              10.0.0.4                                     120
10:57:03.618  Add  40000002      14  pi.local.                              10.0.0.4                                     120
10:57:03.619  Rmv  40000002      14  pi.local.                              10.0.0.9                                     120
`
	if ips := parseAddrs(g, "pi.local."); !slices.Equal(ips, []netip.Addr{netip.MustParseAddr("10.0.0.4")}) {
		t.Fatalf("ips %v", ips)
	}
	if q := quoted(` "a" "b \"c\"" "d`); !slices.Equal(q, []string{"a", `b "c"`}) {
		t.Fatalf("quoted %q", q)
	}
}

// A flood of records from anyone on the network is held to MaxHosts
// computers of maxIPs addresses each, and those already heard still update.
func TestBrowseCapsAFlood(t *testing.T) {
	r := newRecords()
	first, _ := newZone(sample(), "studio-host", []netip.Addr{netip.MustParseAddr("10.0.0.2")})
	r.add(first.reply(query(1, question(serviceName, dnsmessage.TypePTR)), true))
	for i := range 3 * MaxHosts {
		h := sample()
		h.Name, h.Fingerprint = fmt.Sprintf("fake%d", i), fmt.Sprintf("fp%d", i)
		z, err := newZone(h, fmt.Sprintf("fake-host%d", i), []netip.Addr{netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)})})
		if err != nil {
			t.Fatal(err)
		}
		r.add(z.reply(query(1, question(serviceName, dnsmessage.TypePTR)), true))
	}
	if len(r.instances) > MaxHosts || len(r.srv) > MaxHosts || len(r.txt) > MaxHosts || len(r.ips) > MaxHosts {
		t.Fatalf("kept %d instances, %d SRV, %d TXT, %d hosts' addresses", len(r.instances), len(r.srv), len(r.txt), len(r.ips))
	}
	if n := len(r.hosts()); n > MaxHosts || n == 0 {
		t.Fatalf("%d hosts", n)
	}
	var many []netip.Addr
	for i := range 3 * maxIPs {
		many = append(many, netip.AddrFrom4([4]byte{10, 0, 0, byte(10 + i)}))
	}
	again, _ := newZone(sample(), "studio-host", many)
	r.add(again.reply(query(1, question(serviceName, dnsmessage.TypePTR)), true))
	found := false
	for _, h := range r.hosts() {
		if h.Name == "studio" {
			found = true
			if len(h.IPs) != maxIPs {
				t.Fatalf("studio has %d addresses", len(h.IPs))
			}
		}
	}
	if !found {
		t.Fatal("the computer heard first was crowded out")
	}
	if got := capHosts(make([]Host, 3*MaxHosts)); len(got) != MaxHosts {
		t.Fatalf("capHosts kept %d", len(got))
	}
	if got := capIPs(many); len(got) != maxIPs || got[0] != many[0] {
		t.Fatalf("capIPs kept %v", got)
	}
	if got := capIPs(many[:2]); len(got) != 2 {
		t.Fatalf("capIPs of two kept %v", got)
	}
}

// A unicast question gets an answer only from the link it came in on.
func TestOnLink(t *testing.T) {
	ifs, err := net.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	lo := -1
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			lo = i.Index
			break
		}
	}
	if lo < 0 {
		t.Skip("no loopback interface")
	}
	if !onLink(lo, net.ParseIP("127.0.0.1")) {
		t.Error("127.0.0.1 isn't on the loopback link")
	}
	if onLink(lo, net.ParseIP("8.8.8.8")) {
		t.Error("8.8.8.8 is on the loopback link")
	}
	if onLink(1<<20, net.ParseIP("127.0.0.1")) {
		t.Error("an interface that doesn't exist answered")
	}
}

// A record heard without its addresses still gets its Wake-on-LAN packets,
// three rounds of them, though nothing can say it woke.
func TestWakeWithoutAddresses(t *testing.T) {
	sent := 0
	magic, wakeRound = func(Host) { sent++ }, time.Millisecond
	defer func() { magic, wakeRound = sendMagic, time.Second }()
	h := sample()
	h.IPs = nil
	asked := false
	if Wake(context.Background(), h, func(context.Context, string) bool { asked = true; return true }) || asked {
		t.Fatal("said it woke")
	}
	if sent != 3 {
		t.Fatalf("%d rounds of packets", sent)
	}
	// With an address, until it answers.
	sent = 0
	h.IPs = []netip.Addr{netip.MustParseAddr("10.0.0.2")}
	tries := 0
	if !Wake(context.Background(), h, func(context.Context, string) bool { tries++; return tries == 2 }) || sent != 2 {
		t.Fatalf("%d tries, %d rounds", tries, sent)
	}
}
