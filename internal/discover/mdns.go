package discover

import (
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	mdnsPort = 5353
	// ttl is RFC 6762's recommendation for records naming a host.
	ttl = 120
	// legacyTTL caps TTLs in replies to one-shot queriers (RFC 6762 6.7).
	legacyTTL = 10
	// cacheFlush on a record's class says it replaces cached copies.
	cacheFlush = 0x8000
	// unicastQ on a question's class asks for a unicast answer.
	unicastQ = 0x8000
)

var mdnsGroup = netip.MustParseAddrPort("224.0.0.251:5353")

func name(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }

var (
	serviceName = name(Service + ".local.")
	metaName    = name("_services._dns-sd._udp.local.")
)

// zone is what a responder advertises: one instance of Service.
type zone struct {
	instance dnsmessage.Name // Name._zoxot._tcp.local.
	target   dnsmessage.Name // hostname.local.
	port     uint16
	txt      []string
	ips      []netip.Addr
}

func newZone(h Host, hostname string, ips []netip.Addr) (*zone, error) {
	inst, err := dnsmessage.NewName(InstanceName(h.Name) + "." + Service + ".local.")
	if err != nil {
		return nil, err
	}
	target, err := dnsmessage.NewName(InstanceName(hostname) + ".local.")
	if err != nil {
		return nil, err
	}
	if h.Port <= 0 || h.Port > 65535 {
		return nil, errors.New("discover: bad port")
	}
	return &zone{instance: inst, target: target, port: uint16(h.Port), txt: TXT(h), ips: ips}, nil
}

func equal(a, b dnsmessage.Name) bool { return strings.EqualFold(a.String(), b.String()) }

func hdr(n dnsmessage.Name, t dnsmessage.Type, unique bool, legacy bool) dnsmessage.ResourceHeader {
	class := dnsmessage.ClassINET
	if unique && !legacy {
		class |= cacheFlush
	}
	h := dnsmessage.ResourceHeader{Name: n, Type: t, Class: class, TTL: ttl}
	if legacy {
		h.TTL = legacyTTL
	}
	return h
}

func (z *zone) ptr(legacy bool) dnsmessage.Resource {
	return dnsmessage.Resource{Header: hdr(serviceName, dnsmessage.TypePTR, false, legacy), Body: &dnsmessage.PTRResource{PTR: z.instance}}
}

func (z *zone) srv(legacy bool) dnsmessage.Resource {
	return dnsmessage.Resource{Header: hdr(z.instance, dnsmessage.TypeSRV, true, legacy), Body: &dnsmessage.SRVResource{Target: z.target, Port: z.port}}
}

func (z *zone) text(legacy bool) dnsmessage.Resource {
	return dnsmessage.Resource{Header: hdr(z.instance, dnsmessage.TypeTXT, true, legacy), Body: &dnsmessage.TXTResource{TXT: z.txt}}
}

func (z *zone) addrs(legacy bool) []dnsmessage.Resource {
	var out []dnsmessage.Resource
	for _, ip := range z.ips {
		if ip.Is4() {
			out = append(out, dnsmessage.Resource{Header: hdr(z.target, dnsmessage.TypeA, true, legacy), Body: &dnsmessage.AResource{A: ip.As4()}})
		}
	}
	return out
}

// all is the whole zone, for announcements and goodbyes.
func (z *zone) all() []dnsmessage.Resource {
	return append([]dnsmessage.Resource{z.ptr(false), z.srv(false), z.text(false)}, z.addrs(false)...)
}

// answer works out the answers to qs, and the records a querier will want
// next as additionals.
func (z *zone) answer(qs []dnsmessage.Question, legacy bool) (ans, add []dnsmessage.Resource) {
	want := func(q dnsmessage.Question, t dnsmessage.Type) bool {
		return q.Type == t || q.Type == dnsmessage.TypeALL
	}
	for _, q := range qs {
		if q.Class&^unicastQ != dnsmessage.ClassINET && q.Class&^unicastQ != dnsmessage.ClassANY {
			continue
		}
		switch {
		case equal(q.Name, metaName) && want(q, dnsmessage.TypePTR):
			ans = append(ans, dnsmessage.Resource{Header: hdr(metaName, dnsmessage.TypePTR, false, legacy),
				Body: &dnsmessage.PTRResource{PTR: serviceName}})
		case equal(q.Name, serviceName) && want(q, dnsmessage.TypePTR):
			ans = append(ans, z.ptr(legacy))
			add = append(add, z.srv(legacy), z.text(legacy))
			add = append(add, z.addrs(legacy)...)
		case equal(q.Name, z.instance):
			if want(q, dnsmessage.TypeSRV) {
				ans = append(ans, z.srv(legacy))
			}
			if want(q, dnsmessage.TypeTXT) {
				ans = append(ans, z.text(legacy))
			}
			if len(ans) > 0 {
				add = append(add, z.addrs(legacy)...)
			}
		case equal(q.Name, z.target) && want(q, dnsmessage.TypeA):
			ans = append(ans, z.addrs(legacy)...)
		}
	}
	if len(ans) == 0 {
		return nil, nil
	}
	return ans, add
}

// reply is the response to one query, or nil when there's nothing to say.
// legacy means it came from a one-shot querier's own port: echo its ID and
// questions and send it straight back.
func (z *zone) reply(msg []byte, legacy bool) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || h.Response || h.OpCode != 0 {
		return nil
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) == 0 {
		return nil
	}
	ans, add := z.answer(qs, legacy)
	if len(ans) == 0 {
		return nil
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{Response: true, Authoritative: true}, Answers: ans, Additionals: add}
	if legacy {
		m.ID, m.Questions = h.ID, qs
	}
	out, err := m.Pack()
	if err != nil {
		return nil
	}
	return out
}

// announcement is an unsolicited response with the whole zone; with
// goodbye, every TTL is 0 so the records go away.
func (z *zone) announcement(goodbye bool) []byte {
	rs := z.all()
	if goodbye {
		for i := range rs {
			rs[i].Header.TTL = 0
		}
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{Response: true, Authoritative: true}, Answers: rs}
	out, _ := m.Pack()
	return out
}

// query asks for qs, as a one-shot querier.
func query(id uint16, qs ...dnsmessage.Question) []byte {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: id}, Questions: qs}
	out, _ := m.Pack()
	return out
}

func question(n dnsmessage.Name, t dnsmessage.Type) dnsmessage.Question {
	return dnsmessage.Question{Name: n, Type: t, Class: dnsmessage.ClassINET}
}

// records is what a browse has heard so far.
type records struct {
	instances map[string]string                 // instance names from PTRs, by key
	srv       map[string]dnsmessage.SRVResource // by instance
	txt       map[string][]string               // by instance
	ips       map[string][]netip.Addr           // by target host
}

func newRecords() *records {
	return &records{instances: map[string]string{}, srv: map[string]dnsmessage.SRVResource{},
		txt: map[string][]string{}, ips: map[string][]netip.Addr{}}
}

func key(n dnsmessage.Name) string { return strings.ToLower(n.String()) }

// add takes in one response's records.
func (r *records) add(msg []byte) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || !h.Response {
		return
	}
	if err := p.SkipAllQuestions(); err != nil {
		return
	}
	var all []dnsmessage.Resource
	for _, section := range []func() ([]dnsmessage.Resource, error){p.AllAnswers, p.AllAuthorities, p.AllAdditionals} {
		rs, err := section()
		all = append(all, rs...)
		if err != nil {
			break
		}
	}
	// Anyone on the network can answer, as often as they like: the maps
	// are capped so a flood can't grow them, or the work done for each.
	for _, rr := range all {
		switch b := rr.Body.(type) {
		case *dnsmessage.PTRResource:
			if equal(rr.Header.Name, serviceName) && rr.Header.TTL > 0 && len(r.instances) < MaxHosts {
				r.instances[key(b.PTR)] = b.PTR.String()
			}
		case *dnsmessage.SRVResource:
			if k := key(rr.Header.Name); has(r.srv, k) || len(r.srv) < MaxHosts {
				r.srv[k] = *b
			}
		case *dnsmessage.TXTResource:
			if k := key(rr.Header.Name); has(r.txt, k) || len(r.txt) < MaxHosts {
				r.txt[k] = b.TXT
			}
		case *dnsmessage.AResource:
			k, ip := key(rr.Header.Name), netip.AddrFrom4(b.A)
			if !has(r.ips, k) && len(r.ips) >= MaxHosts {
				continue
			}
			if !containsAddr(r.ips[k], ip) && len(r.ips[k]) < maxIPs {
				r.ips[k] = append(r.ips[k], ip)
			}
		}
	}
}

// MaxHosts caps the computers one browse takes in, and maxIPs the
// addresses of each.
const (
	MaxHosts = 64
	maxIPs   = 8
)

// capHosts and capIPs hold a browse that heard too much to the caps.
func capHosts(h []Host) []Host { return h[:min(len(h), MaxHosts)] }

func capIPs(ips []netip.Addr) []netip.Addr { return ips[:min(len(ips), maxIPs)] }

func has[V any](m map[string]V, k string) bool {
	_, ok := m[k]
	return ok
}

func containsAddr(list []netip.Addr, ip netip.Addr) bool {
	for _, a := range list {
		if a == ip {
			return true
		}
	}
	return false
}

// missing lists the questions that would complete what's been heard.
func (r *records) missing() []dnsmessage.Question {
	var qs []dnsmessage.Question
	for inst, full := range r.instances {
		n, err := dnsmessage.NewName(full)
		if err != nil {
			continue
		}
		if _, ok := r.srv[inst]; !ok {
			qs = append(qs, question(n, dnsmessage.TypeSRV))
		}
		if _, ok := r.txt[inst]; !ok {
			qs = append(qs, question(n, dnsmessage.TypeTXT))
		}
		if s, ok := r.srv[inst]; ok && len(r.ips[key(s.Target)]) == 0 {
			qs = append(qs, question(s.Target, dnsmessage.TypeA))
		}
	}
	return qs
}

// hosts turns what's been heard into servers.
func (r *records) hosts() []Host {
	var out []Host
	for inst, full := range r.instances {
		txt, ok := r.txt[inst]
		if !ok {
			continue
		}
		h := Host{Name: instanceLabel(full)}
		if !ParseTXT(txt, &h) {
			continue
		}
		if s, ok := r.srv[inst]; ok {
			h.Port = int(s.Port)
			h.IPs = r.ips[key(s.Target)]
		}
		if h.Port == 0 {
			continue
		}
		out = append(out, h)
	}
	return out
}

// instanceLabel is the instance part of a full service instance name.
func instanceLabel(full string) string {
	suffix := "." + Service + ".local."
	if len(full) > len(suffix) && strings.EqualFold(full[len(full)-len(suffix):], suffix) {
		return full[:len(full)-len(suffix)]
	}
	return full
}
