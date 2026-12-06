package host

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"sync"
	"time"

	"zoxobit.com/zoxot/internal/discover"
)

const (
	browseEvery = time.Minute
	// peerKeep is how long a computer stays known after it was last seen,
	// so one that sleeps all weekend can still be woken.
	peerKeep = 30 * 24 * time.Hour
	// wakeFor bounds one wake request; the app asks again until the
	// computer answers.
	wakeFor   = 10 * time.Second
	peersFile = "peers.json"
	// maxPeers bounds what the network can make this server remember.
	maxPeers = 64
)

// Peers are the other zoxot servers this one has seen on its networks. It
// remembers them on disk, so it can wake one that went to sleep before
// this server last started.
type Peers struct {
	State State
	// Self is this server's fingerprint, never a peer of itself.
	Self string
	Log  *log.Logger
	// Browse and Wake are the network calls; tests replace them.
	Browse func(ctx context.Context) ([]discover.Host, error)
	Wake   func(ctx context.Context, h discover.Host) bool
	// Verify checks an announcement against its certificate, and gives it
	// the network cards the computer itself says it has.
	Verify func(ctx context.Context, h discover.Host) (discover.Host, bool)

	mu    sync.Mutex
	hosts map[string]discover.Host
	// saved is when peers.json was last written: Seen alone changes it
	// every browse, which only needs saving now and then.
	saved time.Time
}

// NewPeers loads what was seen before.
func NewPeers(st State, self string, logger *log.Logger) *Peers {
	p := &Peers{State: st, Self: self, Log: logger, hosts: map[string]discover.Host{},
		Browse: func(ctx context.Context) ([]discover.Host, error) { return discover.Browse(ctx, 2*time.Second) }}
	p.Wake = func(ctx context.Context, h discover.Host) bool { return discover.Wake(ctx, h, Answers(h.Fingerprint)) }
	p.Verify = verifyHost
	var saved []discover.Host
	if err := st.readJSON(peersFile, &saved); err == nil {
		for _, h := range saved {
			p.hosts[h.Fingerprint] = h
		}
	}
	return p
}

// Answers checks that a zoxot server with certificate fp answers at addr.
func Answers(fp string) func(ctx context.Context, addr string) bool {
	return func(ctx context.Context, addr string) bool {
		d := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}}
		c, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return false
		}
		defer c.Close()
		certs := c.(*tls.Conn).ConnectionState().PeerCertificates
		return len(certs) > 0 && Fingerprint(certs[0].Raw) == fp
	}
}

// verifyHost says whether the computer answers with its certificate at one
// of the addresses it announced, with the network cards it says it has.
func verifyHost(ctx context.Context, h discover.Host) (discover.Host, bool) {
	for _, ip := range h.IPs {
		try, cancel := context.WithTimeout(ctx, 2*time.Second)
		macs, ok := hello(try, h.Fingerprint, netip.AddrPortFrom(ip, uint16(h.Port)).String())
		cancel()
		if ok {
			if macs != nil {
				h.MACs = macs
			}
			return h, true
		}
	}
	return h, false
}

// wakeMACs is the first 8 Ethernet addresses in list, as hello keeps them.
func wakeMACs(list []string) []string {
	macs := []string{}
	for _, m := range list {
		if hw, err := net.ParseMAC(m); err == nil && len(hw) == 6 && len(macs) < 8 {
			macs = append(macs, hw.String())
		}
	}
	return macs
}

// sameSet says a and b hold the same things, in any order: a browse lists
// addresses in the order their answers came, and a computer on two
// networks was changed, checked again (waking it behind a sleep proxy)
// and saved on every browse.
func sameSet[T comparable](a, b []T) bool {
	if len(a) != len(b) {
		return false
	}
	n := make(map[T]int, len(a))
	for _, x := range a {
		n[x]++
	}
	for _, x := range b {
		if n[x] == 0 {
			return false
		}
		n[x]--
	}
	return true
}

// hello asks the computer with certificate fp at addr for the network
// cards that wake it. The announcement's are anyone's word: one with the
// real computer's addresses, where it answers, and another machine's cards
// pointed every wake of it there. nil from a server older than this
// (404), which leaves the announcement's.
func hello(ctx context.Context, fp, addr string) ([]string, bool) {
	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || Fingerprint(cs.PeerCertificates[0].Raw) != fp {
				return errors.New("another computer's certificate")
			}
			return nil
		},
	}}}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+addr+"/v1/hello", nil)
	if err != nil {
		return nil, false
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		var b struct {
			MACs []string `json:"macs"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&b) != nil {
			return nil, false
		}
		return wakeMACs(b.MACs), true
	case http.StatusNotFound:
		return nil, true
	}
	return nil, false
}

// Run looks around every minute until ctx ends.
func (p *Peers) Run(ctx context.Context) {
	for {
		p.Refresh(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(browseEvery):
		}
	}
}

// Refresh browses once and takes in what answered.
func (p *Peers) Refresh(ctx context.Context) {
	found, err := p.Browse(ctx)
	if err != nil {
		if p.Log != nil && !errors.Is(err, context.Canceled) {
			p.Log.Printf("peers: %v", err)
		}
		return
	}
	// What's new or different, against what's known.
	p.mu.Lock()
	var news []discover.Host
	var same []discover.Host
	for _, h := range found {
		if h.Fingerprint == p.Self || h.Fingerprint == "" {
			continue
		}
		old, ok := p.hosts[h.Fingerprint]
		// A sleep proxy may answer without addresses; keep the last ones.
		inherited := len(h.IPs) == 0
		if inherited {
			h.IPs = old.IPs
		}
		if len(h.MACs) == 0 {
			h.MACs = old.MACs
		}
		if len(h.Addrs) == 0 {
			h.Addrs = old.Addrs
		}
		// The MACs as hello keeps them, which are what's known for a
		// verified one: an announcement's list with more than 8 differed
		// from it on every browse.
		changed := !ok || old.Name != h.Name || old.Port != h.Port || !sameSet(old.IPs, h.IPs) || !sameSet(old.Addrs, h.Addrs) ||
			!sameSet(wakeMACs(old.MACs), wakeMACs(h.MACs))
		switch {
		case changed && inherited:
			// No addresses of its own to check it at: verified at the old
			// ones, anyone's record passed as the real computer's, and
			// its MACs took the wake.
		case changed:
			news = append(news, h)
		default:
			same = append(same, h)
		}
	}
	p.mu.Unlock()
	// Anyone on the network can announce anything under any fingerprint:
	// a new or changed one counts only once the computer with that
	// certificate answers at its addresses. Otherwise a fake record could
	// point a peer's wake at another machine or fill the list.
	ok := make([]bool, len(news))
	var wg sync.WaitGroup
	// A few at a time: each is TLS dials to every address.
	slots := make(chan struct{}, 8)
	for i, h := range news {
		if len(h.IPs) == 0 {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			news[i], ok[i] = p.Verify(ctx, h)
		}()
	}
	wg.Wait()

	p.mu.Lock()
	defer p.mu.Unlock()
	changed := false
	for _, h := range same {
		if old, ok := p.hosts[h.Fingerprint]; ok {
			old.Seen = h.Seen
			p.hosts[h.Fingerprint] = old
		}
	}
	for i, h := range news {
		if !ok[i] {
			continue
		}
		p.hosts[h.Fingerprint] = h
		changed = true
	}
	for fp, h := range p.hosts {
		if time.Since(h.Seen) > peerKeep {
			delete(p.hosts, fp)
			changed = true
		}
	}
	for len(p.hosts) > maxPeers {
		// The longest unseen goes first.
		var oldest string
		for fp, h := range p.hosts {
			if oldest == "" || h.Seen.Before(p.hosts[oldest].Seen) {
				oldest = fp
			}
		}
		delete(p.hosts, oldest)
		changed = true
	}
	if changed || len(found) > 0 && time.Since(p.saved) > time.Hour {
		if p.State.writeJSON(peersFile, p.listLocked()) == nil {
			p.saved = time.Now()
		}
	}
}

func (p *Peers) listLocked() []discover.Host {
	out := make([]discover.Host, 0, len(p.hosts))
	for _, h := range p.hosts {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// List is every peer, by name.
func (p *Peers) List() []discover.Host {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.listLocked()
}

func (p *Peers) find(fp string) (discover.Host, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	h, ok := p.hosts[fp]
	return h, ok
}

var errNoPeer = errors.New("this computer hasn't seen that one on its network")

func (s *Server) peers(w http.ResponseWriter, r *http.Request) {
	type peer struct {
		Name        string    `json:"name"`
		Fingerprint string    `json:"fingerprint"`
		Seen        time.Time `json:"seen"`
		Wakeable    bool      `json:"wakeable"`
		// Port and Addrs let a device pair with a peer it can't see itself,
		// away from home over a VPN.
		Port  int      `json:"port,omitempty"`
		Addrs []string `json:"addrs,omitempty"`
	}
	out := []peer{}
	if s.Peers != nil {
		for _, h := range s.Peers.List() {
			out = append(out, peer{Name: h.Name, Fingerprint: h.Fingerprint, Seen: h.Seen, Wakeable: len(h.IPs) > 0,
				Port: h.Port, Addrs: h.Addrs})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"peers": out})
}

func (s *Server) wake(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Fingerprint string `json:"fingerprint"`
	}
	if !decode(w, r, &req) {
		return
	}
	if s.Peers == nil {
		writeError(w, http.StatusNotFound, errNoPeer)
		return
	}
	h, ok := s.Peers.find(req.Fingerprint)
	if !ok || len(h.IPs) == 0 {
		writeError(w, http.StatusNotFound, errNoPeer)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), wakeFor)
	defer cancel()
	awake := s.Peers.Wake(ctx, h)
	s.logf("wake %s: awake %v", h.Name, awake)
	writeJSON(w, http.StatusOK, map[string]bool{"awake": awake})
}

// Advertisement is this server's own record.
func Advertisement(fp string, port int, addrs []string) (discover.Host, string) {
	hostname, _ := os.Hostname()
	var plain []string
	for _, a := range addrs {
		if h, _, err := net.SplitHostPort(a); err == nil {
			plain = append(plain, h)
		}
	}
	return discover.Host{Name: discover.InstanceName(hostname), Fingerprint: fp, Port: port, Addrs: plain,
		MACs: discover.LocalMACs()}, hostname
}
