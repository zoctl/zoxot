// Command zoxot lets a paired phone or tablet run, watch and type into
// terminal sessions on this computer.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/sys/unix"
	"zoxobit.com/zoxot/internal/discover"
	"zoxobit.com/zoxot/internal/host"
)

var version = "dev"

const defaultAddr = ":7703"

const usage = `zoxot runs terminal sessions you can pick up from the Zoxot app.

Usage:
  zoxot serve [-addr :7703] [-no-gtach] [-no-discovery]
                                          run the server the app talks to
  zoxot pair [-addr ADDR]                 show a one-time code for another device
  zoxot devices                           list paired devices
  zoxot revoke ID|NAME                    unpair a device
  zoxot new [-dir DIR] [COMMAND ...]      start a session here (default: your login shell);
                                          one argument is a shell line
  zoxot attach ID                         join a session (Ctrl-\ detaches)
  zoxot ls                                list sessions
  zoxot kill ID ...                       end sessions
  zoxot peers                             list zoxot servers on this network
  zoxot wake NAME                         wake a sleeping computer on this network
  zoxot service install [-addr ADDR]|uninstall|status
                                          run zoxot serve at login (launchd, systemd);
                                          installing again keeps the address
  zoxot version

zoxot serve advertises itself on the local network (Bonjour) so the app
finds it, and remembers the other zoxot servers it sees, so the app can ask
one of them to wake a computer that went to sleep.

State lives in ZOXOT_HOME (default: the user config folder's zoxot).
Sessions are gtach sessions: join one at the computer with gtach -a SOCKET.
`

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--internal-session" {
		if err := host.RunSession(); err != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "serve":
		err = serve(args)
	case "pair":
		err = pair(args)
	case "devices":
		err = devices(args)
	case "revoke":
		err = revoke(args)
	case "new":
		err = newSession(args)
	case "ls", "list":
		err = list(args)
	case "attach":
		err = attach(args)
	case "kill":
		err = kill(args)
	case "service":
		err = service(args)
	case "peers":
		err = peersCmd(args)
	case "wake":
		err = wakeCmd(args)
	case "version", "--version":
		fmt.Println(version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "zoxot: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if errors.Is(err, flag.ErrHelp) {
		// -h printed the flags: asked for, not a failure.
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "zoxot:", err)
		os.Exit(1)
	}
}

// parseFlags parses a subcommand that takes flags only: an argument left
// over is a mistake, and `zoxot serve 7703` quietly listened on :7703.
func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("zoxot %s takes no %q (flags go before it: -h lists them)", fs.Name(), fs.Arg(0))
	}
	return nil
}

func state() (host.State, error) {
	dir, err := host.DefaultStateDir()
	return host.State{Dir: dir}, err
}

func sessions(gtach bool) (*host.Sessions, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	g := ""
	if gtach {
		g = host.DefaultGtachDir()
	}
	// No fixed shell: each session starts the account's (LoginShell).
	return host.NewSessions(host.DefaultSocketDir(), g, exe, ""), nil
}

// updater installs releases over this binary. ZOXOT_RELEASES checks
// somewhere other than GitHub (laid out the same way), and "off" stops the
// checks.
func updater() *host.Updater {
	base := os.Getenv("ZOXOT_RELEASES")
	if base == "off" {
		return nil
	}
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		exe = ""
	}
	return &host.Updater{Releases: base, Current: version, Exe: exe}
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", defaultAddr, "listen address")
	noGtach := fs.Bool("no-gtach", false, "don't list gtach's own sessions")
	noDiscovery := fs.Bool("no-discovery", false, "don't advertise on the local network or look for other computers")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	st, err := state()
	if err != nil {
		return err
	}
	cert, fp, err := st.Certificate()
	if err != nil {
		return err
	}
	m, err := sessions(!*noGtach)
	if err != nil {
		return err
	}
	defer m.Close()
	m.Reap()
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	logger := log.New(os.Stderr, "", log.LstdFlags)
	peers := host.NewPeers(st, fp, logger)
	_, port, err := net.SplitHostPort(*addr)
	if err != nil {
		return err
	}
	r := &reach{port: port, bound: boundHost(*addr)}
	s := &host.Server{Auth: host.NewAuth(st, fp), Sessions: m, Version: version, Home: home, Log: logger, Peers: peers,
		Awake: host.KeepAwake(), Addrs: r.addrs, Agents: host.NewAgents(home), Updater: updater()}
	// With no cache folder there's nowhere for a pasted picture, and the
	// app is told so when one comes.
	if dir, err := host.DefaultFilesDir(); err == nil {
		s.Files = dir
	} else {
		logger.Printf("no folder for files from devices: %v", err)
	}
	srv := httpServer(*addr, s.Handler(), host.TLSConfig(cert))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s.StartPush(ctx)
	go m.PruneFinished(ctx)
	if runtime.GOOS == "darwin" {
		go keepLogShort(ctx, launchd{home: home}.logFile())
	}
	shutDown := make(chan struct{})
	go func() {
		defer close(shutDown)
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	logger.Printf("zoxot %s serving on %s (certificate %s)", version, *addr, fp)
	r.port = strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	advertised := make(chan struct{})
	if !*noDiscovery {
		lists := make(chan []string, 1)
		go func() {
			r.update()
			lists <- r.addrs()
			r.keep(ctx, func(l []string) {
				logger.Printf("addresses now %s", strings.Join(l, " "))
				select {
				case lists <- l:
				case <-ctx.Done():
				}
			})
		}()
		go func() {
			defer close(advertised)
			advertise(ctx, fp, ln.Addr().(*net.TCPAddr).Port, lists, logger)
		}()
		go peers.Run(ctx)
	} else {
		close(advertised)
		go func() {
			r.update()
			r.keep(ctx, nil)
		}()
	}
	err = srv.ServeTLS(ln, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		// ServeTLS returns as Shutdown starts: returning then, the process
		// ended before the open requests and the mDNS goodbye, and the
		// record stayed up on the network until it expired.
		<-shutDown
		select {
		case <-advertised:
		case <-time.After(2 * time.Second):
		}
		return nil
	}
	return err
}

// boundHost is the one address -addr listens on, or "" when it's every
// address this computer has.
func boundHost(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	if ip, err := netip.ParseAddr(h); err == nil && ip.IsUnspecified() {
		return ""
	}
	return h
}

// pairPort is the port the code's address says: -addr's, else the
// installed service's, else the default.
func pairPort(args []string) (string, error) {
	_, port, err := pairAddr(args)
	return port, err
}

// pairAddr is the host -addr binds to ("" for every address) and its port.
func pairAddr(args []string) (string, string, error) {
	fs := flag.NewFlagSet("pair", flag.ContinueOnError)
	addr := fs.String("addr", defaultAddr, "the address zoxot serve listens on (default: the installed service's)")
	if err := parseFlags(fs, args); err != nil {
		return "", "", err
	}
	if home, err := os.UserHomeDir(); err == nil {
		if svc, err := newService(home); err == nil {
			installedAddr(fs, addr, svc)
		}
	}
	_, port, err := net.SplitHostPort(*addr)
	return boundHost(*addr), port, err
}

func pair(args []string) error {
	bound, port, err := pairAddr(args)
	if err != nil {
		return err
	}
	st, err := state()
	if err != nil {
		return err
	}
	_, fp, err := st.Certificate()
	if err != nil {
		return err
	}
	before, err := st.Devices()
	if err != nil {
		return err
	}
	const ttl = 10 * time.Minute
	code, err := st.NewPairCode(ttl)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Only this run's code: a newer `zoxot pair` in another terminal keeps
	// its own.
	defer func() { _ = st.ClearPairCodeIf(code.Code) }()

	if !serving(bound, port, fp) {
		fmt.Printf("zoxot serve isn't answering on port %s: start it, or the device can't pair.\n\n", port)
	}
	addrs := reachable(bound, port)
	if !st.Claimed() {
		fmt.Println("No device is paired yet, so the first needs no code: in Zoxot, tap Pair")
		fmt.Println("Computer and pick this computer. Or:")
		fmt.Println()
	}
	fmt.Println("In Zoxot, tap Pair Computer, pick this computer under Nearby or enter")
	fmt.Println("its address, then type the code:")
	fmt.Println()
	fmt.Printf("  Address  %s\n", addrs[0])
	for _, a := range addrs[1:] {
		fmt.Printf("           %s\n", a)
	}
	fmt.Printf("  Code     %s\n", host.FormatCode(code.Code))
	fmt.Println()
	// The app keeps every address and uses whichever answers, so a device
	// paired at home still finds the computer over a VPN.
	q := url.Values{"host": {addrs[0]}, "code": {code.Code}, "fp": {fp}, "also": addrs[1:]}
	fmt.Printf("Or open this link on the device:\n\n  zoxot://pair?%s\n\n", q.Encode())
	fmt.Printf("The code works once and expires in %d minutes. Waiting...\n", int(ttl.Minutes()))

	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		now, err := st.Devices()
		if err == nil {
			for _, d := range now {
				if !slices.ContainsFunc(before, func(b host.Device) bool { return b.ID == d.ID }) {
					fmt.Printf("Paired %s.\n", d.Name)
					return nil
				}
			}
		}
		if err := codeGone(st, code, time.Now()); err != nil {
			return err
		}
	}
}

// codeGone says why code no longer pairs, or nil while it still does. The
// server clears an expired code at the next try, so expiry comes first, or
// it read as wrong guesses; and there's one code at a time, so another
// zoxot pair replaces this one's.
func codeGone(st host.State, code host.PairCode, now time.Time) error {
	if now.After(code.Expires) {
		return errors.New("the code expired: run zoxot pair again")
	}
	p, err := st.PairCode()
	switch {
	case errors.Is(err, os.ErrNotExist):
		return errors.New("the code was used up by wrong guesses: run zoxot pair again")
	case err == nil && p.Code != code.Code:
		return errors.New("another zoxot pair replaced this code: use the code it shows")
	}
	return nil
}

// reach keeps the addresses this computer answers at, for the app to
// remember: a network change or Tailscale coming up after zoxot changes
// them.
type reach struct {
	port string
	// bound is the one address serve listens on, if -addr names one.
	bound string
	mu    sync.Mutex
	list  []string
	// missed holds listed addresses the last look didn't find: a name
	// lookup that timed out once shouldn't readvertise twice.
	missed map[string]bool
}

const reachEvery = 2 * time.Minute

func (r *reach) addrs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.list
}

// update looks again and reports whether anything changed.
func (r *reach) update() bool { return r.merge(reachable(r.bound, r.port)) }

// reachable is where a device can reach serve: the one address -addr
// binds to, or every one this computer has.
func reachable(bound, port string) []string {
	if bound != "" {
		return []string{net.JoinHostPort(bound, port)}
	}
	return addresses(port)
}

// merge takes a new look: an address goes only when two looks in a row
// miss it.
func (r *reach) merge(now []string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	missed := map[string]bool{}
	next := slices.Clone(now)
	for _, a := range r.list {
		if !slices.Contains(now, a) && !r.missed[a] && r.list != nil {
			missed[a] = true
			next = append(next, a)
		}
	}
	r.missed = missed
	if slices.Equal(sorted(next), sorted(r.list)) {
		return false
	}
	r.list = next
	return true
}

func sorted(s []string) []string {
	s = slices.Clone(s)
	slices.Sort(s)
	return s
}

// keep looks again every few minutes until ctx ends, and calls changed
// with each new list.
func (r *reach) keep(ctx context.Context, changed func([]string)) {
	t := time.NewTicker(reachEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if r.update() && changed != nil {
			changed(r.addrs())
		}
	}
}

// advertise puts this server on the local network until ctx ends, so the
// app and other servers find it, and again whenever its addresses change.
func advertise(ctx context.Context, fp string, port int, addrs <-chan []string, logger *log.Logger) {
	var c io.Closer
	start := func(list []string) {
		if c != nil {
			c.Close()
			c = nil
		}
		h, hostname := host.Advertisement(fp, port, list)
		var err error
		if c, err = discover.Advertise(h, hostname, logger.Printf); err != nil {
			logger.Printf("not advertising on the local network: %v", err)
			c = nil
		}
	}
	for {
		select {
		case <-ctx.Done():
			if c != nil {
				c.Close()
			}
			return
		case list := <-addrs:
			start(list)
		}
	}
}

// serving checks that our own server answers with our certificate: at the
// one address it's bound to, else locally.
func serving(bound, port, fp string) bool {
	if bound == "" {
		bound = "127.0.0.1"
	}
	d := &net.Dialer{Timeout: time.Second}
	c, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(bound, port), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return false
	}
	defer c.Close()
	certs := c.ConnectionState().PeerCertificates
	return len(certs) > 0 && host.Fingerprint(certs[0].Raw) == fp
}

// addresses lists ways a device might reach this computer: its name first,
// then names its addresses resolve back to (a VPN's DNS, say), then the
// addresses themselves.
func addresses(port string) []string {
	var names, ips []string
	if name, err := os.Hostname(); err == nil && name != "" {
		if !strings.Contains(name, ".") {
			name += ".local"
		}
		names = append(names, name)
	}
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, _ := i.Addrs()
		var v4, v6 []string
		for _, a := range as {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.IsLinkLocalUnicast() || ipn.IP.IsLoopback() {
				continue
			}
			if ipn.IP.To4() != nil {
				v4 = append(v4, ipn.IP.String())
			} else {
				v6 = append(v6, ipn.IP.String())
			}
		}
		// IPv6 only where there's no IPv4: a network hands out several
		// short-lived IPv6 addresses that would bury the useful ones.
		if len(v4) > 0 {
			ips = append(ips, v4...)
		} else if len(v6) > 0 {
			ips = append(ips, v6[0])
		}
	}
	names = append(names, reverseNames(ips, 1500*time.Millisecond)...)
	if slices.ContainsFunc(ips, isTailscale) {
		if n := tailscaleName(); n != "" {
			names = append(names, n)
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, h := range append(names, ips...) {
		h = strings.TrimSuffix(h, ".")
		if h != "" && !seen[strings.ToLower(h)] {
			seen[strings.ToLower(h)] = true
			out = append(out, net.JoinHostPort(h, port))
		}
	}
	if len(out) == 0 {
		out = append(out, net.JoinHostPort("localhost", port))
	}
	return out
}

// reverseNames looks the addresses up in DNS within the timeout. A wrong
// name costs nothing: the app tries every address and pins the certificate.
var (
	tailscaleV4 = netip.MustParsePrefix("100.64.0.0/10")
	tailscaleV6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// isTailscale reports whether ip is in Tailscale's ranges.
func isTailscale(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && (tailscaleV4.Contains(a) || tailscaleV6.Contains(a))
}

// tailscaleName asks Tailscale for this computer's MagicDNS name, which a
// phone on the tailnet resolves from anywhere. Its address works too; the
// name survives a reinstall that changes it.
func tailscaleName() string {
	exe, err := exec.LookPath("tailscale")
	if err != nil {
		exe = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
		if _, err := os.Stat(exe); err != nil {
			return ""
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, exe, "status", "--json", "--peers=false").Output()
	if err != nil {
		return ""
	}
	var st struct {
		Self struct{ DNSName string }
	}
	if json.Unmarshal(out, &st) != nil {
		return ""
	}
	return strings.TrimSuffix(st.Self.DNSName, ".")
}

func reverseNames(ips []string, timeout time.Duration) []string {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var mu sync.Mutex
	found := make([][]string, len(ips))
	done := make(chan struct{}, len(ips))
	for i, ip := range ips {
		go func() {
			defer func() { done <- struct{}{} }()
			names, _ := net.DefaultResolver.LookupAddr(ctx, ip)
			mu.Lock()
			found[i] = names
			mu.Unlock()
		}()
	}
wait:
	for range ips {
		select {
		case <-done:
		case <-ctx.Done():
			break wait
		}
	}
	mu.Lock()
	defer mu.Unlock()
	return slices.Concat(found...)
}

func devices(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: zoxot devices")
	}
	st, err := state()
	if err != nil {
		return err
	}
	ds, err := st.Devices()
	if err != nil {
		return err
	}
	if len(ds) == 0 {
		fmt.Println("No paired devices. Pair one with zoxot pair.")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tNAME\tPAIRED\tLAST SEEN")
	for _, d := range ds {
		seen := "-"
		if !d.LastSeen.IsZero() {
			seen = d.LastSeen.Local().Format("2006-01-02 15:04")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", d.ID, d.Name, d.Added.Local().Format("2006-01-02"), seen)
	}
	return w.Flush()
}

func revoke(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: zoxot revoke ID|NAME")
	}
	st, err := state()
	if err != nil {
		return err
	}
	n, err := st.Revoke(args[0])
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("no device matches %q", args[0])
	}
	fmt.Printf("Unpaired %d device(s).\n", n)
	return nil
}

func newSession(args []string) error {
	fs := flag.NewFlagSet("new", flag.ContinueOnError)
	dir := fs.String("dir", "", "folder to start in (default: this one)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return err
		}
		*dir = wd
	}
	abs, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	m, err := sessions(false)
	if err != nil {
		return err
	}
	cols, rows := 120, 40
	if ws, err := unix.IoctlGetWinsize(int(os.Stdout.Fd()), unix.TIOCGWINSZ); err == nil && ws.Col > 0 && ws.Row > 0 {
		cols, rows = int(ws.Col), int(ws.Row)
	}
	s, err := m.Start(abs, commandLine(fs.Args()), cols, rows)
	if err != nil {
		return err
	}
	fmt.Printf("Started %s. Join it here with:\n\n  zoxot attach %s\n", s.ID, s.ID)
	return nil
}

// commandLine is what zoxot new runs: one argument is a shell line (`zoxot
// new 'make && make test'`), and more are a command and its arguments, each
// quoted, since the shell here already took their quotes off: `zoxot new vim
// "my notes.md"` opened my and notes.md.
func commandLine(args []string) string {
	if len(args) == 1 {
		return args[0]
	}
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = host.ShellQuote(a)
	}
	return strings.Join(q, " ")
}

func kill(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: zoxot kill ID [ID ...]")
	}
	m, err := sessions(true)
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range args {
		if err := m.Kill(id); errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("%s: no such session", id))
		} else if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

func list(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: zoxot ls")
	}
	m, err := sessions(true)
	if err != nil {
		return err
	}
	ss := m.Brief()
	if len(ss) == 0 {
		fmt.Println("No sessions.")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tFOLDER\tCOMMAND\tSOCKET")
	for _, s := range ss {
		c := s.Command
		if c == "" {
			c = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", s.ID, s.Dir, c, s.Socket)
	}
	return w.Flush()
}

// httpServer is the API's server. Request bodies get their own deadline in
// the handler: one on the whole server would end WebSockets.
func httpServer(addr string, h http.Handler, conf *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		TLSConfig:         conf,
		ReadHeaderTimeout: 10 * time.Second,
		// Idle keep-alive connections from anyone who can reach the port
		// were kept forever.
		IdleTimeout: 2 * time.Minute,
		ErrorLog:    log.New(io.Discard, "", 0),
	}
}
