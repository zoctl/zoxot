package host

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func newKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := key.PublicKey.Bytes()
	return key, base64.StdEncoding.EncodeToString(raw)
}

func (h *harness) login(key *ecdsa.PrivateKey, device string) int {
	h.t.Helper()
	var ch struct{ Nonce string }
	h.do("GET", "/v1/challenge", nil, &ch)
	sum := sha256.Sum256(LoginMessage(h.fp, ch.Nonce, device))
	sig, _ := ecdsa.SignASN1(rand.Reader, key, sum[:])
	var out struct{ Token string }
	c := h.do("POST", "/v1/login", map[string]string{"device": device, "nonce": ch.Nonce, "signature": base64.StdEncoding.EncodeToString(sig)}, &out)
	if c == 200 {
		h.token = out.Token
	}
	return c
}

// The first device pairs without a code; every later one needs one.
func TestFirstDevicePairsWithoutCode(t *testing.T) {
	h := newHarness(t)
	key, pub := newKey(t)
	var paired struct{ Device string }
	if c := h.do("POST", "/v1/pair", map[string]string{"name": "Phone", "key": pub, "proof": ""}, &paired); c != 200 {
		t.Fatalf("first pair: %d", c)
	}
	if c := h.login(key, paired.Device); c != 200 {
		t.Fatalf("login: %d", c)
	}
	h.token = ""
	_, other := newKey(t)
	var e struct{ Error string }
	if c := h.do("POST", "/v1/pair", map[string]string{"name": "Stranger", "key": other, "proof": ""}, &e); c != 403 || !strings.Contains(e.Error, "zoxot pair") {
		t.Fatalf("second codeless pair: %d %q", c, e.Error)
	}
	// With a code the second device still pairs.
	code, err := h.state.NewPairCode(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	proof := PairProof(code.Code, h.fp, other, "Tablet")
	if c := h.do("POST", "/v1/pair", map[string]string{"name": "Tablet", "key": other, "proof": base64.StdEncoding.EncodeToString(proof)}, nil); c != 200 {
		t.Fatalf("pair with code: %d", c)
	}
	if d, _ := h.state.Devices(); len(d) != 2 {
		t.Fatalf("%d devices, want 2", len(d))
	}
	// Revoking them all doesn't open it up again.
	if _, err := h.state.Revoke("Phone"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.state.Revoke("Tablet"); err != nil {
		t.Fatal(err)
	}
	if c := h.do("POST", "/v1/pair", map[string]string{"name": "Stranger", "key": other, "proof": ""}, nil); c != 403 {
		t.Fatalf("codeless pair after revoking all: %d", c)
	}
}

func TestNearby(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:5000":         true,
		"[::1]:5000":             true,
		"192.168.1.20:5000":      true,
		"10.1.2.3:5000":          true,
		"100.64.0.9:5000":        true,
		"[fd7a:115c:a1e0::1]:80": true,
		"[fe80::1%en0]:80":       true,
		"[::ffff:10.0.0.1]:80":   true,
		"8.8.8.8:5000":           false,
		"[2001:db8::1]:80":       false,
		"nonsense":               false,
	} {
		if got := Nearby(addr); got != want {
			t.Errorf("Nearby(%s) = %v", addr, got)
		}
	}
	a := NewAuth(State{Dir: t.TempDir()}, "fp")
	_, pub := newKey(t)
	if _, err := a.Pair("Phone", pub, nil, false); !errors.Is(err, errNeedCode) {
		t.Fatalf("codeless pair from far away: %v", err)
	}
}

// A device moving to its iCloud key keeps its ID and loses the old key.
func TestRekey(t *testing.T) {
	h := newHarness(t)
	old, pub := newKey(t)
	var paired struct{ Device string }
	h.do("POST", "/v1/pair", map[string]string{"name": "Phone", "key": pub, "proof": ""}, &paired)
	if c := h.do("POST", "/v1/rekey", map[string]string{"key": pub}, nil); c != 401 {
		t.Fatalf("rekey without login: %d", c)
	}
	h.login(old, paired.Device)
	if c := h.do("POST", "/v1/rekey", map[string]string{"key": "bad"}, nil); c != 400 {
		t.Fatalf("rekey with a bad key: %d", c)
	}
	shared, sharedPub := newKey(t)
	if c := h.do("POST", "/v1/rekey", map[string]string{"key": sharedPub}, nil); c != 204 {
		t.Fatalf("rekey: %d", c)
	}
	// The answer may never have arrived: the old key works until the new
	// one logs in, and a second rekey from it keeps it working.
	h.token = ""
	if c := h.login(old, paired.Device); c != 200 {
		t.Fatalf("old key before the new one logged in: %d", c)
	}
	again, againPub := newKey(t)
	if c := h.do("POST", "/v1/rekey", map[string]string{"key": againPub}, nil); c != 204 {
		t.Fatalf("second rekey: %d", c)
	}
	h.token = ""
	if c := h.login(shared, paired.Device); c != 401 {
		t.Fatalf("the unheard key still logs in: %d", c)
	}
	if c := h.login(again, paired.Device); c != 200 {
		t.Fatalf("new key: %d", c)
	}
	h.token = ""
	if c := h.login(old, paired.Device); c != 401 {
		t.Fatalf("old key after the new one logged in: %d", c)
	}
}

func TestInfoAddrsAndPeers(t *testing.T) {
	h := newHarness(t)
	h.server.Addrs = func() []string { return []string{"box.local:7703", "100.64.0.9:7703"} }
	key, pub := newKey(t)
	var paired struct{ Device string }
	h.do("POST", "/v1/pair", map[string]string{"name": "Phone", "key": pub, "proof": ""}, &paired)
	h.login(key, paired.Device)
	var info struct{ Addrs []string }
	if c := h.do("GET", "/v1/info", nil, &info); c != 200 || len(info.Addrs) != 2 {
		t.Fatalf("info %d %+v", c, info)
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/usr/local/bin/pi":   "/usr/local/bin/pi",
		"/Users/a b/pi":       "'/Users/a b/pi'",
		"/x/it's/pi":          `'/x/it'\''s/pi'`,
		"/tmp/$(rm -rf ~)/pi": "'/tmp/$(rm -rf ~)/pi'",
	} {
		if got := ShellQuote(in); got != want {
			t.Errorf("ShellQuote(%q) = %s, want %s", in, got, want)
		}
	}
}

// A long or odd device name still pairs: the proof covers what was sent.
func TestPairProofCoversTheSentName(t *testing.T) {
	a := NewAuth(State{Dir: t.TempDir()}, "fp")
	_, pub := newKey(t)
	if _, err := a.Pair("First", pub, nil, true); err != nil {
		t.Fatal(err)
	}
	code, err := a.state.NewPairCode(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	name := " " + strings.Repeat("é", 70) + "\u200b "
	_, other := newKey(t)
	d, err := a.Pair(name, other, PairProof(code.Code, "fp", other, name), false)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != strings.Repeat("é", 64) {
		t.Fatalf("kept name %q", d.Name)
	}
}

// Nobody can run the challenges out: they used to be kept, 1024 at most,
// and a stranger asking in a loop locked every device out.
func TestChallengesDontRunOut(t *testing.T) {
	a := NewAuth(State{Dir: t.TempDir()}, "fp")
	key, pub := newKey(t)
	d, err := a.Pair("Phone", pub, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	for range 5000 {
		if _, err := a.Challenge(); err != nil {
			t.Fatal(err)
		}
	}
	login := func(nonce string) error {
		sum := sha256.Sum256(LoginMessage("fp", nonce, d.ID))
		sig, _ := ecdsa.SignASN1(rand.Reader, key, sum[:])
		_, _, err := a.Login(d.ID, nonce, sig)
		return err
	}
	n, _ := a.Challenge()
	if err := login(n); err != nil {
		t.Fatalf("login after 5000 challenges: %v", err)
	}
	if login(n) == nil {
		t.Fatal("a nonce logged in twice")
	}
	// One the server never made, or one past its minute, doesn't log in.
	forged := []byte(n)
	forged[3] ^= 1
	if login(string(forged)) == nil {
		t.Fatal("a forged nonce logged in")
	}
	old, _ := a.Challenge()
	a.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if login(old) == nil {
		t.Fatal("an expired nonce logged in")
	}
}

// A login writes LastSeen at most hourly, and never undoes a revoke.
func TestLoginsLeaveDevicesAlone(t *testing.T) {
	st := State{Dir: t.TempDir()}
	a := NewAuth(st, "fp")
	_, pub := newKey(t)
	d, err := a.Pair("Phone", pub, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a.touch(d.ID, now)
	before, _ := os.Stat(st.path("devices.json"))
	a.touch(d.ID, now.Add(time.Minute))
	after, _ := os.Stat(st.path("devices.json"))
	if !os.SameFile(before, after) {
		t.Fatal("a second login within the hour rewrote devices.json")
	}
	if n, err := st.Revoke(d.ID); n != 1 || err != nil {
		t.Fatalf("revoke: %d %v", n, err)
	}
	a.touch(d.ID, now.Add(2*time.Hour))
	if _, err := a.device(d.ID); !errors.Is(err, errBadLogin) {
		t.Fatalf("revoked device after a login wrote: %v", err)
	}
}

// A process that died between the key and the certificate doesn't wedge
// the next start.
func TestCertificateAfterAHalfMadeOne(t *testing.T) {
	st := State{Dir: t.TempDir()}
	if err := st.ensure(); err != nil {
		t.Fatal(err)
	}
	key := st.path("key.pem")
	if err := os.WriteFile(key, []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Minute)
	_ = os.Chtimes(key, old, old)
	if _, fp, err := st.Certificate(); err != nil || fp == "" {
		t.Fatalf("certificate: %q %v", fp, err)
	}
}

func TestRetiredKeyCantComeBack(t *testing.T) {
	h := newHarness(t)
	old, pub := newKey(t)
	var paired struct{ Device string }
	h.do("POST", "/v1/pair", map[string]string{"name": "Phone", "key": pub, "proof": ""}, &paired)
	h.login(old, paired.Device)
	oldToken := h.token
	shared, sharedPub := newKey(t)
	if c := h.do("POST", "/v1/rekey", map[string]string{"key": sharedPub}, nil); c != 204 {
		t.Fatalf("rekey: %d", c)
	}
	h.token = ""
	if c := h.login(shared, paired.Device); c != 200 {
		t.Fatalf("new key: %d", c)
	}
	// The old key's token is still in date, but its key is done: a rekey
	// from it put it back as the previous key.
	h.token = oldToken
	_, otherPub := newKey(t)
	if c := h.do("POST", "/v1/rekey", map[string]string{"key": otherPub}, nil); c == 204 {
		t.Fatal("a retired key's token rekeyed")
	}
	h.token = ""
	if c := h.login(old, paired.Device); c != 401 {
		t.Fatalf("retired key logged in: %d", c)
	}
	if c := h.login(shared, paired.Device); c != 200 {
		t.Fatalf("live key: %d", c)
	}
}

// A rekey to the key the device has already changes nothing: kept as its
// previous key too, its next login retired itself and every login after it
// failed until the server restarted.
func TestRekeyToTheSameKey(t *testing.T) {
	h := newHarness(t)
	key, pub := newKey(t)
	var paired struct{ Device string }
	h.do("POST", "/v1/pair", map[string]string{"name": "Phone", "key": pub, "proof": ""}, &paired)
	h.login(key, paired.Device)
	if c := h.do("POST", "/v1/rekey", map[string]string{"key": pub}, nil); c != 204 {
		t.Fatalf("rekey: %d", c)
	}
	for i := range 2 {
		h.token = ""
		if c := h.login(key, paired.Device); c != 200 {
			t.Fatalf("login %d after the rekey: %d", i, c)
		}
	}
}

// A login that read the device before a rekey changed it neither clears
// the previous key the rekey kept nor retires it.
func TestForgetPrevAfterARekey(t *testing.T) {
	st := State{Dir: t.TempDir()}
	a := NewAuth(st, "fp")
	if err := st.SaveDevices([]Device{{ID: "d", Name: "Phone", Key: "k3", Prev: "k1"}}); err != nil {
		t.Fatal(err)
	}
	if forgot, err := a.forgetPrev("d", "k2", "k1"); forgot || err != nil {
		t.Fatalf("forgot %v %v", forgot, err)
	}
	if d, _ := st.Devices(); d[0].Prev != "k1" {
		t.Fatalf("prev %q", d[0].Prev)
	}
	if forgot, err := a.forgetPrev("d", "k3", "k1"); !forgot || err != nil {
		t.Fatalf("forgot %v %v", forgot, err)
	}
}

// A code that took its last wrong guess takes no more, even when clearing
// pair.json didn't happen.
func TestPairAttemptsWithoutTheClear(t *testing.T) {
	st := State{Dir: t.TempDir()}
	a := NewAuth(st, "fp")
	if err := st.SaveDevices([]Device{}); err != nil {
		t.Fatal(err)
	}
	code, err := st.NewPairCode(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, pub := newKey(t)
	for range pairAttempts {
		_, _ = a.Pair("Tablet", pub, PairProof("AAAAAAAAAAAA", "fp", pub, "Tablet"), true)
	}
	// pair.json back as it was, as if removing it had failed.
	if err := st.writeJSON("pair.json", code); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Pair("Tablet", pub, PairProof(code.Code, "fp", pub, "Tablet"), true); !errors.Is(err, errNoCode) {
		t.Fatalf("the right code after the last guess: %v", err)
	}
}

// Only a login the device has to try again is a 401: the app answers one
// with another login, and a computer that can't read its devices said the
// device wasn't paired.
func TestLoginStatus(t *testing.T) {
	st := State{Dir: t.TempDir()}
	a := NewAuth(st, "fp")
	key, pub := newKey(t)
	d, err := a.Pair("Phone", pub, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	login := func() error {
		n, _ := a.Challenge()
		sum := sha256.Sum256(LoginMessage("fp", n, d.ID))
		sig, _ := ecdsa.SignASN1(rand.Reader, key, sum[:])
		_, _, err := a.Login(d.ID, n, sig)
		return err
	}
	_, _, err = a.Login("nobody", "nonce", nil)
	if c := authStatus(err); c != 401 {
		t.Fatalf("a stranger: %d %v", c, err)
	}
	if err := os.WriteFile(st.path("devices.json"), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := login(); err == nil || authStatus(err) != 500 {
		t.Fatalf("unreadable devices: %v", err)
	}
	if c := authStatus(errBusy); c != 503 {
		t.Fatalf("busy: %d", c)
	}
}

// A token is turned away with a 401 only when it's no good: devices that
// couldn't be read just then are a 503, or the app logged in again, failed,
// and showed that. A revoked device's tokens go at its next request, and a
// device logging in over and over keeps its newest few, not every token.
func TestCheckSaysWhy(t *testing.T) {
	st := State{Dir: t.TempDir()}
	a := NewAuth(st, "fp")
	key, pub := newKey(t)
	d, err := a.Pair("Phone", pub, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	login := func() string {
		n, _ := a.Challenge()
		sum := sha256.Sum256(LoginMessage("fp", n, d.ID))
		sig, _ := ecdsa.SignASN1(rand.Reader, key, sum[:])
		tok, _, err := a.Login(d.ID, n, sig)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	var tok string
	for range maxDeviceTokens + 8 {
		tok = login()
	}
	a.mu.Lock()
	n := len(a.tokens)
	a.mu.Unlock()
	if n > maxDeviceTokens {
		t.Fatalf("%d tokens kept", n)
	}
	s := &Server{Auth: a, Awake: &Awake{}}
	status := func() int {
		r := httptest.NewRequest("GET", "/v1/sessions", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		s.authed(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }).ServeHTTP(w, r)
		return w.Code
	}
	if c := status(); c != 200 {
		t.Fatalf("newest token: %d", c)
	}
	good, err := os.ReadFile(st.path("devices.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(st.path("devices.json"), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c := status(); c != 503 {
		t.Fatalf("unreadable devices: %d", c)
	}
	if err := os.WriteFile(st.path("devices.json"), good, 0o600); err != nil {
		t.Fatal(err)
	}
	if c := status(); c != 200 {
		t.Fatalf("readable again: %d", c)
	}
	if _, err := st.Revoke(d.ID); err != nil {
		t.Fatal(err)
	}
	if c := status(); c != 401 {
		t.Fatalf("revoked: %d", c)
	}
	a.mu.Lock()
	n = len(a.tokens)
	a.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d tokens left after the revoke", n)
	}
}

// A login with the old key that checked out just before a login with the
// new one retired it gets no token: the sweep that ended the old key's
// tokens had already run.
func TestRetiredKeyLosesTheRace(t *testing.T) {
	a := NewAuth(State{Dir: t.TempDir()}, "fp")
	now := time.Now()
	old, err := a.issue("dev", "k1", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.issue("dev", "k2", "k1", now); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.tokens[old]; ok {
		t.Fatal("the old key's token outlived its retirement")
	}
	if _, err := a.issue("dev", "k1", "", now); !errors.Is(err, errBadLogin) {
		t.Fatalf("a retired key's login: %v", err)
	}
	if _, err := a.issue("dev", "k2", "", now); err != nil {
		t.Fatalf("the new key's next login: %v", err)
	}
}
