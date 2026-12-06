package host

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	pairAttempts = 5
	nonceTTL     = time.Minute
	tokenTTL     = 24 * time.Hour
	maxTokens    = 4096
	// maxDeviceTokens is how many live tokens one device keeps.
	maxDeviceTokens = 32
	// seenEvery is how stale LastSeen gets before a login writes it: every
	// login rewrote devices.json.
	seenEvery = time.Hour
)

// PairProof is what a device sends to prove it knows the pairing code. It
// binds the code to the certificate the device saw, so a man in the middle
// who relays the code gets a proof for its own certificate, which the real
// host rejects, and the phone never pins the wrong one.
func PairProof(code, fingerprint, key, name string) []byte {
	m := hmac.New(sha256.New, []byte(NormalizeCode(code)))
	m.Write([]byte("zoxot-pair-v1\n" + fingerprint + "\n" + key + "\n" + name))
	return m.Sum(nil)
}

// LoginMessage is what a device signs with its key to log in.
func LoginMessage(fingerprint, nonce, device string) []byte {
	return []byte("zoxot-login-v1\n" + fingerprint + "\n" + nonce + "\n" + device)
}

type token struct {
	device  string
	expires time.Time
	// The key that logged in, which a rekey keeps for a while.
	key string
}

// Auth pairs devices and turns signed challenges into bearer tokens. Tokens
// only ever travel inside the pinned TLS connection.
type Auth struct {
	state       State
	fingerprint string
	now         func() time.Time

	mu       sync.Mutex
	failures map[string]int
	// used holds nonces that logged in, until they expire. Nonces
	// themselves are kept nowhere: the server held each one it handed out,
	// up to 1024, and anyone who could reach the port kept that full and
	// every login refused.
	used     map[string]time.Time
	nonceKey []byte
	tokens   map[string]token
	// retired is each device's key a login with its new one retired: a
	// login with the old key that checked out just before mustn't get a
	// token after the sweep that ended the old key's.
	retired map[string]string

	// devices.json as last read, while its size and time stay the same: it
	// was read and parsed on every request.
	cacheMu     sync.Mutex
	cache       []Device
	cacheSize   int64
	cacheMod    time.Time
	cacheIno    uint64
	cacheLoaded bool
}

func NewAuth(state State, fingerprint string) *Auth {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return &Auth{state: state, fingerprint: fingerprint, now: time.Now, nonceKey: key,
		failures: map[string]int{}, used: map[string]time.Time{}, tokens: map[string]token{},
		retired: map[string]string{}}
}

// devices is the paired devices, read again only when the file changed.
// loadDevices is the cached list itself, read again when the file changes;
// callers don't change it. Every logged-in request looks itself up here,
// which copied the whole list each time.
func (a *Auth) loadDevices() ([]Device, error) {
	info, err := os.Stat(a.state.path("devices.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// Every save is a rename, so a new file is a new inode too.
	var ino uint64
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		ino = uint64(st.Ino)
	}
	a.cacheMu.Lock()
	defer a.cacheMu.Unlock()
	if a.cacheLoaded && info.Size() == a.cacheSize && info.ModTime().Equal(a.cacheMod) && ino == a.cacheIno {
		return a.cache, nil
	}
	d, err := a.state.Devices()
	if err != nil {
		return nil, err
	}
	a.cache, a.cacheSize, a.cacheMod, a.cacheIno, a.cacheLoaded = d, info.Size(), info.ModTime(), ino, true
	return d, nil
}

var (
	errNoCode    = errors.New("no pairing code is active: run zoxot pair on the computer")
	errNeedCode  = errors.New("this computer needs a code: run zoxot pair on it and type the code it shows")
	errWrongCode = errors.New("that code didn't match: check it, or run zoxot pair again")
	errBadKey    = errors.New("the device key isn't a P-256 public key")
	errBadLogin  = errors.New("this device isn't paired with this computer any more")
	errChallenge = errors.New("the login challenge expired: try again")
	errBusy      = errors.New("too many logins at once")
)

// Pair adds a device. The first device needs no code when it comes from
// nearby (see Nearby): first come, first served, the way a new router or
// printer takes its first owner. After that a device proves it knows the
// code `zoxot pair` shows; the owner's other devices share the first one's
// key through iCloud Keychain and never pair.
func (a *Auth) Pair(name, key string, proof []byte, nearby bool) (Device, error) {
	// The proof covers the name as the device sent it; the name kept is tidied.
	sent := name
	name = strings.TrimSpace(cleanText(name))
	if name == "" {
		name = "Device"
	}
	if utf8.RuneCountInString(name) > 64 {
		name = string([]rune(name)[:64])
	}
	if _, err := parseKey(key); err != nil {
		return Device{}, errBadKey
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(proof) == 0 {
		devices, err := a.state.Devices()
		if err != nil {
			return Device{}, err
		}
		if !nearby || len(devices) > 0 || a.state.Claimed() {
			return Device{}, errNeedCode
		}
		return a.add(name, key)
	}
	code, err := a.state.PairCode()
	// Each clear below is of this code only: a zoxot pair run since it was
	// read made a newer one, which stays.
	if err == nil && a.now().After(code.Expires) {
		_ = a.state.ClearPairCodeIf(code.Code)
		delete(a.failures, code.Code)
		return Device{}, errNoCode
	}
	if errors.Is(err, os.ErrNotExist) {
		return Device{}, errNoCode
	}
	if err != nil {
		return Device{}, err
	}
	// Failures for codes since replaced are no use to anyone.
	for c := range a.failures {
		if c != code.Code {
			delete(a.failures, c)
		}
	}
	// A code that took its last wrong guess is done even when clearing
	// pair.json failed: the count, not the file, stops the guessing.
	if a.failures[code.Code] >= pairAttempts {
		_ = a.state.ClearPairCodeIf(code.Code)
		return Device{}, errNoCode
	}
	want := PairProof(code.Code, a.fingerprint, key, sent)
	if subtle.ConstantTimeCompare(want, proof) != 1 {
		a.failures[code.Code]++
		if a.failures[code.Code] >= pairAttempts {
			_ = a.state.ClearPairCodeIf(code.Code)
		}
		return Device{}, errWrongCode
	}
	d, err := a.add(name, key)
	if err != nil {
		return Device{}, err
	}
	delete(a.failures, code.Code)
	// The device is added: failing here told the phone pairing failed,
	// and it never kept the device it was.
	_ = a.state.ClearPairCodeIf(code.Code)
	return d, nil
}

// Nearby says a pairing comes from this computer, its network or a VPN
// (private, link-local, Tailscale's CGNAT and ULA addresses), not from the
// internet, for a computer that has a public address.
func Nearby(remote string) bool {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return false
	}
	a := ap.Addr().Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func (a *Auth) add(name, key string) (Device, error) {
	d := Device{ID: randomID(16), Name: name, Key: key, Added: a.now().UTC()}
	return d, a.state.UpdateDevices(func(devices []Device) ([]Device, error) { return append(devices, d), nil })
}

// Rekey replaces the key of the device logged in with token t, for a device
// moving its key to iCloud Keychain so the owner's other devices can use it.
// The key that logged in keeps working until the new one logs in, so a
// device that never heard the answer isn't locked out.
func (a *Auth) Rekey(t, key string) error {
	if _, err := parseKey(key); err != nil {
		return errBadKey
	}
	a.mu.Lock()
	v, ok := a.tokens[t]
	a.mu.Unlock()
	if !ok || a.now().After(v.expires) {
		return errBadLogin
	}
	return a.state.UpdateDevices(func(devices []Device) ([]Device, error) {
		for i := range devices {
			if devices[i].ID != v.device {
				continue
			}
			// The key it has already: kept as Prev too, its next login
			// retired itself and every login after failed.
			if key == devices[i].Key {
				return nil, errUnchanged
			}
			switch v.key {
			case devices[i].Key:
				devices[i].Prev, devices[i].Key = devices[i].Key, key
			case devices[i].Prev:
				// Logged in with the key on its way out: the live one is
				// replaced and the old one stays until the new one logs in.
				devices[i].Key = key
			default:
				// A key already retired can't bring itself back.
				return nil, errBadLogin
			}
			return devices, nil
		}
		return nil, errBadLogin
	})
}

func parseKey(key string) (*ecdsa.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return nil, err
	}
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
}

// Challenge returns a one-time nonce for Login: 16 random bytes and when it
// expires, signed with a key this process made, so nothing's kept until a
// login uses it.
func (a *Auth) Challenge() (string, error) {
	b := make([]byte, 24, 56)
	if _, err := rand.Read(b[:16]); err != nil {
		return "", err
	}
	binary.BigEndian.PutUint64(b[16:], uint64(a.now().Add(nonceTTL).Unix()))
	return base64.RawURLEncoding.EncodeToString(a.signNonce(b)), nil
}

func (a *Auth) signNonce(b []byte) []byte {
	m := hmac.New(sha256.New, a.nonceKey)
	m.Write(b[:24])
	return m.Sum(b[:24])
}

// nonceExpiry checks a nonce is one of ours and says when it expires.
func (a *Auth) nonceExpiry(nonce string) (time.Time, bool) {
	b, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil || len(b) != 56 || !hmac.Equal(a.signNonce(append([]byte(nil), b[:24]...)), b) {
		return time.Time{}, false
	}
	return time.Unix(int64(binary.BigEndian.Uint64(b[16:24])), 0), true
}

// Login checks a device's signature over a nonce and returns a token.
func (a *Auth) Login(device, nonce string, sig []byte) (string, time.Time, error) {
	now := a.now()
	exp, ok := a.nonceExpiry(nonce)
	// The lock covers the nonce and the tokens, not the signature checks
	// and file writes: held over those, one login stalled every request.
	a.mu.Lock()
	for n, e := range a.used {
		if now.After(e) {
			delete(a.used, n)
		}
	}
	if _, again := a.used[nonce]; !ok || again || now.After(exp) {
		a.mu.Unlock()
		return "", time.Time{}, errChallenge
	}
	a.used[nonce] = exp
	a.mu.Unlock()
	release := func() {
		a.mu.Lock()
		delete(a.used, nonce)
		a.mu.Unlock()
	}
	d, err := a.device(device)
	if err != nil {
		release()
		return "", time.Time{}, err
	}
	sum := sha256.Sum256(LoginMessage(a.fingerprint, nonce, device))
	verifies := func(key string) bool {
		pub, err := parseKey(key)
		return err == nil && ecdsa.VerifyASN1(pub, sum[:], sig)
	}
	used, retired := d.Key, ""
	switch {
	case verifies(d.Key):
		if d.Prev != "" && d.Prev != d.Key {
			// The new key works: the one it replaced is done.
			forgot, err := a.forgetPrev(device, d.Key, d.Prev)
			if err != nil {
				release()
				return "", time.Time{}, err
			}
			if forgot {
				retired = d.Prev
			}
		}
	case d.Prev != "" && verifies(d.Prev):
		used = d.Prev
	default:
		// Only a signed login uses a nonce up, so only a paired device can
		// grow the used ones.
		release()
		return "", time.Time{}, errBadLogin
	}
	t, err := a.issue(device, used, retired, now)
	if err != nil {
		return "", time.Time{}, err
	}
	a.touch(device, now)
	return t, now.Add(tokenTTL), nil
}

// issue makes a token for device logged in with key used, ending those of
// the key it retired.
func (a *Auth) issue(device, used, retired string, now time.Time) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	t := base64.RawURLEncoding.EncodeToString(b)
	a.mu.Lock()
	defer a.mu.Unlock()
	if retired != "" {
		a.retired[device] = retired
	}
	// The old key's login raced the new one's, and lost.
	if a.retired[device] == used {
		return "", errBadLogin
	}
	mine, oldest := 0, ""
	for k, v := range a.tokens {
		if now.After(v.expires) || retired != "" && v.device == device && v.key == retired {
			delete(a.tokens, k)
			continue
		}
		if v.device == device {
			mine++
			if oldest == "" || v.expires.Before(a.tokens[oldest].expires) {
				oldest = k
			}
		}
	}
	// A device stuck logging in takes its own oldest token, not every
	// other device's room for a day.
	if mine >= maxDeviceTokens {
		delete(a.tokens, oldest)
	}
	if len(a.tokens) >= maxTokens {
		return "", errBusy
	}
	a.tokens[t] = token{device: device, expires: now.Add(tokenTTL), key: used}
	return t, nil
}

// Paired says device is still paired: only a revoke says no, not a
// devices.json that couldn't be read just then.
func (a *Auth) Paired(device string) bool {
	_, err := a.device(device)
	return !errors.Is(err, errBadLogin)
}

func (a *Auth) device(id string) (Device, error) {
	devices, err := a.loadDevices()
	if err != nil {
		return Device{}, err
	}
	for _, d := range devices {
		if d.ID == id {
			return d, nil
		}
	}
	return Device{}, errBadLogin
}

// forgetPrev drops the device's previous key prev, while key is still its
// current one, and says whether it did: a rekey since the login read them
// left a key the device may still need.
func (a *Auth) forgetPrev(id, key, prev string) (bool, error) {
	forgot := false
	err := a.state.UpdateDevices(func(devices []Device) ([]Device, error) {
		for i := range devices {
			if devices[i].ID == id && devices[i].Key == key && devices[i].Prev == prev {
				devices[i].Prev = ""
				forgot = true
			}
		}
		if !forgot {
			return nil, errUnchanged
		}
		return devices, nil
	})
	return forgot, err
}

func (a *Auth) touch(id string, now time.Time) {
	_ = a.state.UpdateDevices(func(devices []Device) ([]Device, error) {
		for i := range devices {
			if devices[i].ID == id {
				if now.Sub(devices[i].LastSeen) < seenEvery {
					return nil, errUnchanged
				}
				devices[i].LastSeen = now.UTC()
				return devices, nil
			}
		}
		return nil, errUnchanged
	})
}

// Check returns the device behind a request's bearer token. A revoked device
// loses access at once, even with a live token.
func bearer(r *http.Request) string {
	t, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return t
}

// errBadLogin means the token is no good; any other error, that the
// devices couldn't be read just then, which logging in again won't mend.
func (a *Auth) Check(r *http.Request) (string, error) {
	t := bearer(r)
	if t == "" {
		return "", errBadLogin
	}
	a.mu.Lock()
	v, ok := a.tokens[t]
	if ok && a.now().After(v.expires) {
		delete(a.tokens, t)
		ok = false
	}
	a.mu.Unlock()
	if !ok {
		return "", errBadLogin
	}
	if _, err := a.device(v.device); err != nil {
		if errors.Is(err, errBadLogin) {
			// Revoked: its tokens are done, not kept a day.
			a.mu.Lock()
			for k, o := range a.tokens {
				if o.device == v.device {
					delete(a.tokens, k)
				}
			}
			a.mu.Unlock()
		}
		return "", err
	}
	return v.device, nil
}
