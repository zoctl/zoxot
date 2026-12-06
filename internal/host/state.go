package host

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"
)

// State is the host's private directory: its TLS key and certificate, the
// paired devices and the pending pairing code. Everything in it is mode 0600.
type State struct{ Dir string }

func DefaultStateDir() (string, error) {
	if d := os.Getenv("ZOXOT_HOME"); d != "" {
		return d, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "zoxot"), nil
}

func (s State) path(name string) string { return filepath.Join(s.Dir, name) }

func (s State) ensure() error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(s.Dir, 0o700)
}

// writeFile replaces name atomically so a reader never sees half a file.
func (s State) writeFile(name string, data []byte) error {
	if err := s.ensure(); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.Dir, "."+name+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	// On disk before the rename: after a power cut the old file or the new
	// one, never an empty devices.json that locks every device out.
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), s.path(name)); err != nil {
		return err
	}
	// The rename too: without it a power cut could bring back the old
	// devices.json, and a revoked device with it.
	if d, err := os.Open(s.Dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// locked runs fn holding the lock file name, which the server and the
// command line share.
func (s State) locked(name string, fn func() error) error {
	if err := s.ensure(); err != nil {
		return err
	}
	lock, err := os.OpenFile(s.path(name), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	return fn()
}

func (s State) readJSON(name string, v any) error {
	b, err := os.ReadFile(s.path(name))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (s State) writeJSON(name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return s.writeFile(name, append(b, '\n'))
}

// Certificate loads the host's self-signed certificate, making one on first
// use. Phones pin its SHA-256 at pairing, so it never needs a CA or a name.
func (s State) Certificate() (tls.Certificate, string, error) {
	certFile, keyFile := s.path("cert.pem"), s.path("key.pem")
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if errors.Is(err, os.ErrNotExist) {
		if err = s.makeCertificate(); err == nil {
			cert, err = tls.LoadX509KeyPair(certFile, keyFile)
		}
	}
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return cert, Fingerprint(cert.Certificate[0]), nil
}

// Fingerprint is the unpadded base64url SHA-256 of a DER certificate.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// makeCertificate makes the key and certificate under a lock, so two
// processes starting at once (zoxot serve and zoxot pair) never end up
// with a key that doesn't match the certificate: removing a stale key
// could take the one another process had just made.
func (s State) makeCertificate() error {
	return s.locked("cert.lock", func() error {
		// Another process made them while this one waited.
		_, err := tls.LoadX509KeyPair(s.path("cert.pem"), s.path("key.pem"))
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return s.newCertificate()
	})
}

// newCertificate writes a new key, then its certificate, replacing either
// left from a process that died between them.
func (s State) newCertificate() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	name, _ := os.Hostname()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "zoxot " + name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(30, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	// The key first: a certificate never sits beside a key it doesn't
	// match, so a crash between them leaves no pair to load.
	_ = os.Remove(s.path("cert.pem"))
	if err := s.writeFile("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err != nil {
		return err
	}
	return s.writeFile("cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Device is a paired phone or tablet. Key is its P-256 public key in X9.63
// form (65 bytes, base64); the private half never leaves the device.
type Device struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Key  string `json:"key"`
	// Prev is the key a rekey replaced, which still logs in until Key does.
	Prev     string    `json:"prev,omitempty"`
	Added    time.Time `json:"added"`
	LastSeen time.Time `json:"last_seen,omitzero"`
}

func (s State) Devices() ([]Device, error) {
	var d []Device
	err := s.readJSON("devices.json", &d)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return d, err
}

// Claimed says a device has ever been paired: a computer takes its first
// device without a code once, never again after its devices are revoked.
func (s State) Claimed() bool {
	_, err := os.Stat(s.path("devices.json"))
	return err == nil
}

func (s State) SaveDevices(d []Device) error {
	if d == nil {
		d = []Device{}
	}
	return s.writeJSON("devices.json", d)
}

// errUnchanged from an UpdateDevices edit leaves the file as it was.
var errUnchanged = errors.New("unchanged")

// UpdateDevices reads, edits and writes the devices under a lock the server
// and the command line share: a login writing LastSeen between `zoxot
// revoke` reading and writing the list put the revoked device back.
func (s State) UpdateDevices(edit func([]Device) ([]Device, error)) error {
	return s.locked("devices.lock", func() error {
		devices, err := s.Devices()
		if err != nil {
			return err
		}
		devices, err = edit(devices)
		if errors.Is(err, errUnchanged) {
			return nil
		}
		if err != nil {
			return err
		}
		return s.SaveDevices(devices)
	})
}

// Revoke removes devices whose ID or name matches and reports how many went.
func (s State) Revoke(match string) (int, error) {
	n := 0
	err := s.UpdateDevices(func(devices []Device) ([]Device, error) {
		kept := devices[:0]
		for _, d := range devices {
			if d.ID != match && !strings.EqualFold(d.Name, match) {
				kept = append(kept, d)
			}
		}
		n = len(devices) - len(kept)
		if n == 0 {
			return nil, errUnchanged
		}
		return kept, nil
	})
	return n, err
}

// PairCode is the one-time code `zoxot pair` shows. The server reads it from
// the state directory, so pairing needs no channel to the running server.
type PairCode struct {
	Code    string    `json:"code"`
	Expires time.Time `json:"expires"`
}

const pairCodeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ" // Crockford base32

// NewPairCode writes a fresh 60-bit code that expires after ttl.
func (s State) NewPairCode(ttl time.Duration) (PairCode, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return PairCode{}, err
	}
	for i := range b {
		b[i] = pairCodeAlphabet[b[i]&31]
	}
	p := PairCode{Code: string(b), Expires: time.Now().Add(ttl).UTC()}
	return p, s.locked("pair.lock", func() error { return s.writeJSON("pair.json", p) })
}

func (s State) PairCode() (PairCode, error) {
	var p PairCode
	err := s.readJSON("pair.json", &p)
	return p, err
}

func (s State) ClearPairCode() error {
	err := os.Remove(s.path("pair.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// ClearPairCodeIf clears the pairing code only while it's still code: a
// newer one, from another zoxot pair, stays. The lock keeps one written
// between the read and the remove.
func (s State) ClearPairCodeIf(code string) error {
	return s.locked("pair.lock", func() error {
		p, err := s.PairCode()
		if err != nil || p.Code != code {
			return nil
		}
		return s.ClearPairCode()
	})
}

// FormatCode groups a code for reading aloud: 7K3M-Q9TD-2WHX.
func FormatCode(code string) string {
	var b strings.Builder
	for i, r := range code {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// NormalizeCode undoes what people do when typing a code: lower case,
// dashes, spaces, and the letters Crockford base32 leaves out.
func NormalizeCode(code string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		switch r = []rune(strings.ToUpper(string(r)))[0]; r {
		case '-':
			return -1
		case 'O':
			return '0'
		case 'I', 'L':
			return '1'
		}
		return r
	}, code)
}

func randomID(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand: %v", err))
	}
	for i := range b {
		b[i] = "0123456789abcdefghjkmnpqrstvwxyz"[b[i]&31]
	}
	return string(b)
}
