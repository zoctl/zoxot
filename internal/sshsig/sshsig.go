// Package sshsig signs and checks files the way `ssh-keygen -Y sign` and
// `ssh-keygen -Y verify` do, for Ed25519 keys (OpenSSH's PROTOCOL.sshsig),
// so a release signed with ssh-keygen is checked here with no ssh-keygen
// and no dependency.
package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	magic   = "SSHSIG"
	keyType = "ssh-ed25519"
	begin   = "-----BEGIN SSH SIGNATURE-----"
	end     = "-----END SSH SIGNATURE-----"
)

// ErrBad is every way a signature fails: not one, another namespace, a
// key that isn't trusted, or a message it doesn't sign.
var ErrBad = errors.New("bad signature")

// ParseKey reads an authorized_keys line, "ssh-ed25519 AAAA... comment".
func ParseKey(line string) (ed25519.PublicKey, error) {
	f := strings.Fields(line)
	if len(f) < 2 || f[0] != keyType {
		return nil, fmt.Errorf("not an %s key", keyType)
	}
	b, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return nil, fmt.Errorf("not an %s key: %w", keyType, err)
	}
	return keyBlob(b)
}

func keyBlob(b []byte) (ed25519.PublicKey, error) {
	r := &reader{b: b}
	t, k := r.string(), r.string()
	if !r.done() || string(t) != keyType || len(k) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("not an %s key", keyType)
	}
	return ed25519.PublicKey(k), nil
}

// Verify checks that sig, an armored SSH signature, signs message in
// namespace with one of keys.
func Verify(sig, message []byte, namespace string, keys []ed25519.PublicKey) error {
	blob, err := unarmor(sig)
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(blob, []byte(magic)) {
		return ErrBad
	}
	r := &reader{b: blob[len(magic):]}
	version := r.uint32()
	pub, ns, reserved, hashAlg, signature := r.string(), r.string(), r.string(), r.string(), r.string()
	if !r.done() || version != 1 || string(ns) != namespace {
		return ErrBad
	}
	key, err := keyBlob(pub)
	if err != nil {
		return ErrBad
	}
	trusted := false
	for _, k := range keys {
		trusted = trusted || subtle.ConstantTimeCompare(k, key) == 1
	}
	if !trusted {
		return fmt.Errorf("%w: signed by a key that isn't trusted", ErrBad)
	}
	s := &reader{b: signature}
	st, raw := s.string(), s.string()
	if !s.done() || string(st) != keyType || len(raw) != ed25519.SignatureSize {
		return ErrBad
	}
	digest, ok := hash(string(hashAlg), message)
	if !ok || !ed25519.Verify(key, signed(namespace, reserved, string(hashAlg), digest), raw) {
		return ErrBad
	}
	return nil
}

// Sign signs message in namespace with key, as ssh-keygen -Y sign does
// with SHA-512, armored.
func Sign(key ed25519.PrivateKey, message []byte, namespace string) []byte {
	digest, _ := hash("sha512", message)
	raw := ed25519.Sign(key, signed(namespace, nil, "sha512", digest))
	pub := key.Public().(ed25519.PublicKey)
	var b []byte
	b = append(b, magic...)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = appendString(b, appendString(appendString(nil, []byte(keyType)), pub))
	b = appendString(b, []byte(namespace))
	b = appendString(b, nil)
	b = appendString(b, []byte("sha512"))
	b = appendString(b, appendString(appendString(nil, []byte(keyType)), raw))
	enc := base64.StdEncoding.EncodeToString(b)
	out := []byte(begin + "\n")
	for len(enc) > 70 {
		out = append(append(out, enc[:70]...), '\n')
		enc = enc[70:]
	}
	return append(append(out, enc...), "\n"+end+"\n"...)
}

// AuthorizedKey is key as an authorized_keys line.
func AuthorizedKey(key ed25519.PublicKey, comment string) string {
	b := appendString(appendString(nil, []byte(keyType)), key)
	return strings.TrimSpace(keyType + " " + base64.StdEncoding.EncodeToString(b) + " " + comment)
}

// signed is what the key signs: the message's hash and what it's for.
func signed(namespace string, reserved []byte, hashAlg string, digest []byte) []byte {
	b := []byte(magic)
	b = appendString(b, []byte(namespace))
	b = appendString(b, reserved)
	b = appendString(b, []byte(hashAlg))
	return appendString(b, digest)
}

func hash(alg string, message []byte) ([]byte, bool) {
	switch alg {
	case "sha512":
		h := sha512.Sum512(message)
		return h[:], true
	case "sha256":
		h := sha256.Sum256(message)
		return h[:], true
	}
	return nil, false
}

func unarmor(sig []byte) ([]byte, error) {
	s := strings.TrimSpace(string(sig))
	body, ok := strings.CutPrefix(s, begin)
	if ok {
		body, ok = strings.CutSuffix(body, end)
	}
	if !ok {
		return nil, fmt.Errorf("%w: not an SSH signature", ErrBad)
	}
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(body), ""))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBad, err)
	}
	return b, nil
}

func appendString(b, s []byte) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(s))), s...)
}

// reader reads SSH wire fields; once one runs short, bad is set and
// the rest read as nothing.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) uint32() uint32 {
	if len(r.b) < 4 {
		r.b, r.bad = nil, true
		return 0
	}
	n := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return n
}

func (r *reader) string() []byte {
	n := r.uint32()
	if r.bad || uint64(n) > uint64(len(r.b)) {
		r.b, r.bad = nil, true
		return nil
	}
	s := r.b[:n]
	r.b = r.b[n:]
	return s
}

// done says every field read whole and nothing is left over.
func (r *reader) done() bool { return !r.bad && len(r.b) == 0 }
