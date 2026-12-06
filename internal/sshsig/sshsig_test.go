package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// testdata comes from ssh-keygen: a throwaway key, message.txt.sig from
// `ssh-keygen -Y sign -n zoxot-release` and sha256-file.sig from
// `-n file -O hashalg=sha256`.
func TestVerifiesWhatSSHKeygenSigned(t *testing.T) {
	key, err := ParseKey(string(read(t, "key.pub")))
	if err != nil {
		t.Fatal(err)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	msg := read(t, "message.txt")
	sig := read(t, "message.txt.sig")
	if err := Verify(sig, msg, "zoxot-release", []ed25519.PublicKey{other, key}); err != nil {
		t.Fatalf("good: %v", err)
	}
	if err := Verify(read(t, "sha256-file.sig"), msg, "file", []ed25519.PublicKey{key}); err != nil {
		t.Fatalf("sha256: %v", err)
	}
	flipped := bytes.Clone(sig)
	flipped[len(begin)+100] ^= 1 // base64 inside the signature bytes
	for name, c := range map[string]struct {
		sig, msg []byte
		ns       string
		keys     []ed25519.PublicKey
	}{
		"another message":   {sig, append(bytes.Clone(msg), 'x'), "zoxot-release", []ed25519.PublicKey{key}},
		"another namespace": {sig, msg, "file", []ed25519.PublicKey{key}},
		"untrusted key":     {sig, msg, "zoxot-release", []ed25519.PublicKey{other}},
		"no keys":           {sig, msg, "zoxot-release", nil},
		"changed byte":      {flipped, msg, "zoxot-release", []ed25519.PublicKey{key}},
		"cut short":         {sig[:len(sig)/2], msg, "zoxot-release", []ed25519.PublicKey{key}},
		"not armored":       {msg, msg, "zoxot-release", []ed25519.PublicKey{key}},
		"empty":             {nil, msg, "zoxot-release", []ed25519.PublicKey{key}},
	} {
		if err := Verify(c.sig, c.msg, c.ns, c.keys); !errors.Is(err, ErrBad) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSignRoundTrips(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	line := AuthorizedKey(pub, "zoxot release")
	key, err := ParseKey(line)
	if err != nil || !key.Equal(pub) {
		t.Fatalf("%q: %v", line, err)
	}
	sig := Sign(priv, []byte("sums\n"), "zoxot-release")
	if err := Verify(sig, []byte("sums\n"), "zoxot-release", []ed25519.PublicKey{pub}); err != nil {
		t.Fatal(err)
	}
}

// What Sign makes, ssh-keygen accepts: install.sh checks with it.
func TestSSHKeygenVerifiesSign(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	dir := t.TempDir()
	allowed := filepath.Join(dir, "allowed")
	sigFile := filepath.Join(dir, "sig")
	_ = os.WriteFile(allowed, []byte(`zoxot namespaces="zoxot-release" `+AuthorizedKey(pub, "")+"\n"), 0o600)
	_ = os.WriteFile(sigFile, Sign(priv, []byte("sums\n"), "zoxot-release"), 0o600)
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", allowed, "-I", "zoxot", "-n", "zoxot-release", "-s", sigFile)
	cmd.Stdin = bytes.NewReader([]byte("sums\n"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestParseKeyRefuses(t *testing.T) {
	for _, line := range []string{"", "ssh-rsa AAAAB3NzaC1yc2E= x", "ssh-ed25519 !!!", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"} {
		if _, err := ParseKey(line); err == nil {
			t.Errorf("%q parsed", line)
		}
	}
}
