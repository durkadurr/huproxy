package lib

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestGenerateAndLoadKeyPair(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "server.key")
	pubPath := filepath.Join(dir, "server.pub")
	pub, err := GenerateKeyPair(privPath, pubPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(privPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Mode() & os.ModePerm; got != 0600 {
		t.Errorf("private key mode = %04o, want 0600", got)
	}
	st, err = os.Stat(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Mode() & os.ModePerm; got != 0644 {
		t.Errorf("public key mode = %04o, want 0644", got)
	}

	priv, err := LoadPrivateKey(privPath)
	if err != nil {
		t.Fatal(err)
	}
	gotPub, err := LoadPublicKey(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(priv.PublicKey().Bytes()) != string(gotPub.Bytes()) {
		t.Error("loaded public key does not match private key")
	}
	if want := base64.StdEncoding.EncodeToString(gotPub.Bytes()); pub != want {
		t.Errorf("public key = %q, want %q", pub, want)
	}
	if fp := Fingerprint(gotPub); len(fp) != 8 {
		t.Errorf("Fingerprint = %q, want 8 hex chars", fp)
	}
}

func TestLoadKeyFormats(t *testing.T) {
	dir := t.TempDir()
	priv := testKey(t)
	rawPriv := filepath.Join(dir, "raw.key")
	rawPub := filepath.Join(dir, "raw.pub")
	if err := os.WriteFile(rawPriv, []byte(base64.StdEncoding.EncodeToString(priv.Bytes())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rawPub, []byte(base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	gotPriv, err := LoadPrivateKey(rawPriv)
	if err != nil {
		t.Fatal(err)
	}
	gotPub, err := LoadPublicKey(rawPub)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotPriv.Bytes()) != string(priv.Bytes()) || string(gotPub.Bytes()) != string(priv.PublicKey().Bytes()) {
		t.Error("raw base64 keys did not roundtrip")
	}

	pemPub := filepath.Join(dir, "pkix.pub")
	der, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pemPub, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPublicKey(pemPub); err != nil {
		t.Errorf("PKIX PEM public key rejected: %v", err)
	}
}

func TestLoadPrivateKeyPermissions(t *testing.T) {
	dir := t.TempDir()
	priv := testKey(t)
	path := filepath.Join(dir, "loose.key")
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(priv.Bytes())+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(path); err == nil {
		t.Error("world-readable private key accepted")
	}
	if err := os.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(path); err != nil {
		t.Errorf("0400 private key rejected: %v", err)
	}
}

func TestLoadAuthorizedKeys(t *testing.T) {
	dir := t.TempDir()
	one := testKey(t)
	two := testKey(t)
	path := filepath.Join(dir, "authorized_keys")
	content := "# comment\n\n" +
		base64.StdEncoding.EncodeToString(one.PublicKey().Bytes()) + " alice\n" +
		base64.StdEncoding.EncodeToString(two.PublicKey().Bytes()) + "\n"
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	keys, err := LoadAuthorizedKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	var k1, k2 [32]byte
	copy(k1[:], one.PublicKey().Bytes())
	copy(k2[:], two.PublicKey().Bytes())
	if len(keys) != 2 || keys[k1] != "alice" || keys[k2] != "" {
		t.Errorf("unauthorized keys parse = %v", keys)
	}

	if err := os.WriteFile(path, []byte("not-base64!\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAuthorizedKeys(path); err == nil || !strings.Contains(err.Error(), "1") {
		t.Errorf("invalid key line: got %v, want line-numbered error", err)
	}
}
