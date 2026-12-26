package lib

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
)

// AuthorizedKeys maps a client's public key bytes to its optional label.
type AuthorizedKeys map[[32]byte]string

// readPrivateFile reads a private key file, refusing one that group or others
// can read, matching secretString's permission rule.
func readPrivateFile(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if p := st.Mode() & os.ModePerm; p&0177 > 0 {
		return nil, fmt.Errorf("valid permissions for %q is %04o or stricter, was %04o", path, 0600, p)
	}
	return os.ReadFile(path)
}

func decodeKey(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("want 32 bytes, got %d", len(b))
	}
	return b, nil
}

// LoadPrivateKey reads an X25519 private key in PKCS#8 PEM or raw base64 form.
func LoadPrivateKey(path string) (*ecdh.PrivateKey, error) {
	b, err := readPrivateFile(path)
	if err != nil {
		return nil, err
	}
	if blk, _ := pem.Decode(b); blk != nil {
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		priv, ok := k.(*ecdh.PrivateKey)
		if !ok || priv.Curve() != ecdh.X25519() {
			return nil, fmt.Errorf("%s: not an X25519 private key", path)
		}
		return priv, nil
	}
	raw, err := decodeKey(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return priv, nil
}

// LoadPublicKey reads an X25519 public key in PKIX PEM or raw base64 form.
func LoadPublicKey(path string) (*ecdh.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if blk, _ := pem.Decode(b); blk != nil {
		k, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		pub, ok := k.(*ecdh.PublicKey)
		if !ok || pub.Curve() != ecdh.X25519() {
			return nil, fmt.Errorf("%s: not an X25519 public key", path)
		}
		return pub, nil
	}
	raw, err := decodeKey(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return pub, nil
}

// LoadAuthorizedKeys reads lines of "<base64-public-key> [label]". Blank lines
// and lines starting with # are ignored.
func LoadAuthorizedKeys(path string) (AuthorizedKeys, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	keys := AuthorizedKeys{}
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		raw, err := decodeKey(fields[0])
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, i+1, err)
		}
		label := ""
		if len(fields) > 1 {
			label = fields[1]
		}
		var k [32]byte
		copy(k[:], raw)
		keys[k] = label
	}
	return keys, nil
}

// Fingerprint returns a short hex identifier for a public key.
func Fingerprint(pub *ecdh.PublicKey) string {
	sum := sha256.Sum256(pub.Bytes())
	return hex.EncodeToString(sum[:4])
}

// GenerateKeyPair writes a new X25519 private key to privatePath (mode 0600)
// and its raw base64 public key to publicPath (mode 0644). It returns the
// base64 public key.
func GenerateKeyPair(privatePath, publicPath string) (string, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", err
	}
	if err := writePrivateFile(privatePath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
		return "", err
	}
	pub := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	if err := os.WriteFile(publicPath, []byte(pub+"\n"), 0644); err != nil {
		return "", err
	}
	return pub, nil
}

func writePrivateFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
