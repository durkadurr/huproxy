package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	huproxy "github.com/ThomasHabets/huproxy/lib"
)

func TestKeygenCLI(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "huproxy-keygen")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	if out, err := exec.Command(bin, "-version").Output(); err != nil || len(strings.TrimSpace(string(out))) == 0 {
		t.Fatalf("-version: %q, %v", out, err)
	}
	prefix := filepath.Join(dir, "server")
	out, err := exec.Command(bin, "-out", prefix).Output()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	priv, err := huproxy.LoadPrivateKey(prefix + ".key")
	if err != nil {
		t.Fatalf("load private key: %v", err)
	}
	pub, err := huproxy.LoadPublicKey(prefix + ".pub")
	if err != nil {
		t.Fatalf("load public key: %v", err)
	}
	if string(priv.PublicKey().Bytes()) != string(pub.Bytes()) {
		t.Error("generated key pair does not match")
	}
	if !strings.Contains(string(out), strings.TrimSpace(mustRead(t, prefix+".pub"))) {
		t.Errorf("stdout %q does not include the public key", out)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
