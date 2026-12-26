package lib

import (
	"bytes"
	"errors"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

type memTransport struct {
	toPeer   chan []byte
	fromPeer chan []byte
	tamper   func(n int, b []byte) []byte
	mu       sync.Mutex
	deadline time.Time
	sent     int
}

func newMemPair() (*memTransport, *memTransport) {
	a := make(chan []byte, 8)
	b := make(chan []byte, 8)
	return &memTransport{toPeer: a, fromPeer: b}, &memTransport{toPeer: b, fromPeer: a}
}

func (m *memTransport) SetReadDeadline(t time.Time) error {
	m.mu.Lock()
	m.deadline = t
	m.mu.Unlock()
	return nil
}

func (m *memTransport) SetWriteDeadline(t time.Time) error { return nil }

func (m *memTransport) NextReader() (int, io.Reader, error) {
	m.mu.Lock()
	d := m.deadline
	m.mu.Unlock()
	if !d.IsZero() {
		select {
		case b, ok := <-m.fromPeer:
			if !ok {
				return 0, nil, io.EOF
			}
			return websocket.BinaryMessage, bytes.NewReader(b), nil
		case <-time.After(time.Until(d)):
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
	b, ok := <-m.fromPeer
	if !ok {
		return 0, nil, io.EOF
	}
	return websocket.BinaryMessage, bytes.NewReader(b), nil
}

func (m *memTransport) WriteMessage(mt int, b []byte) error {
	m.sent++
	out := append([]byte(nil), b...)
	if m.tamper != nil {
		out = m.tamper(m.sent, out)
	}
	m.toPeer <- out
	return nil
}

func handshake(t *testing.T, clientTamper, serverTamper func(int, []byte) []byte) (*SecureConn, *SecureConn, string, error, error) {
	t.Helper()
	serverPriv, clientPriv, wrongServer := testKey(t), testKey(t), testKey(t)
	auth := AuthorizedKeys{}
	var label [32]byte
	copy(label[:], clientPriv.PublicKey().Bytes())
	auth[label] = "alice"
	cTransport, sTransport := newMemPair()
	cTransport.tamper = clientTamper
	sTransport.tamper = serverTamper

	type result struct {
		conn  *SecureConn
		label string
		err   error
	}
	ch := make(chan result, 1)
	go func() {
		c, lbl, err := ServerHandshake(sTransport, serverPriv, auth, time.Second)
		ch <- result{c, lbl, err}
	}()
	clientConn, clientErr := ClientHandshake(cTransport, wrongServer.PublicKey(), clientPriv, time.Second)
	serverResult := <-ch
	if clientErr != nil {
		return nil, nil, "", serverResult.err, clientErr
	}
	return clientConn, serverResult.conn, serverResult.label, serverResult.err, nil
}

func TestHandshakeAndEncryption(t *testing.T) {
	serverPriv, clientPriv := testKey(t), testKey(t)
	auth := AuthorizedKeys{}
	var id [32]byte
	copy(id[:], clientPriv.PublicKey().Bytes())
	auth[id] = "alice"
	cTransport, sTransport := newMemPair()

	type result struct {
		conn  *SecureConn
		label string
		err   error
	}
	ch := make(chan result, 1)
	go func() {
		c, lbl, err := ServerHandshake(sTransport, serverPriv, auth, time.Second)
		ch <- result{c, lbl, err}
	}()
	client, err := ClientHandshake(cTransport, serverPriv.PublicKey(), clientPriv, time.Second)
	if err != nil {
		t.Fatalf("ClientHandshake: %v", err)
	}
	sr := <-ch
	if sr.err != nil {
		t.Fatalf("ServerHandshake: %v", sr.err)
	}
	server := sr.conn
	if sr.label != "alice" {
		t.Errorf("label = %q, want alice", sr.label)
	}

	// Multiple frames in each direction, including a full 32KiB tunnel chunk.
	for _, size := range []int{1, 100, 32 * 1024} {
		plain := bytes.Repeat([]byte("secret-tunnel-data"), 1)
		plain = bytes.Repeat(plain, (size+len(plain)-1)/len(plain))[:size]

		if err := client.WriteMessage(websocket.BinaryMessage, plain); err != nil {
			t.Fatal(err)
		}
		mt, r, err := server.NextReader()
		if err != nil || mt != websocket.BinaryMessage {
			t.Fatalf("server NextReader: mt=%d err=%v", mt, err)
		}
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("c2s roundtrip: err=%v len=%d", err, len(got))
		}

		if err := server.WriteMessage(websocket.BinaryMessage, plain); err != nil {
			t.Fatal(err)
		}
		mt, r, err = client.NextReader()
		if err != nil || mt != websocket.BinaryMessage {
			t.Fatalf("client NextReader: mt=%d err=%v", mt, err)
		}
		got, err = io.ReadAll(r)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("s2c roundtrip: err=%v len=%d", err, len(got))
		}
	}

	// A frame from the client direction must not be accepted as a server frame.
	if err := client.WriteMessage(websocket.BinaryMessage, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	ciphertext := <-sTransport.fromPeer
	cTransport.fromPeer <- ciphertext
	if _, _, err := client.NextReader(); err == nil {
		t.Error("reflected frame accepted")
	}
}

func TestHandshakeWrongServerKey(t *testing.T) {
	_, _, _, serverErr, clientErr := handshake(t, nil, nil)
	if clientErr == nil || serverErr == nil {
		t.Errorf("wrong pinned server key: serverErr=%v clientErr=%v", serverErr, clientErr)
	}
}

func TestHandshakeUnauthorizedClient(t *testing.T) {
	serverPriv, clientPriv := testKey(t), testKey(t)
	cTransport, sTransport := newMemPair()
	ch := make(chan error, 1)
	go func() {
		_, _, err := ServerHandshake(sTransport, serverPriv, AuthorizedKeys{}, time.Second)
		ch <- err
	}()
	client, err := ClientHandshake(cTransport, serverPriv.PublicKey(), clientPriv, time.Second)
	// The client has already authenticated the server, so it succeeds; the
	// server refuses the client's static key.
	if err != nil {
		t.Fatalf("ClientHandshake: %v", err)
	}
	client.WriteMessage(websocket.BinaryMessage, []byte("x"))
	if serr := <-ch; serr == nil {
		t.Error("unauthorized client accepted")
	}
}

func TestHandshakeTampering(t *testing.T) {
	flip := func(n int, b []byte) []byte {
		if n == 1 && len(b) > 0 {
			b[len(b)-1] ^= 1
		}
		return b
	}
	_, _, _, serverErr, clientErr := handshake(t, nil, flip)
	if clientErr == nil {
		t.Error("tampered server reply accepted by client")
	}
	if serverErr == nil && clientErr == nil {
		t.Error("expected handshake failure")
	}
}

func TestDataTampering(t *testing.T) {
	serverPriv, clientPriv := testKey(t), testKey(t)
	auth := AuthorizedKeys{}
	var id [32]byte
	copy(id[:], clientPriv.PublicKey().Bytes())
	auth[id] = "alice"
	cTransport, sTransport := newMemPair()
	ch := make(chan *SecureConn, 1)
	go func() {
		c, _, err := ServerHandshake(sTransport, serverPriv, auth, time.Second)
		if err != nil {
			ch <- nil
			return
		}
		ch <- c
	}()
	client, err := ClientHandshake(cTransport, serverPriv.PublicKey(), clientPriv, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	server := <-ch
	if server == nil {
		t.Fatal("server handshake failed")
	}
	cTransport.tamper = func(n int, b []byte) []byte {
		b[len(b)-1] ^= 1
		return b
	}
	if err := client.WriteMessage(websocket.BinaryMessage, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := server.NextReader(); err == nil {
		t.Error("tampered data frame accepted")
	} else if errors.Is(err, io.EOF) {
		t.Errorf("unexpected EOF: %v", err)
	}
}
