package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/gorilla/websocket"

	huproxy "github.com/ThomasHabets/huproxy/lib"
)

func TestHandleProxyWithKeys(t *testing.T) {
	dst, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	dialed := make(chan struct{}, 4)
	go func() {
		for {
			c, err := dst.Accept()
			if err != nil {
				return
			}
			dialed <- struct{}{}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()

	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var id [32]byte
	copy(id[:], clientPriv.PublicKey().Bytes())

	oldKey, oldClients := serverKey, clientKeys
	defer func() { serverKey, clientKeys = oldKey, oldClients }()
	serverKey = serverPriv
	clientKeys = huproxy.AuthorizedKeys{id: "alice"}

	m := mux.NewRouter()
	m.HandleFunc("/proxy/{host}/{port}", handleProxy)
	srv := httptest.NewServer(m)
	defer srv.Close()
	_, port, err := net.SplitHostPort(dst.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/proxy/127.0.0.1/" + port

	// An unauthorized client is rejected before the destination is dialed.
	bad, _, err := websocket.DefaultDialer.Dial(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	badSecure, err := huproxy.ClientHandshake(bad, serverPriv.PublicKey(), otherPriv, 2*time.Second)
	if err == nil {
		if _, _, err := badSecure.NextReader(); err == nil {
			t.Error("unauthorized client was not closed")
		}
	}
	bad.Close()
	select {
	case <-dialed:
		t.Fatal("destination was dialed by an unauthorized client")
	case <-time.After(100 * time.Millisecond):
	}

	conn, _, err := websocket.DefaultDialer.Dial(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	secure, err := huproxy.ClientHandshake(conn, serverPriv.PublicKey(), clientPriv, 2*time.Second)
	if err != nil {
		t.Fatalf("ClientHandshake: %v", err)
	}
	msg := []byte("hello over encrypted tunnel")
	if err := secure.WriteMessage(websocket.BinaryMessage, msg); err != nil {
		t.Fatal(err)
	}
	_, r, err := secure.NextReader()
	if err != nil {
		t.Fatalf("NextReader: %v", err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Errorf("echo = %q, want %q", got, msg)
	}
}
