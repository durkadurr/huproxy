package lib

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/gorilla/websocket"
)

const (
	msgInit      = 1
	msgReply     = 2
	msgAuth      = 3
	nonceSize    = 16
	gcmNonceSize = 12
	maxHandshake = 128
	maxFrameSize = 64 * 1024
	tagSize      = 16
	dirClient    = 1
	dirServer    = 2
)

var hsLabel = []byte("huproxy-key-v1")

// MessageConn is the websocket interface used by File2WS and the tunnel
// copy loops. *websocket.Conn and *SecureConn both implement it.
type MessageConn interface {
	NextReader() (int, io.Reader, error)
	WriteMessage(int, []byte) error
}

// SecureConn wraps a websocket connection with authenticated encryption.
// Each direction uses its own AES-256-GCM key and frame counter.
type SecureConn struct {
	conn        MessageConn
	read, write cipher.AEAD
	aad         []byte
	readDir     byte
	writeDir    byte
	readCount   uint64
	writeCount  uint64
}

// derive implements HKDF-SHA256 with one 32-byte output block.
func derive(secret, salt, info []byte) [32]byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(secret)
	prk := mac.Sum(nil)
	mac = hmac.New(sha256.New, prk)
	mac.Write(info)
	mac.Write([]byte{1})
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func hashParts(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func aead(key [32]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func frameNonce(dir byte, counter uint64) []byte {
	nonce := make([]byte, gcmNonceSize)
	nonce[3] = dir
	binary.BigEndian.PutUint64(nonce[4:], counter)
	return nonce
}

func readFrame(conn MessageConn, limit int) ([]byte, error) {
	mt, r, err := conn.NextReader()
	if err != nil {
		return nil, err
	}
	if mt != websocket.BinaryMessage {
		return nil, errors.New("non-binary websocket message")
	}
	b, err := io.ReadAll(io.LimitReader(r, int64(limit+1)))
	if err != nil {
		return nil, err
	}
	if len(b) > limit {
		return nil, fmt.Errorf("websocket frame larger than %d bytes", limit)
	}
	return b, nil
}

func writeFrame(conn MessageConn, b []byte) error {
	return conn.WriteMessage(websocket.BinaryMessage, b)
}

type deadlineConn interface {
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

func setDeadline(conn MessageConn, t time.Time) error {
	d, ok := conn.(deadlineConn)
	if !ok {
		return nil
	}
	if err := d.SetReadDeadline(t); err != nil {
		return err
	}
	return d.SetWriteDeadline(t)
}

// ServerHandshake authenticates the server to the client and the client
// against authorized, returning the encrypted connection and the client's
// label or key fingerprint for logging.
func ServerHandshake(conn MessageConn, serverPriv *ecdh.PrivateKey, authorized AuthorizedKeys, timeout time.Duration) (*SecureConn, string, error) {
	if err := setDeadline(conn, time.Now().Add(timeout)); err != nil {
		return nil, "", err
	}
	defer setDeadline(conn, time.Time{})

	msg1, err := readFrame(conn, maxHandshake)
	if err != nil {
		return nil, "", err
	}
	if len(msg1) != 1+32+nonceSize || msg1[0] != msgInit {
		return nil, "", errors.New("invalid handshake initiation")
	}
	clientEphem, err := ecdh.X25519().NewPublicKey(msg1[1:33])
	if err != nil {
		return nil, "", err
	}
	nonceC := msg1[33:]
	h1 := hashParts(msg1)

	serverEphem, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	nonceS := make([]byte, nonceSize)
	if _, err := rand.Read(nonceS); err != nil {
		return nil, "", err
	}
	msg2 := make([]byte, 1+32+nonceSize)
	msg2[0] = msgReply
	copy(msg2[1:33], serverEphem.PublicKey().Bytes())
	copy(msg2[33:], nonceS)
	h2 := hashParts(msg2)

	ee, err := serverEphem.ECDH(clientEphem)
	if err != nil {
		return nil, "", err
	}
	es, err := serverPriv.ECDH(clientEphem)
	if err != nil {
		return nil, "", err
	}
	salt := append(append([]byte{}, nonceC...), nonceS...)
	replyKey := derive(append(ee, es...), salt,
		hashParts(hsLabel, []byte("-reply"), h1, h2))
	replyAEAD, err := aead(replyKey)
	if err != nil {
		return nil, "", err
	}
	aadReply := hashParts(hsLabel, []byte("tagS"), h1, h2, serverPriv.PublicKey().Bytes())
	tagS := replyAEAD.Seal(nil, nonceS[:gcmNonceSize], nil, aadReply)
	if err := writeFrame(conn, append(msg2, tagS...)); err != nil {
		return nil, "", err
	}

	msg3, err := readFrame(conn, maxHandshake)
	if err != nil {
		return nil, "", err
	}
	if len(msg3) != 1+32+tagSize || msg3[0] != msgAuth {
		return nil, "", errors.New("invalid handshake authentication")
	}
	clientStatic, err := ecdh.X25519().NewPublicKey(msg3[1:33])
	if err != nil {
		return nil, "", err
	}
	var clientID [32]byte
	copy(clientID[:], clientStatic.Bytes())
	label, ok := authorized[clientID]
	if !ok {
		return nil, "", errors.New("client key not authorized")
	}
	h3 := hashParts(msg3[:1+32])
	ctx := hashParts(h1, h2, h3)

	se, err := serverEphem.ECDH(clientStatic)
	if err != nil {
		return nil, "", err
	}
	ss, err := serverPriv.ECDH(clientStatic)
	if err != nil {
		return nil, "", err
	}
	ikm := hashParts(hsLabel, ee, es, se, ss, ctx)
	authKey := derive(ikm, salt, hashParts(hsLabel, []byte("-auth"), ctx))
	authAEAD, err := aead(authKey)
	if err != nil {
		return nil, "", err
	}
	aadAuth := hashParts(hsLabel, []byte("tagC"), ctx)
	if _, err := authAEAD.Open(nil, nonceC[:gcmNonceSize], msg3[33:], aadAuth); err != nil {
		return nil, "", errors.New("client authentication failed")
	}

	c2sKey := derive(ikm, salt, hashParts(hsLabel, []byte("-c2s"), ctx))
	s2cKey := derive(ikm, salt, hashParts(hsLabel, []byte("-s2c"), ctx))
	readAEAD, err := aead(c2sKey)
	if err != nil {
		return nil, "", err
	}
	writeAEAD, err := aead(s2cKey)
	if err != nil {
		return nil, "", err
	}
	if label == "" {
		label = "key " + Fingerprint(clientStatic)
	}
	return &SecureConn{
		conn:     conn,
		read:     readAEAD,
		write:    writeAEAD,
		aad:      hashParts(hsLabel, []byte("data"), ctx),
		readDir:  dirClient,
		writeDir: dirServer,
	}, label, nil
}

// ClientHandshake authenticates the server against serverPub and proves
// possession of clientPriv to the server.
func ClientHandshake(conn MessageConn, serverPub *ecdh.PublicKey, clientPriv *ecdh.PrivateKey, timeout time.Duration) (*SecureConn, error) {
	if err := setDeadline(conn, time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	defer setDeadline(conn, time.Time{})

	clientEphem, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	nonceC := make([]byte, nonceSize)
	if _, err := rand.Read(nonceC); err != nil {
		return nil, err
	}
	msg1 := make([]byte, 1+32+nonceSize)
	msg1[0] = msgInit
	copy(msg1[1:33], clientEphem.PublicKey().Bytes())
	copy(msg1[33:], nonceC)
	if err := writeFrame(conn, msg1); err != nil {
		return nil, err
	}
	h1 := hashParts(msg1)

	msg2, err := readFrame(conn, maxHandshake)
	if err != nil {
		return nil, err
	}
	if len(msg2) != 1+32+nonceSize+tagSize || msg2[0] != msgReply {
		return nil, errors.New("invalid handshake reply")
	}
	serverEphem, err := ecdh.X25519().NewPublicKey(msg2[1:33])
	if err != nil {
		return nil, err
	}
	nonceS := msg2[33:49]
	h2 := hashParts(msg2[:1+32+nonceSize])

	ee, err := clientEphem.ECDH(serverEphem)
	if err != nil {
		return nil, err
	}
	es, err := clientEphem.ECDH(serverPub)
	if err != nil {
		return nil, err
	}
	salt := append(append([]byte{}, nonceC...), nonceS...)
	replyKey := derive(append(ee, es...), salt,
		hashParts(hsLabel, []byte("-reply"), h1, h2))
	replyAEAD, err := aead(replyKey)
	if err != nil {
		return nil, err
	}
	aadReply := hashParts(hsLabel, []byte("tagS"), h1, h2, serverPub.Bytes())
	if _, err := replyAEAD.Open(nil, nonceS[:gcmNonceSize], msg2[49:], aadReply); err != nil {
		return nil, errors.New("server authentication failed")
	}

	se, err := clientPriv.ECDH(serverEphem)
	if err != nil {
		return nil, err
	}
	ss, err := clientPriv.ECDH(serverPub)
	if err != nil {
		return nil, err
	}
	msg3 := make([]byte, 1+32)
	msg3[0] = msgAuth
	copy(msg3[1:], clientPriv.PublicKey().Bytes())
	h3 := hashParts(msg3)
	ctx := hashParts(h1, h2, h3)

	ikm := hashParts(hsLabel, ee, es, se, ss, ctx)
	authKey := derive(ikm, salt, hashParts(hsLabel, []byte("-auth"), ctx))
	authAEAD, err := aead(authKey)
	if err != nil {
		return nil, err
	}
	aadAuth := hashParts(hsLabel, []byte("tagC"), ctx)
	tagC := authAEAD.Seal(nil, nonceC[:gcmNonceSize], nil, aadAuth)
	if err := writeFrame(conn, append(msg3, tagC...)); err != nil {
		return nil, err
	}

	c2sKey := derive(ikm, salt, hashParts(hsLabel, []byte("-c2s"), ctx))
	s2cKey := derive(ikm, salt, hashParts(hsLabel, []byte("-s2c"), ctx))
	readAEAD, err := aead(s2cKey)
	if err != nil {
		return nil, err
	}
	writeAEAD, err := aead(c2sKey)
	if err != nil {
		return nil, err
	}
	return &SecureConn{
		conn:     conn,
		read:     readAEAD,
		write:    writeAEAD,
		aad:      hashParts(hsLabel, []byte("data"), ctx),
		readDir:  dirServer,
		writeDir: dirClient,
	}, nil
}

func (c *SecureConn) dataAAD() []byte {
	return append(append([]byte{}, c.aad...), c.readDir)
}

// NextReader decrypts the next websocket frame and returns its plaintext.
func (c *SecureConn) NextReader() (int, io.Reader, error) {
	frame, err := readFrame(c.conn, maxFrameSize)
	if err != nil {
		return 0, nil, err
	}
	if len(frame) < tagSize {
		return 0, nil, errors.New("short encrypted frame")
	}
	if c.readCount == ^uint64(0) {
		return 0, nil, errors.New("frame counter exhausted")
	}
	nonce := frameNonce(c.readDir, c.readCount)
	c.readCount++
	plain, err := c.read.Open(nil, nonce, frame, c.dataAAD())
	if err != nil {
		return 0, nil, errors.New("decrypting websocket frame failed")
	}
	return websocket.BinaryMessage, bytes.NewReader(plain), nil
}

// WriteMessage encrypts data into one binary websocket frame.
func (c *SecureConn) WriteMessage(mt int, data []byte) error {
	if mt != websocket.BinaryMessage {
		return errors.New("only binary websocket messages are supported")
	}
	if len(data) > maxFrameSize-tagSize {
		return errors.New("plaintext frame too large")
	}
	if c.writeCount == ^uint64(0) {
		return errors.New("frame counter exhausted")
	}
	nonce := frameNonce(c.writeDir, c.writeCount)
	c.writeCount++
	aad := append(append([]byte{}, c.aad...), c.writeDir)
	return writeFrame(c.conn, c.write.Seal(nil, nonce, data, aad))
}
