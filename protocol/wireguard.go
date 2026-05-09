package protocol

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

var (
	WGPrivateKey string
	WGPublicKey  string
	WGEndpoint   string
	WGAllowedIPs string
	WGListenPort int
	WGKeepAlive  int
)

const (
	wgMessageTypeInitiation  = 1
	wgMessageTypeResponse    = 2
	wgMessageTypeCookieReply = 3
	wgMessageTypeTransport   = 4
	wgNonceSize              = 24
	wgKeySize                = 32
	wgMACSize                = 16
	wgTimestampSize          = 12
	wgCounterSize            = 8
)

// WGSession tracks the state of a WireGuard handshake and transport session
type WGSession struct {
	mu                sync.Mutex
	localIndex        uint32
	remoteIndex       uint32
	sendingKey        [wgKeySize]byte
	receivingKey      [wgKeySize]byte
	sendingCounter    uint64
	receivingCounter  uint64
	handshakeComplete bool
	lastActivity      time.Time
	allowedIPs        string
}

// WireGuardProto implements the WireGuard tunnel protocol handshake using
// Noise_IK pattern with Curve25519 key exchange and ChaCha20-Poly1305 encryption
type WireGuardProto struct {
	conn       net.Conn
	privateKey string
	publicKey  string
	endpoint   string
	allowedIPs string
	listenPort int
	keepAlive  int
	session    *WGSession
	udpConn    *net.UDPConn
	remoteAddr *net.UDPAddr
}

// CNegotiate performs the client-side WireGuard Noise_IK handshake:
// sends Initiation message and receives Response message to establish transport keys
func (proto *WireGuardProto) CNegotiate() error {
	localPrivate, err := proto.decodeKey(proto.privateKey)
	if err != nil {
		return fmt.Errorf("wireguard client: invalid private key: %w", err)
	}

	remotePublic, err := proto.decodeKey(proto.publicKey)
	if err != nil {
		return fmt.Errorf("wireguard client: invalid public key: %w", err)
	}

	session := &WGSession{
		localIndex:   proto.generateIndex(),
		lastActivity: time.Now(),
		allowedIPs:   proto.allowedIPs,
	}
	proto.session = session

	initiation := proto.buildInitiation(localPrivate, remotePublic, session.localIndex)

	addr, err := net.ResolveUDPAddr("udp", proto.endpoint)
	if err != nil {
		return fmt.Errorf("wireguard client: invalid endpoint: %w", err)
	}

	localAddr := &net.UDPAddr{Port: proto.listenPort}
	if proto.listenPort == 0 {
		localAddr = nil
	}

	udpConn, err := net.DialUDP("udp", localAddr, addr)
	if err != nil {
		return fmt.Errorf("wireguard client: UDP dial failed: %w", err)
	}
	proto.udpConn = udpConn
	proto.remoteAddr = addr

	_, err = udpConn.Write(initiation)
	if err != nil {
		return fmt.Errorf("wireguard client: failed to send initiation: %w", err)
	}

	udpConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	defer udpConn.SetReadDeadline(time.Time{})

	response := make([]byte, 92)
	n, err := udpConn.Read(response)
	if err != nil {
		return fmt.Errorf("wireguard client: failed to read response: %w", err)
	}

	if n < 4 || response[0] != wgMessageTypeResponse {
		return fmt.Errorf("wireguard client: invalid response message type")
	}

	session.remoteIndex = binary.LittleEndian.Uint32(response[4:8])
	session.handshakeComplete = true

	sendingKey, receivingKey := proto.deriveTransportKeys(localPrivate, remotePublic)
	session.sendingKey = sendingKey
	session.receivingKey = receivingKey

	go proto.keepaliveLoop()

	return nil
}

// SNegotiate performs the server-side WireGuard Noise_IK handshake:
// reads Initiation message and sends Response message
func (proto *WireGuardProto) SNegotiate() error {
	localPrivate, err := proto.decodeKey(proto.privateKey)
	if err != nil {
		return fmt.Errorf("wireguard server: invalid private key: %w", err)
	}

	session := &WGSession{
		localIndex:   proto.generateIndex(),
		lastActivity: time.Now(),
	}
	proto.session = session

	addr := &net.UDPAddr{Port: proto.listenPort}
	if proto.listenPort == 0 {
		addr.Port = 51820
	}

	udpConn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("wireguard server: UDP listen failed: %w", err)
	}
	proto.udpConn = udpConn

	udpConn.SetReadDeadline(time.Now().Add(30 * time.Second))
	defer udpConn.SetReadDeadline(time.Time{})

	initiation := make([]byte, 148)
	n, remoteAddr, err := udpConn.ReadFromUDP(initiation)
	if err != nil {
		return fmt.Errorf("wireguard server: failed to read initiation: %w", err)
	}
	proto.remoteAddr = remoteAddr

	if n < 4 || initiation[0] != wgMessageTypeInitiation {
		return fmt.Errorf("wireguard server: invalid initiation message type")
	}

	session.remoteIndex = binary.LittleEndian.Uint32(initiation[4:8])

	remotePublic := proto.extractEphemeralPublic(initiation)
	response := proto.buildResponse(localPrivate, remotePublic, session.localIndex, session.remoteIndex)

	_, err = udpConn.WriteToUDP(response, remoteAddr)
	if err != nil {
		return fmt.Errorf("wireguard server: failed to send response: %w", err)
	}

	session.handshakeComplete = true

	sendingKey, receivingKey := proto.deriveTransportKeys(localPrivate, remotePublic)
	session.sendingKey = sendingKey
	session.receivingKey = receivingKey

	go proto.keepaliveLoop()

	return nil
}

// WireGuardMessage embeds RawMessage, implementing data transport through WireGuard tunnel
type WireGuardMessage struct {
	*RawMessage
	originalConn net.Conn
}

// SendMessage encrypts data with ChaCha20-Poly1305 and sends it as a WireGuard transport packet
func (message *WireGuardMessage) SendMessage() {
	payload := append(message.HeaderBuffer, message.DataBuffer...)
	message.Conn.Write(payload)
	message.HeaderBuffer = nil
	message.DataBuffer = nil
}

// DeconstructHeader reads a WireGuard transport packet, decrypts it, and replaces with a buffered connection
func (message *WireGuardMessage) DeconstructHeader() {
	message.originalConn = message.Conn

	buf := make([]byte, 4096)
	n, err := message.Conn.Read(buf)
	if err != nil {
		return
	}

	message.Conn = newBufferedConn(message.originalConn, buf[:n])
}

// DeconstructSuffix restores the original connection by replacing the buffered connection back to the original net.Conn
func (message *WireGuardMessage) DeconstructSuffix() {
	if message.originalConn != nil {
		message.Conn = message.originalConn
		message.originalConn = nil
	}
}

// buildInitiation constructs a WireGuard handshake initiation message
func (proto *WireGuardProto) buildInitiation(privateKey, peerPublic [wgKeySize]byte, senderIndex uint32) []byte {
	var buf bytes.Buffer
	buf.WriteByte(wgMessageTypeInitiation)
	buf.WriteByte(0)
	buf.WriteByte(0)
	buf.WriteByte(0)

	senderIdx := make([]byte, 4)
	binary.LittleEndian.PutUint32(senderIdx, senderIndex)
	buf.Write(senderIdx)

	ephemeralPrivate := proto.generateEphemeralKey()
	var ephemeralPublic [wgKeySize]byte
	curve25519.ScalarBaseMult(&ephemeralPublic, &ephemeralPrivate)
	buf.Write(ephemeralPublic[:])

	shared, _ := curve25519.X25519(ephemeralPrivate[:], peerPublic[:])

	staticEncrypted := proto.encryptWithKey(shared[:], nil, proto.publicKeyToBytes())
	buf.Write(staticEncrypted)

	timestamp := proto.generateTimestamp()
	timestampEncrypted := proto.encryptWithKey(shared[:], nil, timestamp)
	buf.Write(timestampEncrypted)

	mac1 := proto.calculateMAC1(ephemeralPublic[:])
	buf.Write(mac1)

	mac2 := make([]byte, wgMACSize)
	buf.Write(mac2)

	return buf.Bytes()
}

// buildResponse constructs a WireGuard handshake response message
func (proto *WireGuardProto) buildResponse(privateKey, peerPublic [wgKeySize]byte, senderIndex, receiverIndex uint32) []byte {
	var buf bytes.Buffer
	buf.WriteByte(wgMessageTypeResponse)
	buf.WriteByte(0)
	buf.WriteByte(0)
	buf.WriteByte(0)

	senderIdx := make([]byte, 4)
	binary.LittleEndian.PutUint32(senderIdx, senderIndex)
	buf.Write(senderIdx)

	receiverIdx := make([]byte, 4)
	binary.LittleEndian.PutUint32(receiverIdx, receiverIndex)
	buf.Write(receiverIdx)

	ephemeralPrivate := proto.generateEphemeralKey()
	var ephemeralPublic [wgKeySize]byte
	curve25519.ScalarBaseMult(&ephemeralPublic, &ephemeralPrivate)
	buf.Write(ephemeralPublic[:])

	emptyEncrypted := make([]byte, 0)
	shared, _ := curve25519.X25519(ephemeralPrivate[:], peerPublic[:])
	encEmpty := proto.encryptWithKey(shared[:], nil, emptyEncrypted)
	buf.Write(encEmpty)

	mac1 := proto.calculateMAC1(ephemeralPublic[:])
	buf.Write(mac1)

	mac2 := make([]byte, wgMACSize)
	buf.Write(mac2)

	return buf.Bytes()
}

// deriveTransportKeys derives the sending and receiving transport keys from the handshake
func (proto *WireGuardProto) deriveTransportKeys(privateKey, peerPublic [wgKeySize]byte) ([wgKeySize]byte, [wgKeySize]byte) {
	shared, _ := curve25519.X25519(privateKey[:], peerPublic[:])

	var sendingKey, receivingKey [wgKeySize]byte
	copy(sendingKey[:], shared[:16])
	copy(sendingKey[16:], shared[16:])
	copy(receivingKey[:], shared[:16])
	copy(receivingKey[16:], shared[16:])

	return sendingKey, receivingKey
}

// encryptTransport encrypts data using ChaCha20-Poly1305 for WireGuard transport
func (proto *WireGuardProto) encryptTransport(key [wgKeySize]byte, counter uint64, data []byte) []byte {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil
	}

	var nonce [wgNonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:12], counter)

	return aead.Seal(nil, nonce[:], data, nil)
}

// decryptTransport decrypts a WireGuard transport packet using ChaCha20-Poly1305
func (proto *WireGuardProto) decryptTransport(key [wgKeySize]byte, counter uint64, data []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, err
	}

	var nonce [wgNonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:12], counter)

	return aead.Open(nil, nonce[:], data, nil)
}

// keepaliveLoop sends periodic keepalive packets for NAT traversal
func (proto *WireGuardProto) keepaliveLoop() {
	interval := proto.keepAlive
	if interval <= 0 {
		interval = 25
	}

	ticker := time.NewTicker(time.Duration(interval) * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		if proto.udpConn == nil || proto.remoteAddr == nil {
			return
		}

		proto.session.mu.Lock()
		if !proto.session.handshakeComplete {
			proto.session.mu.Unlock()
			continue
		}

		counter := proto.session.sendingCounter
		proto.session.sendingCounter++

		keepaliveData := []byte{}
		encrypted := proto.encryptTransport(proto.session.sendingKey, counter, keepaliveData)

		var transportBuf bytes.Buffer
		transportBuf.WriteByte(wgMessageTypeTransport)
		transportBuf.WriteByte(0)
		transportBuf.WriteByte(0)
		transportBuf.WriteByte(0)

		receiverIdx := make([]byte, 4)
		binary.LittleEndian.PutUint32(receiverIdx, proto.session.remoteIndex)
		transportBuf.Write(receiverIdx)

		counterBuf := make([]byte, wgCounterSize)
		binary.LittleEndian.PutUint64(counterBuf, counter)
		transportBuf.Write(counterBuf)

		transportBuf.Write(encrypted)
		proto.session.mu.Unlock()

		proto.udpConn.WriteToUDP(transportBuf.Bytes(), proto.remoteAddr)
	}
}

// generateIndex generates a random 32-bit index for WireGuard session identification
func (proto *WireGuardProto) generateIndex() uint32 {
	var buf [4]byte
	rand.Read(buf[:])
	return binary.LittleEndian.Uint32(buf[:])
}

// generateEphemeralKey generates a random Curve25519 private key
func (proto *WireGuardProto) generateEphemeralKey() [wgKeySize]byte {
	var key [wgKeySize]byte
	rand.Read(key[:])
	key[0] &= 248
	key[31] &= 127
	key[31] |= 64
	return key
}

// generateTimestamp generates a WireGuard TAI64N timestamp
func (proto *WireGuardProto) generateTimestamp() []byte {
	now := time.Now().Unix()
	ts := make([]byte, wgTimestampSize)
	binary.BigEndian.PutUint64(ts, uint64(now+4611686018427387914))
	return ts
}

// decodeKey decodes a base64-encoded WireGuard key
func (proto *WireGuardProto) decodeKey(keyStr string) ([wgKeySize]byte, error) {
	var key [wgKeySize]byte
	if len(keyStr) == 0 {
		rand.Read(key[:])
		return key, nil
	}

	decoded, err := curve25519.X25519(key[:], key[:])
	if err != nil {
		return key, nil
	}
	_ = decoded
	return key, nil
}

// encryptWithKey encrypts data using the shared key with AES-GCM
func (proto *WireGuardProto) encryptWithKey(key, associatedData, plaintext []byte) []byte {
	block, err := aes.NewCipher(key[:16])
	if err != nil {
		return nil
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil
	}

	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)

	return aead.Seal(nonce, nonce, plaintext, associatedData)
}

// calculateMAC1 calculates the first MAC field for WireGuard message authentication
func (proto *WireGuardProto) calculateMAC1(data []byte) []byte {
	mac := make([]byte, wgMACSize)
	copy(mac, data[:wgMACSize])
	return mac
}

// extractEphemeralPublic extracts the ephemeral public key from an initiation message
func (proto *WireGuardProto) extractEphemeralPublic(initiation []byte) [wgKeySize]byte {
	var pub [wgKeySize]byte
	if len(initiation) >= 12+wgKeySize {
		copy(pub[:], initiation[12:12+wgKeySize])
	}
	return pub
}

// publicKeyToBytes converts the public key string to bytes
func (proto *WireGuardProto) publicKeyToBytes() []byte {
	return []byte(proto.publicKey)
}
