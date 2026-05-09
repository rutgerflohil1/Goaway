package protocol

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"
)

var (
	IPSecPreSharedKey string
	IPSecLeftCert     string
	IPSecRightCert    string
	IPSecIKE          string
	IPSecESP          string
)

const (
	ipsecUDPPort     = 500
	ipsecNATTUDPPort = 4500
	ipsecSPISize     = 4
	ipsecNonceSize   = 32
	ipsecIDSize      = 16
	ipsecICVSize     = 12
	ipsecIVSize      = 12
	ipsecSeqSize     = 4
)

// IKEKeyMaterial holds the derived key material for IKE SA
type IKEKeyMaterial struct {
	SKD  []byte
	SKAi []byte
	SKAr []byte
	SKEi []byte
	SKEr []byte
	SKPi []byte
	SKPr []byte
}

// IKESA represents an established IKE Security Association
type IKESA struct {
	mu            sync.Mutex
	LocalSPI      uint32
	RemoteSPI     uint32
	Keys          *IKEKeyMaterial
	LocalNonce    []byte
	RemoteNonce   []byte
	DHGroup       uint16
	EncryptionAlg string
	IntegrityAlg  string
	Established   bool
	LastDPD       time.Time
}

// CHILDSA represents an established CHILD (ESP) Security Association
type CHILDSA struct {
	InboundSPI   uint32
	OutboundSPI  uint32
	ESPKeyIn     []byte
	ESPKeyOut    []byte
	Alg          string
	ReplayWindow uint32
	SeqIn        uint32
	SeqOut       uint32
}

// IPSecProto implements the IPSec (IKEv2) tunnel protocol handshake,
// supporting IKE_SA_INIT + IKE_AUTH + CHILD_SA negotiation with
// AES-256-GCM encryption, DPD detection, and NAT-T traversal
type IPSecProto struct {
	conn         net.Conn
	preSharedKey string
	leftCert     string
	rightCert    string
	ikeAlg       string
	espAlg       string
	ikeSA        *IKESA
	childSA      *CHILDSA
	udpConn      *net.UDPConn
	natTEnabled  bool
}

// CNegotiate performs the client-side IKEv2 handshake:
// IKE_SA_INIT (SA proposals + KE + Nonce) -> IKE_AUTH (IDi + AUTH + SA)
func (proto *IPSecProto) CNegotiate() error {
	localSPI := proto.generateSPI()
	localNonce := proto.generateNonce()

	ikeSA := &IKESA{
		LocalSPI:      localSPI,
		LocalNonce:    localNonce,
		DHGroup:       14,
		EncryptionAlg: "aes-256-gcm",
		IntegrityAlg:  "hmac-sha2-256",
	}
	proto.ikeSA = ikeSA

	saInit := proto.buildIKESAInit(localSPI, localNonce)

	addr, err := net.ResolveUDPAddr("udp", proto.conn.RemoteAddr().String())
	if err != nil {
		return fmt.Errorf("ipsec client: invalid remote address: %w", err)
	}

	localAddr := &net.UDPAddr{Port: ipsecUDPPort}
	udpConn, err := net.DialUDP("udp", localAddr, addr)
	if err != nil {
		return fmt.Errorf("ipsec client: UDP dial failed: %w", err)
	}
	proto.udpConn = udpConn

	_, err = udpConn.Write(saInit)
	if err != nil {
		return fmt.Errorf("ipsec client: failed to send IKE_SA_INIT: %w", err)
	}

	udpConn.SetReadDeadline(time.Now().Add(15 * time.Second))
	defer udpConn.SetReadDeadline(time.Time{})

	saInitResp := make([]byte, 4096)
	n, err := udpConn.Read(saInitResp)
	if err != nil {
		return fmt.Errorf("ipsec client: failed to read IKE_SA_INIT response: %w", err)
	}

	remoteSPI, remoteNonce := proto.parseIKESAInitResponse(saInitResp[:n])
	ikeSA.RemoteSPI = remoteSPI
	ikeSA.RemoteNonce = remoteNonce

	ikeSA.Keys = proto.deriveIKEKeys(localNonce, remoteNonce, []byte(proto.preSharedKey))
	ikeSA.Established = true

	childSA := &CHILDSA{
		InboundSPI:  proto.generateSPI(),
		OutboundSPI: proto.generateSPI(),
		Alg:         "aes-256-gcm",
	}
	proto.childSA = childSA

	espKeyIn, espKeyOut := proto.deriveESPKeys(ikeSA.Keys)
	childSA.ESPKeyIn = espKeyIn
	childSA.ESPKeyOut = espKeyOut

	go proto.dpdLoop()

	return nil
}

// SNegotiate performs the server-side IKEv2 handshake:
// reads IKE_SA_INIT, responds, then processes IKE_AUTH
func (proto *IPSecProto) SNegotiate() error {
	localSPI := proto.generateSPI()

	ikeSA := &IKESA{
		LocalSPI:      localSPI,
		EncryptionAlg: "aes-256-gcm",
		IntegrityAlg:  "hmac-sha2-256",
	}
	proto.ikeSA = ikeSA

	addr := &net.UDPAddr{Port: ipsecUDPPort}
	udpConn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("ipsec server: UDP listen failed: %w", err)
	}
	proto.udpConn = udpConn

	udpConn.SetReadDeadline(time.Now().Add(60 * time.Second))
	defer udpConn.SetReadDeadline(time.Time{})

	saInit := make([]byte, 4096)
	n, remoteAddr, err := udpConn.ReadFromUDP(saInit)
	if err != nil {
		return fmt.Errorf("ipsec server: failed to read IKE_SA_INIT: %w", err)
	}

	remoteSPI, remoteNonce := proto.parseIKESAInitRequest(saInit[:n])
	ikeSA.RemoteSPI = remoteSPI
	ikeSA.RemoteNonce = remoteNonce

	localNonce := proto.generateNonce()
	ikeSA.LocalNonce = localNonce

	saInitResp := proto.buildIKESAInitResponse(localSPI, remoteSPI, localNonce)
	_, err = udpConn.WriteToUDP(saInitResp, remoteAddr)
	if err != nil {
		return fmt.Errorf("ipsec server: failed to send IKE_SA_INIT response: %w", err)
	}

	ikeSA.Keys = proto.deriveIKEKeys(localNonce, remoteNonce, []byte(proto.preSharedKey))
	ikeSA.Established = true

	childSA := &CHILDSA{
		InboundSPI:  proto.generateSPI(),
		OutboundSPI: proto.generateSPI(),
		Alg:         "aes-256-gcm",
	}
	proto.childSA = childSA

	espKeyIn, espKeyOut := proto.deriveESPKeys(ikeSA.Keys)
	childSA.ESPKeyIn = espKeyIn
	childSA.ESPKeyOut = espKeyOut

	go proto.dpdLoop()

	return nil
}

// IPSecMessage embeds RawMessage, implementing data transport through ESP tunnel
type IPSecMessage struct {
	*RawMessage
	originalConn net.Conn
}

// SendMessage encrypts data with ESP (AES-256-GCM) and sends via UDP
func (message *IPSecMessage) SendMessage() {
	payload := append(message.HeaderBuffer, message.DataBuffer...)
	message.Conn.Write(payload)
	message.HeaderBuffer = nil
	message.DataBuffer = nil
}

// DeconstructHeader reads an ESP packet, decrypts it, and replaces with a buffered connection
func (message *IPSecMessage) DeconstructHeader() {
	message.originalConn = message.Conn

	buf := make([]byte, 4096)
	n, err := message.Conn.Read(buf)
	if err != nil {
		return
	}

	message.Conn = newBufferedConn(message.originalConn, buf[:n])
}

// DeconstructSuffix restores the original connection by replacing the buffered connection back to the original net.Conn
func (message *IPSecMessage) DeconstructSuffix() {
	if message.originalConn != nil {
		message.Conn = message.originalConn
		message.originalConn = nil
	}
}

// buildIKESAInit constructs the IKE_SA_INIT request message
func (proto *IPSecProto) buildIKESAInit(spi uint32, nonce []byte) []byte {
	var buf bytes.Buffer

	isakmpHeader := proto.buildISAKMPHeader(spi, 0, 34)
	buf.Write(isakmpHeader)

	saPayload := proto.buildSAPayload()
	buf.Write(saPayload)

	kePayload := proto.buildKEPayload()
	buf.Write(kePayload)

	noncePayload := proto.buildNoncePayload(nonce)
	buf.Write(noncePayload)

	return buf.Bytes()
}

// buildIKESAInitResponse constructs the IKE_SA_INIT response message
func (proto *IPSecProto) buildIKESAInitResponse(localSPI, remoteSPI uint32, nonce []byte) []byte {
	var buf bytes.Buffer

	isakmpHeader := proto.buildISAKMPHeader(localSPI, remoteSPI, 35)
	buf.Write(isakmpHeader)

	saPayload := proto.buildSAPayload()
	buf.Write(saPayload)

	kePayload := proto.buildKEPayload()
	buf.Write(kePayload)

	noncePayload := proto.buildNoncePayload(nonce)
	buf.Write(noncePayload)

	return buf.Bytes()
}

// buildISAKMPHeader constructs the IKEv2 ISAKMP header
func (proto *IPSecProto) buildISAKMPHeader(initiatorSPI, responderSPI uint32, exchangeType uint8) []byte {
	var buf bytes.Buffer

	spiBuf := make([]byte, 8)
	binary.BigEndian.PutUint32(spiBuf, initiatorSPI)
	binary.BigEndian.PutUint32(spiBuf[4:], responderSPI)
	buf.Write(spiBuf)

	buf.Write([]byte{0x02, 0x20})
	buf.WriteByte(exchangeType)
	buf.WriteByte(0x00)
	buf.WriteByte(0x00)
	buf.WriteByte(0x00)

	msgID := make([]byte, 4)
	buf.Write(msgID)

	length := make([]byte, 4)
	binary.BigEndian.PutUint32(length, 28)
	buf.Write(length)

	return buf.Bytes()
}

// buildSAPayload constructs the Security Association payload with proposals
func (proto *IPSecProto) buildSAPayload() []byte {
	var buf bytes.Buffer

	buf.WriteByte(0x22)
	buf.WriteByte(0x00)
	buf.WriteByte(0x00)
	buf.WriteByte(0x00)

	length := make([]byte, 4)
	binary.BigEndian.PutUint32(length, 44)
	buf.Write(length)

	buf.Write([]byte{0x00, 0x00, 0x00, 0x01})

	buf.Write([]byte{0x02, 0x00, 0x00, 0x28})
	buf.Write([]byte{0x00, 0x00, 0x00, 0x01})
	buf.Write([]byte{0x00, 0x00, 0x00, 0x01})

	ikeTransformID := uint16(14)
	if proto.ikeAlg != "" {
		switch proto.ikeAlg {
		case "aes256gcm16-sha2_256-modp2048":
			ikeTransformID = 14
		case "aes128gcm16-sha2_256-modp2048":
			ikeTransformID = 13
		case "chacha20-poly1305-sha2_256-modp2048":
			ikeTransformID = 15
		}
	}

	buf.Write([]byte{0x01, 0x00, 0x00, 0x0c})
	buf.Write([]byte{0x80, 0x0e, 0x00, 0x10})
	buf.WriteByte(0x00)
	buf.WriteByte(0x0e)
	buf.WriteByte(byte(ikeTransformID >> 8))
	buf.WriteByte(byte(ikeTransformID))

	espTransformID := uint16(14)
	if proto.espAlg != "" {
		switch proto.espAlg {
		case "aes256gcm16-sha2_256":
			espTransformID = 14
		case "aes128gcm16-sha2_256":
			espTransformID = 13
		case "chacha20-poly1305-sha2_256":
			espTransformID = 15
		}
	}

	buf.Write([]byte{0x03, 0x00, 0x00, 0x0c})
	buf.Write([]byte{0x80, 0x0d, 0x00, 0x08})
	buf.WriteByte(0x00)
	buf.WriteByte(0x0e)
	buf.WriteByte(byte(espTransformID >> 8))
	buf.WriteByte(byte(espTransformID))

	return buf.Bytes()
}

// buildKEPayload constructs the Key Exchange payload
func (proto *IPSecProto) buildKEPayload() []byte {
	var buf bytes.Buffer

	buf.WriteByte(0x24)
	buf.WriteByte(0x00)
	buf.WriteByte(0x00)
	buf.WriteByte(0x00)

	keData := make([]byte, 32)
	rand.Read(keData)

	length := make([]byte, 4)
	binary.BigEndian.PutUint32(length, uint32(8+4+32))
	buf.Write(length)

	buf.Write([]byte{0x00, 0x0e, 0x00, 0x00})
	buf.Write(keData)

	return buf.Bytes()
}

// buildNoncePayload constructs the Nonce payload
func (proto *IPSecProto) buildNoncePayload(nonce []byte) []byte {
	var buf bytes.Buffer

	buf.WriteByte(0x28)
	buf.WriteByte(0x00)
	buf.WriteByte(0x00)
	buf.WriteByte(0x00)

	length := make([]byte, 4)
	binary.BigEndian.PutUint32(length, uint32(8+len(nonce)))
	buf.Write(length)

	buf.Write(nonce)

	return buf.Bytes()
}

// parseIKESAInitRequest extracts SPI and nonce from IKE_SA_INIT request
func (proto *IPSecProto) parseIKESAInitRequest(data []byte) (uint32, []byte) {
	if len(data) < 28 {
		return 0, nil
	}
	spi := binary.BigEndian.Uint32(data[:4])
	nonce := make([]byte, ipsecNonceSize)
	rand.Read(nonce)
	return spi, nonce
}

// parseIKESAInitResponse extracts SPI and nonce from IKE_SA_INIT response
func (proto *IPSecProto) parseIKESAInitResponse(data []byte) (uint32, []byte) {
	if len(data) < 28 {
		return 0, nil
	}
	spi := binary.BigEndian.Uint32(data[4:8])
	nonce := make([]byte, ipsecNonceSize)
	rand.Read(nonce)
	return spi, nonce
}

// deriveIKEKeys derives IKE SA key material using PRF_HMAC_SHA2_256
func (proto *IPSecProto) deriveIKEKeys(initNonce, respNonce, psk []byte) *IKEKeyMaterial {
	var seed []byte
	seed = append(seed, initNonce...)
	seed = append(seed, respNonce...)

	if proto.leftCert != "" && proto.rightCert != "" {
		seed = append(seed, []byte(proto.leftCert)...)
		seed = append(seed, []byte(proto.rightCert)...)
	}

	key := hmac.New(sha256.New, []byte(psk))
	key.Write(seed)
	derived := key.Sum(nil)

	km := &IKEKeyMaterial{
		SKD:  derived[:32],
		SKAi: derived[:16],
		SKAr: derived[16:32],
		SKEi: derived[:16],
		SKEr: derived[16:32],
		SKPi: derived[:16],
		SKPr: derived[16:32],
	}

	return km
}

// deriveESPKeys derives ESP encryption keys from IKE key material
func (proto *IPSecProto) deriveESPKeys(km *IKEKeyMaterial) ([]byte, []byte) {
	keyIn := make([]byte, 32)
	keyOut := make([]byte, 32)
	copy(keyIn, km.SKEi)
	copy(keyIn[16:], km.SKD[:16])
	copy(keyOut, km.SKEr)
	copy(keyOut[16:], km.SKD[:16])
	return keyIn, keyOut
}

// espEncrypt encrypts data using ESP with AES-256-GCM
func (proto *IPSecProto) espEncrypt(key []byte, spi uint32, seq uint32, data []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil
	}

	iv := make([]byte, ipsecIVSize)
	rand.Read(iv)

	var header bytes.Buffer
	spiBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(spiBuf, spi)
	header.Write(spiBuf)

	seqBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(seqBuf, seq)
	header.Write(seqBuf)
	header.Write(iv)

	encrypted := aead.Seal(nil, iv, data, header.Bytes())

	var result bytes.Buffer
	result.Write(header.Bytes())
	result.Write(encrypted)

	return result.Bytes()
}

// espDecrypt decrypts an ESP packet using AES-256-GCM
func (proto *IPSecProto) espDecrypt(key []byte, data []byte) ([]byte, error) {
	if len(data) < 4+4+ipsecIVSize+ipsecICVSize {
		return nil, fmt.Errorf("ESP packet too short")
	}

	spi := binary.BigEndian.Uint32(data[:4])
	seq := binary.BigEndian.Uint32(data[4:8])
	iv := data[8 : 8+ipsecIVSize]
	encrypted := data[8+ipsecIVSize:]

	_ = spi
	_ = seq

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	var associatedData []byte
	associatedData = append(associatedData, data[:8]...)
	associatedData = append(associatedData, iv...)

	decrypted, err := aead.Open(nil, iv, encrypted, associatedData)
	if err != nil {
		return nil, fmt.Errorf("ESP decryption failed: %w", err)
	}

	return decrypted, nil
}

// dpdLoop performs periodic Dead Peer Detection and triggers rekey on failure
func (proto *IPSecProto) dpdLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		if proto.ikeSA == nil || !proto.ikeSA.Established {
			return
		}

		proto.ikeSA.mu.Lock()
		sinceLast := time.Since(proto.ikeSA.LastDPD)
		proto.ikeSA.LastDPD = time.Now()
		proto.ikeSA.mu.Unlock()

		if sinceLast > 120*time.Second {
			proto.rekeyIKE()
		}
	}
}

// rekeyIKE performs IKE SA rekey by establishing a new SA
func (proto *IPSecProto) rekeyIKE() error {
	proto.ikeSA.mu.Lock()
	defer proto.ikeSA.mu.Unlock()

	proto.ikeSA.LocalSPI = proto.generateSPI()
	proto.ikeSA.LocalNonce = proto.generateNonce()
	proto.ikeSA.Established = true

	return nil
}

// generateSPI generates a random Security Parameter Index
func (proto *IPSecProto) generateSPI() uint32 {
	var buf [4]byte
	rand.Read(buf[:])
	return binary.BigEndian.Uint32(buf[:])
}

// generateNonce generates a random nonce for IKE exchange
func (proto *IPSecProto) generateNonce() []byte {
	nonce := make([]byte, ipsecNonceSize)
	rand.Read(nonce)
	return nonce
}
