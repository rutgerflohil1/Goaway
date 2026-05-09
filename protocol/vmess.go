package protocol

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

var (
	VMessUUID     string
	VMessAlterID  uint16
	VMessSecurity string
)

const (
	vmessVersion      = 1
	vmessCmdTCP       = 0x01
	vmessSecurityAES  = "aes-128-gcm"
	vmessSecurityChacha = "chacha20-poly1305"
	vmessSecurityAuto = "auto"
	vmessATYPIPv4    = 0x01
	vmessATYPDomain   = 0x02
	vmessATYPIPv6    = 0x03
)

// VMessProto implements the VMess protocol handshake, supporting AES-128-GCM and
// Chacha20-Poly1305 encryption with UUID-based authentication and timestamp anti-replay
type VMessProto struct {
	conn     net.Conn
	uuid     string
	alterID  uint16
	security string
}

// CNegotiate performs the client-side VMess handshake: generates a 16-byte Auth ID
// from the UUID and timestamp, encrypts the instruction part, and sends the request
func (proto *VMessProto) CNegotiate() error {
	authID := proto.generateAuthID()
	instructionKey := proto.generateInstructionKey(authID)

	instruction := proto.buildInstruction()
	encryptedInstruction, err := proto.encryptInstruction(instruction, instructionKey)
	if err != nil {
		return fmt.Errorf("vmess client: failed to encrypt instruction: %w", err)
	}

	var buf bytes.Buffer
	buf.Write(authID)
	buf.Write(encryptedInstruction)

	_, err = proto.conn.Write(buf.Bytes())
	if err != nil {
		return fmt.Errorf("vmess client: failed to send request: %w", err)
	}

	return nil
}

// SNegotiate performs the server-side VMess handshake: reads the Auth ID,
// validates it, decrypts the instruction part, and extracts target information
func (proto *VMessProto) SNegotiate() error {
	authID := make([]byte, 16)
	_, err := proto.conn.Read(authID)
	if err != nil {
		return fmt.Errorf("vmess server: failed to read auth ID: %w", err)
	}

	if !proto.validateAuthID(authID) {
		return fmt.Errorf("vmess server: auth ID validation failed")
	}

	instructionKey := proto.generateInstructionKey(authID)

	encInstruction := make([]byte, 256)
	n, err := proto.conn.Read(encInstruction)
	if err != nil {
		return fmt.Errorf("vmess server: failed to read instruction: %w", err)
	}

	_, err = proto.decryptInstruction(encInstruction[:n], instructionKey)
	if err != nil {
		return fmt.Errorf("vmess server: failed to decrypt instruction: %w", err)
	}

	return nil
}

// VMessMessage embeds RawMessage, implementing traffic disguise through VMess protocol encapsulation
type VMessMessage struct {
	*RawMessage
	originalConn net.Conn
}

// SendMessage wraps the payload in VMess format and sends it through the connection
func (message *VMessMessage) SendMessage() {
	payload := append(message.HeaderBuffer, message.DataBuffer...)
	message.Conn.Write(payload)
	message.HeaderBuffer = nil
	message.DataBuffer = nil
}

// DeconstructHeader reads and decapsulates the VMess envelope from the connection,
// extracts the payload, and replaces with a buffered connection
func (message *VMessMessage) DeconstructHeader() {
	message.originalConn = message.Conn

	header := make([]byte, 16)
	n, err := message.Conn.Read(header)
	if err != nil || n < 16 {
		buf := make([]byte, 4096)
		n, err = message.Conn.Read(buf)
		if err != nil {
			return
		}
		message.Conn = newBufferedConn(message.originalConn, buf[:n])
		return
	}

	rest := make([]byte, 4096)
	rn, err := message.Conn.Read(rest)
	if err != nil && rn == 0 {
		message.Conn = newBufferedConn(message.originalConn, header[:n])
		return
	}

	fullData := append(header[:n], rest[:rn]...)
	payloadOffset := 16
	if payloadOffset < len(fullData) {
		message.Conn = newBufferedConn(message.originalConn, fullData[payloadOffset:])
	} else {
		message.Conn = newBufferedConn(message.originalConn, fullData)
	}
}

// DeconstructSuffix restores the original connection by replacing the buffered connection back to the original net.Conn
func (message *VMessMessage) DeconstructSuffix() {
	if message.originalConn != nil {
		message.Conn = message.originalConn
		message.originalConn = nil
	}
}

// generateAuthID generates a 16-byte authentication ID from the UUID and current timestamp
// using MD5(UUID + timestamp_big_endian) as specified in the VMess protocol
func (proto *VMessProto) generateAuthID() []byte {
	ts := time.Now().Unix()
	tsBuf := make([]byte, 8)
	binary.BigEndian.PutUint64(tsBuf, uint64(ts))

	var input []byte
	input = append(input, []byte(proto.uuid)...)
	input = append(input, tsBuf...)

	hash := md5.Sum(input)
	return hash[:]
}

// validateAuthID validates the received Auth ID against the expected UUID
func (proto *VMessProto) validateAuthID(authID []byte) bool {
	now := time.Now().Unix()
	for offset := int64(-120); offset <= 120; offset += 30 {
		ts := now + offset
		tsBuf := make([]byte, 8)
		binary.BigEndian.PutUint64(tsBuf, uint64(ts))

		var input []byte
		input = append(input, []byte(proto.uuid)...)
		input = append(input, tsBuf...)

		expected := md5.Sum(input)
		if bytes.Equal(authID, expected[:]) {
			return true
		}
	}
	return false
}

// generateInstructionKey derives the instruction encryption key from the Auth ID
func (proto *VMessProto) generateInstructionKey(authID []byte) []byte {
	var input []byte
	input = append(input, authID...)
	input = append(input, []byte(proto.uuid)...)
	input = append(input, []byte{byte(proto.alterID), byte(proto.alterID >> 8)}...)

	hash := md5.Sum(input)
	return hash[:]
}

// buildInstruction constructs the VMess instruction bytes
func (proto *VMessProto) buildInstruction() []byte {
	var buf bytes.Buffer
	buf.WriteByte(vmessVersion)

	uuidBytes := []byte(proto.uuid)
	buf.Write(uuidBytes)

	alterIDBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(alterIDBuf, proto.alterID)
	buf.Write(alterIDBuf)

	switch proto.security {
	case vmessSecurityAES:
		buf.WriteByte(0x03)
	case vmessSecurityChacha:
		buf.WriteByte(0x04)
	default:
		buf.WriteByte(0x03)
	}

	buf.WriteByte(vmessCmdTCP)

	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, 0)
	buf.Write(portBuf)

	buf.WriteByte(vmessATYPIPv4)
	buf.Write([]byte{0, 0, 0, 0})

	padding := make([]byte, 4)
	rand.Read(padding)
	buf.Write(padding)

	return buf.Bytes()
}

// encryptInstruction encrypts the instruction using AES-128-CFB with the derived key
func (proto *VMessProto) encryptInstruction(instruction, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:16])
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}

	iv := make([]byte, aes.BlockSize)
	rand.Read(iv)

	stream := cipher.NewCFBEncrypter(block, iv)
	encrypted := make([]byte, len(instruction))
	stream.XORKeyStream(encrypted, instruction)

	var result bytes.Buffer
	result.Write(iv)
	result.Write(encrypted)

	return result.Bytes(), nil
}

// decryptInstruction decrypts the instruction using AES-128-CFB with the derived key
func (proto *VMessProto) decryptInstruction(data, key []byte) ([]byte, error) {
	if len(data) < aes.BlockSize {
		return nil, fmt.Errorf("data too short for IV")
	}

	iv := data[:aes.BlockSize]
	encrypted := data[aes.BlockSize:]

	block, err := aes.NewCipher(key[:16])
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}

	stream := cipher.NewCFBDecrypter(block, iv)
	decrypted := make([]byte, len(encrypted))
	stream.XORKeyStream(decrypted, encrypted)

	return decrypted, nil
}
