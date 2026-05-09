package protocol

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"
)

const websocketGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

var WsPath = "/api/v1/stream"
var WsProtocol = ""

const (
	WSOpcodeContinuation = 0x0
	WSOpcodeText         = 0x1
	WSOpcodeBinary       = 0x2
	WSOpcodeClose        = 0x8
	WSOpcodePing         = 0x9
	WSOpcodePong         = 0xA
)

// WSProto implements WebSocket protocol handshake and frame encapsulation, disguising inter-node TCP traffic as WebSocket connections to bypass DPI detection
type WSProto struct {
	domain string
	conn   net.Conn
	*RawProto
}

// CNegotiate performs the client-side WebSocket handshake: sends an upgrade request and validates the server's 101 response
func (proto *WSProto) CNegotiate() error {
	defer proto.conn.SetReadDeadline(time.Time{})
	proto.conn.SetReadDeadline(time.Now().Add(10 * time.Second))

	nonce := generateNonce()
	expectedAccept, err := getNonceAccept(nonce)
	if err != nil {
		return err
	}

	var wsHeaders string
	if WsProtocol != "" {
		wsHeaders = fmt.Sprintf(`GET %s HTTP/1.1
Host: %s
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: %s
Sec-WebSocket-Protocol: %s
Origin: https://google.com
Sec-WebSocket-Version: 13

`, WsPath, proto.domain, nonce, WsProtocol)
	} else {
		wsHeaders = fmt.Sprintf(`GET %s HTTP/1.1
Host: %s
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: %s
Origin: https://google.com
Sec-WebSocket-Version: 13

`, WsPath, proto.domain, nonce)
	}

	wsHeaders = strings.ReplaceAll(wsHeaders, "\n", "\r\n")
	proto.conn.Write([]byte(wsHeaders))

	var ptr int
	result := bytes.Buffer{}
	buf := make([]byte, 1024)

	for {
		count, err := proto.conn.Read(buf)
		if err != nil {
			if err == io.EOF && count > 0 {
				result.Write(buf[:count])
			} else if timeoutErr, ok := err.(net.Error); ok && timeoutErr.Timeout() {
				return err
			}
			break
		}

		if count > 0 {
			result.Write(buf[ptr : ptr+count])
			ptr += count
			if bytes.HasSuffix(buf[:ptr], []byte("\r\n\r\n")) {
				break
			}
		}
	}

	resp := result.String()
	if !strings.Contains(resp, "Upgrade: websocket") ||
		!strings.Contains(resp, "Connection: Upgrade") ||
		!strings.Contains(resp, "Sec-WebSocket-Accept: "+string(expectedAccept)) {
		return errors.New("not websocket protocol")
	}

	return nil
}

// SNegotiate performs the server-side WebSocket handshake: reads the client upgrade request and returns a 101 Switching Protocols response
func (proto *WSProto) SNegotiate() error {
	defer proto.conn.SetReadDeadline(time.Time{})
	proto.conn.SetReadDeadline(time.Now().Add(10 * time.Second))

	var ptr int
	result := bytes.Buffer{}
	buf := make([]byte, 1024)

	for {
		count, err := proto.conn.Read(buf)
		if err != nil {
			if err == io.EOF && count > 0 {
				result.Write(buf[:count])
			} else if timeoutErr, ok := err.(net.Error); ok && timeoutErr.Timeout() {
				return err
			}
			break
		}

		if count > 0 {
			result.Write(buf[ptr : ptr+count])
			ptr += count
			if bytes.HasSuffix(buf[:ptr], []byte("\r\n\r\n")) {
				break
			}
		}
	}

	re := regexp.MustCompile(`Sec-WebSocket-Key: (.*)`)
	tkey := re.FindStringSubmatch(strings.ReplaceAll(result.String(), "\r\n", "\n"))
	if len(tkey) < 2 {
		return errors.New("Sec-WebSocket-Key is not in header")
	}

	key := tkey[1]
	expectedAccept, err := getNonceAccept([]byte(key))
	if err != nil {
		return err
	}

	respHeaders := fmt.Sprintf(`HTTP/1.1 101 Switching Protocols
Connection: Upgrade
Upgrade: websocket
Sec-WebSocket-Accept: %s

`, expectedAccept)

	if WsProtocol != "" {
		respHeaders += fmt.Sprintf("Sec-WebSocket-Protocol: %s\r\n", WsProtocol)
	}

	respHeaders = strings.ReplaceAll(respHeaders, "\n", "\r\n")
	proto.conn.Write([]byte(respHeaders))
	return nil
}

// wsBufferedConn wraps a raw connection, making Read operations read from an in-memory buffer
type wsBufferedConn struct {
	net.Conn
	reader io.Reader
}

// Read reads data from the in-memory buffer; falls back to the underlying connection when the buffer is exhausted
func (c *wsBufferedConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

// writeWSFrame encapsulates data into a WebSocket frame and writes it to the connection
func writeWSFrame(conn net.Conn, opcode byte, payload []byte) error {
	var buf bytes.Buffer
	buf.WriteByte(0x80 | opcode)

	length := len(payload)
	if length <= 125 {
		buf.WriteByte(byte(length))
	} else if length <= 65535 {
		buf.WriteByte(126)
		b := make([]byte, 2)
		binary.BigEndian.PutUint16(b, uint16(length))
		buf.Write(b)
	} else {
		buf.WriteByte(127)
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, uint64(length))
		buf.Write(b)
	}

	buf.Write(payload)
	_, err := conn.Write(buf.Bytes())
	return err
}

// readWSFrame reads and parses a WebSocket frame from the connection, returning the opcode and payload data
func readWSFrame(conn net.Conn) (opcode byte, payload []byte, err error) {
	return readWSFrameWithDepth(conn, 0)
}

// readWSFrameWithDepth reads WebSocket frames with a recursion depth limit to prevent stack overflow from malicious frames
func readWSFrameWithDepth(conn net.Conn, depth int) (opcode byte, payload []byte, err error) {
	if depth > 8 {
		err = errors.New("websocket frame recursion depth exceeded")
		return
	}

	var header [2]byte
	_, err = io.ReadFull(conn, header[:])
	if err != nil {
		return
	}

	opcode = header[0] & 0x0F
	fin := (header[0] >> 7) & 1
	masked := (header[1] >> 7) & 1

	length := uint64(header[1] & 0x7F)
	if length == 126 {
		var lenBuf [2]byte
		_, err = io.ReadFull(conn, lenBuf[:])
		if err != nil {
			return
		}
		length = uint64(binary.BigEndian.Uint16(lenBuf[:]))
	} else if length == 127 {
		var lenBuf [8]byte
		_, err = io.ReadFull(conn, lenBuf[:])
		if err != nil {
			return
		}
		length = binary.BigEndian.Uint64(lenBuf[:])
	}

	if masked == 1 {
		var maskKey [4]byte
		_, err = io.ReadFull(conn, maskKey[:])
		if err != nil {
			return
		}
		payload = make([]byte, length)
		_, err = io.ReadFull(conn, payload)
		if err != nil {
			return
		}
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	} else {
		payload = make([]byte, length)
		_, err = io.ReadFull(conn, payload)
		if err != nil {
			return
		}
	}

	switch opcode {
	case WSOpcodeClose:
		writeWSFrame(conn, WSOpcodeClose, payload)
		err = errors.New("websocket close frame received")
		return
	case WSOpcodePing:
		writeWSFrame(conn, WSOpcodePong, payload)
		return readWSFrameWithDepth(conn, depth+1)
	}

	if fin == 0 {
		nextOpcode, nextPayload, nextErr := readWSFrameWithDepth(conn, depth+1)
		if nextErr != nil {
			err = nextErr
			return
		}
		payload = append(payload, nextPayload...)
		_ = nextOpcode
	}

	return
}

// WSMessage embeds RawMessage, implementing traffic disguise through WebSocket frame encapsulation
type WSMessage struct {
	*RawMessage
	originalConn net.Conn
}

// SendMessage encapsulates the message header and data into a WebSocket binary frame and sends it
func (m *WSMessage) SendMessage() {
	raw := append(m.HeaderBuffer, m.DataBuffer...)
	writeWSFrame(m.Conn, WSOpcodeBinary, raw)
	m.HeaderBuffer = nil
	m.DataBuffer = nil
}

// DeconstructHeader reads data from a WebSocket frame, replacing the raw connection with a buffered connection for subsequent parsing
func (m *WSMessage) DeconstructHeader() {
	_, payload, err := readWSFrame(m.Conn)
	if err != nil {
		return
	}
	m.originalConn = m.Conn
	m.Conn = &wsBufferedConn{
		Conn:   m.originalConn,
		reader: bytes.NewReader(payload),
	}
}

// DeconstructSuffix restores the original connection, ensuring subsequent WebSocket frames can be read correctly
func (m *WSMessage) DeconstructSuffix() {
	if m.originalConn != nil {
		m.Conn = m.originalConn
	}
}

// generateNonce generates a 16-byte cryptographically secure random number and encodes it as base64 for the WebSocket handshake key
func generateNonce() (nonce []byte) {
	key := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		panic(err)
	}
	nonce = make([]byte, 24)
	base64.StdEncoding.Encode(nonce, key)
	return
}

// getNonceAccept computes the Sec-WebSocket-Accept value per the WebSocket specification for handshake verification
func getNonceAccept(nonce []byte) (expected []byte, err error) {
	h := sha1.New()
	if _, err = h.Write(nonce); err != nil {
		return
	}
	if _, err = h.Write([]byte(websocketGUID)); err != nil {
		return
	}
	expected = make([]byte, 28)
	base64.StdEncoding.Encode(expected, h.Sum(nil))
	return
}
