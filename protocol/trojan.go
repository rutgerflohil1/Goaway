package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
)

var (
	TrojanPassword string
	TrojanSNI      string
)

const (
	trojanCmdConnect = 0x01
	trojanCmdUDP     = 0x03
	trojanATYPIPv4  = 0x01
	trojanATYPDomain = 0x03
	trojanATYPIPv6  = 0x04
)

// TrojanProto implements the Trojan protocol handshake, disguising traffic as TLS/HTTPS
// to bypass DPI detection. Trojan uses SHA224 password hash for authentication.
type TrojanProto struct {
	conn     net.Conn
	password string
	sni      string
}

// CNegotiate performs the client-side Trojan handshake: sends the Trojan header
// containing SHA224(password) + CRLF + command + address type + address + port + CRLF
func (proto *TrojanProto) CNegotiate() error {
	hash := sha256.Sum224([]byte(proto.password))
	hashHex := hex.EncodeToString(hash[:])

	header := proto.buildTrojanHeader(hashHex, trojanCmdConnect, "0.0.0.0", 0)
	_, err := proto.conn.Write(header)
	if err != nil {
		return fmt.Errorf("trojan client: failed to send header: %w", err)
	}

	return nil
}

// SNegotiate performs the server-side Trojan handshake: reads and validates
// the Trojan header, extracts the target address information
func (proto *TrojanProto) SNegotiate() error {
	hash := sha256.Sum224([]byte(proto.password))
	expectedHash := hex.EncodeToString(hash[:])

	receivedHash := make([]byte, 56)
	_, err := proto.conn.Read(receivedHash)
	if err != nil {
		return fmt.Errorf("trojan server: failed to read hash: %w", err)
	}

	if string(receivedHash) != expectedHash {
		return fmt.Errorf("trojan server: authentication failed: hash mismatch")
	}

	crlf := make([]byte, 2)
	_, err = proto.conn.Read(crlf)
	if err != nil {
		return fmt.Errorf("trojan server: failed to read CRLF: %w", err)
	}
	if string(crlf) != "\r\n" {
		return fmt.Errorf("trojan server: invalid CRLF after hash")
	}

	cmd := make([]byte, 1)
	_, err = proto.conn.Read(cmd)
	if err != nil {
		return fmt.Errorf("trojan server: failed to read command: %w", err)
	}

	_, _, err = proto.readAddress()
	if err != nil {
		return fmt.Errorf("trojan server: failed to read address: %w", err)
	}

	crlf2 := make([]byte, 2)
	_, err = proto.conn.Read(crlf2)
	if err != nil {
		return fmt.Errorf("trojan server: failed to read trailing CRLF: %w", err)
	}

	return nil
}

// TrojanMessage embeds RawMessage, implementing traffic disguise through Trojan protocol encapsulation
type TrojanMessage struct {
	*RawMessage
	originalConn net.Conn
}

// SendMessage wraps the payload in Trojan format and sends it through the connection
func (message *TrojanMessage) SendMessage() {
	payload := append(message.HeaderBuffer, message.DataBuffer...)
	message.Conn.Write(payload)
	message.HeaderBuffer = nil
	message.DataBuffer = nil
}

// DeconstructHeader reads and decapsulates the Trojan envelope from the connection,
// extracts the payload, and replaces with a buffered connection
func (message *TrojanMessage) DeconstructHeader() {
	message.originalConn = message.Conn

	buf := make([]byte, 4096)
	n, err := message.Conn.Read(buf)
	if err != nil {
		return
	}

	payload := message.stripTrojanHeader(buf[:n])
	if payload == nil {
		payload = buf[:n]
	}

	message.Conn = newBufferedConn(message.originalConn, payload)
}

// DeconstructSuffix restores the original connection by replacing the buffered connection back to the original net.Conn
func (message *TrojanMessage) DeconstructSuffix() {
	if message.originalConn != nil {
		message.Conn = message.originalConn
		message.originalConn = nil
	}
}

// buildTrojanHeader constructs the Trojan protocol header bytes
func (proto *TrojanProto) buildTrojanHeader(hashHex string, cmd byte, addr string, port uint16) []byte {
	var buf bytes.Buffer
	buf.WriteString(hashHex)
	buf.WriteString("\r\n")
	buf.WriteByte(cmd)

	if ip := net.ParseIP(addr); ip != nil {
		if ipv4 := ip.To4(); ipv4 != nil {
			buf.WriteByte(trojanATYPIPv4)
			buf.Write(ipv4)
		} else {
			buf.WriteByte(trojanATYPIPv6)
			buf.Write(ip)
		}
	} else {
		buf.WriteByte(trojanATYPDomain)
		buf.WriteByte(byte(len(addr)))
		buf.WriteString(addr)
	}

	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, port)
	buf.Write(portBuf)
	buf.WriteString("\r\n")

	return buf.Bytes()
}

// readAddress reads the address type, address, and port from the connection
func (proto *TrojanProto) readAddress() (string, uint16, error) {
	atyp := make([]byte, 1)
	_, err := proto.conn.Read(atyp)
	if err != nil {
		return "", 0, err
	}

	var addr string
	switch atyp[0] {
	case trojanATYPIPv4:
		ipBuf := make([]byte, 4)
		_, err = proto.conn.Read(ipBuf)
		if err != nil {
			return "", 0, err
		}
		addr = net.IP(ipBuf).String()
	case trojanATYPDomain:
		lenBuf := make([]byte, 1)
		_, err = proto.conn.Read(lenBuf)
		if err != nil {
			return "", 0, err
		}
		domainBuf := make([]byte, lenBuf[0])
		_, err = proto.conn.Read(domainBuf)
		if err != nil {
			return "", 0, err
		}
		addr = string(domainBuf)
	case trojanATYPIPv6:
		ipBuf := make([]byte, 16)
		_, err = proto.conn.Read(ipBuf)
		if err != nil {
			return "", 0, err
		}
		addr = net.IP(ipBuf).String()
	default:
		return "", 0, fmt.Errorf("unknown address type: %d", atyp[0])
	}

	portBuf := make([]byte, 2)
	_, err = proto.conn.Read(portBuf)
	if err != nil {
		return "", 0, err
	}
	port := binary.BigEndian.Uint16(portBuf)

	return addr, port, nil
}

// stripTrojanHeader attempts to strip the Trojan header from the data and return the payload
func (message *TrojanMessage) stripTrojanHeader(data []byte) []byte {
	idx := bytes.Index(data, []byte("\r\n"))
	if idx == -1 {
		return nil
	}

	rest := data[idx+2:]
	if len(rest) < 1 {
		return nil
	}

	rest = rest[1:]

	if len(rest) < 1 {
		return nil
	}
	atyp := rest[0]
	rest = rest[1:]

	switch atyp {
	case trojanATYPIPv4:
		if len(rest) < 4+2+2 {
			return nil
		}
		return rest[4+2+2:]
	case trojanATYPDomain:
		if len(rest) < 1 {
			return nil
		}
		domainLen := int(rest[0])
		if len(rest) < 1+domainLen+2+2 {
			return nil
		}
		return rest[1+domainLen+2+2:]
	case trojanATYPIPv6:
		if len(rest) < 16+2+2 {
			return nil
		}
		return rest[16+2+2:]
	}

	return nil
}
