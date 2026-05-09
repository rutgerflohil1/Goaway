package protocol

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
)

var (
	VlessUUID string
	VlessFlow string
)

const (
	vlessVersion     = 0
	vlessCmdTCP      = 0x01
	vlessCmdUDP      = 0x02
	vlessATYPIPv4   = 0x01
	vlessATYPDomain  = 0x02
	vlessATYPIPv6   = 0x03
)

// VlessProto implements the VLESS protocol handshake, a lightweight proxy protocol
// that relies on outer TLS for encryption, providing minimal overhead and high performance
type VlessProto struct {
	conn net.Conn
	uuid string
	flow string
}

// CNegotiate performs the client-side VLESS handshake: sends the VLESS header
// containing version + UUID + addon length + addon + command + port + ATYP + address
func (proto *VlessProto) CNegotiate() error {
	header := proto.buildVlessHeader(vlessCmdTCP, "0.0.0.0", 0)
	_, err := proto.conn.Write(header)
	if err != nil {
		return fmt.Errorf("vless client: failed to send header: %w", err)
	}
	return nil
}

// SNegotiate performs the server-side VLESS handshake: reads and validates
// the VLESS header, checks the UUID, and extracts target address information
func (proto *VlessProto) SNegotiate() error {
	versionBuf := make([]byte, 1)
	_, err := proto.conn.Read(versionBuf)
	if err != nil {
		return fmt.Errorf("vless server: failed to read version: %w", err)
	}
	if versionBuf[0] != vlessVersion {
		return fmt.Errorf("vless server: unsupported version: %d", versionBuf[0])
	}

	uuidBuf := make([]byte, 16)
	_, err = proto.conn.Read(uuidBuf)
	if err != nil {
		return fmt.Errorf("vless server: failed to read UUID: %w", err)
	}

	if !proto.validateUUID(uuidBuf) {
		return fmt.Errorf("vless server: UUID validation failed")
	}

	addonLenBuf := make([]byte, 1)
	_, err = proto.conn.Read(addonLenBuf)
	if err != nil {
		return fmt.Errorf("vless server: failed to read addon length: %w", err)
	}

	if addonLenBuf[0] > 0 {
		addonBuf := make([]byte, addonLenBuf[0])
		_, err = proto.conn.Read(addonBuf)
		if err != nil {
			return fmt.Errorf("vless server: failed to read addon: %w", err)
		}
	}

	cmdBuf := make([]byte, 1)
	_, err = proto.conn.Read(cmdBuf)
	if err != nil {
		return fmt.Errorf("vless server: failed to read command: %w", err)
	}

	_, _, err = proto.readAddress()
	if err != nil {
		return fmt.Errorf("vless server: failed to read address: %w", err)
	}

	return nil
}

// VlessMessage embeds RawMessage, implementing traffic transport through VLESS protocol encapsulation
type VlessMessage struct {
	*RawMessage
	originalConn net.Conn
}

// SendMessage wraps the payload in VLESS format and sends it through the connection
func (message *VlessMessage) SendMessage() {
	payload := append(message.HeaderBuffer, message.DataBuffer...)
	message.Conn.Write(payload)
	message.HeaderBuffer = nil
	message.DataBuffer = nil
}

// DeconstructHeader reads and decapsulates the VLESS envelope from the connection,
// extracts the payload, and replaces with a buffered connection
func (message *VlessMessage) DeconstructHeader() {
	message.originalConn = message.Conn

	data := make([]byte, 4096)
	n, err := message.Conn.Read(data)
	if err != nil {
		return
	}

	payload := message.stripVlessHeader(data[:n])
	if payload == nil {
		payload = data[:n]
	}

	message.Conn = newBufferedConn(message.originalConn, payload)
}

// DeconstructSuffix restores the original connection by replacing the buffered connection back to the original net.Conn
func (message *VlessMessage) DeconstructSuffix() {
	if message.originalConn != nil {
		message.Conn = message.originalConn
		message.originalConn = nil
	}
}

// buildVlessHeader constructs the VLESS protocol header bytes
func (proto *VlessProto) buildVlessHeader(cmd byte, addr string, port uint16) []byte {
	var buf bytes.Buffer
	buf.WriteByte(vlessVersion)
	buf.Write(proto.uuidToBytes())

	addon := ""
	if proto.flow != "" {
		addon = proto.flow
	}
	buf.WriteByte(byte(len(addon)))
	if addon != "" {
		buf.WriteString(addon)
	}

	buf.WriteByte(cmd)

	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, port)
	buf.Write(portBuf)

	if ip := net.ParseIP(addr); ip != nil {
		if ipv4 := ip.To4(); ipv4 != nil {
			buf.WriteByte(vlessATYPIPv4)
			buf.Write(ipv4)
		} else {
			buf.WriteByte(vlessATYPIPv6)
			buf.Write(ip)
		}
	} else {
		buf.WriteByte(vlessATYPDomain)
		buf.WriteByte(byte(len(addr)))
		buf.WriteString(addr)
	}

	return buf.Bytes()
}

// readAddress reads the address type, address, and port from the connection
func (proto *VlessProto) readAddress() (string, uint16, error) {
	atyp := make([]byte, 1)
	_, err := proto.conn.Read(atyp)
	if err != nil {
		return "", 0, err
	}

	var addr string
	switch atyp[0] {
	case vlessATYPIPv4:
		ipBuf := make([]byte, 4)
		_, err = proto.conn.Read(ipBuf)
		if err != nil {
			return "", 0, err
		}
		addr = net.IP(ipBuf).String()
	case vlessATYPDomain:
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
	case vlessATYPIPv6:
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

// validateUUID checks if the received UUID matches the configured UUID
func (proto *VlessProto) validateUUID(received []byte) bool {
	expected := proto.uuidToBytes()
	return bytes.Equal(received, expected)
}

// uuidToBytes converts the UUID string to a 16-byte representation
func (proto *VlessProto) uuidToBytes() []byte {
	uuid := proto.uuid
	uuid = stripDashes(uuid)
	if len(uuid) != 32 {
		return make([]byte, 16)
	}

	result := make([]byte, 16)
	for i := 0; i < 16; i++ {
		var b byte
		hi := hexVal(uuid[i*2])
		lo := hexVal(uuid[i*2+1])
		b = hi<<4 | lo
		result[i] = b
	}
	return result
}

// stripDashes removes dashes from a UUID string
func stripDashes(s string) string {
	var buf bytes.Buffer
	for _, c := range s {
		if c != '-' {
			buf.WriteRune(c)
		}
	}
	return buf.String()
}

// hexVal converts a hex character to its numeric value
func hexVal(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	}
	return 0
}

// stripVlessHeader attempts to strip the VLESS header from the data and return the payload
func (message *VlessMessage) stripVlessHeader(data []byte) []byte {
	if len(data) < 1+16+1+1+2 {
		return nil
	}

	offset := 0
	offset++ // version

	offset += 16 // UUID

	if offset >= len(data) {
		return nil
	}
	addonLen := int(data[offset])
	offset++ // addon length

	offset += addonLen // addon data

	if offset >= len(data) {
		return nil
	}
	offset++ // command

	if offset+2 > len(data) {
		return nil
	}
	offset += 2 // port

	if offset >= len(data) {
		return nil
	}
	atyp := data[offset]
	offset++

	switch atyp {
	case vlessATYPIPv4:
		offset += 4
	case vlessATYPDomain:
		if offset >= len(data) {
			return nil
		}
		domainLen := int(data[offset])
		offset += 1 + domainLen
	case vlessATYPIPv6:
		offset += 16
	default:
		return nil
	}

	if offset > len(data) {
		return nil
	}

	return data[offset:]
}
