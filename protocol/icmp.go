package protocol

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"
)

var (
	ICMPServer     string
	ICMPPacketSize int
)

const (
	icmpEchoRequest   = 8
	icmpEchoReply     = 0
	icmpHeaderSize    = 8
	icmpMagic         = "GWIC"
	icmpMagicSize     = 4
	icmpSessionIDSize = 4
	icmpTotalLenSize  = 4
	icmpOffsetSize    = 4
	icmpMetaSize      = icmpMagicSize + icmpSessionIDSize + icmpTotalLenSize + icmpOffsetSize
)

// ICMPProto implements the ICMP tunnel protocol, encapsulating proxy traffic
// in ICMP Echo Request/Reply packets for extreme scenarios where only ICMP is allowed
type ICMPProto struct {
	conn       net.Conn
	serverAddr string
	packetSize int
	icmpID     uint16
	seqNum     uint16
	mu         sync.Mutex
}

// CNegotiate performs the client-side ICMP tunnel handshake:
// sends an ICMP Echo Request with magic header and waits for Echo Reply confirmation
func (proto *ICMPProto) CNegotiate() error {
	proto.icmpID = proto.generateICMPID()
	proto.seqNum = 0

	handshakePayload := proto.buildICMPPayload(0, 0, []byte("HELLO"))
	packet := proto.buildICMPEchoRequest(icmpEchoRequest, proto.icmpID, proto.seqNum, handshakePayload)

	dst, err := net.ResolveIPAddr("ip4", proto.serverAddr)
	if err != nil {
		return fmt.Errorf("icmp client: invalid server address: %w", err)
	}

	conn, err := net.DialIP("ip4:icmp", nil, dst)
	if err != nil {
		return fmt.Errorf("icmp client: failed to create ICMP socket: %w", err)
	}

	_, err = conn.Write(packet)
	if err != nil {
		return fmt.Errorf("icmp client: failed to send handshake: %w", err)
	}

	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetReadDeadline(time.Time{})

	reply := make([]byte, 65535)
	n, err := conn.Read(reply)
	if err != nil {
		return fmt.Errorf("icmp client: failed to read handshake reply: %w", err)
	}

	payload := proto.extractICMPPayload(reply[:n])
	if len(payload) < icmpMetaSize || string(payload[:icmpMagicSize]) != icmpMagic {
		return fmt.Errorf("icmp client: invalid handshake reply")
	}

	proto.seqNum++

	return nil
}

// SNegotiate performs the server-side ICMP tunnel handshake:
// listens for ICMP Echo Request with magic header and responds with Echo Reply
func (proto *ICMPProto) SNegotiate() error {
	proto.icmpID = proto.generateICMPID()
	proto.seqNum = 0

	conn, err := net.ListenIP("ip4:icmp", nil)
	if err != nil {
		return fmt.Errorf("icmp server: failed to create ICMP socket: %w", err)
	}

	conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	defer conn.SetReadDeadline(time.Time{})

	request := make([]byte, 65535)
	n, addr, err := conn.ReadFromIP(request)
	if err != nil {
		return fmt.Errorf("icmp server: failed to read handshake request: %w", err)
	}

	payload := proto.extractICMPPayload(request[:n])
	if len(payload) < icmpMetaSize || string(payload[:icmpMagicSize]) != icmpMagic {
		return fmt.Errorf("icmp server: invalid handshake request")
	}

	replyPayload := proto.buildICMPPayload(0, 0, []byte("OK"))
	replyPacket := proto.buildICMPEchoRequest(icmpEchoReply, proto.icmpID, proto.seqNum, replyPayload)

	_, err = conn.WriteToIP(replyPacket, addr)
	if err != nil {
		return fmt.Errorf("icmp server: failed to send handshake reply: %w", err)
	}

	proto.seqNum++

	return nil
}

// ICMPMessage embeds RawMessage, implementing data transport through ICMP Echo packets
type ICMPMessage struct {
	*RawMessage
	originalConn net.Conn
}

// SendMessage encapsulates data in ICMP Echo Request payload and sends it
func (message *ICMPMessage) SendMessage() {
	payload := append(message.HeaderBuffer, message.DataBuffer...)
	message.Conn.Write(payload)
	message.HeaderBuffer = nil
	message.DataBuffer = nil
}

// DeconstructHeader reads an ICMP packet, extracts the payload, and replaces with a buffered connection
func (message *ICMPMessage) DeconstructHeader() {
	message.originalConn = message.Conn

	buf := make([]byte, 65535)
	n, err := message.Conn.Read(buf)
	if err != nil {
		return
	}

	message.Conn = newBufferedConn(message.originalConn, buf[:n])
}

// DeconstructSuffix restores the original connection by replacing the buffered connection back to the original net.Conn
func (message *ICMPMessage) DeconstructSuffix() {
	if message.originalConn != nil {
		message.Conn = message.originalConn
		message.originalConn = nil
	}
}

// buildICMPEchoRequest constructs an ICMP Echo Request/Reply packet with the given payload
func (proto *ICMPProto) buildICMPEchoRequest(msgType uint8, id uint16, seq uint16, payload []byte) []byte {
	maxSize := proto.packetSize
	if maxSize <= 0 {
		maxSize = 1024
	}

	var buf bytes.Buffer

	buf.WriteByte(msgType)
	buf.WriteByte(0)

	checksum := make([]byte, 2)
	buf.Write(checksum)

	idBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(idBuf, id)
	buf.Write(idBuf)

	seqBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(seqBuf, seq)
	buf.Write(seqBuf)

	buf.Write(payload)

	if buf.Len() > maxSize {
		data := buf.Bytes()
		cs := icmpChecksum(data[:maxSize])
		data[2] = byte(cs >> 8)
		data[3] = byte(cs)
		return data[:maxSize]
	}

	data := buf.Bytes()
	cs := icmpChecksum(data)
	data[2] = byte(cs >> 8)
	data[3] = byte(cs)

	return data
}

// buildICMPPayload constructs the ICMP tunnel payload with magic, session ID, total length, offset, and data
func (proto *ICMPProto) buildICMPPayload(totalLen, offset uint32, data []byte) []byte {
	var buf bytes.Buffer

	buf.WriteString(icmpMagic)

	sessionID := make([]byte, icmpSessionIDSize)
	rand.Read(sessionID)
	buf.Write(sessionID)

	totalLenBuf := make([]byte, icmpTotalLenSize)
	binary.BigEndian.PutUint32(totalLenBuf, totalLen)
	buf.Write(totalLenBuf)

	offsetBuf := make([]byte, icmpOffsetSize)
	binary.BigEndian.PutUint32(offsetBuf, offset)
	buf.Write(offsetBuf)

	buf.Write(data)

	return buf.Bytes()
}

// extractICMPPayload extracts the payload from an ICMP packet, skipping the ICMP header
func (proto *ICMPProto) extractICMPPayload(packet []byte) []byte {
	if len(packet) <= icmpHeaderSize {
		return nil
	}
	return packet[icmpHeaderSize:]
}

// generateICMPID generates a random ICMP identifier for session tracking
func (proto *ICMPProto) generateICMPID() uint16 {
	var buf [2]byte
	rand.Read(buf[:])
	return binary.BigEndian.Uint16(buf[:])
}

// icmpChecksum calculates the ICMP checksum for the given data
func icmpChecksum(data []byte) uint16 {
	var sum uint32
	length := len(data)

	for i := 0; i < length-1; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}

	if length%2 != 0 {
		sum += uint32(data[length-1]) << 8
	}

	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}

	return ^uint16(sum)
}
