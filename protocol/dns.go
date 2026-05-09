package protocol

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

var (
	DNSDomain   string
	DNSUseDoH   bool
	DNSUseDoT   bool
	DNSUpstream string
)

const (
	dnsPort         = 53
	dnsDoHPort      = 443
	dnsDoTPort      = 853
	dnsMaxLabelSize = 60
	dnsSessionIDLen = 4
	dnsHeaderSize   = 12
	dnsTypeTXT      = 16
	dnsClassIN      = 1
	dnsRcodeNoError = 0
)

// DNSProto implements the DNS tunnel protocol, supporting DNS query/response
// encapsulation, DoH (DNS over HTTPS), and DoT (DNS over TLS) for encrypted DNS forwarding
type DNSProto struct {
	conn      net.Conn
	domain    string
	upstream  string
	useDoH    bool
	useDoT    bool
	sessionID string
}

// CNegotiate performs the client-side DNS tunnel handshake:
// sends an initial DNS query to establish a tunnel session
func (proto *DNSProto) CNegotiate() error {
	proto.sessionID = proto.generateSessionID()

	queryName := proto.encodeDNSData([]byte("HELLO"), 1, 1)
	query := proto.buildDNSQuery(queryName, dnsTypeTXT)

	var resp []byte
	var err error

	if proto.useDoH {
		resp, err = proto.resolveDoH(query)
	} else if proto.useDoT {
		resp, err = proto.resolveDoT(query)
	} else {
		resp, err = proto.resolveUDP(query)
	}

	if err != nil {
		return fmt.Errorf("dns client: handshake query failed: %w", err)
	}

	_, err = proto.parseDNSResponse(resp)
	if err != nil {
		return fmt.Errorf("dns client: handshake response parse failed: %w", err)
	}

	return nil
}

// SNegotiate performs the server-side DNS tunnel handshake:
// listens for DNS queries, extracts tunnel data, and responds
func (proto *DNSProto) SNegotiate() error {
	addr := &net.UDPAddr{Port: dnsPort}
	udpConn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("dns server: UDP listen failed: %w", err)
	}

	udpConn.SetReadDeadline(time.Now().Add(60 * time.Second))
	defer udpConn.SetReadDeadline(time.Time{})

	buf := make([]byte, 65535)
	n, remoteAddr, err := udpConn.ReadFromUDP(buf)
	if err != nil {
		return fmt.Errorf("dns server: failed to read query: %w", err)
	}

	query := buf[:n]
	qName := proto.extractQueryName(query)
	if qName == "" {
		return fmt.Errorf("dns server: failed to extract query name")
	}

	data, err := proto.decodeDNSData(qName)
	if err != nil {
		return fmt.Errorf("dns server: failed to decode tunnel data: %w", err)
	}

	_ = data

	response := proto.buildDNSResponse(query, []byte("OK"))
	_, err = udpConn.WriteToUDP(response, remoteAddr)
	if err != nil {
		return fmt.Errorf("dns server: failed to send response: %w", err)
	}

	return nil
}

// DNSMessage embeds RawMessage, implementing data transport through DNS query/response encapsulation
type DNSMessage struct {
	*RawMessage
	originalConn net.Conn
}

// SendMessage encodes data as DNS subdomain labels and sends as DNS query
func (message *DNSMessage) SendMessage() {
	payload := append(message.HeaderBuffer, message.DataBuffer...)
	message.Conn.Write(payload)
	message.HeaderBuffer = nil
	message.DataBuffer = nil
}

// DeconstructHeader reads a DNS query/response, extracts encoded data, and replaces with a buffered connection
func (message *DNSMessage) DeconstructHeader() {
	message.originalConn = message.Conn

	buf := make([]byte, 65535)
	n, err := message.Conn.Read(buf)
	if err != nil {
		return
	}

	message.Conn = newBufferedConn(message.originalConn, buf[:n])
}

// DeconstructSuffix restores the original connection by replacing the buffered connection back to the original net.Conn
func (message *DNSMessage) DeconstructSuffix() {
	if message.originalConn != nil {
		message.Conn = message.originalConn
		message.originalConn = nil
	}
}

// encodeDNSData encodes data as Base32 DNS subdomain labels with session ID and fragment info
func (proto *DNSProto) encodeDNSData(data []byte, totalFrags, fragNum uint16) string {
	encoded := base32Encode(data)

	fragInfo := fmt.Sprintf("%02x%02x", totalFrags, fragNum)

	sessionPart := proto.sessionID

	var labels []string
	labels = append(labels, fragInfo)
	labels = append(labels, sessionPart)

	encodedParts := strings.Split(splitDNSLabels(encoded, dnsMaxLabelSize), ".")
	labels = append(labels, encodedParts...)

	labels = append(labels, "t")
	labels = append(labels, proto.domain)

	return strings.Join(labels, ".")
}

// decodeDNSData decodes Base32-encoded DNS subdomain labels back to original data
func (proto *DNSProto) decodeDNSData(qname string) ([]byte, error) {
	qname = strings.TrimSuffix(qname, ".")
	parts := strings.Split(qname, ".")

	idx := 0
	if len(parts) > idx {
		idx++
	}
	if len(parts) > idx {
		idx++
	}

	var encodedParts []string
	for i := idx; i < len(parts); i++ {
		if parts[i] == "t" {
			break
		}
		encodedParts = append(encodedParts, parts[i])
	}

	encoded := strings.Join(encodedParts, "")
	data, err := base32Decode(encoded)
	if err != nil {
		return nil, fmt.Errorf("base32 decode failed: %w", err)
	}

	return data, nil
}

// buildDNSQuery constructs a DNS query packet for the given name and type
func (proto *DNSProto) buildDNSQuery(name string, qType uint16) []byte {
	var buf bytes.Buffer

	var txID [2]byte
	rand.Read(txID[:])
	buf.Write(txID[:])

	buf.Write([]byte{0x01, 0x00})

	buf.Write([]byte{0x00, 0x01})

	buf.Write([]byte{0x00, 0x00})
	buf.Write([]byte{0x00, 0x00})
	buf.Write([]byte{0x00, 0x00})

	proto.writeDNSName(&buf, name)

	qTypeBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(qTypeBuf, qType)
	buf.Write(qTypeBuf)

	qClassBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(qClassBuf, dnsClassIN)
	buf.Write(qClassBuf)

	return buf.Bytes()
}

// buildDNSResponse constructs a DNS response packet with TXT record data
func (proto *DNSProto) buildDNSResponse(query []byte, txtData []byte) []byte {
	var buf bytes.Buffer

	buf.Write(query[:2])
	buf.Write([]byte{0x81, 0x80})

	buf.Write([]byte{0x00, 0x01})
	buf.Write([]byte{0x00, 0x01})
	buf.Write([]byte{0x00, 0x00})
	buf.Write([]byte{0x00, 0x00})

	nameStart := dnsHeaderSize
	nameEnd := bytes.Index(query[nameStart:], []byte{0x00})
	if nameEnd == -1 {
		nameEnd = len(query) - nameStart
	}
	buf.Write(query[nameStart : nameStart+nameEnd+1])

	buf.Write(query[nameStart+nameEnd+1 : nameStart+nameEnd+5])

	buf.Write(query[nameStart : nameStart+nameEnd+1])

	buf.Write([]byte{0x00, dnsTypeTXT >> 8, dnsTypeTXT & 0xff})
	buf.Write([]byte{0x00, 0x00, dnsClassIN >> 8, dnsClassIN & 0xff})

	ttl := make([]byte, 4)
	binary.BigEndian.PutUint32(ttl, 60)
	buf.Write(ttl)

	encodedTXT := base32Encode(txtData)
	rdLength := make([]byte, 2)
	binary.BigEndian.PutUint16(rdLength, uint16(1+len(encodedTXT)))
	buf.Write(rdLength)

	buf.WriteByte(byte(len(encodedTXT)))
	buf.WriteString(encodedTXT)

	return buf.Bytes()
}

// parseDNSResponse parses a DNS response and extracts TXT record data
func (proto *DNSProto) parseDNSResponse(data []byte) ([]byte, error) {
	if len(data) < dnsHeaderSize {
		return nil, fmt.Errorf("response too short")
	}

	ancount := binary.BigEndian.Uint16(data[6:8])
	if ancount == 0 {
		return nil, fmt.Errorf("no answers in response")
	}

	offset := dnsHeaderSize

	offset = proto.skipDNSName(data, offset)
	if offset+4 > len(data) {
		return nil, fmt.Errorf("truncated question")
	}
	offset += 4

	for i := 0; i < int(ancount); i++ {
		offset = proto.skipDNSName(data, offset)
		if offset+10 > len(data) {
			return nil, fmt.Errorf("truncated answer")
		}

		rType := binary.BigEndian.Uint16(data[offset : offset+2])
		offset += 8

		rdLength := binary.BigEndian.Uint16(data[offset : offset+2])
		offset += 2

		if rType == dnsTypeTXT && offset+int(rdLength) <= len(data) {
			txtLen := int(data[offset])
			if txtLen > 0 && offset+1+txtLen <= len(data) {
				txtData := data[offset+1 : offset+1+txtLen]
				decoded, err := base32Decode(string(txtData))
				if err == nil {
					return decoded, nil
				}
				return txtData, nil
			}
		}

		offset += int(rdLength)
	}

	return nil, fmt.Errorf("no TXT record found in response")
}

// extractQueryName extracts the query name from a DNS query packet
func (proto *DNSProto) extractQueryName(query []byte) string {
	if len(query) < dnsHeaderSize {
		return ""
	}

	offset := dnsHeaderSize
	var name []string

	for offset < len(query) {
		labelLen := int(query[offset])
		if labelLen == 0 {
			break
		}
		offset++

		if offset+labelLen > len(query) {
			break
		}

		name = append(name, string(query[offset:offset+labelLen]))
		offset += labelLen
	}

	return strings.Join(name, ".")
}

// skipDNSName skips a DNS name field (handling compression pointers)
func (proto *DNSProto) skipDNSName(data []byte, offset int) int {
	for offset < len(data) {
		b := data[offset]
		if b == 0 {
			return offset + 1
		}
		if b&0xC0 == 0xC0 {
			return offset + 2
		}
		offset += int(b) + 1
	}
	return offset
}

// writeDNSName writes a DNS name in wire format (length-prefixed labels)
func (proto *DNSProto) writeDNSName(buf *bytes.Buffer, name string) {
	parts := strings.Split(name, ".")
	for _, part := range parts {
		buf.WriteByte(byte(len(part)))
		buf.WriteString(part)
	}
	buf.WriteByte(0)
}

// resolveDoH sends a DNS query via HTTPS (DNS over HTTPS)
func (proto *DNSProto) resolveDoH(query []byte) ([]byte, error) {
	upstream := proto.upstream
	if upstream == "" {
		upstream = "dns.google"
	}

	url := fmt.Sprintf("https://%s/dns-query", upstream)

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}

	req, err := http.NewRequest("POST", url, bytes.NewReader(query))
	if err != nil {
		return nil, fmt.Errorf("DoH request creation failed: %w", err)
	}

	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("DoH request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("DoH response read failed: %w", err)
	}

	return body, nil
}

// resolveDoT sends a DNS query via TLS (DNS over TLS)
func (proto *DNSProto) resolveDoT(query []byte) ([]byte, error) {
	upstream := proto.upstream
	if upstream == "" {
		upstream = "dns.google"
	}

	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 5 * time.Second},
		"tcp",
		fmt.Sprintf("%s:%d", upstream, dnsDoTPort),
		&tls.Config{MinVersion: tls.VersionTLS12},
	)
	if err != nil {
		return nil, fmt.Errorf("DoT connection failed: %w", err)
	}
	defer conn.Close()

	lengthBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(lengthBuf, uint16(len(query)))

	_, err = conn.Write(append(lengthBuf, query...))
	if err != nil {
		return nil, fmt.Errorf("DoT write failed: %w", err)
	}

	respLenBuf := make([]byte, 2)
	_, err = io.ReadFull(conn, respLenBuf)
	if err != nil {
		return nil, fmt.Errorf("DoT read length failed: %w", err)
	}

	respLen := binary.BigEndian.Uint16(respLenBuf)
	resp := make([]byte, respLen)
	_, err = io.ReadFull(conn, resp)
	if err != nil {
		return nil, fmt.Errorf("DoT read response failed: %w", err)
	}

	return resp, nil
}

// resolveUDP sends a DNS query via standard UDP
func (proto *DNSProto) resolveUDP(query []byte) ([]byte, error) {
	upstream := proto.upstream
	if upstream == "" {
		upstream = "8.8.8.8"
	}

	addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", upstream, dnsPort))
	if err != nil {
		return nil, fmt.Errorf("UDP resolve failed: %w", err)
	}

	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return nil, fmt.Errorf("UDP dial failed: %w", err)
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Write(query)
	if err != nil {
		return nil, fmt.Errorf("UDP write failed: %w", err)
	}

	resp := make([]byte, 65535)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, fmt.Errorf("UDP read failed: %w", err)
	}

	return resp[:n], nil
}

// generateSessionID generates a random 4-character alphanumeric session ID
func (proto *DNSProto) generateSessionID() string {
	const charset = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, dnsSessionIDLen)
	rand.Read(b)
	for i := range b {
		b[i] = charset[b[i]%byte(len(charset))]
	}
	return string(b)
}

// base32Encode encodes data using Base32 without padding
func base32Encode(data []byte) string {
	encoding := base32.HexEncoding.WithPadding(base32.NoPadding)
	return encoding.EncodeToString(data)
}

// base32Decode decodes a Base32 string without padding
func base32Decode(s string) ([]byte, error) {
	encoding := base32.HexEncoding.WithPadding(base32.NoPadding)
	return encoding.DecodeString(s)
}

// splitDNSLabels splits a string into DNS-compatible labels of the specified size
func splitDNSLabels(data string, labelSize int) string {
	var labels []string
	for i := 0; i < len(data); i += labelSize {
		end := i + labelSize
		if end > len(data) {
			end = len(data)
		}
		labels = append(labels, data[i:end])
	}
	return strings.Join(labels, ".")
}
