package protocol

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
)

// SmtpProto implements SMTP protocol handshake, disguising inter-node TCP traffic as SMTP mail sessions to bypass DPI detection
type SmtpProto struct {
	conn net.Conn
}

// CNegotiate performs the client-side SMTP handshake: waits for 220 greeting, sends EHLO, handles multi-line 250 responses
func (proto *SmtpProto) CNegotiate() error {
	defer proto.conn.SetReadDeadline(time.Time{})
	proto.conn.SetReadDeadline(time.Now().Add(10 * time.Second))

	line, err := readSmtpLine(proto.conn)
	if err != nil {
		return fmt.Errorf("smtp client: waiting for 220 greeting: %w", err)
	}
	if !strings.HasPrefix(line, "220") {
		return fmt.Errorf("smtp client: unexpected greeting: %s", line)
	}

	domain := SmtpDomain
	if domain == "" {
		domain = randomHostname()
	}
	_, err = proto.conn.Write([]byte("EHLO " + domain + "\r\n"))
	if err != nil {
		return fmt.Errorf("smtp client: sending EHLO: %w", err)
	}

	for {
		line, err = readSmtpLine(proto.conn)
		if err != nil {
			return fmt.Errorf("smtp client: waiting for 250 response: %w", err)
		}
		if strings.HasPrefix(line, "250 ") {
			break
		}
		if !strings.HasPrefix(line, "250-") && !strings.HasPrefix(line, "250 ") {
			return fmt.Errorf("smtp client: unexpected EHLO response: %s", line)
		}
	}

	return nil
}

// SNegotiate performs the server-side SMTP handshake: sends 220 greeting, waits for EHLO, sends multi-line 250 responses
func (proto *SmtpProto) SNegotiate() error {
	defer proto.conn.SetReadDeadline(time.Time{})
	proto.conn.SetReadDeadline(time.Now().Add(10 * time.Second))

	domain := SmtpDomain
	if domain == "" {
		domain = randomHostname()
	}
	_, err := proto.conn.Write([]byte("220 " + domain + " ESMTP\r\n"))
	if err != nil {
		return fmt.Errorf("smtp server: sending 220 greeting: %w", err)
	}

	line, err := readSmtpLine(proto.conn)
	if err != nil {
		return fmt.Errorf("smtp server: waiting for EHLO: %w", err)
	}
	if !strings.HasPrefix(line, "EHLO") && !strings.HasPrefix(line, "HELO") {
		return fmt.Errorf("smtp server: unexpected command: %s", line)
	}

	multiline := "250-" + domain + "\r\n250-SIZE 35882577\r\n250-AUTH LOGIN PLAIN\r\n250-STARTTLS\r\n250 OK\r\n"
	_, err = proto.conn.Write([]byte(multiline))
	if err != nil {
		return fmt.Errorf("smtp server: sending 250 response: %w", err)
	}

	return nil
}

// SmtpMessage embeds RawMessage, implementing traffic disguise through SMTP envelope encapsulation
type SmtpMessage struct {
	*RawMessage
	originalConn net.Conn
}

var SmtpDomain string
var SmtpJitter uint64

// randInt generates a random integer in [0, max) using a cryptographically secure random generator
func randInt(max int) int {
	if max <= 0 {
		return 0
	}
	var seed [4]byte
	rand.Read(seed[:])
	return int(binary.BigEndian.Uint32(seed[:]) % uint32(max))
}

// randomMessageID generates a random Message-ID header field value for email
func randomMessageID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return fmt.Sprintf("%x@%s", b, SmtpDomain)
}

// randomXMailer randomly selects a common email client identifier for the X-Mailer header field
func randomXMailer() string {
	mailers := []string{
		"Microsoft Outlook 16.0", "Apple Mail 2.0", "Mozilla Thunderbird 78.0",
		"Gmail API", "Outlook.com", "Yahoo Mail", "ProtonMail",
		"Mail.Ru", "Roundcube 1.4", "Postfix 3.5",
	}
	var seed [4]byte
	rand.Read(seed[:])
	return mailers[binary.BigEndian.Uint32(seed[:])%uint32(len(mailers))]
}

// SendMessage sends data encapsulated in an SMTP envelope, adding random delays and email headers to evade timing analysis and traffic detection
func (message *SmtpMessage) SendMessage() {
	jitter := SmtpJitter
	if jitter <= 0 {
		jitter = 60
	}
	delay := time.Duration(randInt(int(jitter))) * time.Millisecond
	time.Sleep(delay)

	payload := append(message.HeaderBuffer, message.DataBuffer...)
	encoded := base64.StdEncoding.EncodeToString(payload)

	from := randomEmail()
	to := randomEmail()
	subject := randomSubject()
	messageID := randomMessageID()
	dateStr := time.Now().Format("Mon, 02 Jan 2006 15:04:05 -0700")
	xmailer := randomXMailer()

	envelope := fmt.Sprintf(
		"MAIL FROM:<%s>\r\nRCPT TO:<%s>\r\nDATA\r\nMessage-ID: <%s>\r\nDate: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nX-Mailer: %s\r\n\r\n%s\r\n.\r\n",
		from, to, messageID, dateStr, subject, xmailer, encoded,
	)

	message.Conn.Write([]byte(envelope))
	message.HeaderBuffer = nil
	message.DataBuffer = nil
}

// DeconstructHeader reads and decapsulates the SMTP envelope from the connection, extracts the base64-encoded payload, and replaces with a buffered connection
func (message *SmtpMessage) DeconstructHeader() {
	message.originalConn = message.Conn

	line, err := readSmtpLine(message.Conn)
	if err != nil {
		return
	}
	if strings.HasPrefix(line, "MAIL FROM") {
		message.Conn.Write([]byte("250 OK\r\n"))
	}

	line, err = readSmtpLine(message.Conn)
	if err != nil {
		return
	}
	if strings.HasPrefix(line, "RCPT TO") {
		message.Conn.Write([]byte("250 OK\r\n"))
	}

	line, err = readSmtpLine(message.Conn)
	if err != nil {
		return
	}
	if strings.HasPrefix(line, "DATA") {
		message.Conn.Write([]byte("354 End data with <CR><LF>.<CR><LF>\r\n"))
	}

	body, err := readSmtpData(message.Conn)
	if err != nil {
		return
	}

	message.Conn.Write([]byte("250 OK\r\n"))

	bodyStr := string(body)
	blankLineIdx := strings.Index(bodyStr, "\r\n\r\n")
	if blankLineIdx == -1 {
		return
	}

	payload := bodyStr[blankLineIdx+4:]

	decoded, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return
	}

	message.Conn = newBufferedConn(message.originalConn, decoded)
}

// DeconstructSuffix restores the original connection by replacing the buffered connection back to the original net.Conn
func (message *SmtpMessage) DeconstructSuffix() {
	if message.originalConn != nil {
		message.Conn = message.originalConn
		message.originalConn = nil
	}
}

// bufferedConn wraps net.Conn, reading data from an in-memory buffer first and falling back to the underlying connection when exhausted
type bufferedConn struct {
	net.Conn
	reader *bytes.Reader
}

// newBufferedConn creates a buffered connection wrapper; data is the initial data in the buffer
func newBufferedConn(conn net.Conn, data []byte) *bufferedConn {
	return &bufferedConn{
		Conn:   conn,
		reader: bytes.NewReader(data),
	}
}

// Read reads data from the buffer first; falls back to the underlying connection when the buffer is exhausted
func (bc *bufferedConn) Read(b []byte) (int, error) {
	if bc.reader.Len() > 0 {
		return bc.reader.Read(b)
	}
	return bc.Conn.Read(b)
}

// randomHostname generates a random hostname using a cryptographically secure random generator for SMTP EHLO and 220 responses
func randomHostname() string {
	const charset = "abcdefghijklmnopqrstuvwxyz"
	domains := []string{"com", "net", "org", "io", "co"}
	name := make([]byte, 8)
	rand.Read(name)
	result := make([]byte, 8)
	for i := range name {
		result[i] = charset[name[i]%byte(len(charset))]
	}
	var seed [4]byte
	rand.Read(seed[:])
	return string(result) + "." + domains[binary.BigEndian.Uint32(seed[:])%uint32(len(domains))]
}

// randomEmail generates a random email address using a cryptographically secure random generator for SMTP MAIL FROM and RCPT TO
func randomEmail() string {
	const charset = "abcdefghijklmnopqrstuvwxyz0123456789"
	user := make([]byte, 6)
	rand.Read(user)
	result := make([]byte, 6)
	for i := range user {
		result[i] = charset[user[i]%byte(len(charset))]
	}
	domains := []string{"gmail.com", "outlook.com", "yahoo.com", "hotmail.com", "protonmail.com"}
	var seed [4]byte
	rand.Read(seed[:])
	return string(result) + "@" + domains[binary.BigEndian.Uint32(seed[:])%uint32(len(domains))]
}

// randomSubject selects a random email subject line from an extended subject pool using a cryptographically secure random generator
func randomSubject() string {
	subjects := []string{
		"Meeting Reminder", "Project Update", "Report Attached", "Action Required",
		"Follow Up", "Schedule Change", "Review Request", "Status Update",
		"Important Notice", "Weekly Summary", "Invoice Attached", "Document Shared",
		"Appointment Confirmation", "Delivery Notification", "Payment Receipt",
		"Subscription Renewal", "Account Verification", "Event Invitation",
		"Survey Request", "Feedback Needed", "Budget Approval", "Travel Itinerary",
		"Team Announcement", "Policy Update", "Quarterly Report", "System Maintenance",
		"Welcome Aboard", "Performance Review", "Contract Extension", "Holiday Schedule",
		"Security Alert", "Newsletter", "Order Confirmation", "Shipping Update",
	}
	var seed [4]byte
	rand.Read(seed[:])
	return subjects[binary.BigEndian.Uint32(seed[:])%uint32(len(subjects))]
}

// readSmtpLine reads a line ending with \r\n from the connection byte by byte and returns the content without the line terminator
func readSmtpLine(conn net.Conn) (string, error) {
	var buf bytes.Buffer
	b := make([]byte, 1)
	for {
		n, err := conn.Read(b)
		if err != nil {
			return "", err
		}
		if n == 0 {
			continue
		}
		if b[0] == '\n' {
			data := buf.Bytes()
			if len(data) > 0 && data[len(data)-1] == '\r' {
				return string(data[:len(data)-1]), nil
			}
			return buf.String(), nil
		}
		buf.WriteByte(b[0])
	}
}

// readSmtpData reads the DATA segment content from the connection byte by byte until the \r\n.\r\n terminator is encountered
func readSmtpData(conn net.Conn) ([]byte, error) {
	var buf bytes.Buffer
	b := make([]byte, 1)
	for {
		n, err := conn.Read(b)
		if err != nil {
			return buf.Bytes(), err
		}
		if n == 0 {
			continue
		}
		buf.WriteByte(b[0])
		data := buf.Bytes()
		if len(data) >= 5 && string(data[len(data)-5:]) == "\r\n.\r\n" {
			return data[:len(data)-5], nil
		}
	}
}
