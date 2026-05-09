package share

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

var AuthToken string

// GeneratePreAuthToken derives a 32-byte authentication token from the shared secret using HMAC-SHA256
func GeneratePreAuthToken(secret string) {
	mac := hmac.New(sha256.New, []byte("goaway-auth"))
	mac.Write([]byte(secret))
	AuthToken = string(mac.Sum(nil))
}

// generateTimestampedToken generates an authentication token with a timestamp for anti-replay protection
func generateTimestampedToken() []byte {
	ts := make([]byte, 8)
	binary.BigEndian.PutUint64(ts, uint64(time.Now().Unix()))
	mac := hmac.New(sha256.New, []byte(AuthToken))
	mac.Write(ts)
	hash := mac.Sum(nil)
	return append(ts, hash[:16]...)
}

// ActivePreAuth sends a timestamped authentication token and verifies the token returned by the passive party
func ActivePreAuth(conn net.Conn) error {
	var NOT_VALID = errors.New("invalid secret, check the secret")
	var TIMEOUT = errors.New("connection timeout")

	defer conn.SetReadDeadline(time.Time{})
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))

	token := generateTimestampedToken()
	conn.Write(token)

	buffer := make([]byte, 24)
	count, err := io.ReadFull(conn, buffer)

	if timeoutErr, ok := err.(net.Error); ok && timeoutErr.Timeout() {
		conn.Close()
		return TIMEOUT
	}

	if err != nil {
		conn.Close()
		return errors.New(err.Error())
	}

	if count == 24 && verifyTimestampedToken(buffer[:count]) {
		return nil
	}

	conn.Close()
	return NOT_VALID
}

// PassivePreAuth verifies the timestamped token sent by the active party, then returns the token upon verification
func PassivePreAuth(conn net.Conn) error {
	var NOT_VALID = errors.New("invalid secret, check the secret")
	var TIMEOUT = errors.New("connection timeout")

	defer conn.SetReadDeadline(time.Time{})
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))

	buffer := make([]byte, 24)
	count, err := io.ReadFull(conn, buffer)

	if timeoutErr, ok := err.(net.Error); ok && timeoutErr.Timeout() {
		conn.Close()
		return TIMEOUT
	}

	if err != nil {
		conn.Close()
		return errors.New(err.Error())
	}

	if count == 24 && verifyTimestampedToken(buffer[:count]) {
		response := generateTimestampedToken()
		conn.Write(response)
		return nil
	}

	conn.Close()
	return NOT_VALID
}

// verifyTimestampedToken verifies whether the timestamped token is valid and the timestamp is within ±60 seconds
func verifyTimestampedToken(data []byte) bool {
	if len(data) < 24 {
		return false
	}

	ts := binary.BigEndian.Uint64(data[:8])
	now := uint64(time.Now().Unix())
	if ts < now-60 || ts > now+60 {
		return false
	}

	mac := hmac.New(sha256.New, []byte(AuthToken))
	mac.Write(data[:8])
	expected := mac.Sum(nil)[:16]

	return hmac.Equal(data[8:24], expected)
}
