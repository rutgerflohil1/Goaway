package global

import (
	"net"
	"sync"
	"time"

	"Goaway/protocol"
)

var G_TLSEnable bool
var G_ShellTimeout uint64
var G_GraceTimeout uint64
var G_Component *protocol.MessageComponent
var G_RateLimiter *rateLimiter

// rateLimiter implements a bandwidth rate limiter based on the token bucket algorithm
type rateLimiter struct {
	mu         sync.Mutex
	rate       uint64
	tokens     uint64
	maxTokens  uint64
	lastRefill time.Time
}

// newRateLimiter creates a new rate limiter; rate is the number of bytes allowed per second
func newRateLimiter(rate uint64) *rateLimiter {
	if rate == 0 {
		return nil
	}
	return &rateLimiter{
		rate:       rate,
		tokens:     rate,
		maxTokens:  rate,
		lastRefill: time.Now(),
	}
}

// wait blocks until the specified number of bytes can be transmitted
func (rl *rateLimiter) wait(bytes uint64) {
	if rl == nil || rl.rate == 0 {
		return
	}
	rl.mu.Lock()
	rl.refill()
	for bytes > rl.tokens {
		waitTokens := bytes - rl.tokens
		waitDuration := time.Duration(float64(waitTokens)/float64(rl.rate)*float64(time.Second))
		rl.mu.Unlock()
		time.Sleep(waitDuration)
		rl.mu.Lock()
		rl.refill()
	}
	rl.tokens -= bytes
	rl.mu.Unlock()
}

// refill replenishes tokens based on elapsed time
func (rl *rateLimiter) refill() {
	now := time.Now()
	elapsed := now.Sub(rl.lastRefill)
	newTokens := uint64(float64(rl.rate) * elapsed.Seconds())
	if newTokens > 0 {
		rl.tokens += newTokens
		if rl.tokens > rl.maxTokens {
			rl.tokens = rl.maxTokens
		}
		rl.lastRefill = now
	}
}

// InitRateLimiter initializes the global rate limiter from a bandwidth bytes-per-second value
func InitRateLimiter(bytesPerSec uint64) {
	G_RateLimiter = newRateLimiter(bytesPerSec)
}

// throttledConn wraps a net.Conn and applies bandwidth rate limiting to Read and Write
type throttledConn struct {
	net.Conn
	limiter *rateLimiter
}

// newThrottledConn wraps a net.Conn with the global rate limiter
func newThrottledConn(conn net.Conn) net.Conn {
	if G_RateLimiter == nil {
		return conn
	}
	return &throttledConn{
		Conn:    conn,
		limiter: G_RateLimiter,
	}
}

// Read reads data from the connection with bandwidth rate limiting
func (tc *throttledConn) Read(b []byte) (int, error) {
	n, err := tc.Conn.Read(b)
	if n > 0 && tc.limiter != nil {
		tc.limiter.wait(uint64(n))
	}
	return n, err
}

// Write writes data to the connection with bandwidth rate limiting
func (tc *throttledConn) Write(b []byte) (int, error) {
	if tc.limiter != nil {
		tc.limiter.wait(uint64(len(b)))
	}
	return tc.Conn.Write(b)
}

func InitialGComponent(conn net.Conn, secret, uuid string) {
	throttled := newThrottledConn(conn)
	G_Component = &protocol.MessageComponent{
		Secret: secret,
		Conn:   throttled,
		UUID:   uuid,
	}
}

func UpdateGComponent(conn net.Conn) {
	throttled := newThrottledConn(conn)
	G_Component.Conn = throttled
}
