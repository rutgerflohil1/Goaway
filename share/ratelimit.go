package share

import (
	"sync"
	"time"
)

// RateLimiter implements a bandwidth rate limiter based on the token bucket algorithm
type RateLimiter struct {
	mu         sync.Mutex
	rate       uint64
	tokens     uint64
	maxTokens  uint64
	lastRefill time.Time
}

// NewRateLimiter creates a new rate limiter; rate is the number of bytes allowed per second
func NewRateLimiter(rate uint64) *RateLimiter {
	if rate == 0 {
		return nil
	}
	return &RateLimiter{
		rate:       rate,
		tokens:     rate,
		maxTokens:  rate,
		lastRefill: time.Now(),
	}
}

// Wait blocks until the specified number of bytes can be transmitted
func (rl *RateLimiter) Wait(bytes uint64) {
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
func (rl *RateLimiter) refill() {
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
