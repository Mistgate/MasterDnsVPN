package udpserver

import (
	"net/netip"
	"sync"
	"time"
)

const (
	// handshakesPerSecond is how many INIT and probe candidates per second the
	// server opens with its static key, all senders together. Each costs one
	// X25519 operation (about 36 microseconds on a current core), before the
	// message has proved anything; the cap keeps a flood of well-formed garbage
	// to a few percent of one core.
	handshakesPerSecond = 2000
	// handshakesPerNetworkPerSecond is the share of one source network (/24, /56
	// for IPv6): a resolver pool serves many devices, one flooding network must
	// not take the whole budget from the others.
	handshakesPerNetworkPerSecond = 500
)

// handshakeBudget meters the work a sender gets before it has authenticated.
// A message that is refused is dropped without an answer, the same as a message
// that does not authenticate, so the budget tells a sender nothing about devices.
type handshakeBudget struct {
	perNetwork *sourceBudget

	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newHandshakeBudget(globalPerSecond, perNetworkPerSecond int) *handshakeBudget {
	return &handshakeBudget{
		perNetwork: newSourceBudget(perNetworkPerSecond),
		rate:       float64(globalPerSecond),
		burst:      float64(globalPerSecond) / 4,
		tokens:     float64(globalPerSecond) / 4,
	}
}

// allow takes one token for a message from addr. A network that does not fit in
// the per-network table shares only the global budget.
func (b *handshakeBudget) allow(addr netip.Addr, now time.Time) bool {
	if b == nil {
		return true
	}
	if ok, tracked := b.perNetwork.take(addr, 1, now); tracked && !ok {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.last.IsZero() {
		b.last = now
	}
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens += elapsed.Seconds() * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
