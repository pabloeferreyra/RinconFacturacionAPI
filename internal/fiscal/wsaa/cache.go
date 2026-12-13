package wsaa

import (
	"encoding/hex"
	"strings"
	"sync"
	"time"
)

const defaultCacheSize = 256

// cacheKey identifies one ticket. Two tickets are never shared across tenants,
// credentials, certificates, environments or services.
type cacheKey struct {
	TenantID          string
	CredentialID      string
	CertificateSHA256 [32]byte
	ARCAEnvironment   ARCAEnvironment
	CryptoEnvironment string
	Service           string
}

func (k cacheKey) id() string {
	return strings.Join([]string{
		k.TenantID,
		k.CredentialID,
		hex.EncodeToString(k.CertificateSHA256[:]),
		string(k.ARCAEnvironment),
		k.CryptoEnvironment,
		k.Service,
	}, "|")
}

type cacheEntry struct {
	ticket Ticket
}

type ticketCache struct {
	mu      sync.Mutex
	entries map[cacheKey]cacheEntry
	max     int
}

func newTicketCache(max int) *ticketCache {
	if max <= 0 {
		max = defaultCacheSize
	}
	return &ticketCache{entries: make(map[cacheKey]cacheEntry), max: max}
}

// get returns a private copy of a reusable ticket. Expired or nearly expired
// entries are removed and zeroed.
func (c *ticketCache) get(key cacheKey, now time.Time, margin time.Duration) (Ticket, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		return Ticket{}, false
	}
	if !entry.ticket.Reusable(now, margin) {
		entry.ticket.Clear()
		delete(c.entries, key)
		return Ticket{}, false
	}
	return entry.ticket.clone(), true
}

func (c *ticketCache) put(key cacheKey, ticket Ticket, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.purgeLocked(now)
	if current, ok := c.entries[key]; ok {
		current.ticket.Clear()
		delete(c.entries, key)
	}
	for len(c.entries) >= c.max {
		c.evictOldestLocked()
	}
	c.entries[key] = cacheEntry{ticket: ticket.clone()}
}

// purge removes entries that can no longer be reused at now.
func (c *ticketCache) purge(now time.Time, margin time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, entry := range c.entries {
		if !entry.ticket.Reusable(now, margin) {
			entry.ticket.Clear()
			delete(c.entries, key)
		}
	}
}

func (c *ticketCache) purgeLocked(now time.Time) {
	for key, entry := range c.entries {
		if !entry.ticket.ExpirationTime.After(now) {
			entry.ticket.Clear()
			delete(c.entries, key)
		}
	}
}

func (c *ticketCache) evictOldestLocked() {
	var oldestKey cacheKey
	var oldest time.Time
	first := true
	for key, entry := range c.entries {
		if first || entry.ticket.ExpirationTime.Before(oldest) {
			oldestKey = key
			oldest = entry.ticket.ExpirationTime
			first = false
		}
	}
	if first {
		return
	}
	if entry, ok := c.entries[oldestKey]; ok {
		entry.ticket.Clear()
		delete(c.entries, oldestKey)
	}
}

func (c *ticketCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
