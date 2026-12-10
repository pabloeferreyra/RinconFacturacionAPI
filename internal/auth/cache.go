package auth

import (
	"log/slog"
	"sync"
	"time"
)

const lastUsedThrottle = 5 * time.Minute

type lastUsedCache struct {
	mu      sync.Mutex
	entries map[string]time.Time
	max     int
}

func newLastUsedCache(max int) *lastUsedCache {
	if max < 1 {
		max = 1
	}
	return &lastUsedCache{entries: make(map[string]time.Time), max: max}
}

func (c *lastUsedCache) ShouldUpdate(id string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	last, ok := c.entries[id]
	return !ok || !now.Before(last.Add(lastUsedThrottle))
}

func (c *lastUsedCache) Record(id string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[id]; !exists && len(c.entries) >= c.max {
		c.prune(now)
	}
	if _, exists := c.entries[id]; !exists && len(c.entries) >= c.max {
		var oldestID string
		var oldest time.Time
		for candidate, used := range c.entries {
			if oldestID == "" || used.Before(oldest) {
				oldestID, oldest = candidate, used
			}
		}
		delete(c.entries, oldestID)
	}
	c.entries[id] = now
}

func (c *lastUsedCache) prune(now time.Time) {
	for id, used := range c.entries {
		if !now.Before(used.Add(lastUsedThrottle)) {
			delete(c.entries, id)
		}
	}
}

type malformedCounter struct {
	mu        sync.Mutex
	logger    *slog.Logger
	count     uint64
	threshold uint64
	interval  time.Duration
	lastFlush time.Time
	now       func() time.Time
}

func newMalformedCounter(logger *slog.Logger, threshold uint64, interval time.Duration) *malformedCounter {
	return &malformedCounter{logger: logger, threshold: threshold, interval: interval, lastFlush: time.Now(), now: time.Now}
}

func (c *malformedCounter) Record() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.count++
	now := c.now()
	if c.count >= c.threshold || now.Sub(c.lastFlush) >= c.interval {
		c.logger.Warn("malformed API key credentials", "count", c.count)
		c.count = 0
		c.lastFlush = now
	}
}
