// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"sync"
	"time"
)

const (
	// serverCacheTTL is how long a confirmed zone apex and its server set are
	// reused. It is short on purpose: a tenant who delegates a child zone or
	// moves nameservers is seen again within a minute. The resolver API does
	// not expose record TTLs, so the records' own TTL cannot be honoured.
	serverCacheTTL = 60 * time.Second

	// serverCacheMaxEntries bounds memory. Each entry holds at most
	// maxAuthoritativeServers*maxAddressesPerServer addresses.
	serverCacheMaxEntries = 1024
)

type serverCacheEntry struct {
	servers []nameserver
	expires time.Time
	// apex is the zone the servers were confirmed for.
	apex string
}

// serverCache remembers confirmed authoritative server sets by name. Only a
// set that an authoritative SOA answer confirmed is stored, so a cache hit is
// never an uncertain or fallback outcome. A nil *serverCache stores nothing.
// Stored slices are never modified, so callers may read them without a lock.
type serverCache struct {
	ttl time.Duration
	max int
	now func() time.Time

	mu      sync.Mutex
	entries map[string]serverCacheEntry
}

func newServerCache(ttl time.Duration, max int, now func() time.Time) *serverCache {
	if now == nil {
		now = time.Now
	}
	return &serverCache{ttl: ttl, max: max, now: now, entries: map[string]serverCacheEntry{}}
}

// get returns the servers cached for name and the apex they were confirmed for.
func (c *serverCache) get(name string) ([]nameserver, string, bool) {
	if c == nil {
		return nil, "", false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[name]
	if !ok {
		return nil, "", false
	}
	if !c.now().Before(e.expires) {
		delete(c.entries, name)
		return nil, "", false
	}
	return e.servers, e.apex, true
}

// put stores servers, confirmed for apex, under each of names.
func (c *serverCache) put(apex string, servers []nameserver, names ...string) {
	if c == nil || len(servers) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for _, name := range names {
		if _, exists := c.entries[name]; !exists && len(c.entries) >= c.max {
			c.makeRoom(now)
		}
		c.entries[name] = serverCacheEntry{servers: servers, expires: now.Add(c.ttl), apex: apex}
	}
}

// makeRoom drops expired entries and, when the cache is still full, the entry
// closest to expiry. The caller holds c.mu.
func (c *serverCache) makeRoom(now time.Time) {
	var oldest string
	var oldestExpiry time.Time
	for name, e := range c.entries {
		if !now.Before(e.expires) {
			delete(c.entries, name)
			continue
		}
		if oldest == "" || e.expires.Before(oldestExpiry) {
			oldest, oldestExpiry = name, e.expires
		}
	}
	if len(c.entries) >= c.max && oldest != "" {
		delete(c.entries, oldest)
	}
}

// forget drops name and every entry confirmed for the same apex, used when
// the cached servers stop answering.
func (c *serverCache) forget(name string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[name]
	if !ok {
		return
	}
	for k, v := range c.entries {
		if v.apex == e.apex {
			delete(c.entries, k)
		}
	}
}
