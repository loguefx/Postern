package dns

import (
	"encoding/binary"
	"sync"
	"time"
)

// cache keeps recent answers so repeat lookups don't leave the house.
type cache struct {
	mu     sync.Mutex
	m      map[string]cacheEntry
	max    int
	hits   uint64
	misses uint64
	maxTTL uint32
}

type cacheEntry struct {
	msg     []byte
	stored  time.Time
	expires time.Time
}

func newCache(max int) *cache {
	return &cache{m: map[string]cacheEntry{}, max: max, maxTTL: 3600}
}

func cacheKey(q question, query []byte) string {
	// DNSSEC-OK and checking-disabled change the answer, so they're part of the key.
	cd := query[3] & 0x10
	return q.Name + "|" + string(rune(q.Type)) + "|" + string(rune(q.Class)) + "|" + string(rune(cd))
}

// get returns a cached answer for this query, with its ID and TTLs adjusted.
func (c *cache) get(q question, query []byte, now time.Time) ([]byte, bool) {
	c.mu.Lock()
	e, ok := c.m[cacheKey(q, query)]
	if ok && now.After(e.expires) {
		delete(c.m, cacheKey(q, query))
		ok = false
	}
	if !ok {
		c.misses++
		c.mu.Unlock()
		return nil, false
	}
	c.hits++
	c.mu.Unlock()
	out := append([]byte(nil), e.msg...)
	binary.BigEndian.PutUint16(out, q.ID)
	out[2] = (out[2] &^ 0x01) | (query[2] & 0x01) // echo the client's RD bit
	ageTTLs(out, uint32(now.Sub(e.stored).Seconds()))
	return out, true
}

func (c *cache) put(q question, query, answer []byte, now time.Time) {
	if len(answer) < 12 || answer[2]&0x02 != 0 { // truncated: the client will retry over TCP
		return
	}
	switch answer[3] & 0x0F {
	case 0, 3: // ok, no such name
	default:
		return // don't remember failures
	}
	ttl, ok := cacheTTL(answer)
	if !ok || ttl == 0 {
		return
	}
	if ttl > c.maxTTL {
		ttl = c.maxTTL
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= c.max {
		for k := range c.m { // drop a random tenth
			delete(c.m, k)
			if len(c.m) < c.max*9/10 {
				break
			}
		}
	}
	c.m[cacheKey(q, query)] = cacheEntry{msg: append([]byte(nil), answer...), stored: now, expires: now.Add(time.Duration(ttl) * time.Second)}
}

func (c *cache) flush() {
	c.mu.Lock()
	c.m = map[string]cacheEntry{}
	c.mu.Unlock()
}

// CacheStats says how often answers came from the cache.
type CacheStats struct {
	Entries      int
	Hits, Misses uint64
}

func (c *cache) stats() CacheStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return CacheStats{Entries: len(c.m), Hits: c.hits, Misses: c.misses}
}
