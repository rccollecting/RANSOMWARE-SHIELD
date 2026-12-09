//go:build windows

package etw

import "container/list"

// pathCache is a bounded LRU map from a FileObject or FileKey to its path.
// Close events are not enabled, so entries are never released individually.
// Evicting one entry at a time (instead of resetting the whole map when it
// fills) means an attacker who floods creates cannot wipe the mapping of the
// files it is actively encrypting: those keep being touched by every write.
type pathCache struct {
	cap       int
	ll        *list.List // front = most recently used
	m         map[uint64]*list.Element
	evictions uint64
}

type pathEntry struct {
	key  uint64
	path string
}

func newPathCache(capacity int) *pathCache {
	if capacity < 1 {
		capacity = 1
	}
	return &pathCache{cap: capacity, ll: list.New(), m: make(map[uint64]*list.Element, capacity)}
}

func (c *pathCache) len() int { return len(c.m) }

func (c *pathCache) get(k uint64) (string, bool) {
	e, ok := c.m[k]
	if !ok {
		return "", false
	}
	c.ll.MoveToFront(e)
	return e.Value.(*pathEntry).path, true
}

// put stores k and reports whether an older entry was evicted to make room.
func (c *pathCache) put(k uint64, path string) (evicted bool) {
	if e, ok := c.m[k]; ok {
		e.Value.(*pathEntry).path = path
		c.ll.MoveToFront(e)
		return false
	}
	if len(c.m) >= c.cap {
		oldest := c.ll.Back()
		delete(c.m, oldest.Value.(*pathEntry).key)
		c.ll.Remove(oldest)
		c.evictions++
		evicted = true
	}
	c.m[k] = c.ll.PushFront(&pathEntry{key: k, path: path})
	return evicted
}
