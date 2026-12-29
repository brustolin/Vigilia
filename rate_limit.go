package vigilia

import (
	"context"
	"sync"
	"time"
)

type rateEntry struct {
	count int
	until time.Time
}
type rateLimiter struct {
	mu      sync.Mutex
	clock   func() time.Time
	entries map[string]rateEntry
}

func newRateLimiter(clock func() time.Time) *rateLimiter {
	return &rateLimiter{clock: clock, entries: map[string]rateEntry{}}
}
func (r *rateLimiter) Allow(_ context.Context, operation, identifier string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock()
	for key, entry := range r.entries {
		if !now.Before(entry.until) {
			delete(r.entries, key)
		}
	}
	keys := []string{operation + "\x00", operation + "\x00" + identifier}
	limits := []int{300, 10}
	for i, key := range keys {
		if r.entries[key].count >= limits[i] {
			return false, nil
		}
	}
	for _, key := range keys {
		entry := r.entries[key]
		if entry.until.IsZero() {
			entry.until = now.Add(time.Minute)
		}
		entry.count++
		r.entries[key] = entry
	}
	return true, nil
}
