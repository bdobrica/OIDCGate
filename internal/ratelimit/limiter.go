// Package ratelimit provides a bounded in-memory fixed-window limiter for
// authentication entry points. Forwarded headers are intentionally ignored.
package ratelimit

import (
	"net"
	"sync"
	"time"
)

type entry struct {
	window time.Time
	count  int
}

type Limiter struct {
	mu         sync.Mutex
	limit      int
	window     time.Duration
	maxClients int
	now        func() time.Time
	clients    map[string]entry
}

func New(limit int, window time.Duration, maxClients int, now func() time.Time) *Limiter {
	if limit <= 0 {
		limit = 20
	}
	if window <= 0 {
		window = time.Minute
	}
	if maxClients <= 0 {
		maxClients = 10000
	}
	if now == nil {
		now = time.Now
	}
	return &Limiter{limit: limit, window: window, maxClients: maxClients, now: now, clients: make(map[string]entry)}
}

func (l *Limiter) Allow(remoteAddress string) bool {
	host, _, err := net.SplitHostPort(remoteAddress)
	if err != nil || host == "" {
		host = remoteAddress
	}
	if host == "" {
		host = "unknown"
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	current, exists := l.clients[host]
	if !exists && len(l.clients) >= l.maxClients {
		l.cleanup(now)
		if len(l.clients) >= l.maxClients {
			return false
		}
	}
	if !exists || now.Sub(current.window) >= l.window {
		l.clients[host] = entry{window: now, count: 1}
		return true
	}
	if current.count >= l.limit {
		return false
	}
	current.count++
	l.clients[host] = current
	return true
}

func (l *Limiter) cleanup(now time.Time) {
	for client, value := range l.clients {
		if now.Sub(value.window) >= l.window {
			delete(l.clients, client)
		}
	}
}
