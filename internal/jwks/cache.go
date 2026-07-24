// Package jwks provides a bounded, concurrency-safe cache for provider keys.
package jwks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxDocumentSize = int64(1 << 20)
	defaultMaxKeys         = 100
)

type Options struct {
	DefaultTTL         time.Duration
	MaxTTL             time.Duration
	MinRefreshInterval time.Duration
	RequestTimeout     time.Duration
	MaxDocumentSize    int64
	MaxKeys            int
	Now                func() time.Time
	OnRefresh          func(forced bool, err error)
}

type Cache struct {
	client  *http.Client
	uri     string
	options Options

	mu             sync.RWMutex
	keys           map[string]json.RawMessage
	expiresAt      time.Time
	refreshAt      time.Time
	lastTTL        time.Duration
	etag           string
	lastModified   string
	lastForced     time.Time
	refreshing     chan struct{}
	lastRefreshErr error
}

func New(client *http.Client, discoveredURI string, options Options) *Cache {
	if client == nil {
		client = http.DefaultClient
	}
	boundedClient := *client
	boundedClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if options.DefaultTTL <= 0 {
		options.DefaultTTL = 5 * time.Minute
	}
	if options.MaxTTL <= 0 {
		options.MaxTTL = 24 * time.Hour
	}
	if options.MinRefreshInterval <= 0 {
		options.MinRefreshInterval = time.Minute
	}
	if options.RequestTimeout <= 0 {
		options.RequestTimeout = 10 * time.Second
	}
	if options.MaxDocumentSize <= 0 {
		options.MaxDocumentSize = defaultMaxDocumentSize
	}
	if options.MaxKeys <= 0 {
		options.MaxKeys = defaultMaxKeys
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	return &Cache{client: &boundedClient, uri: discoveredURI, options: options, keys: make(map[string]json.RawMessage)}
}

func (c *Cache) Ready() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.keys) > 0 && c.options.Now().Before(c.expiresAt)
}

func (c *Cache) Lookup(ctx context.Context, kid string) (json.RawMessage, bool, error) {
	if kid == "" {
		return nil, false, nil
	}
	if key, ok := c.currentKey(kid); ok {
		return key, true, nil
	}
	if err := c.refresh(ctx, true); err != nil {
		if key, ok := c.currentKey(kid); ok {
			return key, true, nil
		}
		return nil, false, err
	}
	key, ok := c.currentKey(kid)
	return key, ok, nil
}

func (c *Cache) Refresh(ctx context.Context) error {
	return c.refresh(ctx, false)
}

func (c *Cache) Run(ctx context.Context, onError func(error)) {
	for {
		wait := c.timeUntilRefresh()
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		case <-timer.C:
			if err := c.Refresh(ctx); err != nil && ctx.Err() == nil && onError != nil {
				onError(err)
			}
		}
	}
}

func (c *Cache) currentKey(kid string) (json.RawMessage, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.options.Now().Before(c.expiresAt) {
		return nil, false
	}
	key, ok := c.keys[kid]
	return append(json.RawMessage(nil), key...), ok
}

func (c *Cache) refresh(ctx context.Context, forced bool) error {
	for {
		c.mu.Lock()
		if active := c.refreshing; active != nil {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-active:
			}
			c.mu.RLock()
			err := c.lastRefreshErr
			c.mu.RUnlock()
			return err
		}
		now := c.options.Now()
		if forced && !c.lastForced.IsZero() && now.Sub(c.lastForced) < c.options.MinRefreshInterval {
			c.mu.Unlock()
			return nil
		}
		if forced {
			c.lastForced = now
		}
		active := make(chan struct{})
		c.refreshing = active
		etag, modified := c.etag, c.lastModified
		c.mu.Unlock()

		err := c.fetch(ctx, etag, modified)
		if c.options.OnRefresh != nil {
			c.options.OnRefresh(forced, err)
		}
		c.mu.Lock()
		c.lastRefreshErr = err
		c.refreshing = nil
		close(active)
		c.mu.Unlock()
		return err
	}
}

func (c *Cache) fetch(ctx context.Context, etag, modified string) error {
	requestCtx, cancel := context.WithTimeout(ctx, c.options.RequestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, c.uri, nil)
	if err != nil {
		return fmt.Errorf("create JWKS request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if modified != "" {
		req.Header.Set("If-Modified-Since", modified)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()
	now := c.options.Now()
	if resp.StatusCode == http.StatusNotModified {
		c.mu.Lock()
		defer c.mu.Unlock()
		if len(c.keys) == 0 {
			return errors.New("JWKS returned 304 without a cached key set")
		}
		ttl := cacheTTL(resp.Header, now, c.lastTTL, c.options.MaxTTL)
		c.setLifetime(now, ttl)
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, c.options.MaxDocumentSize))
		return fmt.Errorf("fetch JWKS: unexpected HTTP status %d", resp.StatusCode)
	}

	limited := io.LimitReader(resp.Body, c.options.MaxDocumentSize+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return fmt.Errorf("read JWKS: %w", err)
	}
	if int64(len(body)) > c.options.MaxDocumentSize {
		return fmt.Errorf("JWKS document exceeds %d bytes", c.options.MaxDocumentSize)
	}
	keys, err := parse(body, c.options.MaxKeys)
	if err != nil {
		return err
	}
	ttl := cacheTTL(resp.Header, now, c.options.DefaultTTL, c.options.MaxTTL)
	c.mu.Lock()
	c.keys = keys
	c.etag = resp.Header.Get("ETag")
	c.lastModified = resp.Header.Get("Last-Modified")
	c.setLifetime(now, ttl)
	c.mu.Unlock()
	return nil
}

func (c *Cache) setLifetime(now time.Time, ttl time.Duration) {
	c.lastTTL = ttl
	c.expiresAt = now.Add(ttl)
	refreshDelay := ttl / 2
	if refreshDelay < c.options.MinRefreshInterval {
		refreshDelay = c.options.MinRefreshInterval
	}
	if refreshDelay > ttl {
		refreshDelay = ttl
	}
	c.refreshAt = now.Add(refreshDelay)
}

func (c *Cache) timeUntilRefresh() time.Duration {
	c.mu.RLock()
	refreshAt := c.refreshAt
	c.mu.RUnlock()
	now := c.options.Now()
	if refreshAt.IsZero() || !refreshAt.After(now) {
		return c.options.MinRefreshInterval
	}
	return refreshAt.Sub(now)
}

func parse(body []byte, maxKeys int) (map[string]json.RawMessage, error) {
	var document struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &document); err != nil {
		return nil, fmt.Errorf("decode JWKS: %w", err)
	}
	if len(document.Keys) == 0 {
		return nil, errors.New("JWKS contains no keys")
	}
	if len(document.Keys) > maxKeys {
		return nil, fmt.Errorf("JWKS contains more than %d keys", maxKeys)
	}
	keys := make(map[string]json.RawMessage, len(document.Keys))
	for _, raw := range document.Keys {
		var header struct {
			KID string `json:"kid"`
			KTY string `json:"kty"`
		}
		if err := json.Unmarshal(raw, &header); err != nil || header.KID == "" || header.KTY == "" {
			return nil, errors.New("JWKS key must be an object with non-empty kid and kty")
		}
		if _, exists := keys[header.KID]; exists {
			return nil, fmt.Errorf("JWKS contains duplicate kid %q", header.KID)
		}
		keys[header.KID] = append(json.RawMessage(nil), raw...)
	}
	return keys, nil
}

func cacheTTL(header http.Header, now time.Time, fallback, maximum time.Duration) time.Duration {
	ttl := fallback
	uncacheable := false
	for _, directive := range strings.Split(header.Get("Cache-Control"), ",") {
		name, value, found := strings.Cut(strings.TrimSpace(directive), "=")
		if strings.EqualFold(name, "no-cache") || strings.EqualFold(name, "no-store") {
			uncacheable = true
			continue
		}
		if found && strings.EqualFold(name, "max-age") {
			seconds, err := strconv.ParseInt(strings.Trim(value, `"`), 10, 64)
			if err == nil && seconds >= 0 {
				ttl = time.Duration(seconds) * time.Second
			}
		}
	}
	if header.Get("Cache-Control") == "" {
		if expires, err := http.ParseTime(header.Get("Expires")); err == nil {
			ttl = expires.Sub(now)
		}
	}
	if age, err := strconv.ParseInt(header.Get("Age"), 10, 64); err == nil && age > 0 {
		ttl -= time.Duration(age) * time.Second
	}
	if uncacheable {
		ttl = 0
	}
	if ttl < 0 {
		ttl = 0
	}
	if ttl > maximum {
		ttl = maximum
	}
	return ttl
}
