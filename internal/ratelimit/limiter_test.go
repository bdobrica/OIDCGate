package ratelimit

import (
	"testing"
	"time"
)

func TestLimiterEnforcesWindowPerAddress(t *testing.T) {
	now := time.Unix(100, 0)
	limiter := New(2, time.Minute, 2, func() time.Time { return now })
	if !limiter.Allow("192.0.2.1:1234") || !limiter.Allow("192.0.2.1:5678") || limiter.Allow("192.0.2.1:9999") {
		t.Fatal("limit was not enforced across ports")
	}
	if !limiter.Allow("192.0.2.2:1234") {
		t.Fatal("one client affected another")
	}
	now = now.Add(time.Minute)
	if !limiter.Allow("192.0.2.1:1234") {
		t.Fatal("window did not reset")
	}
}

func TestLimiterBoundsTrackedClients(t *testing.T) {
	now := time.Unix(100, 0)
	limiter := New(1, time.Minute, 1, func() time.Time { return now })
	if !limiter.Allow("192.0.2.1:1") || limiter.Allow("192.0.2.2:1") {
		t.Fatal("client bound was not enforced")
	}
	now = now.Add(time.Minute)
	if !limiter.Allow("192.0.2.2:1") {
		t.Fatal("expired client was not evicted")
	}
}
