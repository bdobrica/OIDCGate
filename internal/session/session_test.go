package session

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bdobr/oidcgate/internal/authn"
)

func TestEncryptedSessionRoundTripAndCookieSecurity(t *testing.T) {
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	manager := testManager(t, []string{testKey(1)}, now)
	principal := authn.Principal{Subject: "user-1", Issuer: "https://issuer.example", Username: "ada", Email: "ada@example.test", DisplayName: "Ada", Groups: []string{"engineering"}, Scopes: []string{"openid", "oidcgate.access"}, AuthTime: now.Add(-time.Hour), ExpiresAt: now.Add(2 * time.Hour), AuthMethod: "browser"}
	cookie, err := manager.NewCookie(principal)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cookie.Value, "user-1") || cookie.Path != "/" || !cookie.Secure || !cookie.HttpOnly || cookie.Domain != "" || cookie.SameSite != 2 || !cookie.Expires.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("insecure or plaintext cookie: %+v", cookie)
	}
	got, err := manager.Load(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	if got.Subject != principal.Subject || got.AuthMethod != "browser" || len(got.Groups) != 1 || got.Groups[0] != "engineering" || !got.ExpiresAt.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("principal=%+v", got)
	}
	cleared := manager.ClearCookie()
	if cleared.MaxAge != -1 || cleared.Value != "" || !cleared.Secure || !cleared.HttpOnly || cleared.Path != "/" || cleared.Domain != "" {
		t.Fatalf("clear cookie=%+v", cleared)
	}
}

func TestSessionRejectsTamperingExpiryAndOversizedIdentity(t *testing.T) {
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	manager := testManager(t, []string{testKey(1)}, now)
	cookie, err := manager.NewCookie(authn.Principal{Subject: "user-1", Issuer: "https://issuer.example", ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	tamperAt := len(cookie.Value) / 2
	replacement := byte('A')
	if cookie.Value[tamperAt] == replacement {
		replacement = 'B'
	}
	tampered := cookie.Value[:tamperAt] + string(replacement) + cookie.Value[tamperAt+1:]
	if _, err := manager.Load(tampered); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tamper error=%v", err)
	}
	manager.now = func() time.Time { return now.Add(2 * time.Hour) }
	if _, err := manager.Load(cookie.Value); !errors.Is(err, ErrExpired) {
		t.Fatalf("expiry error=%v", err)
	}
	manager.now = func() time.Time { return now }
	tooMany := make([]string, 4)
	if _, err := manager.NewCookie(authn.Principal{Subject: "user-1", Issuer: "https://issuer.example", Groups: tooMany}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("group limit error=%v", err)
	}
	if _, err := manager.NewCookie(authn.Principal{Subject: strings.Repeat("x", 65), Issuer: "https://issuer.example"}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("value limit error=%v", err)
	}
	largeManager, err := New(Options{Keys: []string{testKey(1)}, CookieName: "__Host-oidcgate", Lifetime: 8 * time.Hour, MaxListItems: 10, MaxValueSize: 4000, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := largeManager.NewCookie(authn.Principal{Subject: "user-1", Issuer: "https://issuer.example", Groups: []string{strings.Repeat("x", 3000)}}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("cookie size error=%v", err)
	}
}

func TestCurrentAndPreviousKeyRotation(t *testing.T) {
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	old := testManager(t, []string{testKey(1)}, now)
	oldCookie, err := old.NewCookie(authn.Principal{Subject: "user-1", Issuer: "https://issuer.example"})
	if err != nil {
		t.Fatal(err)
	}
	rotated := testManager(t, []string{testKey(2), testKey(1)}, now)
	if _, err := rotated.Load(oldCookie.Value); err != nil {
		t.Fatalf("previous key rejected: %v", err)
	}
	newCookie, err := rotated.NewCookie(authn.Principal{Subject: "user-2", Issuer: "https://issuer.example"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Load(newCookie.Value); !errors.Is(err, ErrInvalid) {
		t.Fatalf("new session was not encrypted with current key: %v", err)
	}
}

func testManager(t *testing.T, keys []string, now time.Time) *Manager {
	t.Helper()
	manager, err := New(Options{Keys: keys, CookieName: "__Host-oidcgate", Lifetime: 8 * time.Hour, MaxListItems: 3, MaxValueSize: 64, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return manager
}

func testKey(fill byte) string { return base64.StdEncoding.EncodeToString(bytesOf(fill, 32)) }

func bytesOf(fill byte, count int) []byte {
	value := make([]byte, count)
	for index := range value {
		value[index] = fill
	}
	return value
}
