package browserflow

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestValidateReturnPath(t *testing.T) {
	tests := []struct {
		raw, want string
		valid     bool
	}{
		{"", "/", true}, {"/reports?page=2", "/reports?page=2", true}, {"/caf%C3%A9", "/caf%C3%A9", true},
		{"https://evil.test/x", "", false}, {"//evil.test/x", "", false}, {"/%2f%2fevil.test", "", false},
		{"javascript:alert(1)", "", false}, {"reports", "", false}, {"/x#fragment", "", false},
		{"/x\\evil", "", false}, {"/x%5cevil", "", false}, {"/x%0d%0aLocation:%20https://evil.test", "", false},
		{"/x?q=%0d%0aLocation", "", false},
	}
	for _, test := range tests {
		t.Run(test.raw, func(t *testing.T) {
			got, err := ValidateReturnPath(test.raw)
			if (err == nil) != test.valid || got != test.want {
				t.Fatalf("ValidateReturnPath(%q)=(%q,%v), want (%q, valid=%v)", test.raw, got, err, test.want, test.valid)
			}
		})
	}
}

func TestBeginBuildsSecureAuthorizationRequest(t *testing.T) {
	now := time.Unix(1700000000, 0)
	m := testManager(t, func() time.Time { return now })
	tx, cookie, location, err := m.Begin("/reports?q=ok", http.MethodGet)
	if err != nil {
		t.Fatal(err)
	}
	if tx.ID == "" || tx.State == "" || tx.Nonce == "" || len(tx.PKCEVerifier) < 43 || tx.State == tx.Nonce {
		t.Fatalf("weak transaction values: %+v", tx)
	}
	if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Domain != "" || cookie.Path != "/_oidcgate" || cookie.MaxAge != 300 {
		t.Fatalf("unsafe cookie: %+v", cookie)
	}
	u, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	wants := map[string]string{"response_type": "code", "client_id": "browser-client", "redirect_uri": "https://tool.example/_oidcgate/callback", "scope": "openid profile", "state": tx.State, "nonce": tx.Nonce, "code_challenge_method": "S256", "code_challenge": PKCEChallenge(tx.PKCEVerifier)}
	for name, want := range wants {
		if got := q.Get(name); got != want {
			t.Errorf("%s=%q, want %q", name, got, want)
		}
	}
	opened, err := m.Consume(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	if opened.ReturnPath != "/reports?q=ok" || opened.Method != http.MethodGet {
		t.Fatalf("transaction=%+v", opened)
	}
	if _, err := m.Consume(cookie.Value); !errors.Is(err, ErrReplayedTransaction) {
		t.Fatalf("replay error=%v", err)
	}
}

func TestTransactionRejectsTamperingAndExpiry(t *testing.T) {
	now := time.Unix(1700000000, 0)
	m := testManager(t, func() time.Time { return now })
	_, cookie, _, err := m.Begin("/", http.MethodGet)
	if err != nil {
		t.Fatal(err)
	}
	tampered := cookie.Value[:len(cookie.Value)-1] + map[bool]string{true: "A", false: "B"}[strings.HasSuffix(cookie.Value, "B")]
	if _, err := m.Consume(tampered); !errors.Is(err, ErrInvalidTransaction) {
		t.Fatalf("tamper error=%v", err)
	}
	now = now.Add(5 * time.Minute)
	if _, err := m.Consume(cookie.Value); !errors.Is(err, ErrExpiredTransaction) {
		t.Fatalf("expiry error=%v", err)
	}
}

func TestPendingTransactionsAreBounded(t *testing.T) {
	now := time.Unix(1700000000, 0)
	m := testManager(t, func() time.Time { return now })
	m.opts.MaxPending = 1
	if _, _, _, err := m.Begin("/one", http.MethodGet); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := m.Begin("/two", http.MethodGet); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("expected bound error, got %v", err)
	}
	now = now.Add(5 * time.Minute)
	if _, _, _, err := m.Begin("/three", http.MethodGet); err != nil {
		t.Fatalf("expired reservation was not cleaned: %v", err)
	}
}

func TestPKCEChallengeRFC7636(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	if got, want := PKCEChallenge(verifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"; got != want {
		t.Fatalf("challenge=%q, want %q", got, want)
	}
}

func FuzzValidateReturnPath(f *testing.F) {
	for _, seed := range []string{"/", "/safe?q=1", "//evil.test", "https://evil.test", "/%2f%2fevil", "/x%0d%0aLocation:x"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		safe, err := ValidateReturnPath(raw)
		if err == nil {
			if safe == "" || !strings.HasPrefix(safe, "/") || strings.HasPrefix(safe, "//") || strings.ContainsAny(safe, "\r\n\\") {
				t.Fatalf("unsafe accepted path %q from %q", safe, raw)
			}
		}
	})
}

func testManager(t *testing.T, now func() time.Time) *Manager {
	t.Helper()
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	m, err := New(Options{AuthorizationEndpoint: "https://issuer.example/authorize", ClientID: "browser-client", RedirectURI: "https://tool.example/_oidcgate/callback", Scopes: []string{"openid", "profile"}, CookieName: "__Host-oidcgate", Key: key, Lifetime: 5 * time.Minute, MaxPending: 100, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return m
}
