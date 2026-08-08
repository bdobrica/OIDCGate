package browserflow

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCallbackExchangeUsesPKCEAndClientAuthentication(t *testing.T) {
	m := testManager(t, time.Now)
	tx, cookie, _, err := m.Begin("/reports", http.MethodGet)
	if err != nil {
		t.Fatal(err)
	}
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, secret, ok := r.BasicAuth(); !ok || user != "browser-client" || secret != "secret" {
			t.Error("missing client_secret_basic authentication")
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if r.Form.Get("code") != "code-1" || r.Form.Get("code_verifier") != tx.PKCEVerifier || r.Form.Get("redirect_uri") != "https://tool.example/_oidcgate/callback" {
			t.Errorf("token form=%v", r.Form)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": "id-token", "access_token": "access-token", "token_type": "Bearer", "scope": "openid oidcgate.access"})
	}))
	defer provider.Close()
	ex := Exchanger{Manager: m, Client: provider.Client(), TokenEndpoint: provider.URL, ClientID: "browser-client", ClientSecret: "secret", RedirectURI: "https://tool.example/_oidcgate/callback"}
	gotTx, tokens, err := ex.Complete(context.Background(), cookie.Value, tx.State, "code-1", "")
	if err != nil || gotTx.ReturnPath != "/reports" || tokens.IDToken != "id-token" || len(tokens.Scopes) != 2 {
		t.Fatalf("result=(%+v,%+v,%v)", gotTx, tokens, err)
	}
	if _, _, err := ex.Complete(context.Background(), cookie.Value, tx.State, "code-1", ""); !errors.Is(err, ErrReplayedTransaction) {
		t.Fatalf("replay error=%v", err)
	}
}

func TestCallbackExchangeConsumesEveryFailure(t *testing.T) {
	tests := []struct {
		name                       string
		state, code, providerError string
		timeout                    bool
		want                       error
	}{
		{name: "state", state: "wrong", code: "code", want: ErrStateMismatch},
		{name: "provider error", code: "code", providerError: "access_denied", want: ErrProviderResponse},
		{name: "missing code", want: ErrProviderResponse},
		{name: "timeout", code: "code", timeout: true, want: ErrProviderResponse},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := testManager(t, time.Now)
			tx, cookie, _, _ := m.Begin("/", http.MethodGet)
			client := http.DefaultClient
			endpoint := "http://127.0.0.1:1"
			ctx := context.Background()
			if tt.timeout {
				client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) { <-r.Context().Done(); return nil, r.Context().Err() })}
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Millisecond)
				defer cancel()
			}
			state := tt.state
			if state == "" {
				state = tx.State
			}
			ex := Exchanger{Manager: m, Client: client, TokenEndpoint: endpoint, ClientID: "browser-client", RedirectURI: "https://tool.example/_oidcgate/callback"}
			_, _, err := ex.Complete(ctx, cookie.Value, state, tt.code, tt.providerError)
			if !errors.Is(err, tt.want) {
				t.Fatalf("error=%v want=%v", err, tt.want)
			}
			if _, err := m.Consume(cookie.Value); !errors.Is(err, ErrReplayedTransaction) {
				t.Fatalf("failure was replayable: %v", err)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPublicClientSendsClientIDAndRequestedScopeFallback(t *testing.T) {
	m := testManager(t, time.Now)
	tx, cookie, _, _ := m.Begin("/", http.MethodGet)
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("client_id") != "browser-client" {
			t.Errorf("form=%v", r.Form)
		}
		_, _ = w.Write([]byte(`{"id_token":"id","access_token":"access","token_type":"bearer"}`))
	}))
	defer provider.Close()
	ex := Exchanger{Manager: m, Client: provider.Client(), TokenEndpoint: provider.URL, ClientID: "browser-client", RedirectURI: "https://tool.example/_oidcgate/callback", RequestedScopes: []string{"openid"}}
	_, result, err := ex.Complete(context.Background(), cookie.Value, tx.State, "code", "")
	if err != nil || strings.Join(result.Scopes, " ") != "openid" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestClearLoginCookie(t *testing.T) {
	c := ClearLoginCookie("__Host-oidcgate")
	if c.Name != "__Host-oidcgate-login" || c.MaxAge != -1 || !c.Secure || !c.HttpOnly || c.Domain != "" {
		t.Fatalf("cookie=%+v", c)
	}
	if _, err := url.Parse(c.String()); err != nil {
		t.Fatal(err)
	}
}
