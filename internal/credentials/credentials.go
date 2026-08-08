// Package credentials manages CLI credentials without exposing secrets through
// status or logging APIs.
package credentials

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

var (
	ErrNotFound           = errors.New("credential not found")
	ErrRefreshRejected    = errors.New("token refresh rejected")
	ErrRefreshUnavailable = errors.New("token refresh unavailable")
)

type Credential struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	TokenType    string    `json:"token_type"`
	ExpiresAt    time.Time `json:"expires_at"`
}

func (c Credential) Validate() error {
	if c.AccessToken == "" || !strings.EqualFold(c.TokenType, "Bearer") || c.ExpiresAt.IsZero() {
		return errors.New("credential is incomplete")
	}
	return nil
}

type Store interface {
	Get(context.Context, string) (Credential, error)
	Put(context.Context, string, Credential) error
	Delete(context.Context, string) error
}

type Status struct {
	Stored      bool      `json:"stored"`
	Expired     bool      `json:"expired"`
	Refreshable bool      `json:"refreshable"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
}

type Manager struct {
	Store      Store
	HTTP       *http.Client
	Now        func() time.Time
	RefreshURL string
	ClientID   string
	Early      time.Duration

	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

func (m *Manager) Status(ctx context.Context, key string) (Status, error) {
	credential, err := m.Store.Get(ctx, key)
	if errors.Is(err, ErrNotFound) {
		return Status{}, nil
	}
	if err != nil {
		return Status{}, err
	}
	now := m.now()
	return Status{Stored: true, Expired: !credential.ExpiresAt.After(now), Refreshable: credential.RefreshToken != "", ExpiresAt: credential.ExpiresAt}, nil
}

func (m *Manager) AccessToken(ctx context.Context, key string) (string, time.Time, error) {
	lock := m.keyLock(key)
	lock.Lock()
	defer lock.Unlock()
	credential, err := m.Store.Get(ctx, key)
	if err != nil {
		return "", time.Time{}, err
	}
	early := m.Early
	if early == 0 {
		early = 30 * time.Second
	}
	if credential.ExpiresAt.After(m.now().Add(early)) {
		return credential.AccessToken, credential.ExpiresAt, nil
	}
	if credential.RefreshToken == "" {
		return "", credential.ExpiresAt, ErrNotFound
	}
	refreshed, terminal, err := m.refresh(ctx, credential.RefreshToken)
	if err != nil {
		if terminal {
			if deleteErr := m.Store.Delete(ctx, key); deleteErr != nil && !errors.Is(deleteErr, ErrNotFound) {
				return "", time.Time{}, fmt.Errorf("remove rejected credential: %w", deleteErr)
			}
		}
		return "", time.Time{}, err
	}
	if refreshed.RefreshToken == "" {
		refreshed.RefreshToken = credential.RefreshToken
	}
	if err := m.Store.Put(ctx, key, refreshed); err != nil {
		return "", time.Time{}, fmt.Errorf("store refreshed credential: %w", err)
	}
	return refreshed.AccessToken, refreshed.ExpiresAt, nil
}

func (m *Manager) keyLock(key string) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.locks == nil {
		m.locks = make(map[string]*sync.Mutex)
	}
	if m.locks[key] == nil {
		m.locks[key] = &sync.Mutex{}
	}
	return m.locks[key]
}

func (m *Manager) refresh(ctx context.Context, refreshToken string) (Credential, bool, error) {
	if m.RefreshURL == "" || m.ClientID == "" {
		return Credential{}, false, fmt.Errorf("%w: configuration is incomplete", ErrRefreshUnavailable)
	}
	values := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "client_id": {m.ClientID}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, m.RefreshURL, strings.NewReader(values.Encode()))
	if err != nil {
		return Credential{}, false, fmt.Errorf("%w: cannot create request", ErrRefreshUnavailable)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	client := m.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	response, err := client.Do(request)
	if err != nil {
		return Credential{}, false, fmt.Errorf("%w: provider request failed", ErrRefreshUnavailable)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, (64<<10)+1))
	if err != nil || len(body) > 64<<10 {
		return Credential{}, false, fmt.Errorf("%w: invalid provider response", ErrRefreshUnavailable)
	}
	var payload struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int64  `json:"expires_in"`
		Error        string `json:"error"`
	}
	if json.Unmarshal(body, &payload) != nil {
		return Credential{}, false, fmt.Errorf("%w: invalid provider response", ErrRefreshUnavailable)
	}
	if payload.Error != "" {
		terminal := payload.Error == "invalid_grant"
		return Credential{}, terminal, fmt.Errorf("%w (%s)", ErrRefreshRejected, safeOAuthError(payload.Error))
	}
	if response.StatusCode != http.StatusOK || payload.AccessToken == "" || !strings.EqualFold(payload.TokenType, "Bearer") || payload.ExpiresIn <= 0 {
		return Credential{}, false, fmt.Errorf("%w: invalid provider response", ErrRefreshUnavailable)
	}
	return Credential{AccessToken: payload.AccessToken, RefreshToken: payload.RefreshToken, TokenType: "Bearer", ExpiresAt: m.now().Add(time.Duration(payload.ExpiresIn) * time.Second)}, false, nil
}

func safeOAuthError(value string) string {
	switch value {
	case "invalid_grant", "invalid_client", "temporarily_unavailable", "server_error":
		return value
	default:
		return "provider_error"
	}
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}
