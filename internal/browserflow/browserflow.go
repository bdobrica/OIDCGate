package browserflow

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const transactionVersion = 1

var (
	ErrInvalidReturnPath   = errors.New("return path must be a safe relative path")
	ErrInvalidTransaction  = errors.New("invalid login transaction")
	ErrExpiredTransaction  = errors.New("login transaction expired")
	ErrReplayedTransaction = errors.New("login transaction was already used or is unknown")
)

type Transaction struct {
	Version      int    `json:"v"`
	ID           string `json:"id"`
	State        string `json:"state"`
	Nonce        string `json:"nonce"`
	PKCEVerifier string `json:"pkce_verifier"`
	ReturnPath   string `json:"return_path"`
	Method       string `json:"method,omitempty"`
	CreatedAt    int64  `json:"created_at"`
	ExpiresAt    int64  `json:"expires_at"`
}

type Options struct {
	AuthorizationEndpoint string
	ClientID              string
	RedirectURI           string
	Scopes                []string
	CookieName            string
	Key                   string
	Lifetime              time.Duration
	MaxPending            int
	Now                   func() time.Time
}

type Manager struct {
	aead    cipher.AEAD
	opts    Options
	mu      sync.Mutex
	pending map[string]time.Time
}

func New(options Options) (*Manager, error) {
	key, err := base64.StdEncoding.DecodeString(options.Key)
	if err != nil || len(key) != 32 {
		return nil, errors.New("transaction key must be base64-encoded 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize transaction cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize transaction encryption: %w", err)
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Lifetime <= 0 || options.Lifetime > 15*time.Minute {
		return nil, errors.New("transaction lifetime must be positive and at most 15 minutes")
	}
	if options.MaxPending <= 0 {
		return nil, errors.New("maximum pending transactions must be positive")
	}
	for name, raw := range map[string]string{"authorization endpoint": options.AuthorizationEndpoint, "redirect URI": options.RedirectURI} {
		u, parseErr := url.Parse(raw)
		if parseErr != nil || u.Scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("%s must be an absolute HTTPS URL", name)
		}
	}
	if options.ClientID == "" || options.CookieName == "" {
		return nil, errors.New("client ID and cookie name are required")
	}
	return &Manager{aead: aead, opts: options, pending: make(map[string]time.Time)}, nil
}

func ValidateReturnPath(raw string) (string, error) {
	if raw == "" {
		return "/", nil
	}
	if !utf8.ValidString(raw) || strings.ContainsAny(raw, "\\#") || hasControl(raw) {
		return "", ErrInvalidReturnPath
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.IsAbs() || u.Host != "" || u.User != nil || u.Fragment != "" || !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") || strings.Contains(u.Path, "\\") || hasControl(u.Path) {
		return "", ErrInvalidReturnPath
	}
	decodedQuery, err := url.QueryUnescape(u.RawQuery)
	if err != nil || strings.Contains(decodedQuery, "\\") || hasControl(decodedQuery) {
		return "", ErrInvalidReturnPath
	}
	return u.RequestURI(), nil
}

func (m *Manager) Begin(returnPath, method string) (Transaction, *http.Cookie, string, error) {
	safePath, err := ValidateReturnPath(returnPath)
	if err != nil {
		return Transaction{}, nil, "", err
	}
	now := m.opts.Now().UTC()
	tx := Transaction{Version: transactionVersion, ReturnPath: safePath, Method: method, CreatedAt: now.Unix(), ExpiresAt: now.Add(m.opts.Lifetime).Unix()}
	if tx.ID, err = randomValue(32); err != nil {
		return Transaction{}, nil, "", err
	}
	if tx.State, err = randomValue(32); err != nil {
		return Transaction{}, nil, "", err
	}
	if tx.Nonce, err = randomValue(32); err != nil {
		return Transaction{}, nil, "", err
	}
	if tx.PKCEVerifier, err = randomValue(32); err != nil {
		return Transaction{}, nil, "", err
	}
	sealed, err := m.seal(tx)
	if err != nil {
		return Transaction{}, nil, "", err
	}
	if !m.reserve(tx.ID, time.Unix(tx.ExpiresAt, 0)) {
		return Transaction{}, nil, "", errors.New("too many pending login transactions")
	}
	cookie := &http.Cookie{Name: m.opts.CookieName + "-login", Value: sealed, Path: "/_oidcgate", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(m.opts.Lifetime.Seconds())}
	endpoint, _ := url.Parse(m.opts.AuthorizationEndpoint)
	q := endpoint.Query()
	q.Set("response_type", "code")
	q.Set("client_id", m.opts.ClientID)
	q.Set("redirect_uri", m.opts.RedirectURI)
	q.Set("scope", strings.Join(m.opts.Scopes, " "))
	q.Set("state", tx.State)
	q.Set("nonce", tx.Nonce)
	q.Set("code_challenge_method", "S256")
	q.Set("code_challenge", PKCEChallenge(tx.PKCEVerifier))
	endpoint.RawQuery = q.Encode()
	return tx, cookie, endpoint.String(), nil
}

func (m *Manager) Consume(cookieValue string) (Transaction, error) {
	tx, err := m.open(cookieValue)
	if err != nil {
		return Transaction{}, ErrInvalidTransaction
	}
	now := m.opts.Now()
	if tx.Version != transactionVersion || tx.ID == "" || tx.State == "" || tx.Nonce == "" || tx.PKCEVerifier == "" {
		return Transaction{}, ErrInvalidTransaction
	}
	if now.Unix() >= tx.ExpiresAt || tx.CreatedAt > now.Unix() {
		m.remove(tx.ID)
		return Transaction{}, ErrExpiredTransaction
	}
	if _, err := ValidateReturnPath(tx.ReturnPath); err != nil {
		return Transaction{}, ErrInvalidTransaction
	}
	if !m.consumeReservation(tx.ID, now) {
		return Transaction{}, ErrReplayedTransaction
	}
	return tx, nil
}

func PKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (m *Manager) seal(tx Transaction) (string, error) {
	plain, err := json.Marshal(tx)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, m.aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := m.aead.Seal(nonce, nonce, plain, []byte("oidcgate-login-v1"))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (m *Manager) open(value string) (Transaction, error) {
	sealed, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(sealed) != value || len(sealed) <= m.aead.NonceSize() {
		return Transaction{}, ErrInvalidTransaction
	}
	nonce := sealed[:m.aead.NonceSize()]
	plain, err := m.aead.Open(nil, nonce, sealed[m.aead.NonceSize():], []byte("oidcgate-login-v1"))
	if err != nil {
		return Transaction{}, err
	}
	var tx Transaction
	if len(plain) > 4096 || json.Unmarshal(plain, &tx) != nil {
		return Transaction{}, ErrInvalidTransaction
	}
	return tx, nil
}

func (m *Manager) reserve(id string, expiry time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(m.opts.Now())
	if len(m.pending) >= m.opts.MaxPending {
		return false
	}
	m.pending[id] = expiry
	return true
}
func (m *Manager) consumeReservation(id string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)
	if _, ok := m.pending[id]; !ok {
		return false
	}
	delete(m.pending, id)
	return true
}
func (m *Manager) remove(id string) { m.mu.Lock(); delete(m.pending, id); m.mu.Unlock() }
func (m *Manager) cleanupLocked(now time.Time) {
	for id, expiry := range m.pending {
		if !expiry.After(now) {
			delete(m.pending, id)
		}
	}
}
func randomValue(size int) (string, error) {
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func hasControl(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
