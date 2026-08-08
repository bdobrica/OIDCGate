// Package session protects the bounded authorization snapshot stored in a
// browser cookie. Provider tokens and arbitrary claims never enter a session.
package session

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/bdobr/oidcgate/internal/authn"
)

const (
	Version            = 1
	MaxCookieValueSize = 3800
	MaxSessionLifetime = 24 * time.Hour
)

var (
	ErrInvalid  = errors.New("invalid browser session")
	ErrExpired  = errors.New("expired browser session")
	ErrTooLarge = errors.New("browser session exceeds limits")
)

type Options struct {
	Keys         []string
	CookieName   string
	Lifetime     time.Duration
	MaxListItems int
	MaxValueSize int
	Now          func() time.Time
}

type Manager struct {
	aeads        []cipher.AEAD
	cookieName   string
	lifetime     time.Duration
	maxListItems int
	maxValueSize int
	now          func() time.Time
}

type snapshot struct {
	Version     int      `json:"v"`
	Subject     string   `json:"sub"`
	Issuer      string   `json:"iss"`
	Username    string   `json:"usr,omitempty"`
	Email       string   `json:"email,omitempty"`
	DisplayName string   `json:"name,omitempty"`
	Groups      []string `json:"groups,omitempty"`
	Scopes      []string `json:"scopes,omitempty"`
	AuthTime    int64    `json:"auth_time,omitempty"`
	IssuedAt    int64    `json:"iat"`
	ExpiresAt   int64    `json:"exp"`
}

func New(options Options) (*Manager, error) {
	if options.CookieName == "" || !strings.HasPrefix(options.CookieName, "__Host-") {
		return nil, errors.New("session cookie name must use the __Host- prefix")
	}
	if options.Lifetime <= 0 || options.Lifetime > MaxSessionLifetime {
		return nil, fmt.Errorf("session lifetime must be positive and at most %s", MaxSessionLifetime)
	}
	if options.MaxListItems <= 0 || options.MaxValueSize <= 0 {
		return nil, errors.New("session limits must be positive")
	}
	aeads := make([]cipher.AEAD, 0, len(options.Keys))
	for index, encoded := range options.Keys {
		key, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(key) != 32 {
			return nil, fmt.Errorf("session key %d must be base64-encoded 32 bytes", index)
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, fmt.Errorf("initialize session key %d: %w", index, err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("initialize session encryption %d: %w", index, err)
		}
		aeads = append(aeads, aead)
	}
	if len(aeads) == 0 {
		return nil, errors.New("at least one session key is required")
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	return &Manager{aeads: aeads, cookieName: options.CookieName, lifetime: options.Lifetime, maxListItems: options.MaxListItems, maxValueSize: options.MaxValueSize, now: options.Now}, nil
}

func (m *Manager) NewCookie(principal authn.Principal) (*http.Cookie, error) {
	now := m.now().UTC()
	expires := now.Add(m.lifetime)
	if !principal.ExpiresAt.IsZero() && principal.ExpiresAt.Before(expires) {
		expires = principal.ExpiresAt.UTC()
	}
	value := snapshot{Version: Version, Subject: principal.Subject, Issuer: principal.Issuer, Username: principal.Username, Email: principal.Email, DisplayName: principal.DisplayName, Groups: clone(principal.Groups), Scopes: clone(principal.Scopes), IssuedAt: now.Unix(), ExpiresAt: expires.Unix()}
	if !principal.AuthTime.IsZero() {
		value.AuthTime = principal.AuthTime.Unix()
	}
	if err := m.validate(value, now); err != nil {
		return nil, err
	}
	plaintext, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode browser session: %w", err)
	}
	nonce := make([]byte, m.aeads[0].NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("create browser session nonce: %w", err)
	}
	sealed := m.aeads[0].Seal(nonce, nonce, plaintext, m.additionalData())
	encoded := "v1." + base64.RawURLEncoding.EncodeToString(sealed)
	if len(encoded) > MaxCookieValueSize {
		return nil, ErrTooLarge
	}
	return &http.Cookie{Name: m.cookieName, Value: encoded, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, Expires: expires}, nil
}

func (m *Manager) Load(value string) (authn.Principal, error) {
	if len(value) > MaxCookieValueSize || !strings.HasPrefix(value, "v1.") {
		return authn.Principal{}, ErrInvalid
	}
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(value, "v1."))
	if err != nil {
		return authn.Principal{}, ErrInvalid
	}
	var plaintext []byte
	for _, aead := range m.aeads {
		if len(sealed) < aead.NonceSize()+aead.Overhead() {
			continue
		}
		if opened, openErr := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], m.additionalData()); openErr == nil {
			plaintext = opened
			break
		}
	}
	if plaintext == nil || len(plaintext) > MaxCookieValueSize {
		return authn.Principal{}, ErrInvalid
	}
	var valueSnapshot snapshot
	decoder := json.NewDecoder(strings.NewReader(string(plaintext)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&valueSnapshot); err != nil {
		return authn.Principal{}, ErrInvalid
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return authn.Principal{}, ErrInvalid
	}
	now := m.now().UTC()
	if err := m.validate(valueSnapshot, now); err != nil {
		return authn.Principal{}, err
	}
	principal := authn.Principal{Subject: valueSnapshot.Subject, Issuer: valueSnapshot.Issuer, Username: valueSnapshot.Username, Email: valueSnapshot.Email, DisplayName: valueSnapshot.DisplayName, Groups: clone(valueSnapshot.Groups), Scopes: clone(valueSnapshot.Scopes), ExpiresAt: time.Unix(valueSnapshot.ExpiresAt, 0).UTC(), AuthMethod: "browser"}
	if valueSnapshot.AuthTime != 0 {
		principal.AuthTime = time.Unix(valueSnapshot.AuthTime, 0).UTC()
	}
	return principal, nil
}

func (m *Manager) ClearCookie() *http.Cookie {
	return &http.Cookie{Name: m.cookieName, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(1, 0).UTC()}
}

func (m *Manager) additionalData() []byte { return []byte("oidcgate-session-v1\x00" + m.cookieName) }

func (m *Manager) validate(value snapshot, now time.Time) error {
	if value.Version != Version || value.Subject == "" || value.Issuer == "" || value.IssuedAt <= 0 || value.ExpiresAt <= value.IssuedAt {
		return ErrInvalid
	}
	issued, expires := time.Unix(value.IssuedAt, 0), time.Unix(value.ExpiresAt, 0)
	if expires.Sub(issued) > m.lifetime || expires.Sub(issued) > MaxSessionLifetime || issued.After(now.Add(time.Minute)) {
		return ErrInvalid
	}
	if !expires.After(now) {
		return ErrExpired
	}
	if len(value.Groups) > m.maxListItems || len(value.Scopes) > m.maxListItems {
		return ErrTooLarge
	}
	stringsToCheck := []string{value.Subject, value.Issuer, value.Username, value.Email, value.DisplayName}
	stringsToCheck = append(stringsToCheck, value.Groups...)
	stringsToCheck = append(stringsToCheck, value.Scopes...)
	for _, item := range stringsToCheck {
		if len(item) > m.maxValueSize {
			return ErrTooLarge
		}
	}
	return nil
}

func clone(values []string) []string { return append([]string(nil), values...) }
