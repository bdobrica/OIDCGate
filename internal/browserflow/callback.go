package browserflow

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const maxTokenResponseSize = 1 << 20

var (
	ErrStateMismatch    = errors.New("callback state does not match login transaction")
	ErrProviderResponse = errors.New("OIDC provider rejected or returned an invalid authorization result")
)

type TokenResult struct {
	IDToken     string
	AccessToken string
	Scopes      []string
}

type Exchanger struct {
	Manager         *Manager
	Client          *http.Client
	TokenEndpoint   string
	ClientID        string
	ClientSecret    string
	RedirectURI     string
	RequestedScopes []string
}

// Complete consumes the transaction before inspecting the authorization
// result, making successful and failed callbacks equally single-use.
func (e Exchanger) Complete(ctx context.Context, cookieValue, state, code, providerError string) (Transaction, TokenResult, error) {
	if e.Manager == nil || e.Client == nil {
		return Transaction{}, TokenResult{}, ErrProviderResponse
	}
	tx, err := e.Manager.Consume(cookieValue)
	if err != nil {
		return Transaction{}, TokenResult{}, err
	}
	if subtle.ConstantTimeCompare([]byte(state), []byte(tx.State)) != 1 {
		return Transaction{}, TokenResult{}, ErrStateMismatch
	}
	if providerError != "" || code == "" {
		return Transaction{}, TokenResult{}, ErrProviderResponse
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {e.RedirectURI}, "code_verifier": {tx.PKCEVerifier}}
	if e.ClientSecret == "" {
		form.Set("client_id", e.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Transaction{}, TokenResult{}, ErrProviderResponse
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if e.ClientSecret != "" {
		req.SetBasicAuth(e.ClientID, e.ClientSecret)
	}
	resp, err := e.Client.Do(req)
	if err != nil {
		return Transaction{}, TokenResult{}, ErrProviderResponse
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseSize+1))
	if err != nil || len(body) > maxTokenResponseSize || resp.StatusCode != http.StatusOK {
		return Transaction{}, TokenResult{}, ErrProviderResponse
	}
	var raw struct {
		IDToken     string `json:"id_token"`
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		Scope       string `json:"scope"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if decoder.Decode(&raw) != nil || decoder.Decode(&struct{}{}) != io.EOF || raw.IDToken == "" || raw.AccessToken == "" || !strings.EqualFold(raw.TokenType, "Bearer") {
		return Transaction{}, TokenResult{}, ErrProviderResponse
	}
	scopes := strings.Fields(raw.Scope)
	if len(scopes) == 0 {
		scopes = append([]string(nil), e.RequestedScopes...)
	}
	return tx, TokenResult{IDToken: raw.IDToken, AccessToken: raw.AccessToken, Scopes: scopes}, nil
}

func ClearLoginCookie(cookieName string) *http.Cookie {
	return &http.Cookie{Name: cookieName + "-login", Value: "", Path: "/_oidcgate", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1}
}
