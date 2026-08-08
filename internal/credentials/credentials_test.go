package credentials

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keyring "github.com/zalando/go-keyring"
)

func TestKeyringStoreContract(t *testing.T) {
	keyring.MockInit()
	store := KeyringStore{}
	ctx := context.Background()
	key := "test-profile"
	want := Credential{AccessToken: "access-secret", RefreshToken: "refresh-secret", TokenType: "Bearer", ExpiresAt: time.Now().Add(time.Hour).UTC()}
	if _, err := store.Get(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing Get error=%v", err)
	}
	if err := store.Put(ctx, key, want); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Get(ctx, key); err != nil || got != want {
		t.Fatalf("Get=%+v error=%v", got, err)
	}
	if err := store.Delete(ctx, key); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted Get error=%v", err)
	}
}

func TestFileStoreContractAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "credentials.json")
	store := &FileStore{Path: path}
	ctx := context.Background()
	if _, err := store.Get(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing Get error=%v", err)
	}
	want := Credential{AccessToken: "access-secret", RefreshToken: "refresh-secret", TokenType: "Bearer", ExpiresAt: time.Now().Add(time.Hour).UTC()}
	if err := store.Put(ctx, "profile", want); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(ctx, "profile")
	if err != nil || got != want {
		t.Fatalf("Get=%+v error=%v", got, err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("credential mode=%v error=%v", info.Mode().Perm(), err)
		}
	}
	if err := store.Delete(ctx, "profile"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, "profile"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted Get error=%v", err)
	}
}

func TestFileStoreRejectsBroadPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode test")
	}
	path := filepath.Join(t.TempDir(), "credentials.json")
	if err := os.WriteFile(path, []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}
	_, err := (&FileStore{Path: path}).Get(context.Background(), "profile")
	if err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("error=%v", err)
	}
}

func TestFileStoreRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation commonly requires elevated Windows privileges")
	}
	directory := t.TempDir()
	target := filepath.Join(directory, "target.json")
	if err := os.WriteFile(target, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "credentials.json")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := (&FileStore{Path: path}).Get(context.Background(), "profile"); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("error=%v", err)
	}
}

type memoryStore struct {
	mu         sync.Mutex
	credential Credential
	present    bool
}

func (s *memoryStore) Get(context.Context, string) (Credential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.present {
		return Credential{}, ErrNotFound
	}
	return s.credential, nil
}
func (s *memoryStore) Put(_ context.Context, _ string, value Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.credential, s.present = value, true
	return nil
}
func (s *memoryStore) Delete(context.Context, string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.credential, s.present = Credential{}, false
	return nil
}

func TestConcurrentRefreshIsSerializedAndRotationIsAtomic(t *testing.T) {
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	store := &memoryStore{present: true, credential: Credential{AccessToken: "old-access", RefreshToken: "old-refresh", TokenType: "Bearer", ExpiresAt: now}}
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if err := r.ParseForm(); err != nil || r.Form.Get("refresh_token") != "old-refresh" {
			t.Errorf("refresh form=%v error=%v", r.Form, err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"new-access","refresh_token":"new-refresh","token_type":"Bearer","expires_in":3600}`))
	}))
	defer server.Close()
	manager := &Manager{Store: store, HTTP: server.Client(), Now: func() time.Time { return now }, RefreshURL: server.URL, ClientID: "device-client"}
	var wait sync.WaitGroup
	errorsSeen := make(chan error, 12)
	for range 12 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			token, _, err := manager.AccessToken(context.Background(), "profile")
			if err == nil && token != "new-access" {
				err = errors.New("unexpected access token")
			}
			errorsSeen <- err
		}()
	}
	wait.Wait()
	close(errorsSeen)
	for err := range errorsSeen {
		if err != nil {
			t.Fatal(err)
		}
	}
	if requests.Load() != 1 {
		t.Fatalf("refresh requests=%d", requests.Load())
	}
	if store.credential.RefreshToken != "new-refresh" {
		t.Fatal("rotated refresh token was not stored")
	}
}

func TestTerminalRefreshFailureDeletesCredentialAndRedactsResponse(t *testing.T) {
	now := time.Now()
	store := &memoryStore{present: true, credential: Credential{AccessToken: "old-access", RefreshToken: "refresh-secret", TokenType: "Bearer", ExpiresAt: now}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"refresh-secret was rejected"}`))
	}))
	defer server.Close()
	manager := &Manager{Store: store, HTTP: server.Client(), Now: func() time.Time { return now }, RefreshURL: server.URL, ClientID: "client"}
	_, _, err := manager.AccessToken(context.Background(), "profile")
	if err == nil || strings.Contains(err.Error(), "refresh-secret") {
		t.Fatalf("error=%v", err)
	}
	if store.present {
		t.Fatal("terminally rejected credential remains stored")
	}
}
