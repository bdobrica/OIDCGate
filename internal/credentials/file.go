package credentials

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

type FileStore struct {
	Path string
	mu   sync.Mutex
}

func (s *FileStore) Get(_ context.Context, key string) (Credential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	records, err := s.read()
	if err != nil {
		return Credential{}, err
	}
	credential, ok := records[key]
	if !ok {
		return Credential{}, ErrNotFound
	}
	if err := credential.Validate(); err != nil {
		return Credential{}, errors.New("stored credential is invalid")
	}
	return credential, nil
}

func (s *FileStore) Put(_ context.Context, key string, credential Credential) error {
	if err := credential.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	records, err := s.read()
	if err != nil {
		return err
	}
	records[key] = credential
	return s.write(records)
}

func (s *FileStore) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	records, err := s.read()
	if err != nil {
		return err
	}
	if _, ok := records[key]; !ok {
		return ErrNotFound
	}
	delete(records, key)
	return s.write(records)
}

func (s *FileStore) read() (map[string]Credential, error) {
	records := make(map[string]Credential)
	info, err := os.Lstat(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return records, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("credential file must be a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("credential file permissions must be 0600 or more restrictive")
	}
	body, err := os.ReadFile(s.Path)
	if err != nil {
		return nil, err
	}
	if len(body) > 1<<20 {
		return nil, errors.New("credential file is too large")
	}
	if err := json.Unmarshal(body, &records); err != nil {
		return nil, errors.New("credential file is invalid")
	}
	return records, nil
}

func (s *FileStore) write(records map[string]Credential) error {
	directory := filepath.Dir(s.Path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	body, err := json.Marshal(records)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".oidcgate-credentials-*")
	if err != nil {
		return err
	}
	temporaryName := temporary.Name()
	defer os.Remove(temporaryName)
	if err := temporary.Chmod(0600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(body); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := atomicReplace(temporaryName, s.Path); err != nil {
		return fmt.Errorf("replace credential file: %w", err)
	}
	return os.Chmod(s.Path, 0600)
}
