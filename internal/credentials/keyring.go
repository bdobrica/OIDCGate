package credentials

import (
	"context"
	"encoding/json"
	"errors"

	keyring "github.com/zalando/go-keyring"
)

const keyringService = "oidcgate-cli"

type KeyringStore struct{}

func (KeyringStore) Get(_ context.Context, key string) (Credential, error) {
	value, err := keyring.Get(keyringService, key)
	if errors.Is(err, keyring.ErrNotFound) {
		return Credential{}, ErrNotFound
	}
	if err != nil {
		return Credential{}, err
	}
	var credential Credential
	if err := json.Unmarshal([]byte(value), &credential); err != nil || credential.Validate() != nil {
		return Credential{}, errors.New("stored credential is invalid")
	}
	return credential, nil
}

func (KeyringStore) Put(_ context.Context, key string, credential Credential) error {
	if err := credential.Validate(); err != nil {
		return err
	}
	value, err := json.Marshal(credential)
	if err != nil {
		return err
	}
	return keyring.Set(keyringService, key, string(value))
}

func (KeyringStore) Delete(_ context.Context, key string) error {
	err := keyring.Delete(keyringService, key)
	if errors.Is(err, keyring.ErrNotFound) {
		return ErrNotFound
	}
	return err
}
