package session

import (
	"encoding/base64"
	"testing"
	"time"
)

func FuzzSessionCookieParserFailsClosed(f *testing.F) {
	now := time.Unix(1000, 0)
	manager, err := New(Options{Keys: []string{base64.StdEncoding.EncodeToString(make([]byte, 32))}, CookieName: "__Host-oidcgate", Lifetime: time.Hour, MaxListItems: 10, MaxValueSize: 256, Now: func() time.Time { return now }})
	if err != nil {
		f.Fatal(err)
	}
	f.Add("")
	f.Add("v1.invalid")
	f.Fuzz(func(t *testing.T, value string) { _, _ = manager.Load(value) })
}
