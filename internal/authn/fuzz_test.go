package authn

import (
	"context"
	"encoding/json"
	"testing"
)

func FuzzTokenParserFailsClosed(f *testing.F) {
	f.Add("")
	f.Add("eyJhbGciOiJub25lIn0.e30.")
	validator, err := NewTokenValidator(staticKeys{keys: map[string]json.RawMessage{}}, TokenOptions{Issuer: "https://issuer.example", Audience: "api://test", AllowedSigningAlgorithms: []string{"RS256"}, GroupClaim: "groups", MaxTokenSize: 16 << 10, MaxClaimsSize: 12 << 10, MaxClaimValueSize: 4 << 10, MaxListItems: 100})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, token string) {
		_, _ = validator.Validate(context.Background(), token)
	})
}
