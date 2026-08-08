package jwks

import "testing"

func FuzzJWKSParserIsBounded(f *testing.F) {
	f.Add([]byte(`{"keys":[{"kid":"one","kty":"RSA","n":"x","e":"AQAB"}]}`))
	f.Add([]byte(`{"keys":[]}`))
	f.Fuzz(func(t *testing.T, document []byte) {
		if len(document) > 1<<20 {
			t.Skip()
		}
		_, _ = parse(document, 100)
	})
}
