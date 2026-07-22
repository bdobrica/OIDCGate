package authn

import (
	"net/http"
	"testing"

	"github.com/bdobr/oidcgate/internal/apierror"
)

func TestParseBearer(t *testing.T) {
	tests := []struct {
		name      string
		values    []string
		wantToken string
		present   bool
		wantError bool
	}{
		{name: "absent"},
		{name: "JWT-shaped", values: []string{"Bearer aaa.bbb-ccc_ddd~eee/fff+ggg=="}, wantToken: "aaa.bbb-ccc_ddd~eee/fff+ggg==", present: true},
		{name: "case-insensitive scheme", values: []string{"bEaReR token"}, wantToken: "token", present: true},
		{name: "empty value", values: []string{""}, present: true, wantError: true},
		{name: "scheme only", values: []string{"Bearer"}, present: true, wantError: true},
		{name: "empty token", values: []string{"Bearer "}, present: true, wantError: true},
		{name: "leading whitespace", values: []string{" Bearer token"}, present: true, wantError: true},
		{name: "two spaces", values: []string{"Bearer  token"}, present: true, wantError: true},
		{name: "tab separator", values: []string{"Bearer\ttoken"}, present: true, wantError: true},
		{name: "trailing whitespace", values: []string{"Bearer token "}, present: true, wantError: true},
		{name: "embedded comma", values: []string{"Bearer one,two"}, present: true, wantError: true},
		{name: "multiple headers", values: []string{"Bearer one", "Bearer two"}, present: true, wantError: true},
		{name: "other scheme", values: []string{"Basic abc"}, present: true, wantError: true},
		{name: "padding in middle", values: []string{"Bearer ab=c"}, present: true, wantError: true},
		{name: "invalid character", values: []string{"Bearer abc%def"}, present: true, wantError: true},
		{name: "line feed", values: []string{"Bearer abc\ndef"}, present: true, wantError: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			header := make(http.Header)
			for _, value := range tt.values {
				header.Add("Authorization", value)
			}
			gotToken, gotPresent, gotErr := ParseBearer(header)
			if gotToken != tt.wantToken || gotPresent != tt.present || (gotErr != nil) != tt.wantError {
				t.Fatalf("ParseBearer() = (%q, %t, %v), want (%q, %t, error=%t)", gotToken, gotPresent, gotErr, tt.wantToken, tt.present, tt.wantError)
			}
			if gotErr != nil && gotErr.Code != apierror.CodeInvalidBearerToken {
				t.Fatalf("error code = %q", gotErr.Code)
			}
		})
	}
}
