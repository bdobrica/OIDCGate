package authn

import (
	"net/http"
	"strings"

	"github.com/bdobr/oidcgate/internal/apierror"
)

const malformedBearerMessage = "The Authorization header must contain exactly one valid Bearer credential."

// ParseBearer parses the complete Authorization header set. No header is not an
// error. Any present but unsupported, duplicated, or malformed credential is a
// public invalid_bearer_token error.
func ParseBearer(header http.Header) (token string, present bool, publicErr *apierror.Error) {
	values, present := header[http.CanonicalHeaderKey("Authorization")]
	if !present {
		return "", false, nil
	}
	if len(values) != 1 {
		return "", true, invalidBearer()
	}

	value := values[0]
	if len(value) < len("Bearer ")+1 || !strings.EqualFold(value[:len("Bearer")], "Bearer") || value[len("Bearer")] != ' ' {
		return "", true, invalidBearer()
	}
	token = value[len("Bearer "):]
	if strings.ContainsAny(token, " \t\r\n,") || !validToken68(token) {
		return "", true, invalidBearer()
	}
	return token, true, nil
}

func invalidBearer() *apierror.Error {
	return &apierror.Error{Code: apierror.CodeInvalidBearerToken, Message: malformedBearerMessage}
}

// validToken68 implements the credential alphabet from RFC 7235. Padding is
// allowed only at the end.
func validToken68(token string) bool {
	if token == "" {
		return false
	}
	padding := false
	for _, r := range token {
		if r == '=' {
			padding = true
			continue
		}
		if padding || !isToken68Base(r) {
			return false
		}
	}
	return true
}

func isToken68Base(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~+/", r)
}
