package authz

import (
	"testing"

	"github.com/bdobr/oidcgate/internal/apierror"
	"github.com/bdobr/oidcgate/internal/authn"
)

func TestPolicyAuthorize(t *testing.T) {
	tests := []struct {
		name      string
		policy    Policy
		principal authn.Principal
		wantCode  apierror.Code
	}{
		{name: "empty policy denies", policy: Policy{}, principal: authn.Principal{Scopes: []string{"anything"}}, wantCode: apierror.CodeMissingScope},
		{name: "all scopes present", policy: Policy{RequiredScopes: []string{"read", "write"}}, principal: authn.Principal{Scopes: []string{"write", "read", "extra"}}},
		{name: "one required scope missing", policy: Policy{RequiredScopes: []string{"read", "write"}}, principal: authn.Principal{Scopes: []string{"read"}}, wantCode: apierror.CodeMissingScope},
		{name: "missing scope claim", policy: Policy{RequiredScopes: []string{"read"}}, principal: authn.Principal{}, wantCode: apierror.CodeMissingScope},
		{name: "any group matches", policy: Policy{AllowedGroups: []string{"engineering", "platform"}, GroupMatch: GroupMatchAny}, principal: authn.Principal{Groups: []string{"platform"}}},
		{name: "any group defaults", policy: Policy{AllowedGroups: []string{"engineering", "platform"}}, principal: authn.Principal{Groups: []string{"engineering"}}},
		{name: "any group misses", policy: Policy{AllowedGroups: []string{"engineering", "platform"}, GroupMatch: GroupMatchAny}, principal: authn.Principal{Groups: []string{"finance"}}, wantCode: apierror.CodeGroupNotAllowed},
		{name: "all groups match", policy: Policy{AllowedGroups: []string{"engineering", "platform"}, GroupMatch: GroupMatchAll}, principal: authn.Principal{Groups: []string{"platform", "engineering", "extra"}}},
		{name: "all groups partially match", policy: Policy{AllowedGroups: []string{"engineering", "platform"}, GroupMatch: GroupMatchAll}, principal: authn.Principal{Groups: []string{"engineering"}}, wantCode: apierror.CodeGroupNotAllowed},
		{name: "missing group claim", policy: Policy{AllowedGroups: []string{"engineering"}}, principal: authn.Principal{}, wantCode: apierror.CodeGroupNotAllowed},
		{name: "scope and group match", policy: Policy{RequiredScopes: []string{"access"}, AllowedGroups: []string{"engineering"}}, principal: authn.Principal{Scopes: []string{"access"}, Groups: []string{"engineering"}}},
		{name: "matching is case-sensitive", policy: Policy{AllowedGroups: []string{"Engineering"}}, principal: authn.Principal{Groups: []string{"engineering"}}, wantCode: apierror.CodeGroupNotAllowed},
		{name: "invalid match mode denies", policy: Policy{AllowedGroups: []string{"engineering"}, GroupMatch: "invalid"}, principal: authn.Principal{Groups: []string{"engineering"}}, wantCode: apierror.CodeGroupNotAllowed},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.policy.Authorize(tt.principal)
			if tt.wantCode == "" && got != nil {
				t.Fatalf("Authorize() error = %v", got)
			}
			if tt.wantCode != "" && (got == nil || got.Code != tt.wantCode) {
				t.Fatalf("Authorize() error = %v, want code %q", got, tt.wantCode)
			}
		})
	}
}

func TestPolicyValidate(t *testing.T) {
	for _, match := range []GroupMatch{"", GroupMatchAny, GroupMatchAll} {
		if err := (Policy{GroupMatch: match}).Validate(); err != nil {
			t.Fatalf("Validate(%q) = %v", match, err)
		}
	}
	if err := (Policy{GroupMatch: "some"}).Validate(); err == nil {
		t.Fatal("Validate(some) succeeded")
	}
}

func TestRouterSelect(t *testing.T) {
	policy := func(scope string) Policy { return Policy{RequiredScopes: []string{scope}} }
	router := Router{Default: policy("default"), Routes: []RoutePolicy{
		{PathPrefix: "/api/", Policy: policy("api")},
		{PathPrefix: "/api/admin/", Methods: []string{"GET"}, Policy: policy("admin-read")},
		{PathPrefix: "/api/admin/", Methods: []string{"GET"}, Policy: policy("later-tie")},
		{PathPrefix: "/api/admin/", Methods: []string{"POST"}, Policy: policy("admin-write")},
	}}
	for _, test := range []struct{ path, method, scope, name string }{
		{path: "/public", method: "GET", scope: "default", name: "default"},
		{path: "/api/items", method: "DELETE", scope: "api", name: "route_0"},
		{path: "/api/admin/users", method: "GET", scope: "admin-read", name: "route_1"},
		{path: "/api/admin/users", method: "POST", scope: "admin-write", name: "route_3"},
		{path: "/api/admin/users", method: "PATCH", scope: "api", name: "route_0"},
	} {
		got, name := router.Select(test.path, test.method)
		if name != test.name || len(got.RequiredScopes) != 1 || got.RequiredScopes[0] != test.scope {
			t.Errorf("Select(%q, %q) = %q %+v", test.path, test.method, name, got)
		}
	}
}

func TestRouterEmptySelectedPolicyDenies(t *testing.T) {
	router := Router{Default: Policy{RequiredScopes: []string{"access"}}, Routes: []RoutePolicy{{PathPrefix: "/admin/"}}}
	policy, _ := router.Select("/admin/users", "GET")
	if denied := policy.Authorize(authn.Principal{Scopes: []string{"access"}}); denied == nil {
		t.Fatal("empty route policy did not deny")
	}
}
