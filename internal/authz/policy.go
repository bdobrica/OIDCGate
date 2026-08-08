// Package authz evaluates authorization policy over normalized principals.
package authz

import (
	"fmt"
	"strings"

	"github.com/bdobr/oidcgate/internal/apierror"
	"github.com/bdobr/oidcgate/internal/authn"
)

// RoutePolicy applies a policy to a path prefix and an optional method set.
type RoutePolicy struct {
	PathPrefix string
	Methods    []string
	Policy     Policy
}

// Router selects one policy deterministically. The longest matching prefix
// wins; declaration order breaks equal-length ties. Default is always used
// when no route matches.
type Router struct {
	Default Policy
	Routes  []RoutePolicy
}

func (router Router) Select(path, method string) (Policy, string) {
	selected := -1
	selectedLength := -1
	for index, route := range router.Routes {
		if !strings.HasPrefix(path, route.PathPrefix) || !methodMatches(route.Methods, method) {
			continue
		}
		if len(route.PathPrefix) > selectedLength {
			selected, selectedLength = index, len(route.PathPrefix)
		}
	}
	if selected < 0 {
		return router.Default, "default"
	}
	return router.Routes[selected].Policy, fmt.Sprintf("route_%d", selected)
}

func methodMatches(allowed []string, actual string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, method := range allowed {
		if method == actual {
			return true
		}
	}
	return false
}

type GroupMatch string

const (
	GroupMatchAny GroupMatch = "any"
	GroupMatchAll GroupMatch = "all"
)

// Policy is the MVP global policy. Every required scope must match. Groups use
// the configured any/all mode. A policy with no requirements denies access.
type Policy struct {
	RequiredScopes []string
	AllowedGroups  []string
	GroupMatch     GroupMatch
}

func (p Policy) Validate() error {
	if p.GroupMatch != "" && p.GroupMatch != GroupMatchAny && p.GroupMatch != GroupMatchAll {
		return fmt.Errorf("unsupported group match mode %q", p.GroupMatch)
	}
	return nil
}

// Authorize returns a sanitized public error for denied principals.
func (p Policy) Authorize(principal authn.Principal) *apierror.Error {
	if len(p.RequiredScopes) == 0 && len(p.AllowedGroups) == 0 {
		return &apierror.Error{Code: apierror.CodeMissingScope, Message: "Access policy has no configured allow rule."}
	}
	if !containsAll(principal.Scopes, p.RequiredScopes) {
		return &apierror.Error{Code: apierror.CodeMissingScope, Message: "The authenticated principal does not have every required scope."}
	}
	if len(p.AllowedGroups) == 0 {
		return nil
	}

	match := p.GroupMatch
	if match == "" {
		match = GroupMatchAny
	}
	if match != GroupMatchAny && match != GroupMatchAll {
		return &apierror.Error{Code: apierror.CodeGroupNotAllowed, Message: "The access policy is invalid."}
	}
	allowed := containsAny(principal.Groups, p.AllowedGroups)
	if match == GroupMatchAll {
		allowed = containsAll(principal.Groups, p.AllowedGroups)
	}
	if !allowed {
		return &apierror.Error{Code: apierror.CodeGroupNotAllowed, Message: "The authenticated principal is not in an allowed group."}
	}
	return nil
}

func containsAll(actual, required []string) bool {
	set := makeSet(actual)
	for _, value := range required {
		if _, ok := set[value]; !ok {
			return false
		}
	}
	return true
}

func containsAny(actual, allowed []string) bool {
	set := makeSet(actual)
	for _, value := range allowed {
		if _, ok := set[value]; ok {
			return true
		}
	}
	return false
}

func makeSet(values []string) map[string]struct{} {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		set[value] = struct{}{}
	}
	return set
}
