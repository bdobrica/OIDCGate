package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/bdobr/oidcgate/internal/deviceflow"
	"github.com/bdobr/oidcgate/internal/discovery"
	"github.com/bdobr/oidcgate/internal/serviceprofile"
)

var version = "dev"

func main() {
	if err := run(context.Background(), os.Args[1:], serviceprofile.DefaultClient(), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "oidcgate-cli:", err)
		os.Exit(exitCode(err))
	}
}

func run(ctx context.Context, args []string, client *http.Client, output io.Writer) error {
	return runWithDependencies(ctx, args, client, output, deviceflow.RealClock{}, openBrowser)
}

type browserOpener func(context.Context, string) error

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func runWithDependencies(ctx context.Context, args []string, client *http.Client, output io.Writer, clock deviceflow.Clock, browser browserOpener) error {
	if len(args) == 1 && args[0] == "version" {
		_, err := fmt.Fprintln(output, version)
		return err
	}
	if len(args) == 2 && args[0] == "discover" {
		profile, err := serviceprofile.Discover(ctx, client, args[1])
		if err != nil {
			return err
		}
		encoder := json.NewEncoder(output)
		encoder.SetIndent("", "  ")
		return encoder.Encode(profile)
	}
	options, serviceURL, ok := parseLoginArgs(args)
	if !ok {
		return &exitError{code: 2, err: errors.New("usage: oidcgate-cli <version|discover SERVICE_URL|login [--output text|json] [--open-browser] SERVICE_URL>")}
	}
	profile, err := serviceprofile.Discover(ctx, client, serviceURL)
	if err != nil {
		return &exitError{code: 6, err: fmt.Errorf("discover service profile: %w", err)}
	}
	provider, err := discovery.Fetch(ctx, client, profile.Metadata.Issuer)
	if err != nil {
		return &exitError{code: 6, err: fmt.Errorf("discover identity provider: %w", err)}
	}
	if provider.DeviceAuthorizationEndpoint == "" {
		return &exitError{code: 6, err: errors.New("identity provider does not advertise device authorization")}
	}
	flow := deviceflow.Client{HTTP: client, Clock: clock}
	config := deviceflow.Config{DeviceAuthorizationEndpoint: provider.DeviceAuthorizationEndpoint, TokenEndpoint: provider.TokenEndpoint, ClientID: profile.Metadata.DeviceClientID, Scopes: profile.Metadata.Scopes}
	authorization, err := flow.Authorize(ctx, config)
	if err != nil {
		return mapFlowError("start device authorization", err)
	}
	if options.openBrowser && browser != nil {
		browserURL := authorization.VerificationURIComplete
		if browserURL == "" {
			browserURL = authorization.VerificationURI
		}
		_ = browser(ctx, browserURL)
	}
	if options.output == "text" {
		if _, err := fmt.Fprintf(output, "Open %s\nand enter code: %s\n\nWaiting for authentication...\n", authorization.VerificationURI, authorization.UserCode); err != nil {
			return err
		}
	} else if err := json.NewEncoder(output).Encode(struct {
		Status          string `json:"status"`
		VerificationURI string `json:"verification_uri"`
		UserCode        string `json:"user_code"`
	}{Status: "authorization_pending", VerificationURI: authorization.VerificationURI, UserCode: authorization.UserCode}); err != nil {
		return err
	}
	token, err := flow.Poll(ctx, config, authorization)
	if err != nil {
		return mapFlowError("complete device authorization", err)
	}
	expiresAt := clock.Now().Add(token.ExpiresIn)
	if options.output == "json" {
		return json.NewEncoder(output).Encode(struct {
			Status    string    `json:"status"`
			TokenType string    `json:"token_type"`
			ExpiresAt time.Time `json:"expires_at"`
		}{Status: "authenticated", TokenType: "Bearer", ExpiresAt: expiresAt})
	}
	_, err = fmt.Fprintf(output, "Authenticated.\nToken expires at %s\n", expiresAt.Format(time.RFC3339))
	return err
}

type loginOptions struct {
	output      string
	openBrowser bool
}

func parseLoginArgs(args []string) (loginOptions, string, bool) {
	options := loginOptions{output: "text"}
	if len(args) < 2 || args[0] != "login" {
		return options, "", false
	}
	var serviceURL string
	for index := 1; index < len(args); index++ {
		switch args[index] {
		case "--open-browser":
			options.openBrowser = true
		case "--output":
			index++
			if index >= len(args) || (args[index] != "text" && args[index] != "json") {
				return options, "", false
			}
			options.output = args[index]
		default:
			if strings.HasPrefix(args[index], "-") || serviceURL != "" {
				return options, "", false
			}
			serviceURL = args[index]
		}
	}
	return options, serviceURL, serviceURL != ""
}

func mapFlowError(action string, err error) error {
	code := 6
	if deviceflow.IsKind(err, deviceflow.ErrorDenied) || deviceflow.IsKind(err, deviceflow.ErrorExpired) {
		code = 4
	} else if errors.Is(err, context.Canceled) {
		code = 1
	}
	return &exitError{code: code, err: fmt.Errorf("%s: %w", action, err)}
}

func exitCode(err error) int {
	var commandErr *exitError
	if errors.As(err, &commandErr) {
		return commandErr.code
	}
	return 1
}

func openBrowser(ctx context.Context, target string) error {
	var name string
	var args []string
	switch runtime.GOOS {
	case "windows":
		name, args = "rundll32", []string{"url.dll,FileProtocolHandler", target}
	case "darwin":
		name, args = "open", []string{target}
	default:
		name, args = "xdg-open", []string{target}
	}
	return exec.CommandContext(ctx, name, args...).Start()
}
