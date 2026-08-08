package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/bdobr/oidcgate/internal/serviceprofile"
)

var version = "dev"

func main() {
	if err := run(context.Background(), os.Args[1:], serviceprofile.DefaultClient(), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "oidcgate-cli:", err)
		os.Exit(2)
	}
}

func run(ctx context.Context, args []string, client *http.Client, output io.Writer) error {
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
	return errors.New("usage: oidcgate-cli <version|discover SERVICE_URL>")
}
