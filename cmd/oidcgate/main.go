package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bdobr/oidcgate/internal/config"
	"github.com/bdobr/oidcgate/internal/server"
)

var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "oidcgate:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: oidcgate <serve|validate-config|healthcheck|version>")
	}
	switch args[0] {
	case "version":
		fmt.Println(version)
		return nil
	case "healthcheck":
		return healthcheck(os.Getenv("OIDCGATE_HEALTHCHECK_URL"), &http.Client{
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		})
	case "serve", "validate-config":
		flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
		path := flags.String("config", "oidcgate.yaml", "configuration file")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		cfg, err := config.Load(*path)
		if err != nil {
			return err
		}
		if args[0] == "validate-config" {
			fmt.Println("configuration is valid")
			return nil
		}
		return serve(cfg)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func healthcheck(rawURL string, client *http.Client) error {
	if rawURL == "" {
		rawURL = "http://127.0.0.1:4180/_oidcgate/health/live"
	}
	endpoint, err := url.Parse(rawURL)
	if err != nil || endpoint.Scheme != "http" || endpoint.Host == "" || endpoint.User != nil {
		return errors.New("health check URL must be an absolute HTTP URL without user information")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return fmt.Errorf("create health check request: %w", err)
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("health check request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("health check returned HTTP %d", response.StatusCode)
	}
	return nil
}

func serve(cfg config.Config) error {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	handler, err := server.New(ctx, cfg, logger, http.DefaultClient)
	if err != nil {
		return err
	}
	httpServer := newHTTPServer(cfg, handler)
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()
	logger.Info("server starting", "address", cfg.Server.ListenAddress)
	err = httpServer.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func newHTTPServer(cfg config.Config, handler http.Handler) *http.Server {
	return &http.Server{
		Addr: cfg.Server.ListenAddress, Handler: handler,
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout, IdleTimeout: cfg.Server.IdleTimeout,
		MaxHeaderBytes: cfg.Server.MaxHeaderBytes,
	}
}
