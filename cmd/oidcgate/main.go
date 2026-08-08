package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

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
		return errors.New("usage: oidcgate <serve|validate-config|version>")
	}
	switch args[0] {
	case "version":
		fmt.Println(version)
		return nil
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
