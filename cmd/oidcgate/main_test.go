package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bdobr/oidcgate/internal/config"
)

func TestHTTPServerUsesStreamingSafeLimitsAndTimeouts(t *testing.T) {
	cfg := config.Config{Server: config.Server{
		ListenAddress: "127.0.0.1:0", ReadHeaderTimeout: 3 * time.Second,
		IdleTimeout: 4 * time.Second, MaxHeaderBytes: 8192,
	}}
	server := newHTTPServer(cfg, http.NotFoundHandler())
	if server.ReadHeaderTimeout != 3*time.Second || server.IdleTimeout != 4*time.Second || server.MaxHeaderBytes != 8192 {
		t.Fatalf("server settings=%+v", server)
	}
	if server.ReadTimeout != 0 || server.WriteTimeout != 0 {
		t.Fatalf("streaming-breaking whole-request timeouts configured: read=%s write=%s", server.ReadTimeout, server.WriteTimeout)
	}
}

func TestHTTPServerRejectsHeadersAboveConfiguredLimit(t *testing.T) {
	server := newHTTPServer(config.Config{Server: config.Server{MaxHeaderBytes: 1024, ReadHeaderTimeout: time.Second}}, http.NotFoundHandler())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() { _ = server.Serve(listener) }()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: gate.example\r\nX-Oversized: %s\r\n\r\n", strings.Repeat("x", 8<<10))
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("status=%d", response.StatusCode)
	}
}

func TestHTTPServerGracefulShutdownDrainsActiveRequest(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan struct{})
	server := newHTTPServer(config.Config{Server: config.Server{ListenAddress: "127.0.0.1:0"}}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener); close(finished) }()
	responseDone := make(chan error, 1)
	go func() {
		response, requestErr := http.Get("http://" + listener.Addr().String())
		if requestErr == nil {
			response.Body.Close()
		}
		responseDone <- requestErr
	}()
	<-started
	shutdownDone := make(chan error, 1)
	go func() { shutdownDone <- server.Shutdown(context.Background()) }()
	select {
	case err := <-shutdownDone:
		t.Fatalf("shutdown returned before active request drained: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	if err := <-responseDone; err != nil {
		t.Fatal(err)
	}
	if err := <-shutdownDone; err != nil {
		t.Fatal(err)
	}
	<-finished
}
