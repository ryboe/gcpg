package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ryboe/gcpg/internal/relayserver"
)

func main() {
	if err := run(); err != nil {
		log.Fatalf("gcpg-relay: %v", err)
	}
}

func run() error {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	srv, err := relayserver.New(relayserver.Config{
		AllowedTargetsRaw: os.Getenv("GCPG_ALLOWED_TARGETS"),
	})
	if err != nil {
		return err
	}

	httpSrv := relayserver.NewHTTPServer(":"+port, srv)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		if serveErr := httpSrv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		httpErr := httpSrv.Shutdown(shutdownCtx)
		tunnelErr := srv.Shutdown(shutdownCtx)
		return errors.Join(httpErr, tunnelErr)
	}
}
