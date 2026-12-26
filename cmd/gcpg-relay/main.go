package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/ryboe/gcpg/internal/relayserver"
)

func main() {
	logger := relayserver.NewCloudLoggingLogger(os.Stderr)
	if err := run(logger); err != nil {
		logger.Error("gcpg-relay failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	srv, err := relayserver.New(relayserver.Config{
		AllowedTargetsRaw: os.Getenv("GCPG_ALLOWED_TARGETS"),
		Logger:            logger,
	})
	if err != nil {
		return err
	}

	baseCtx, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()

	httpSrv := relayserver.NewHTTPServer(":"+port, srv)
	httpSrv.BaseContext = func(net.Listener) context.Context { return baseCtx }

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
		cancelBase()
		return shutdownRelay(httpSrv, srv, 5*time.Second)
	}
}

func shutdownRelay(httpSrv *http.Server, srv *relayserver.Server, timeout time.Duration) error {
	shutdownCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var (
		wg        sync.WaitGroup
		httpErr   error
		tunnelErr error
	)
	wg.Go(func() {
		httpErr = httpSrv.Shutdown(shutdownCtx)
	})
	wg.Go(func() {
		tunnelErr = srv.Shutdown(shutdownCtx)
	})
	wg.Wait()
	return errors.Join(httpErr, tunnelErr)
}
