package tunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ryboe/gcpg/internal/pgoptions"
)

const (
	// DefaultUpstreamDialTimeout exceeds the 30s WebSocket cold-start timeout
	// plus 10s relay DB TCP dial and connector mTLS handshake.
	DefaultUpstreamDialTimeout = 45 * time.Second
	localDrainGraceTimeout     = 2 * time.Second
	acceptBackoffMin           = 5 * time.Millisecond
	acceptBackoffMax           = 1 * time.Second
)

// UpstreamDialFunc opens an end-to-end mTLS database connection.
type UpstreamDialFunc func(ctx context.Context) (net.Conn, error)

// LocalProxyOptions configures the shared 127.0.0.1 TCP listener.
type LocalProxyOptions struct {
	Port                int              // 0 for ephemeral (gcpg connect); deterministic per-target default for gcpg proxy.
	Listener            *net.TCPListener // Optional pre-bound 127.0.0.1 listener (takes ownership on success; overrides Port).
	ExpectedUser        string           // Optional IAM PGUSER enforced locally on StartupMessage before dialing upstream.
	StartupOptions      []pgoptions.Pair // Optional GUC key=value pairs injected into StartupMessage before dialing upstream.
	GreetingTimeout     time.Duration
	UpstreamDialTimeout time.Duration
	OnError             func(error)
}

// LocalProxy is the shared loopback listener used by both `gcpg connect` and
// `gcpg proxy`.
type LocalProxy struct {
	listener        *net.TCPListener
	dialUpstream    UpstreamDialFunc
	expectedUser    string
	startupOptions  []pgoptions.Pair
	greetingTimeout time.Duration
	dialTimeout     time.Duration
	onError         func(error)

	mu           sync.Mutex
	closed       bool
	serveStarted bool
	active       map[net.Conn]struct{}
	connWG       sync.WaitGroup
	serveDone    chan struct{}
	closeCtx     context.Context
	closeCancel  context.CancelFunc
}

// BindLoopback validates port and binds strictly to 127.0.0.1:<port>
// (never 0.0.0.0 or ::). Callers may pass the returned listener via
// LocalProxyOptions.Listener to fail fast on invalid or busy ports before
// performing slower network setup.
func BindLoopback(port int) (*net.TCPListener, error) {
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid local port %d", port)
	}
	addr := &net.TCPAddr{
		IP:   net.IPv4(127, 0, 0, 1),
		Port: port,
	}
	ln, err := net.ListenTCP("tcp4", addr)
	if err != nil {
		return nil, wrapListenError(port, err)
	}
	return ln, nil
}

func validateLoopbackListener(ln *net.TCPListener) error {
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		return fmt.Errorf("local proxy listener must bind to 127.0.0.1, got %v", ln.Addr())
	}
	return nil
}

// ListenLocal binds strictly to 127.0.0.1:<port> (never 0.0.0.0 or ::), or
// adopts a pre-bound 127.0.0.1 listener supplied via opts.Listener.
func ListenLocal(dialUpstream UpstreamDialFunc, opts LocalProxyOptions) (*LocalProxy, error) {
	if dialUpstream == nil {
		return nil, errors.New("local proxy requires non-nil upstream dial function")
	}
	ln := opts.Listener
	if ln != nil {
		if err := validateLoopbackListener(ln); err != nil {
			return nil, err
		}
	} else {
		var err error
		ln, err = BindLoopback(opts.Port)
		if err != nil {
			return nil, err
		}
	}

	greetingTimeout := opts.GreetingTimeout
	if greetingTimeout <= 0 {
		greetingTimeout = DefaultGreetingTimeout
	}
	dialTimeout := opts.UpstreamDialTimeout
	if dialTimeout <= 0 {
		dialTimeout = DefaultUpstreamDialTimeout
	}

	closeCtx, closeCancel := context.WithCancel(context.Background())

	return &LocalProxy{
		listener:        ln,
		dialUpstream:    dialUpstream,
		expectedUser:    opts.ExpectedUser,
		startupOptions:  slices.Clone(opts.StartupOptions),
		greetingTimeout: greetingTimeout,
		dialTimeout:     dialTimeout,
		onError:         opts.OnError,
		active:          make(map[net.Conn]struct{}),
		serveDone:       make(chan struct{}),
		closeCtx:        closeCtx,
		closeCancel:     closeCancel,
	}, nil
}

func wrapListenError(port int, err error) error {
	if port != 0 {
		return fmt.Errorf("bind 127.0.0.1:%d: %w (port may be in use; try --port=<other> or --port=0)", port, err)
	}
	return fmt.Errorf("bind 127.0.0.1:0: %w", err)
}

// Port returns the bound loopback TCP port.
func (p *LocalProxy) Port() int {
	return p.listener.Addr().(*net.TCPAddr).Port
}

// Addr returns the bound loopback TCP address ("127.0.0.1:<port>").
func (p *LocalProxy) Addr() string {
	return p.listener.Addr().String()
}

// Serve accepts incoming loopback connections until ctx is canceled or Close is called.
func (p *LocalProxy) Serve(ctx context.Context) {
	defer close(p.serveDone)
	defer p.closeCancel()

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.serveStarted = true
	p.mu.Unlock()

	go func() {
		select {
		case <-ctx.Done():
			_ = p.listener.Close()
		case <-p.serveDone:
		}
	}()

	var tempDelay time.Duration
	for {
		conn, err := p.listener.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil || p.isClosed() || errors.Is(err, net.ErrClosed) {
				return
			}
			p.reportError(fmt.Errorf("accept local connection: %w", err))
			tempDelay = nextAcceptBackoff(tempDelay)
			if !waitAcceptBackoff(ctx, p.closeCtx, tempDelay) {
				return
			}
			continue
		}
		tempDelay = 0
		p.connWG.Go(func() {
			p.handleConn(ctx, conn)
		})
	}
}

func nextAcceptBackoff(cur time.Duration) time.Duration {
	if cur <= 0 {
		return acceptBackoffMin
	}
	next := cur * 2
	if next > acceptBackoffMax {
		return acceptBackoffMax
	}
	return next
}

func waitAcceptBackoff(ctx, closeCtx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-closeCtx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// Close closes the listener and all active connections, cancels in-flight
// upstream dials, waits for Serve to exit, and waits for every connection
// goroutine to finish cleanly.
func (p *LocalProxy) Close() error {
	p.mu.Lock()
	p.closed = true
	waitServe := p.serveStarted
	conns := slices.Collect(maps.Keys(p.active))
	p.mu.Unlock()

	p.closeCancel()
	err := p.listener.Close()
	closeConnsConcurrently(conns)
	if waitServe {
		<-p.serveDone
	}
	p.connWG.Wait()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func closeConnsConcurrently(conns []net.Conn) {
	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Go(func() {
			_ = c.Close()
		})
	}
	wg.Wait()
}

func (p *LocalProxy) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

func (p *LocalProxy) trackConn(c net.Conn) bool {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = c.Close()
		return false
	}
	p.active[c] = struct{}{}
	p.mu.Unlock()
	return true
}

func (p *LocalProxy) untrackConn(c net.Conn) {
	p.mu.Lock()
	delete(p.active, c)
	p.mu.Unlock()
}

func (p *LocalProxy) handleConn(ctx context.Context, local *net.TCPConn) {
	if !p.trackConn(local) {
		return
	}
	defer func() {
		_ = local.Close()
		p.untrackConn(local)
	}()

	greeting, err := ReadPostgresGreeting(local, p.greetingTimeout, p.expectedUser, p.startupOptions)
	if err != nil {
		// Drop non-Postgres probes and wrong-user StartupMessages locally before
		// dialing Cloud Run or the database.
		return
	}

	remote, err := p.dialWithShutdownContext(ctx)
	if err != nil {
		if !p.isClosed() {
			if !isCancelRequestMessage(greeting) {
				writePostgresErrorResponse(local, "08006", fmt.Sprintf("gcpg: failed to connect to upstream database: %v", err))
			}
			p.reportError(fmt.Errorf("dial upstream database: %w", err))
		}
		return
	}
	if !p.trackConn(remote) {
		return
	}
	defer func() {
		_ = remote.Close()
		p.untrackConn(remote)
	}()

	p.bridgeLocalAndRemote(ctx, local, greeting, remote)
}

func (p *LocalProxy) dialWithShutdownContext(ctx context.Context) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, p.dialTimeout)
	defer cancel()
	stop := context.AfterFunc(p.closeCtx, cancel)
	defer stop()
	return p.dialUpstream(dialCtx)
}

type closeWriter interface {
	CloseWrite() error
}

type trackedReadErr struct {
	r   io.Reader
	err error
}

func (t *trackedReadErr) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && t.err == nil {
		t.err = err
	}
	return n, err
}

type trackedWriteErr struct {
	w   io.Writer
	err error
}

func (t *trackedWriteErr) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	if err != nil && t.err == nil {
		t.err = err
	}
	return n, err
}

const copyBufSize = 32 * 1024

var copyBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, copyBufSize)
		return &buf
	},
}

func copyWithPooledBuffer(dst io.Writer, src io.Reader) (int64, error) {
	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	return io.CopyBuffer(dst, src, *bufPtr)
}

func (p *LocalProxy) bridgeLocalAndRemote(ctx context.Context, local *net.TCPConn, greeting []byte, remote net.Conn) {
	var wg sync.WaitGroup
	var localDone atomic.Bool
	var reported atomic.Bool

	reportDrop := func(err error) {
		if err == nil || p.isClosed() || ctx.Err() != nil || localDone.Load() || errors.Is(err, net.ErrClosed) {
			return
		}
		if reported.CompareAndSwap(false, true) {
			p.reportError(fmt.Errorf("tunnel disconnected: %w", err))
		}
	}

	// remote -> local: when the database/tunnel ends or errors, close both immediately.
	wg.Go(func() {
		src := &trackedReadErr{r: remote}
		_, _ = copyWithPooledBuffer(local, src)
		reportDrop(src.err)
		_ = local.Close()
		_ = remote.Close()
	})

	// local -> remote: on non-EOF error tear down both immediately; on clean client
	// EOF (e.g., CancelRequest or Terminate + SHUT_WR) allow a brief drain grace
	// so upstream responses / CancelRequest completion aren't truncated.
	wg.Go(func() {
		src := io.MultiReader(bytes.NewReader(greeting), local)
		dst := &trackedWriteErr{w: remote}
		_, err := copyWithPooledBuffer(dst, src)
		if err != nil {
			if dst.err != nil {
				reportDrop(dst.err)
			} else {
				localDone.Store(true)
			}
			_ = local.Close()
			_ = remote.Close()
			return
		}
		localDone.Store(true)
		if cw, ok := remote.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		_ = remote.SetReadDeadline(time.Now().Add(localDrainGraceTimeout))
	})

	wg.Wait()
}

func (p *LocalProxy) reportError(err error) {
	if p.onError != nil {
		p.onError(err)
	}
}
