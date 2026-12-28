package gostratum

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/pkg/errors"
	"go.uber.org/zap"
)

type DisconnectChannel chan *StratumContext
type StateGenerator func() any
type EventHandler func(ctx *StratumContext, event JsonRpcEvent) error

type StratumClientListener interface {
	OnConnect(ctx *StratumContext)
	OnDisconnect(ctx *StratumContext)
}

type StratumHandlerMap map[string]EventHandler

type StratumStats struct {
	Disconnects int64
}

type StratumListenerConfig struct {
	Logger         *zap.Logger
	HandlerMap     StratumHandlerMap
	ClientListener StratumClientListener
	StateGenerator StateGenerator
	Port           string
	TLSConfig      *tls.Config
	MaxConnections int
	// MaxConnectionsPerIP caps the connections of one remote address; loopback is exempt.
	MaxConnectionsPerIP int
}

type StratumListener struct {
	StratumListenerConfig
	disconnectChannel DisconnectChannel
	stats             StratumStats
	workerGroup       sync.WaitGroup
	connectionSlots   chan struct{}
	perIPLock         sync.Mutex
	perIP             map[string]int
}

// DefaultConnectionsPerIP leaves room for a farm behind one public address.
const DefaultConnectionsPerIP = 32

func NewListener(cfg StratumListenerConfig) *StratumListener {
	listener := &StratumListener{
		StratumListenerConfig: cfg,
		workerGroup:           sync.WaitGroup{},
		disconnectChannel:     make(DisconnectChannel),
	}

	listener.Logger = listener.Logger.With(
		zap.String("component", "stratum"),
		zap.String("address", listener.Port),
	)
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = 128
	}
	listener.connectionSlots = make(chan struct{}, cfg.MaxConnections)
	if listener.MaxConnectionsPerIP <= 0 {
		listener.MaxConnectionsPerIP = DefaultConnectionsPerIP
	}
	listener.perIP = make(map[string]int)

	if listener.StateGenerator == nil {
		listener.Logger.Warn("no state generator provided, using default")
		listener.StateGenerator = func() any { return nil }
	}

	return listener
}

func (s *StratumListener) Listen(ctx context.Context) error {
	serverContext, cancel := context.WithCancel(ctx)
	defer cancel()

	lc := net.ListenConfig{}
	server, err := lc.Listen(ctx, "tcp", s.Port)
	if err != nil {
		return errors.Wrapf(err, "failed listening to socket %s", s.Port)
	}
	defer server.Close()
	if s.TLSConfig != nil {
		server = tls.NewListener(server, s.TLSConfig)
	}

	s.workerGroup.Add(2)
	go s.disconnectListener(serverContext)
	go s.tcpListener(serverContext, server)

	// block here until the context is killed
	<-ctx.Done() // context cancelled, so kill the server
	cancel()
	server.Close()
	s.workerGroup.Wait()
	return context.Canceled
}

func (s *StratumListener) newClient(ctx context.Context, connection net.Conn) {
	addr := connection.RemoteAddr().String()
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	_, secure := connection.(*tls.Conn)
	clientContext := &StratumContext{
		parentContext: ctx,
		RemoteAddr:    addr,
		Logger:        s.Logger.With(zap.String("client", addr)),
		connection:    connection,
		State:         s.StateGenerator(),
		onDisconnect:  s.disconnectChannel,
		Secure:        secure,
		done:          make(chan struct{}),
	}

	s.Logger.Info(fmt.Sprintf("new client connecting - %s", addr))

	if s.ClientListener != nil { // TODO: should this be before we spawn the handler?
		s.ClientListener.OnConnect(clientContext)
	}

	s.workerGroup.Add(1)
	go func() {
		defer s.workerGroup.Done()
		defer func() { <-s.connectionSlots }()
		defer s.releaseIP(connection.RemoteAddr())
		spawnClientListener(clientContext, connection, s)
	}()

}

// remoteKey groups connections by address (IPv6: by /64); empty for loopback.
func remoteKey(addr net.Addr) string {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	parsed, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	parsed = parsed.Unmap().WithZone("")
	if parsed.IsLoopback() {
		return ""
	}
	if parsed.Is6() {
		prefix, _ := parsed.Prefix(64)
		return prefix.String()
	}
	return parsed.String()
}

func (s *StratumListener) acquireIP(addr net.Addr) bool {
	key := remoteKey(addr)
	if key == "" {
		return true
	}
	s.perIPLock.Lock()
	defer s.perIPLock.Unlock()
	if s.perIP[key] >= s.MaxConnectionsPerIP {
		return false
	}
	s.perIP[key]++
	return true
}

func (s *StratumListener) releaseIP(addr net.Addr) {
	key := remoteKey(addr)
	if key == "" {
		return
	}
	s.perIPLock.Lock()
	defer s.perIPLock.Unlock()
	if s.perIP[key]--; s.perIP[key] <= 0 {
		delete(s.perIP, key)
	}
}

func (s *StratumListener) HandleEvent(ctx *StratumContext, event JsonRpcEvent) error {
	if handler, exists := s.HandlerMap[string(event.Method)]; exists {
		return handler(ctx, event)
	}
	//s.Logger.Warn(fmt.Sprintf("unhandled event '%+v'", event))
	return nil
}

func (s *StratumListener) disconnectListener(ctx context.Context) {
	defer s.workerGroup.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case client := <-s.disconnectChannel:
			s.Logger.Info(fmt.Sprintf("client disconnecting - %s", client.RemoteAddr))
			s.stats.Disconnects++
			if s.ClientListener != nil {
				s.ClientListener.OnDisconnect(client)
			}
		}
	}
}

func (s *StratumListener) tcpListener(ctx context.Context, server net.Listener) {
	defer s.workerGroup.Done()
	for { // listen and spin forever
		connection, err := server.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.Logger.Error("failed to accept incoming connection", zap.Error(err))
			continue
		}
		if !s.acquireIP(connection.RemoteAddr()) {
			connection.Close()
			continue
		}
		select {
		case s.connectionSlots <- struct{}{}:
		default:
			s.releaseIP(connection.RemoteAddr())
			connection.Close()
			continue
		}
		s.newClient(ctx, connection)
	}
}
